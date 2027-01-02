//! Pipelined RAM write-behind buffer, output file creation/preallocation, and safe path joining.

use crate::io::simd::{CpuSimd, simd_copy_large, stream_budget};
use anyhow::{Context, Result, bail};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

pub(crate) const SCRATCH_SIZE: usize = 1 << 20; // 1 MiB decode buffer
pub(crate) const PIPE_THRESHOLD: u64 = 512 << 10; // use async writer for >= 512 KiB or unknown size

#[derive(Default)]
pub struct Summary {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

enum WriterMsg {
    Open(File, u64),
    Chunk(Vec<u8>, usize),
    FlushSync(Sender<io::Result<()>>),
    CloseAsync,
}

fn preallocate_extents(file: &File, expected_size: u64) {
    #[cfg(target_os = "linux")]
    if expected_size > 0 {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        unsafe {
            let _ = libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_KEEP_SIZE,
                0,
                expected_size as libc::off_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, expected_size);
}

/// Flush directory metadata to disk on Unix before reclaiming source archive bytes.
pub fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub(crate) struct PipeWriter {
    msg_tx: Option<Sender<WriterMsg>>,
    pool_rx: Receiver<Vec<u8>>,
    cur_buf: Option<Vec<u8>>,
    cur_len: usize,
    buf_size: usize,
    simd: CpuSimd,
    has_err: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PipeWriter {
    pub(crate) fn new() -> Self {
        let budget = stream_budget();
        let buf_size = budget.write_buf_size;
        let pool_count = budget.write_pool_count;
        let simd = CpuSimd::get();

        let (msg_tx, msg_rx) = bounded::<WriterMsg>(pool_count + 16);
        let (pool_tx, pool_rx) = bounded::<Vec<u8>>(pool_count);
        for _ in 0..pool_count {
            let _ = pool_tx.send(vec![0u8; buf_size]);
        }
        let has_err = Arc::new(AtomicBool::new(false));
        let has_err_thr = Arc::clone(&has_err);

        let handle = thread::spawn(move || {
            let mut active: Option<(File, u64)> = None;
            let mut pending_err: Option<io::Error> = None;

            while let Ok(msg) = msg_rx.recv() {
                match msg {
                    WriterMsg::Open(file, expected_size) => {
                        if pending_err.is_none() {
                            preallocate_extents(&file, expected_size);
                            active = Some((file, 0));
                        }
                    }
                    WriterMsg::Chunk(buf, len) => {
                        if pending_err.is_none()
                            && let Some((ref mut f, ref mut written)) = active
                        {
                            if let Err(e) = f.write_all(&buf[..len]) {
                                let _ = f.set_len(*written);
                                pending_err = Some(e);
                                has_err_thr.store(true, Ordering::Release);
                                active = None;
                            } else {
                                *written += len as u64;
                            }
                        }
                        let _ = pool_tx.send(buf);
                    }
                    WriterMsg::FlushSync(ack) => {
                        let res = match &pending_err {
                            Some(e) => Err(io::Error::new(e.kind(), e.to_string())),
                            None => match active {
                                Some((ref mut f, _)) => f.flush().and_then(|()| f.sync_data()),
                                None => Ok(()),
                            },
                        };
                        let _ = ack.send(res);
                    }
                    WriterMsg::CloseAsync => {
                        if let Some((mut f, _)) = active.take()
                            && let Err(e) = f.flush().and_then(|()| f.sync_all())
                            && pending_err.is_none()
                        {
                            pending_err = Some(e);
                            has_err_thr.store(true, Ordering::Release);
                        }
                    }
                }
            }
        });

        Self {
            msg_tx: Some(msg_tx),
            pool_rx,
            cur_buf: None,
            cur_len: 0,
            buf_size,
            simd,
            has_err,
            handle: Some(handle),
        }
    }

    fn sync_error(&mut self) -> io::Result<()> {
        self.flush_for_checkpoint()
    }

    pub(crate) fn begin_file_sized(&mut self, file: File, expected_size: u64) -> io::Result<()> {
        if self.has_err.load(Ordering::Acquire) {
            return self.sync_error();
        }
        if self.cur_buf.is_none() {
            self.cur_buf = Some(
                self.pool_rx
                    .recv()
                    .map_err(|_| io::Error::other("writer thread exited"))?,
            );
        }
        self.cur_len = 0;
        self.msg_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("writer closed"))?
            .send(WriterMsg::Open(file, expected_size))
            .map_err(|_| io::Error::other("writer thread exited"))
    }

    #[inline]
    pub(crate) fn write_slice(&mut self, mut data: &[u8]) -> io::Result<()> {
        if self.has_err.load(Ordering::Acquire) {
            return self.sync_error();
        }
        let tx = self
            .msg_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("writer closed"))?;
        while !data.is_empty() {
            let buf = match self.cur_buf.as_mut() {
                Some(b) => b,
                None => {
                    let b = self
                        .pool_rx
                        .recv()
                        .map_err(|_| io::Error::other("writer thread exited"))?;
                    self.cur_buf.insert(b)
                }
            };
            let avail = self.buf_size - self.cur_len;
            let take = avail.min(data.len());
            simd_copy_large(
                self.simd,
                &data[..take],
                &mut buf[self.cur_len..self.cur_len + take],
            );
            self.cur_len += take;
            data = &data[take..];

            if self.cur_len == self.buf_size {
                let full = self.cur_buf.take().unwrap();
                let len = self.cur_len;
                self.cur_len = 0;
                tx.send(WriterMsg::Chunk(full, len))
                    .map_err(|_| io::Error::other("writer thread exited"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn flush_for_checkpoint(&mut self) -> io::Result<()> {
        let tx = self
            .msg_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("writer closed"))?;
        if self.cur_len > 0 {
            let buf = self.cur_buf.take().unwrap();
            let len = self.cur_len;
            self.cur_len = 0;
            tx.send(WriterMsg::Chunk(buf, len))
                .map_err(|_| io::Error::other("writer thread exited"))?;
        }
        let (ack_tx, ack_rx) = bounded(1);
        tx.send(WriterMsg::FlushSync(ack_tx))
            .map_err(|_| io::Error::other("writer thread exited"))?;
        ack_rx
            .recv()
            .map_err(|_| io::Error::other("writer thread exited"))?
    }

    pub(crate) fn finish_file(&mut self) -> io::Result<()> {
        if self.has_err.load(Ordering::Acquire) {
            return self.sync_error();
        }
        let tx = self
            .msg_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("writer closed"))?;
        if self.cur_len > 0 {
            let buf = self.cur_buf.take().unwrap();
            let len = self.cur_len;
            self.cur_len = 0;
            tx.send(WriterMsg::Chunk(buf, len))
                .map_err(|_| io::Error::other("writer thread exited"))?;
        }
        tx.send(WriterMsg::CloseAsync)
            .map_err(|_| io::Error::other("writer thread exited"))
    }

    pub(crate) fn finish_all(&mut self) -> io::Result<()> {
        self.flush_for_checkpoint()
    }
}

/// Lazily construct the pipelined writer on first use. `PipeWriter::new()`
/// spawns a thread and allocates a zeroed buffer pool (up to ~256 MiB by
/// default), which must not be paid for archives whose entries are all
/// below `PIPE_THRESHOLD` or for small archives where `Direct` sinks are
/// used throughout.
pub(crate) fn lazy_pipe(pipe: &mut Option<PipeWriter>) -> &mut PipeWriter {
    pipe.get_or_insert_with(PipeWriter::new)
}

/// Finish a lazily-constructed pipelined writer if one was ever created.
pub(crate) fn finish_lazy_pipe(pipe: &mut Option<PipeWriter>) -> io::Result<()> {
    if let Some(p) = pipe.as_mut() {
        p.finish_all()
    } else {
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        drop(self.msg_tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(crate) enum OutSink<'a> {
    Discard,
    Direct(BufWriter<File>),
    Pipelined(&'a mut PipeWriter),
}

impl OutSink<'_> {
    #[inline]
    pub(crate) fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            OutSink::Discard => Ok(()),
            OutSink::Direct(w) => w.write_all(buf),
            OutSink::Pipelined(p) => p.write_slice(buf),
        }
    }

    pub(crate) fn flush_for_checkpoint(&mut self) -> io::Result<()> {
        match self {
            OutSink::Discard => Ok(()),
            OutSink::Direct(w) => {
                w.flush()?;
                w.get_ref().sync_data()
            }
            OutSink::Pipelined(p) => p.flush_for_checkpoint(),
        }
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        match self {
            OutSink::Discard => Ok(()),
            OutSink::Direct(mut w) => {
                w.flush()?;
                w.get_ref().sync_all()
            }
            OutSink::Pipelined(p) => p.finish_file(),
        }
    }

    /// Flush the buffered writer and hand back the underlying file without
    /// syncing it, so the caller can sync entries sequentially after a
    /// parallel batch joins instead of syncing concurrently (see
    /// sevenz.rs). Only meaningful for `Direct` sinks; other variants
    /// return an error.
    pub(crate) fn flush_and_into_file(self) -> io::Result<File> {
        match self {
            OutSink::Direct(mut w) => {
                w.flush()?;
                Ok(w.into_inner().map_err(|err| err.into_error())?)
            }
            OutSink::Discard => Err(io::Error::other("flush_and_into_file on Discard sink")),
            OutSink::Pipelined(_) => Err(io::Error::other("flush_and_into_file on Pipelined sink")),
        }
    }
}

pub(crate) fn create_output_file(dest: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Refuse to follow a pre-planted symlink at the destination: a
        // symlink inside the output tree must never redirect a truncate
        // outside it.
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
    }

    opts.open(dest)
        .with_context(|| format!("failed to create {}", dest.display()))
}

pub(crate) fn open_resume_output_file(dest: &Path, written: u64) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Resume must reopen the file the journal actually wrote, not a
        // symlink swapped in after a crash.
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
    }
    let mut f = opts
        .open(dest)
        .with_context(|| format!("failed to reopen {} for resume", dest.display()))?;
    // The journal says `written` bytes were flushed to this file. If the
    // file is now shorter (truncated, or replaced by a smaller one), the
    // missing bytes can never be recovered: set_len would silently zero-
    // extend the gap and bake zeros into the output. Bail instead. A
    // longer file is normal after a crash mid-write and is truncated back
    // down to `written`.
    let cur_len = f.metadata()?.len();
    if cur_len < written {
        bail!(
            "{} is {} bytes but the journal says {} were written; the output file was truncated or replaced and cannot be resumed",
            dest.display(),
            cur_len,
            written
        );
    }
    f.set_len(written)?;
    f.seek(SeekFrom::Start(written))?;
    Ok(f)
}

fn is_windows_reserved_name(part: &str) -> bool {
    let trimmed = part.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || is_com_lpt_port_name(stem)
}

// COM/LPT ports are three ASCII letters plus one digit. The digit may be an
// ASCII 1-9 or a single superscript character (U+00B9, U+00B2, U+00B3), which
// is two bytes in UTF-8, so the prefix and suffix are split by characters, not
// bytes.
fn is_com_lpt_port_name(stem: &str) -> bool {
    let mut chars = stem.chars();
    let prefix = match (chars.next(), chars.next(), chars.next()) {
        (Some(a), Some(b), Some(c)) => [a, b, c],
        _ => return false,
    };
    let prefix: String = prefix.iter().collect();
    if !prefix.eq_ignore_ascii_case("COM") && !prefix.eq_ignore_ascii_case("LPT") {
        return false;
    }
    let suffix: String = chars.collect();
    is_com_lpt_port_number(&suffix)
}

// Windows reserves COM/LPT names numbered with the ASCII digits 1-9 as well
// as the superscript digits 1, 2, 3 (U+00B9, U+00B2, U+00B3).
fn is_com_lpt_port_number(suffix: &str) -> bool {
    matches!(suffix.as_bytes().first(), Some(b) if matches!(b, b'1'..=b'9'))
        || matches!(suffix.chars().next(), Some('\u{b9}' | '\u{b2}' | '\u{b3}'))
}

// True when a path component is made only of dots (plus optional trailing
// spaces) and carries two or more dots, so Win32 normalizes it to "..".
// A lone "." or ". " is the current directory and is not a traversal.
fn is_dot_dot_component(part: &str) -> bool {
    let dots = part.chars().filter(|c| *c == '.').count();
    let only_dots_and_spaces = part.chars().all(|c| c == '.' || c == ' ');
    only_dots_and_spaces && dots >= 2
}

/// Refuse to create directories through a symlinked ancestor inside `root`.
/// `create_dir_all` follows symlinked directories, so a pre-planted symlink
/// (`sub -> /home/victim`) would redirect every file written under it.
/// Call before `create_dir_all(parent)` for every format; TAR's forward
/// path already does this via `ensure_no_symlink_ancestors`.
pub(crate) fn ensure_no_symlink_ancestors(
    root: &Path,
    path: &Path,
    check_leaf: bool,
) -> Result<()> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut cur = root.to_path_buf();
    let total = rel.components().count();
    let limit = if check_leaf {
        total
    } else {
        total.saturating_sub(1)
    };
    for comp in rel.components().take(limit) {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            bail!("refusing to traverse symlinked path: {}", cur.display());
        }
    }
    Ok(())
}

/// Join an archive entry name onto `root`, refusing anything that would escape it
/// (zip-slip: `../x`, absolute paths, drive letters, and Windows reserved device names).
pub(crate) fn safe_join(root: &Path, name: &str) -> Result<PathBuf> {
    let norm = name.replace('\\', "/");
    let mut p = root.to_path_buf();
    let mut any = false;
    for part in norm.split('/') {
        match part {
            "" | "." => {}
            _ => {
                // Win32 parses a component made only of dots (plus optional
                // trailing spaces) as "." or "..": one dot is the current
                // directory, two or more dots are the parent. So "..", ".. ",
                // and "..." all escape the root and must be rejected, while
                // "." and ordinary names like "a.." are fine.
                if is_dot_dot_component(part) {
                    bail!("refusing unsafe path in archive: {name}");
                }
                if cfg!(windows) && (part.contains(':') || is_windows_reserved_name(part)) {
                    bail!("refusing unsafe path in archive: {name}");
                }
                p.push(part);
                any = true;
            }
        }
    }
    if !any {
        bail!("empty entry name: {name:?}");
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A resume must not silently zero-extend a truncated or missing output
    // file: the journal says N bytes were written, so the file must actually
    // hold at least N bytes. Bailing keeps a crash-resume honest instead of
    // baking zeros into the output. Truncating a LONGER file back down to
    // written stays normal (a crash mid-write leaves extra bytes).
    #[test]
    fn resume_output_file_rejects_truncated_file() {
        let dir = std::env::temp_dir().join(format!("rzr_resume_trunc_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");
        std::fs::write(&dest, vec![7u8; 64]).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dest)
            .unwrap()
            .set_len(10)
            .unwrap();

        let res = open_resume_output_file(&dest, 64);
        assert!(
            res.is_err(),
            "resuming into a truncated output file must error, not zero-extend it"
        );
        assert_eq!(
            std::fs::metadata(&dest).unwrap().len(),
            10,
            "the failed resume must not have grown the file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resume_output_file_rejects_missing_file() {
        let dir = std::env::temp_dir().join(format!("rzr_resume_missing_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");

        let res = open_resume_output_file(&dest, 64);
        assert!(
            res.is_err(),
            "resuming with no output file on disk must error, not create a zero-filled one"
        );
        assert!(
            !dest.exists(),
            "the failed resume must not have created the file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resume_output_file_truncates_longer_file() {
        let dir = std::env::temp_dir().join(format!("rzr_resume_long_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");
        std::fs::write(&dest, vec![7u8; 128]).unwrap();

        let mut f = open_resume_output_file(&dest, 64).expect("resume must open a longer file");
        assert_eq!(f.metadata().unwrap().len(), 64);
        assert_eq!(f.stream_position().unwrap(), 64);
        drop(f);
        assert_eq!(std::fs::read(&dest).unwrap(), vec![7u8; 64]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resume_output_file_opens_exact_length_file() {
        let dir = std::env::temp_dir().join(format!("rzr_resume_exact_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");
        std::fs::write(&dest, vec![7u8; 64]).unwrap();

        let mut f = open_resume_output_file(&dest, 64).expect("resume must open an exact file");
        assert_eq!(f.stream_position().unwrap(), 64);
        drop(f);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn safe_join_rejects_traversal() {
        let root = Path::new("out");
        assert!(safe_join(root, "a/b.txt").is_ok());
        assert!(safe_join(root, "../evil.txt").is_err());
        assert!(safe_join(root, "a/../../evil.txt").is_err());
        assert!(safe_join(root, "").is_err());
        if cfg!(windows) {
            assert!(safe_join(root, "C:evil.txt").is_err());
            assert!(safe_join(root, "CON").is_err());
            assert!(safe_join(root, "sub/nul.txt").is_err());
            assert!(safe_join(root, "LPT1.log").is_err());
            assert!(safe_join(root, "com9.").is_err());
            assert!(safe_join(root, "console.txt").is_ok());
        }
    }

    // Win32 path parsing strips trailing dots and spaces from each component,
    // so "..", ".. ", and "..." normalize to a parent traversal even though
    // the literal strings differ. These must be rejected on every platform.
    #[test]
    fn safe_join_rejects_components_that_normalize_to_parent() {
        let root = Path::new("out");
        assert!(safe_join(root, "a/../../evil.txt").is_err());
        assert!(safe_join(root, ".. /evil.txt").is_err());
        assert!(safe_join(root, "a/... /evil.txt").is_err());
        assert!(safe_join(root, "a/..../evil.txt").is_err());
        assert!(safe_join(root, "..\\..\\evil.txt").is_err());
        assert!(safe_join(root, "..../evil.txt").is_err());
        assert!(safe_join(root, ". ./evil.txt").is_err());
        // Names that merely end in dots or spaces are legal and must pass.
        assert!(safe_join(root, "a/b.txt").is_ok());
        assert!(safe_join(root, "dir /file.txt").is_ok());
    }

    // is_windows_reserved_name is pure string logic, so it is checked on every
    // platform (not just Windows CI): the fixed device names plus COM/LPT ports
    // written with ASCII digits and the superscript digits 1, 2, 3.
    #[test]
    fn is_windows_reserved_name_covers_ascii_and_superscript_ports() {
        assert!(is_windows_reserved_name("CON"));
        assert!(is_windows_reserved_name("nul.txt"));
        assert!(is_windows_reserved_name("PRN "));
        assert!(is_windows_reserved_name("AUX.log"));
        assert!(is_windows_reserved_name("COM1"));
        assert!(is_windows_reserved_name("lpt9.txt"));
        assert!(is_windows_reserved_name("COM\u{b9}"));
        assert!(is_windows_reserved_name("com\u{b2}.txt"));
        assert!(is_windows_reserved_name("LPT\u{b3} "));
        // Not reserved: com0/LPT0, unrelated names, or ports out of range.
        assert!(!is_windows_reserved_name("com0"));
        assert!(!is_windows_reserved_name("console.txt"));
        assert!(!is_windows_reserved_name("data\u{b9}"));
        assert!(!is_windows_reserved_name("COMX"));
    }

    // Windows reserves COM/LPT device names written with the superscript
    // digits 1, 2, 3 (U+00B9, U+00B2, U+00B3); an ASCII-only check misses them.
    #[cfg(windows)]
    #[test]
    fn safe_join_windows_rejects_superscript_device_names() {
        let root = Path::new("out");
        assert!(safe_join(root, "COM\u{b9}").is_err());
        assert!(safe_join(root, "lpt\u{b2}.txt").is_err());
        assert!(safe_join(root, "com\u{b3} ").is_err());
        assert!(safe_join(root, "sub/COM\u{b9}").is_err());
        // com0 and unrelated names are not reserved and must pass.
        assert!(safe_join(root, "com0.txt").is_ok());
        assert!(safe_join(root, "data\u{b9}.txt").is_ok());
    }
}
