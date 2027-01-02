//! `VolumeReader`: reads one or more archive files back-to-back in big chunks and
//! gives the space of everything it has already handed out back to the filesystem.
//!
//! Reclaiming works in two ways:
//!  * **Punch** (O(1), zero data movement):
//!    - Linux: `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` + `posix_fadvise(DONTNEED)`
//!    - Windows (NTFS/ReFS): `FSCTL_SET_SPARSE` + `FSCTL_SET_ZERO_DATA`
//!    - macOS (APFS): `fcntl(F_PUNCHHOLE)`
//!  * **Shift** (portable fallback for FAT32/exFAT/--no-punch): copy the unread tail to
//!    the front of the file and truncate.
//!
//! Whole volumes are deleted as soon as they are exhausted.

use crate::ProgressEvent;
use crate::fmt_bytes;
use crate::io::color;
use crate::io::simd::stream_budget;
use crossbeam_channel::{Receiver, Sender, bounded, select};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Punch,
    Shift,
    Keep,
}

enum IoCmd {
    Punch {
        buf: Vec<u8>,
        vol_idx: usize,
        off_start: u64,
        off_end: u64,
    },
    ReturnBuf(Vec<u8>),
    FinishVol {
        vol_idx: usize,
        delete: bool,
    },
    Fence(Sender<io::Result<()>>),
    Shutdown,
}

enum ReadyMsg {
    Data {
        buf: Vec<u8>,
        len: usize,
        vol_idx: usize,
        off_start: u64,
        off_end: u64,
    },
    VolEof {
        vol_idx: usize,
    },
    EofAll,
    Err(io::Error),
}

struct OpenVol {
    path: PathBuf,
    file: File,
    sparse_marked: bool,
    freed_to: u64,
    /// macOS `f_frsize` for this volume's filesystem, cached so `punch_hole_range`
    /// does not pay an `fstatvfs` syscall per chunk. Immutable while the fd is open.
    block_size_cache: Option<u64>,
}

/// Delete a volume file without following a symlink swapped in after the
/// volume was opened. Refuses (rather than deleting the symlink's target)
/// when the final path component is a symlink; a missing file is a no-op.
pub(crate) fn remove_file_no_symlink(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to delete {}: it is a symlink", p.display()),
        )),
        Ok(_) => fs::remove_file(p),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Copy an io::Error for cross-thread delivery. io::Error is not Clone, so
/// OS errors are rebuilt from their code (keeping raw_os_error, which
/// is_punch_unsupported needs to classify unsupported filesystems) and
/// non-OS errors from kind + message.
fn clone_io_error(e: &io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(e.kind(), e.to_string()),
    }
}

struct AsyncIo {
    cmd_tx: Option<Sender<IoCmd>>,
    ready_rx: Receiver<ReadyMsg>,
    actual_freed: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncIo {
    fn spawn(
        vols: Vec<PathBuf>,
        chunk: usize,
        start_vol: usize,
        start_off: u64,
        slots: usize,
        initial_freed: u64,
        keep: bool,
    ) -> Self {
        let (pool_tx, pool_rx) = bounded::<Vec<u8>>(slots + 2);
        for _ in 0..slots {
            let _ = pool_tx.send(vec![0u8; chunk]);
        }
        let (ready_tx, ready_rx) = bounded::<ReadyMsg>(slots + 2);
        let (cmd_tx, cmd_rx) = bounded::<IoCmd>(slots + 8);
        let actual_freed = Arc::new(AtomicU64::new(initial_freed));
        let actual_freed_thr = Arc::clone(&actual_freed);

        let handle = thread::spawn(move || {
            let mut open_vols: Vec<Option<OpenVol>> = (0..vols.len()).map(|_| None).collect();
            let mut read_vol = start_vol;
            let mut read_off = start_off;
            let mut eof_all = start_vol >= vols.len();
            let mut eof_sent = false;
            let mut fatal_err: Option<io::Error> = None;
            let mut fatal_notified = false;

            let open_read_vol =
                |idx: usize, off: u64, open_vols: &mut [Option<OpenVol>]| -> io::Result<()> {
                    if open_vols[idx].is_none() {
                        let mut f = open_sequential(&vols[idx], !keep)?;
                        if off > 0 {
                            f.seek(SeekFrom::Start(off))?;
                        }
                        open_vols[idx] = Some(OpenVol {
                            path: vols[idx].clone(),
                            file: f,
                            sparse_marked: false,
                            freed_to: off,
                            block_size_cache: None,
                        });
                    }
                    Ok(())
                };

            let handle_cmd = |cmd: IoCmd,
                              open_vols: &mut [Option<OpenVol>],
                              pool_tx: &Sender<Vec<u8>>,
                              fatal_err: &mut Option<io::Error>|
             -> bool {
                match cmd {
                    IoCmd::Punch {
                        buf,
                        vol_idx,
                        off_start,
                        off_end,
                    } => {
                        if fatal_err.is_none()
                            && let Some(ov) = open_vols[vol_idx].as_mut()
                        {
                            let start = ov.freed_to.min(off_start);
                            if off_end > start {
                                match punch_hole_range(
                                    &ov.file,
                                    &mut ov.sparse_marked,
                                    &mut ov.block_size_cache,
                                    start,
                                    off_end - start,
                                ) {
                                    Ok(punched_end) => {
                                        let actual_end = punched_end.unwrap_or(off_end);
                                        if actual_end > start {
                                            ov.freed_to = actual_end;
                                            actual_freed_thr
                                                .fetch_add(actual_end - start, Ordering::Relaxed);
                                        }
                                    }
                                    Err(e) => {
                                        *fatal_err = Some(e);
                                    }
                                }
                            }
                        }
                        let _ = pool_tx.send(buf);
                        true
                    }
                    IoCmd::ReturnBuf(buf) => {
                        let _ = pool_tx.send(buf);
                        true
                    }
                    IoCmd::FinishVol { vol_idx, delete } => {
                        if fatal_err.is_none()
                            && let Some(ov) = open_vols[vol_idx].take()
                        {
                            drop(ov.file);
                            if delete && let Err(e) = remove_file_no_symlink(&ov.path) {
                                *fatal_err = Some(e);
                            }
                        }
                        true
                    }
                    IoCmd::Fence(ack) => {
                        let res = match fatal_err {
                            Some(e) => Err(clone_io_error(e)),
                            None => Ok(()),
                        };
                        let _ = ack.send(res);
                        true
                    }
                    IoCmd::Shutdown => false,
                }
            };

            loop {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    if !handle_cmd(cmd, &mut open_vols, &pool_tx, &mut fatal_err) {
                        return;
                    }
                }

                if eof_all || fatal_err.is_some() {
                    // Punch and volume-delete failures set fatal_err silently,
                    // which would leave main blocked on the next ready message
                    // forever. Notify once here. The open/read failure sites
                    // already send ReadyMsg::Err inline and set fatal_notified.
                    if !fatal_notified && let Some(e) = fatal_err.as_ref() {
                        let _ = ready_tx.send(ReadyMsg::Err(clone_io_error(e)));
                        fatal_notified = true;
                    }
                    if eof_all && !eof_sent && fatal_err.is_none() {
                        let _ = ready_tx.send(ReadyMsg::EofAll);
                        eof_sent = true;
                    }
                    match cmd_rx.recv() {
                        Ok(cmd) => {
                            if !handle_cmd(cmd, &mut open_vols, &pool_tx, &mut fatal_err) {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                    continue;
                }

                select! {
                    recv(cmd_rx) -> msg => match msg {
                        Ok(cmd) => {
                            if !handle_cmd(cmd, &mut open_vols, &pool_tx, &mut fatal_err) {
                                return;
                            }
                        }
                        Err(_) => return,
                    },
                    recv(pool_rx) -> msg => match msg {
                        Ok(mut buf) => {
                            if let Err(e) = open_read_vol(read_vol, read_off, &mut open_vols) {
                                let _ = ready_tx.send(ReadyMsg::Err(e));
                                fatal_notified = true;
                                fatal_err = Some(io::Error::other("open failed"));
                                continue;
                            }
                            let f = &mut open_vols[read_vol].as_mut().unwrap().file;
                            match read_full(f, &mut buf) {
                                Ok(0) => {
                                    let _ = pool_tx.send(buf);
                                    let _ = ready_tx.send(ReadyMsg::VolEof { vol_idx: read_vol });
                                    read_vol += 1;
                                    read_off = 0;
                                    if read_vol >= vols.len() {
                                        eof_all = true;
                                    }
                                }
                                Ok(n) => {
                                    let off_start = read_off;
                                    read_off += n as u64;
                                    let _ = ready_tx.send(ReadyMsg::Data {
                                        buf,
                                        len: n,
                                        vol_idx: read_vol,
                                        off_start,
                                        off_end: read_off,
                                    });
                                }
                                Err(e) => {
                                    let _ = ready_tx.send(ReadyMsg::Err(e));
                                    fatal_notified = true;
                                    fatal_err = Some(io::Error::other("read failed"));
                                }
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
        });

        Self {
            cmd_tx: Some(cmd_tx),
            ready_rx,
            actual_freed,
            handle: Some(handle),
        }
    }

    fn send(&self, cmd: IoCmd) -> io::Result<()> {
        self.cmd_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("reader I/O worker closed"))?
            .send(cmd)
            .map_err(|_| io::Error::other("reader I/O worker exited"))
    }

    fn fence(&self) -> io::Result<()> {
        let (tx, rx) = bounded(1);
        self.send(IoCmd::Fence(tx))?;
        rx.recv()
            .map_err(|_| io::Error::other("reader I/O worker exited"))?
    }
}

impl Drop for AsyncIo {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(IoCmd::Shutdown);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn open_sequential(p: &Path, writable: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(writable);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Pin the file by name without following a symlink swapped in
        // between discovery and open: a volume that is (or becomes) a
        // symlink fails closed instead of reading/writing its target.
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let f = opts
        .open(p)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())))?;
    hint_sequential_file(&f);
    Ok(f)
}

fn open_rw_sequential(p: &Path) -> io::Result<File> {
    open_sequential(p, true)
}

pub struct VolumeReader {
    vols: Vec<PathBuf>,
    next_vol: usize,
    cur: Option<(PathBuf, File)>,
    cur_vol_start: u64,
    sparse_marked: bool,
    /// macOS `f_frsize` for the currently open volume's filesystem, cached so
    /// `punch_hole_range` does not pay an `fstatvfs` syscall per chunk.
    /// Reset in `open_next` on every volume switch.
    block_size_cache: Option<u64>,
    buf: Vec<u8>,
    chunk_size: usize,
    pos: usize,
    len: usize,
    /// File offset just past the last byte loaded into `buf`.
    file_off: u64,
    /// Everything before this offset of the current file has already been freed.
    freed_to: u64,
    /// Safe-to-free watermark (global offset): archive bytes before it are covered by a
    /// durable journal checkpoint, so freeing them can never break resume. Punches are
    /// clamped to it and it advances only after a checkpoint is saved. `u64::MAX` means
    /// no checkpointing is in progress (e.g. non-resumable streams), so nothing is clamped.
    safe_to_free: u64,
    mode: Mode,
    pub freed_total: u64,
    vols_deleted: usize,
    read_total: u64,
    total_size: u64,
    started: Instant,
    last_report: Instant,
    last_bytes: u64,
    speed: f64,
    tty: bool,
    next_mark: u64,
    show_progress: bool,
    progress_tx: Option<Sender<ProgressEvent>>,
    async_io: Option<AsyncIo>,
    async_cur_vol: Option<usize>,
    async_eof: bool,
    punch_verified: bool,
    has_reclaimed: bool,
    on_first_reclaim: Option<Box<dyn FnMut() -> io::Result<()> + Send>>,
}

impl VolumeReader {
    pub fn new(
        vols: Vec<PathBuf>,
        chunk: usize,
        allow_punch: bool,
        total_size: u64,
        show_progress: bool,
    ) -> Self {
        let slots = if allow_punch {
            stream_budget().readahead_slots
        } else {
            1
        };
        let async_io = (allow_punch && slots >= 2 && !vols.is_empty())
            .then(|| AsyncIo::spawn(vols.clone(), chunk, 0, 0, slots, 0, false));
        let buf = if async_io.is_some() {
            Vec::new()
        } else {
            vec![0u8; chunk]
        };

        VolumeReader {
            vols,
            next_vol: 0,
            cur: None,
            cur_vol_start: 0,
            sparse_marked: false,
            block_size_cache: None,
            buf,
            chunk_size: chunk,
            pos: 0,
            len: 0,
            file_off: 0,
            freed_to: 0,
            safe_to_free: u64::MAX,
            mode: if allow_punch {
                Mode::Punch
            } else {
                Mode::Shift
            },
            freed_total: 0,
            vols_deleted: 0,
            read_total: 0,
            total_size,
            started: Instant::now(),
            last_report: Instant::now(),
            last_bytes: 0,
            speed: 0.0,
            tty: io::stderr().is_terminal(),
            next_mark: 10,
            show_progress,
            progress_tx: None,
            async_io,
            async_cur_vol: None,
            async_eof: false,
            punch_verified: false,
            has_reclaimed: false,
            on_first_reclaim: None,
        }
    }

    pub fn new_keep(
        vols: Vec<PathBuf>,
        chunk: usize,
        total_size: u64,
        show_progress: bool,
    ) -> Self {
        let slots = stream_budget().readahead_slots;
        let async_io = (slots >= 2 && !vols.is_empty())
            .then(|| AsyncIo::spawn(vols.clone(), chunk, 0, 0, slots, 0, true));
        let buf = if async_io.is_some() {
            Vec::new()
        } else {
            vec![0u8; chunk]
        };

        VolumeReader {
            vols,
            next_vol: 0,
            cur: None,
            cur_vol_start: 0,
            sparse_marked: false,
            block_size_cache: None,
            buf,
            chunk_size: chunk,
            pos: 0,
            len: 0,
            file_off: 0,
            freed_to: 0,
            safe_to_free: u64::MAX,
            mode: Mode::Keep,
            freed_total: 0,
            vols_deleted: 0,
            read_total: 0,
            total_size,
            started: Instant::now(),
            last_report: Instant::now(),
            last_bytes: 0,
            speed: 0.0,
            tty: io::stderr().is_terminal(),
            next_mark: 10,
            show_progress,
            progress_tx: None,
            async_io,
            async_cur_vol: None,
            async_eof: false,
            punch_verified: false,
            has_reclaimed: false,
            on_first_reclaim: None,
        }
    }

    /// Resume a forward hole-punched extraction from a previously saved global byte offset.
    pub fn new_resumed(
        vols: Vec<PathBuf>,
        orig_sizes: &[u64],
        resume_global_off: u64,
        chunk: usize,
        allow_punch: bool,
        show_progress: bool,
    ) -> io::Result<Self> {
        let total_size: u64 = orig_sizes.iter().sum();

        let mut start = 0u64;
        let mut target_idx = vols.len();
        let mut local_off = 0u64;
        for (i, &sz) in orig_sizes.iter().enumerate() {
            if resume_global_off < start + sz {
                target_idx = i;
                local_off = resume_global_off - start;
                break;
            }
            start += sz;
        }

        let slots = if allow_punch {
            stream_budget().readahead_slots
        } else {
            1
        };
        let use_async = allow_punch && slots >= 2 && target_idx < vols.len();
        let async_io = use_async.then(|| {
            AsyncIo::spawn(
                vols.clone(),
                chunk,
                target_idx,
                local_off,
                slots,
                resume_global_off,
                false,
            )
        });
        let buf = if async_io.is_some() {
            Vec::new()
        } else {
            vec![0u8; chunk]
        };

        let mut rdr = VolumeReader {
            vols,
            next_vol: target_idx,
            cur: None,
            cur_vol_start: start,
            sparse_marked: false,
            block_size_cache: None,
            buf,
            chunk_size: chunk,
            pos: 0,
            len: 0,
            file_off: local_off,
            freed_to: local_off,
            safe_to_free: resume_global_off,
            mode: if allow_punch {
                Mode::Punch
            } else {
                Mode::Shift
            },
            freed_total: resume_global_off,
            vols_deleted: target_idx,
            read_total: resume_global_off,
            total_size,
            started: Instant::now(),
            last_report: Instant::now(),
            last_bytes: resume_global_off,
            speed: 0.0,
            tty: io::stderr().is_terminal(),
            next_mark: 10,
            show_progress,
            progress_tx: None,
            async_io,
            async_cur_vol: use_async.then_some(target_idx),
            async_eof: false,
            punch_verified: false,
            has_reclaimed: resume_global_off > 0,
            on_first_reclaim: None,
        };

        if !use_async && target_idx < rdr.vols.len() {
            rdr.open_next()?;
            if local_off > 0
                && let Some((_, ref mut f)) = rdr.cur
            {
                f.seek(SeekFrom::Start(local_off))?;
                rdr.file_off = local_off;
                rdr.freed_to = local_off;
            }
            rdr.cur_vol_start = start;
        } else if use_async && target_idx < rdr.vols.len() {
            rdr.next_vol = target_idx + 1;
        }
        Ok(rdr)
    }

    pub fn set_progress_tx(&mut self, tx: Option<Sender<ProgressEvent>>) {
        self.progress_tx = tx;
    }

    /// Install a callback that runs exactly once, after the first reclaim is
    /// confirmed (a punch or volume delete actually freed bytes). A reclaim
    /// that fails never runs it, so a failed first punch cannot leave a
    /// DestructiveStarted marker behind while the archive is still intact.
    pub fn set_on_first_reclaim(&mut self, cb: impl FnMut() -> io::Result<()> + Send + 'static) {
        self.on_first_reclaim = Some(Box::new(cb));
    }

    fn notify_first_reclaim(&mut self) -> io::Result<()> {
        if let Some(mut cb) = self.on_first_reclaim.take() {
            cb()?;
        }
        Ok(())
    }

    /// Global byte offset consumed by the caller so far (across the original volume set).
    #[inline]
    pub fn global_pos(&self) -> u64 {
        self.read_total.saturating_sub((self.len - self.pos) as u64)
    }

    /// True if `self.buf` is empty and the current open file has unfreed consumed bytes that will
    /// be reclaimed on the next `fill_buf()` / `refill()`.
    #[inline]
    pub fn will_reclaim_on_refill(&self) -> bool {
        self.pos >= self.len
            && self.file_off > self.freed_to
            && (self.cur.is_some() || self.async_cur_vol.is_some())
    }

    /// Wait for any queued background hole-punch operations to finish and surface errors.
    pub fn sync_reclaimed(&mut self) -> io::Result<()> {
        if let Some(ref aio) = self.async_io {
            aio.fence()?;
            self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
        }
        Ok(())
    }

    /// Record that a journal checkpoint covering everything before `global_off` is now durable.
    /// The safe-to-free watermark advances to it, which releases the clamp on punches for that
    /// range. Until then, punches are clamped to the previous watermark so a crash can never
    /// leave the archive freed past what the journal records (resume would then read punched
    /// bytes). Callers must invoke this only after the checkpoint save succeeded.
    pub fn mark_checkpoint_durable(&mut self, global_off: u64) {
        self.safe_to_free = global_off;
    }

    /// Reset the safe-to-free watermark to "no checkpointing in progress", which releases
    /// the clamp on punches. Call when the stream becomes non-resumable (a destructive
    /// journal marker was written and resume is no longer possible): without this, a stale
    /// watermark from earlier checkpoints would clamp every later punch and freeze
    /// reclamation for the rest of the archive.
    pub fn release_punch_clamp(&mut self) {
        self.safe_to_free = u64::MAX;
    }

    /// True while nothing has been freed or deleted yet, i.e. the archive can still be re-extracted.
    pub fn untouched(&self) -> bool {
        !self.has_reclaimed && self.freed_total == 0 && self.vols_deleted == 0
    }

    /// Call after a *successful* extraction: removes the volume that is still open
    /// (the one holding the central directory). Volumes that were never opened are left alone.
    pub fn finish(&mut self) -> io::Result<()> {
        let delete = self.mode != Mode::Keep;
        if let Some(aio) = self.async_io.take() {
            aio.fence()?;
            if delete {
                self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
            }
            drop(aio);
            if let Some(vol_idx) = self.async_cur_vol.take()
                && delete
            {
                remove_file_no_symlink(&self.vols[vol_idx])?;
                self.notify_first_reclaim()?;
            }
        } else if let Some((p, f)) = self.cur.take() {
            drop(f);
            if delete {
                remove_file_no_symlink(&p)?;
                self.notify_first_reclaim()?;
            }
        }
        if let Some(ref tx) = self.progress_tx {
            let _ = tx.try_send(ProgressEvent::Progress {
                read_bytes: self.read_total.max(self.total_size),
                total_bytes: self.total_size,
                freed_bytes: self.freed_total,
                speed_bps: self.speed,
            });
        }
        if self.show_progress && self.tty {
            self.read_total = self.read_total.max(self.total_size);
            self.draw(true);
            eprintln!();
        }
        if self.next_vol < self.vols.len() {
            eprintln!(
                "warning: {} volume(s) were never read and have been left in place: {}",
                self.vols.len() - self.next_vol,
                self.vols[self.next_vol..]
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Ok(())
    }

    fn open_next(&mut self) -> io::Result<()> {
        let p = self.vols[self.next_vol].clone();
        self.next_vol += 1;

        let f = open_sequential(&p, self.mode != Mode::Keep)?;

        self.cur = Some((p, f));
        self.sparse_marked = false;
        self.block_size_cache = None;
        self.file_off = 0;
        self.freed_to = 0;
        Ok(())
    }

    /// Free the part of the current file that has been fully consumed.
    fn reclaim(&mut self) -> io::Result<()> {
        if self.mode == Mode::Keep {
            return Ok(());
        }
        loop {
            let (start, end) = (self.freed_to, self.file_off);
            if end <= start {
                return Ok(());
            }
            // Clamp the punch to the safe-to-free watermark, like refill_async: bytes the
            // last journal checkpoint has not covered must survive a crash so resume can
            // re-read them. A fully clamped punch keeps the backlog un-punched and retries
            // once the watermark advances. Shift mode is left unclamped because shifting
            // rewrites the file head and invalidates journal offsets regardless.
            let punch_end = if self.mode == Mode::Punch {
                let clamp = self.read_total.saturating_sub(self.safe_to_free);
                end.saturating_sub(clamp)
            } else {
                end
            };
            if punch_end <= start {
                return Ok(());
            }
            let file = &mut self.cur.as_mut().unwrap().1;
            match self.mode {
                Mode::Punch => {
                    match punch_hole_range(
                        file,
                        &mut self.sparse_marked,
                        &mut self.block_size_cache,
                        start,
                        punch_end - start,
                    ) {
                        Ok(punched_end) => {
                            let actual_end = punched_end.unwrap_or(punch_end);
                            if actual_end > start {
                                self.freed_to = actual_end;
                                self.freed_total += actual_end - start;
                                self.has_reclaimed = true;
                                // Report the first reclaim only once it is confirmed: a
                                // failed punch must not leave a DestructiveStarted marker
                                // behind while the archive is still intact.
                                self.notify_first_reclaim()?;
                            }
                            return Ok(());
                        }
                        Err(e) if is_punch_unsupported(&e) => {
                            eprintln!(
                                "\n{}",
                                color::wrap(
                                    33,
                                    "note: filesystem can't punch holes, using slower shift-and-truncate mode"
                                )
                            );
                            self.mode = Mode::Shift;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Mode::Shift => {
                    shift_head(file, end, &mut self.buf)?;
                    self.freed_total += end;
                    self.has_reclaimed = true;
                    self.file_off = 0;
                    self.freed_to = 0;
                    self.notify_first_reclaim()?;
                    return Ok(());
                }
                Mode::Keep => return Ok(()),
            }
        }
    }

    fn refill_async(&mut self) -> io::Result<()> {
        if self.async_eof {
            self.pos = 0;
            self.len = 0;
            return Ok(());
        }

        if !self.buf.is_empty() {
            let old_buf = std::mem::take(&mut self.buf);
            let vol_idx = self.async_cur_vol.unwrap();
            let off_start = self.freed_to;
            let off_end = self.file_off;
            // Clamp the punch to the safe-to-free watermark: bytes the last journal
            // checkpoint has not covered yet must survive a crash so resume can re-read
            // them. In the streaming loop the watermark equals the punch end, so this
            // only bites for reads that cross a chunk boundary between checkpoints.
            let clamp = self.read_total.saturating_sub(self.safe_to_free);
            let punch_end = off_end.saturating_sub(clamp);
            let sent_punch = if self.mode != Mode::Keep && punch_end > off_start {
                if let Some(ref aio) = self.async_io {
                    aio.send(IoCmd::Punch {
                        buf: old_buf,
                        vol_idx,
                        off_start,
                        off_end: punch_end,
                    })?;
                    self.freed_to = punch_end;
                    self.freed_total += punch_end - off_start;
                }
                true
            } else {
                if let Some(ref aio) = self.async_io {
                    aio.send(IoCmd::ReturnBuf(old_buf))?;
                }
                // Fully clamped (or nothing consumed): no punch sent. If clamped,
                // freed_to keeps the un-punched backlog so a later punch covers it
                // once the watermark advances.
                false
            };

            // Verify the first punch on this filesystem succeeds before continuing asynchronously,
            // so unsupported filesystems (e.g. FAT32/exFAT) fall back cleanly to Shift mode.
            if sent_punch && !self.punch_verified {
                let fence_res = self
                    .async_io
                    .as_ref()
                    .map(AsyncIo::fence)
                    .transpose()
                    .map(|o| o.unwrap_or(()));
                match fence_res {
                    Ok(()) => {
                        self.punch_verified = true;
                        self.has_reclaimed = true;
                        if let Some(ref aio) = self.async_io {
                            self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
                        }
                        // The fence ack confirms the first punch actually freed bytes;
                        // only then report the first reclaim (same rule as reclaim()).
                        if self.freed_total > 0 {
                            self.notify_first_reclaim()?;
                        }
                    }
                    Err(e) if is_punch_unsupported(&e) => {
                        eprintln!(
                            "\n{}",
                            color::wrap(
                                33,
                                "note: filesystem can't punch holes, using slower shift-and-truncate mode"
                            )
                        );
                        self.async_io = None;
                        self.async_cur_vol = None;
                        self.mode = Mode::Shift;
                        self.buf = vec![0u8; self.chunk_size];
                        self.next_vol = vol_idx + 1;
                        let mut f = open_rw_sequential(&self.vols[vol_idx])?;
                        shift_head(&mut f, off_end, &mut self.buf)?;
                        self.cur = Some((self.vols[vol_idx].clone(), f));
                        self.freed_total =
                            self.freed_total.saturating_sub(off_end - off_start) + off_end;
                        self.has_reclaimed = true;
                        self.file_off = 0;
                        self.freed_to = 0;
                        self.notify_first_reclaim()?;
                        return self.refill();
                    }
                    Err(e) => return Err(e),
                }
            } else if sent_punch {
                self.has_reclaimed = true;
                if let Some(ref aio) = self.async_io {
                    self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
                }
            }
        }

        loop {
            let msg = {
                let aio = self
                    .async_io
                    .as_ref()
                    .ok_or_else(|| io::Error::other("async reader missing"))?;
                aio.ready_rx
                    .recv()
                    .map_err(|_| io::Error::other("reader I/O worker exited"))?
            };
            match msg {
                ReadyMsg::Data {
                    buf,
                    len,
                    vol_idx,
                    off_start,
                    off_end,
                } => {
                    self.buf = buf;
                    self.pos = 0;
                    self.len = len;
                    self.async_cur_vol = Some(vol_idx);
                    self.next_vol = self.next_vol.max(vol_idx + 1);
                    self.file_off = off_end;
                    // Keep any clamped punch backlog (freed_to below off_start) so the
                    // next punch covers it once the watermark advances.
                    self.freed_to = off_start.min(self.freed_to);
                    self.read_total += len as u64;
                    if let Some(ref aio) = self.async_io {
                        self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
                    }
                    self.report();
                    return Ok(());
                }
                ReadyMsg::VolEof { vol_idx } => {
                    let delete = self.mode != Mode::Keep;
                    if let Some(ref aio) = self.async_io {
                        aio.send(IoCmd::FinishVol { vol_idx, delete })?;
                    }
                    if delete {
                        // Confirm the delete (and any punch queued before it) before
                        // reporting the first reclaim: a failed delete must not leave a
                        // marker while every volume is still intact. The fence costs one
                        // sync point per volume boundary.
                        if let Some(ref aio) = self.async_io {
                            aio.fence()?;
                        }
                        self.has_reclaimed = true;
                        self.vols_deleted += 1;
                        self.notify_first_reclaim()?;
                    }
                    self.cur_vol_start += self.file_off;
                    self.async_cur_vol = None;
                    self.file_off = 0;
                    self.freed_to = 0;
                }
                ReadyMsg::EofAll => {
                    if let Some(ref aio) = self.async_io {
                        aio.fence()?;
                        self.freed_total = aio.actual_freed.load(Ordering::Relaxed);
                    }
                    self.async_eof = true;
                    self.pos = 0;
                    self.len = 0;
                    return Ok(());
                }
                ReadyMsg::Err(e) => return Err(e),
            }
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        if self.async_io.is_some() {
            return self.refill_async();
        }
        // Precondition: the whole buffer has been consumed.
        loop {
            if self.cur.is_none() {
                if self.next_vol >= self.vols.len() {
                    self.pos = 0;
                    self.len = 0;
                    return Ok(()); // EOF of the whole set
                }
                self.open_next()?;
            }
            self.reclaim()?;
            let n = {
                let f = &mut self.cur.as_mut().unwrap().1;
                read_full(f, &mut self.buf)?
            };
            if n == 0 {
                // Volume exhausted -> delete it (unless keep mode) and continue with the next one.
                let (p, f) = self.cur.take().unwrap();
                drop(f);
                if self.mode != Mode::Keep {
                    remove_file_no_symlink(&p)?;
                    self.vols_deleted += 1;
                    self.notify_first_reclaim()?;
                }
                self.cur_vol_start += self.file_off;
                continue;
            }
            self.pos = 0;
            self.len = n;
            self.file_off += n as u64;
            self.read_total += n as u64;
            self.report();
            return Ok(());
        }
    }

    fn update_speed(&mut self, now: Instant) {
        let dt = now.duration_since(self.last_report).as_secs_f64();
        if dt > 0.0 {
            let inst = (self.read_total.saturating_sub(self.last_bytes)) as f64 / dt;
            self.speed = if self.speed == 0.0 {
                inst
            } else {
                0.7 * self.speed + 0.3 * inst
            };
        }
        self.last_report = now;
        self.last_bytes = self.read_total;
    }

    fn report(&mut self) {
        if self.progress_tx.is_some() && self.last_report.elapsed() >= Duration::from_millis(120) {
            self.update_speed(Instant::now());
            if let Some(ref tx) = self.progress_tx {
                let _ = tx.try_send(ProgressEvent::Progress {
                    read_bytes: self.read_total,
                    total_bytes: self.total_size,
                    freed_bytes: self.freed_total,
                    speed_bps: self.speed,
                });
            }
        }
        if !self.show_progress {
            return;
        }
        if self.tty {
            if self.last_report.elapsed() >= Duration::from_millis(200) {
                self.draw(false);
            }
        } else if let Some(pct) = (self.read_total * 100).checked_div(self.total_size) {
            // Piped / logged: one plain line per 10%.
            if pct >= self.next_mark {
                self.next_mark = pct / 10 * 10 + 10;
                eprintln!(
                    "  {pct}%  read {} / {}  freed {}",
                    fmt_bytes(self.read_total),
                    fmt_bytes(self.total_size),
                    fmt_bytes(self.freed_total)
                );
            }
        }
    }

    /// Redraw the in-place progress bar.
    fn draw(&mut self, last: bool) {
        let now = Instant::now();
        let dt = now.duration_since(self.last_report).as_secs_f64();
        if dt > 0.0 && !last {
            let inst = (self.read_total - self.last_bytes) as f64 / dt;
            self.speed = if self.speed == 0.0 {
                inst
            } else {
                0.7 * self.speed + 0.3 * inst
            };
        }
        self.last_report = now;
        self.last_bytes = self.read_total;

        let frame = self.bar_frame(last, color::enabled());
        eprint!("{frame}");
        let _ = io::stderr().flush();
    }

    /// Build one progress-bar frame. `color_on` selects whether the bar and
    /// the freed-bytes count carry SGR wrappers; the text layout is identical
    /// either way (see `draw_bar_frame_is_plain_without_colors`).
    fn bar_frame(&self, last: bool, color_on: bool) -> String {
        let frac = if self.total_size > 0 {
            (self.read_total as f64 / self.total_size as f64).min(1.0)
        } else {
            0.0
        };
        const W: usize = 24;
        let filled = (frac * W as f64) as usize;
        let bar: String = "#".repeat(filled) + &"-".repeat(W - filled);
        let eta = if last {
            format!("done in {}", fmt_secs(self.started.elapsed().as_secs_f64()))
        } else if self.speed > 1.0 {
            format!(
                "ETA {}",
                fmt_secs((self.total_size.saturating_sub(self.read_total)) as f64 / self.speed)
            )
        } else {
            "ETA --:--".to_string()
        };
        let wrap = |code: u8, text: String| -> String {
            if color_on {
                format!("\x1b[{code}m{text}\x1b[0m")
            } else {
                text
            }
        };
        format!(
            "\r{} {pct:5.1}%  {read} / {total}  {speed}/s  {eta}  {freed}      ",
            wrap(36, format!("[{bar}]")),
            pct = frac * 100.0,
            read = fmt_bytes(self.read_total),
            total = fmt_bytes(self.total_size),
            speed = fmt_bytes(self.speed as u64),
            freed = wrap(32, format!("freed {}", fmt_bytes(self.freed_total))),
        )
    }
}

fn fmt_secs(s: f64) -> String {
    let s = s.max(0.0) as u64;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

impl BufRead for VolumeReader {
    #[inline]
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.len {
            self.refill()?;
        }
        Ok(&self.buf[self.pos..self.len])
    }

    #[inline]
    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.len);
    }
}

impl Read for VolumeReader {
    #[inline]
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

fn read_full(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// Portable "delete the first `n` bytes of the file".
/// Leaves the cursor at offset 0. `scratch` must not be empty.
fn shift_head(f: &mut File, n: u64, scratch: &mut [u8]) -> io::Result<()> {
    let len = f.metadata()?.len();
    // Linux fast path: `copy_file_range` moves data within the same file
    // without a userspace round-trip, so the shift fallback is O(n) per
    // chunk instead of O(n) per chunk *through a small scratch buffer*.
    // Falls back to the portable loop when the syscall is unavailable or
    // returns an error (e.g. unsupported filesystem). The portable loop
    // resumes from wherever the fast path stopped, so a partial fast-path
    // copy is never shifted twice.
    #[cfg(target_os = "linux")]
    let resume_from = {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`;
        // the source and destination are the same file, and the ranges do not
        // overlap (dst < src, enforced by `n > 0` and the loop below).
        unsafe {
            let fd = f.as_raw_fd();
            // `off64_t` is `i64` on Linux; use signed offsets for the
            // syscall and track the u64 positions alongside.
            let mut r_off: i64 = n as i64;
            let mut w_off: i64 = 0;
            let mut ok = true;
            while (r_off as u64) < len {
                let remaining = len - r_off as u64;
                let copied =
                    libc::copy_file_range(fd, &mut r_off, fd, &mut w_off, remaining as usize, 0);
                if copied <= 0 {
                    ok = false;
                    break;
                }
            }
            let r = r_off as u64;
            let w = w_off as u64;
            if ok {
                f.set_len(w)?;
                f.seek(SeekFrom::Start(0))?;
                return Ok(());
            }
            (r, w)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let resume_from = (n, 0u64);
    let (mut r, mut w) = resume_from;
    while r < len {
        let want = scratch.len().min((len - r) as usize);
        f.seek(SeekFrom::Start(r))?;
        let k = read_full(f, &mut scratch[..want])?;
        if k == 0 {
            break;
        }
        f.seek(SeekFrom::Start(w))?;
        f.write_all(&scratch[..k])?;
        r += k as u64;
        w += k as u64;
    }
    f.set_len(w)?;
    f.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// Advise the OS kernel that the file will be read sequentially.
pub(crate) fn hint_sequential_file(f: &File) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
        unsafe {
            let _ = libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
        unsafe {
            let _ = libc::fcntl(f.as_raw_fd(), libc::F_RDAHEAD, 1);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = f;
}

/// Punch a hole in `[off, off + len)` without changing the logical file size.
/// Returns `Ok(Some(end_offset))` if only a block-aligned prefix was punched, or `Ok(None)`
/// if the full `[off, off + len)` range was punched.
#[cfg(target_os = "linux")]
pub(crate) fn punch_hole_range(
    f: &File,
    _sparse_marked: &mut bool,
    _block_size_cache: &mut Option<u64>,
    off: u64,
    len: u64,
) -> io::Result<Option<u64>> {
    use std::os::unix::io::AsRawFd;
    let fd = f.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor owned by `f`.
    let r = unsafe {
        libc::fallocate(
            fd,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            off as libc::off_t,
            len as libc::off_t,
        )
    };
    if r == 0 {
        // SAFETY: `fd` is valid; evicting consumed pages from the page cache is best-effort.
        unsafe {
            let _ = libc::posix_fadvise(
                fd,
                off as libc::off_t,
                len as libc::off_t,
                libc::POSIX_FADV_DONTNEED,
            );
        }
        Ok(None)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn punch_hole_range(
    f: &File,
    sparse_marked: &mut bool,
    _block_size_cache: &mut Option<u64>,
    off: u64,
    len: u64,
) -> io::Result<Option<u64>> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileZeroDataInformation {
        file_offset: i64,
        beyond_final_zero: i64,
    }

    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;

    unsafe extern "system" {
        fn DeviceIoControl(
            h_device: *mut c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
    }

    let handle = f.as_raw_handle();
    let mut bytes_returned = 0u32;

    if !*sparse_marked {
        // SAFETY: `handle` is a valid open file handle owned by `f` with write access.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        *sparse_marked = true;
    }

    let end = off
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
    let info = FileZeroDataInformation {
        file_offset: i64::try_from(off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset > i64::MAX"))?,
        beyond_final_zero: i64::try_from(end)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "end offset > i64::MAX"))?,
    };

    // SAFETY: `handle` is valid and `info` is a properly initialized `FILE_ZERO_DATA_INFORMATION` struct.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_ZERO_DATA,
            (&raw const info).cast::<c_void>(),
            std::mem::size_of::<FileZeroDataInformation>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
pub(crate) fn punch_hole_range(
    f: &File,
    _sparse_marked: &mut bool,
    block_size_cache: &mut Option<u64>,
    off: u64,
    len: u64,
) -> io::Result<Option<u64>> {
    use std::os::unix::io::AsRawFd;

    let fd = f.as_raw_fd();
    // `f_frsize` is a property of the filesystem the fd points at and cannot
    // change while the fd is open, so query it once and reuse the cached value.
    if block_size_cache.is_none() {
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `fd` is a valid open descriptor and `st` points to writable `statvfs` storage.
        let blk = unsafe {
            if libc::fstatvfs(fd, st.as_mut_ptr()) == 0 {
                let st = st.assume_init();
                #[allow(clippy::unnecessary_cast)]
                (st.f_frsize as u64).max(4096)
            } else {
                4096
            }
        };
        *block_size_cache = Some(blk);
    }
    let blk = block_size_cache.unwrap_or(4096);

    let align_up = |v: u64| v.div_ceil(blk) * blk;
    let align_down = |v: u64| (v / blk) * blk;

    let start = align_up(off);
    let end = align_down(off.saturating_add(len));
    if end <= start {
        return Ok(Some(off));
    }

    let arg = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: start as libc::off_t,
        fp_length: (end - start) as libc::off_t,
    };
    // SAFETY: `fd` is a valid open descriptor and `arg` is a valid `fpunchhole_t` value.
    let r = unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &arg) };
    if r == 0 {
        Ok(Some(end))
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub(crate) fn punch_hole_range(
    _f: &File,
    _sparse_marked: &mut bool,
    _block_size_cache: &mut Option<u64>,
    _off: u64,
    _len: u64,
) -> io::Result<Option<u64>> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

pub(crate) fn is_punch_unsupported(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
    ) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if matches!(
        e.raw_os_error(),
        Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
    ) {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        const ERROR_INVALID_FUNCTION: i32 = 1;
        const ERROR_NOT_SUPPORTED: i32 = 50;
        if matches!(
            e.raw_os_error(),
            Some(ERROR_INVALID_FUNCTION) | Some(ERROR_NOT_SUPPORTED)
        ) {
            return true;
        }
    }
    false
}

/// Query available disk space (in bytes) on the filesystem containing `path` (walking up
/// to the nearest existing ancestor if `path` does not exist yet).
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    let mut target = path;
    while !target.exists() {
        target = target.parent()?;
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;

        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                lp_directory_name: *const u16,
                lp_free_bytes_available_to_caller: *mut u64,
                lp_total_number_of_bytes: *mut u64,
                lp_total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }

        let wide: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        // SAFETY: `wide` is NUL-terminated UTF-16 and all output pointers reference initialized stack `u64`s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &raw mut avail, &raw mut total, &raw mut free)
        };
        let _ = (total, free);
        if ok != 0 {
            return Some(avail);
        }
        None
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(target.as_os_str().as_bytes()).ok()?;
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `c_path` is a valid NUL-terminated path and `st` points to writable `statvfs` storage.
        let r = unsafe { libc::statvfs(c_path.as_ptr(), st.as_mut_ptr()) };
        if r == 0 {
            // SAFETY: `statvfs` succeeded and initialized `st`.
            let st = unsafe { st.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            let avail = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
            return Some(avail);
        }
        None
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = target;
        None
    }
}

/// Probe whether the filesystem containing `dir` supports O(1) sparse hole punching
/// without modifying any archive files.
pub fn probe_punch_supported(dir: &Path) -> bool {
    let probe = dir.join(format!(".rzr_punch_probe_{}", std::process::id()));
    let mut opts = OpenOptions::new();
    // create_new + O_NOFOLLOW: never follow a pre-existing symlink planted at
    // the predictable probe name; if one exists, fail closed.
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(f) = opts.open(&probe) else {
        return false;
    };
    let ok = if f.set_len(4096).is_ok() {
        let mut sparse = false;
        let mut block_size_cache = None;
        punch_hole_range(&f, &mut sparse, &mut block_size_cache, 0, 4096).is_ok()
    } else {
        false
    };
    drop(f);
    let _ = fs::remove_file(&probe);
    ok
}

/// Random-access `Read + Seek` + O(1) reverse tail-truncation across a multi-volume archive set.
pub struct ReverseVolSet {
    vols: Vec<PathBuf>,
    starts: Vec<u64>,
    ends: Vec<u64>,
    files: Vec<Option<File>>,
    deleted: Vec<bool>,
    read_only: bool,
    pos: u64,
    total_orig_size: u64,
    pub reclaimed_total: u64,
    /// Cached file position for the currently open volume, so sequential
    /// `read()` calls skip the redundant `seek()` syscall. `None` means
    /// the cached position is unknown (after a seek or volume switch).
    cached_file_pos: Option<(usize, u64)>,
}

impl ReverseVolSet {
    pub fn open(vols: Vec<PathBuf>, orig_sizes: &[u64]) -> io::Result<Self> {
        Self::open_mode(vols, orig_sizes, false)
    }

    pub fn open_readonly(vols: Vec<PathBuf>, orig_sizes: &[u64]) -> io::Result<Self> {
        Self::open_mode(vols, orig_sizes, true)
    }

    fn open_mode(vols: Vec<PathBuf>, orig_sizes: &[u64], read_only: bool) -> io::Result<Self> {
        let mut starts = Vec::with_capacity(vols.len());
        let mut ends = Vec::with_capacity(vols.len());
        let mut files = Vec::with_capacity(vols.len());
        let mut deleted = Vec::with_capacity(vols.len());
        let mut off = 0u64;
        for (p, &sz) in vols.iter().zip(orig_sizes.iter()) {
            starts.push(off);
            ends.push(off + sz);
            off += sz;
            files.push(None);
            deleted.push(!p.exists());
        }
        Ok(Self {
            vols,
            starts,
            ends,
            files,
            deleted,
            read_only,
            pos: 0,
            total_orig_size: off,
            reclaimed_total: 0,
            cached_file_pos: None,
        })
    }

    pub fn starts(&self) -> &[u64] {
        &self.starts
    }

    pub fn total_orig_size(&self) -> u64 {
        self.total_orig_size
    }

    fn ensure_file(&mut self, idx: usize) -> io::Result<&mut File> {
        if self.files[idx].is_none() {
            let mut opts = OpenOptions::new();
            opts.read(true).write(!self.read_only);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // Do not follow a symlink swapped in after discovery.
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT);
            }
            let f = opts.open(&self.vols[idx]).map_err(|e| {
                io::Error::new(e.kind(), format!("{}: {e}", self.vols[idx].display()))
            })?;
            self.files[idx] = Some(f);
        }
        Ok(self.files[idx].as_mut().unwrap())
    }

    /// Shrink the volume set from the tail down to `new_global_end` in O(1), deleting any
    /// trailing volumes that fall completely at or past `new_global_end`.
    pub fn truncate_to(&mut self, new_global_end: u64) -> io::Result<()> {
        for idx in (0..self.vols.len()).rev() {
            if self.deleted[idx] {
                continue;
            }
            let start = self.starts[idx];
            if new_global_end <= start {
                let cur_len = fs::symlink_metadata(&self.vols[idx])
                    .map(|m| m.len())
                    .unwrap_or(0);
                let _ = self.files[idx].take();
                remove_file_no_symlink(&self.vols[idx])?;
                self.deleted[idx] = true;
                self.reclaimed_total += cur_len;
            } else {
                let target_local = new_global_end - start;
                let cur_len = fs::metadata(&self.vols[idx]).map(|m| m.len()).unwrap_or(0);
                if target_local < cur_len {
                    let f = self.ensure_file(idx)?;
                    f.set_len(target_local)?;
                    self.reclaimed_total += cur_len - target_local;
                }
                break;
            }
        }
        Ok(())
    }

    /// Delete all remaining volumes once extraction completes cleanly.
    pub fn delete_all(&mut self) -> io::Result<()> {
        for idx in (0..self.vols.len()).rev() {
            let _ = self.files[idx].take();
            if !self.deleted[idx] {
                let cur_len = fs::symlink_metadata(&self.vols[idx])
                    .map(|m| m.len())
                    .unwrap_or(0);
                remove_file_no_symlink(&self.vols[idx])?;
                self.deleted[idx] = true;
                self.reclaimed_total += cur_len;
            }
        }
        Ok(())
    }
}

impl Read for ReverseVolSet {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total_orig_size || buf.is_empty() {
            return Ok(0);
        }
        let idx = self
            .ends
            .partition_point(|&e| e <= self.pos)
            .min(self.vols.len() - 1);
        if self.deleted[idx] {
            return Err(io::Error::other(format!(
                "attempted to read already-deleted volume {}",
                self.vols[idx].display()
            )));
        }
        let local_off = self.pos - self.starts[idx];
        let want = buf.len().min((self.ends[idx] - self.pos) as usize);
        // Check the cache before taking the mutable borrow: sequential
        // reads then skip the redundant `seek()` syscall entirely. The
        // borrow is released by the inner block so the cache can be
        // updated afterwards.
        let need_seek = self.cached_file_pos != Some((idx, local_off));
        let n = {
            let f = self.ensure_file(idx)?;
            if need_seek {
                f.seek(SeekFrom::Start(local_off))?;
            }
            f.read(&mut buf[..want])?
        };
        self.cached_file_pos = Some((idx, local_off + n as u64));
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for ReverseVolSet {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::End(p) => i128::from(self.total_orig_size) + i128::from(p),
            SeekFrom::Current(p) => i128::from(self.pos) + i128::from(p),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start of volume set",
            ));
        }
        self.pos = (next as u64).min(self.total_orig_size);
        self.cached_file_pos = None;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("rzr_reader_test_{}_{name}", std::process::id()));
        p
    }

    /// The in-place bar frame must have the same text layout whether colors
    /// are on or off: with colors off there must be no escape bytes at all,
    /// and with colors on the only difference must be the two SGR wrappers
    /// (cyan bar, green freed-count), each closed by a reset.
    #[test]
    fn draw_bar_frame_is_plain_without_colors() {
        let r = VolumeReader {
            vols: vec![],
            next_vol: 0,
            cur: None,
            cur_vol_start: 0,
            sparse_marked: false,
            block_size_cache: None,
            buf: Vec::new(),
            chunk_size: 64 << 10,
            pos: 0,
            len: 0,
            file_off: 0,
            freed_to: 0,
            safe_to_free: u64::MAX,
            mode: Mode::Keep,
            freed_total: 4096,
            vols_deleted: 0,
            read_total: 512,
            total_size: 1024,
            started: Instant::now(),
            last_report: Instant::now(),
            last_bytes: 0,
            speed: 100.0,
            tty: true,
            next_mark: 10,
            show_progress: true,
            progress_tx: None,
            async_io: None,
            async_cur_vol: None,
            async_eof: false,
            punch_verified: false,
            has_reclaimed: false,
            on_first_reclaim: None,
        };
        let plain = r.bar_frame(true, false);
        let colored = r.bar_frame(true, true);

        assert!(!plain.contains('\u{1b}'), "plain frame contains ESC");
        assert!(colored.contains("\u{1b}[36m"), "missing cyan bar start");
        assert!(colored.contains("\u{1b}[32m"), "missing green freed start");
        assert_eq!(
            colored.matches("\u{1b}[0m").count(),
            2,
            "each colored segment must be reset exactly once"
        );
        // Stripping the two wrappers must reproduce the plain frame exactly.
        let stripped = colored
            .replace("\u{1b}[36m", "")
            .replace("\u{1b}[32m", "")
            .replace("\u{1b}[0m", "");
        assert_eq!(stripped, plain);
        // Sanity: read_total/total_size = 512/1024 -> 12 of 24 slots filled.
        assert!(plain.contains(&"#".repeat(12)));
        assert!(plain.contains("50.0%"));
        assert!(plain.contains("freed 4.0 KiB"));
    }

    #[test]
    fn volume_reader_punch_and_shift_roundtrip() {
        let data: Vec<u8> = (0..(256 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
        for allow_punch in [true, false] {
            let p1 = temp_path(if allow_punch {
                "punch_1.bin"
            } else {
                "shift_1.bin"
            });
            let p2 = temp_path(if allow_punch {
                "punch_2.bin"
            } else {
                "shift_2.bin"
            });
            let mid = data.len() / 2;
            fs::write(&p1, &data[..mid]).unwrap();
            fs::write(&p2, &data[mid..]).unwrap();

            let mut rdr = VolumeReader::new(
                vec![p1.clone(), p2.clone()],
                64 << 10,
                allow_punch,
                data.len() as u64,
                false,
            );
            let mut out = Vec::new();
            rdr.read_to_end(&mut out).unwrap();
            rdr.finish().unwrap();

            assert_eq!(out, data);
            assert!(!p1.exists());
            assert!(!p2.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn async_worker_fatal_error_wakes_main() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::mpsc;

        // The async punch path only exists with readahead_slots >= 2.
        assert!(
            stream_budget().readahead_slots >= 2,
            "this test requires the async punch path (readahead_slots >= 2)"
        );

        let dir = std::env::temp_dir().join(format!("rzr_reader_delwake_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol0 = dir.join("vol0.bin");
        let vol1 = dir.join("vol1.bin");
        let data0: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        // vol1 is deliberately large: the worker is still mid-stream on it when
        // vol0's delete fails, so eof_all stays unset and no EofAll is emitted.
        let data1: Vec<u8> = (0..(8 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&vol0, &data0).unwrap();
        fs::write(&vol1, &data1).unwrap();

        // Make the containing directory read-only. Opening volumes read-write
        // still works (files are rw, the dir is r-x) and punches succeed, but
        // deleting vol0 once it is exhausted fails with EACCES. That worker fatal
        // error used to be recorded without notifying main, which then blocked
        // forever waiting for the next chunk (eof_all unset, so no EofAll either).
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let (tx, rx) = mpsc::channel();
        let v0 = vol0.clone();
        let v1 = vol1.clone();
        let total = (data0.len() + data1.len()) as u64;
        let handle = thread::spawn(move || {
            let mut rdr = VolumeReader::new(vec![v0, v1], 64 << 10, true, total, false);
            let mut out = Vec::new();
            let res = rdr.read_to_end(&mut out);
            let _ = rdr.finish();
            let _ = tx.send(res);
        });

        // A timeout keeps the pre-fix hang from stalling the suite: it fails
        // cleanly instead of blocking forever.
        let received = rx.recv_timeout(Duration::from_secs(10));
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));

        match received {
            Err(_) => panic!(
                "read hung: the async worker recorded a fatal error without waking main (timed out)"
            ),
            Ok(Ok(_)) => {
                panic!(
                    "read unexpectedly succeeded; the volume-delete failure must surface an error"
                )
            }
            Ok(Err(e)) => assert_eq!(
                e.kind(),
                io::ErrorKind::PermissionDenied,
                "the volume-delete failure must reach main as an error: {e}"
            ),
        }

        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn async_worker_punch_error_keeps_os_code() {
        // Drive the worker directly: keep=true opens the volume read-only, so
        // a punch fails with a real OS error. Main's first punch fence answer
        // must keep raw_os_error, because is_punch_unsupported classifies
        // unsupported filesystems (Windows exFAT/FAT32) by OS code and falls
        // back to Shift mode; a reconstruction that drops the code turns that
        // into a hard failure.
        let dir = std::env::temp_dir().join(format!("rzr_reader_punchcode_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("vol.bin");
        fs::write(&vol, vec![0u8; 8192]).unwrap();

        // Learn this platform's errno for punching a read-only fd by doing the
        // same punch directly. The code differs per platform (Linux reports
        // EBADF, macOS reports EPERM), so hardcoding one value is wrong; the
        // fence must return whatever a direct punch on the same fd produces.
        let expected_code = {
            let ro = File::open(&vol).unwrap();
            let mut sparse_marked = false;
            let mut block_size_cache = None;
            match punch_hole_range(&ro, &mut sparse_marked, &mut block_size_cache, 0, 4096) {
                Err(e) => e.raw_os_error(),
                Ok(_) => None,
            }
        };
        assert!(
            expected_code.is_some(),
            "punching a read-only fd must fail with an OS code"
        );

        let aio = AsyncIo::spawn(vec![vol], 4096, 0, 0, 2, 0, true);

        // The first message proves the volume opened and a chunk was read.
        match aio.ready_rx.recv() {
            Ok(ReadyMsg::Data { .. }) => {}
            _ => panic!("expected the first Data message from the worker"),
        }

        // Punch the read-only volume: the worker records the OS error, and the
        // fence ack must carry it back intact, OS code included.
        aio.send(IoCmd::Punch {
            buf: vec![0u8; 4096],
            vol_idx: 0,
            off_start: 0,
            off_end: 4096,
        })
        .unwrap();
        let err = aio.fence().unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            expected_code,
            "the fence ack must keep the punch error's OS code: {err}"
        );

        drop(aio);
        let _ = fs::remove_dir_all(&dir);
    }

    // The first-reclaim hook reports the run as destructive (it saves the
    // DestructiveStarted journal marker). It must only run once the first
    // reclaim is actually confirmed: a failed first punch or volume delete has
    // to leave the archive unlocked, because nothing was freed. The failure is
    // injected by opening the volume read-only: Linux reports EBADF and macOS
    // EPERM, neither of which is_punch_unsupported classifies, so the error
    // propagates instead of falling back to Shift mode.

    #[cfg(unix)]
    #[test]
    fn sync_reclaim_hook_not_written_when_punch_fails() {
        let dir = std::env::temp_dir().join(format!("rzr_reader_hookfail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("vol.bin");
        let original: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&vol, &original).unwrap();
        let sentinel = dir.join("reclaim.sentinel");

        let mut rdr = VolumeReader::new(
            vec![vol.clone()],
            64 * 1024,
            false,
            original.len() as u64,
            false,
        );
        // Force the synchronous punch path, the same path low readahead-slot
        // machines take; the buffer is already allocated for sync mode.
        rdr.mode = Mode::Punch;
        // Stand in for the opened volume, but read-only, so the first punch
        // fails with a real OS error.
        let ro = File::open(&vol).unwrap();
        rdr.cur = Some((vol.clone(), ro));
        rdr.file_off = 0;
        rdr.freed_to = 0;
        let sentinel_file = sentinel.clone();
        rdr.set_on_first_reclaim(move || fs::write(&sentinel, b"x").map_err(io::Error::other));

        let mut sink = Vec::new();
        let res = io::copy(&mut rdr, &mut sink);
        assert!(
            res.is_err(),
            "the failed first punch must propagate as an error"
        );
        assert!(
            !sentinel_file.exists(),
            "the first-reclaim hook must not run when the punch freed nothing"
        );
        assert_eq!(fs::read(&vol).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn async_reclaim_hook_not_written_when_punch_fails() {
        let dir = std::env::temp_dir().join(format!("rzr_reader_ahookfail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("vol.bin");
        let original: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        fs::write(&vol, &original).unwrap();
        let sentinel = dir.join("reclaim.sentinel");

        // keep=true makes the worker open the volume read-only, so the first
        // queued punch fails with a real OS error (Linux EBADF, macOS EPERM)
        // and the first-punch fence reports it.
        let aio = AsyncIo::spawn(vec![vol.clone()], 4096, 0, 0, 2, 0, true);
        let mut rdr =
            VolumeReader::new(vec![vol.clone()], 4096, false, original.len() as u64, false);
        rdr.async_io = Some(aio);
        rdr.mode = Mode::Punch;
        rdr.buf = Vec::new(); // the async reader starts with an empty buffer
        let sentinel_file = sentinel.clone();
        rdr.set_on_first_reclaim(move || fs::write(&sentinel, b"x").map_err(io::Error::other));

        let mut first = vec![0u8; 4096];
        rdr.read_exact(&mut first).unwrap();
        assert_eq!(&first, &original[..4096]);
        let mut second = vec![0u8; 4096];
        let res = rdr.read_exact(&mut second);
        assert!(
            res.is_err(),
            "the failed first punch must propagate through the fence"
        );
        assert!(
            !sentinel_file.exists(),
            "the first-reclaim hook must not run when the punch freed nothing"
        );
        assert_eq!(fs::read(&vol).unwrap(), original);

        drop(rdr);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_hook_written_after_confirmed_reclaim() {
        let dir = std::env::temp_dir().join(format!("rzr_reader_hookok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("vol.bin");
        let original: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&vol, &original).unwrap();
        let sentinel = dir.join("reclaim.sentinel");

        let mut rdr = VolumeReader::new(
            vec![vol.clone()],
            64 * 1024,
            false,
            original.len() as u64,
            false,
        );
        rdr.mode = Mode::Punch;
        let sentinel_file = sentinel.clone();
        rdr.set_on_first_reclaim(move || fs::write(&sentinel, b"x").map_err(io::Error::other));

        let mut out = Vec::new();
        io::copy(&mut rdr, &mut out).unwrap();
        assert!(
            sentinel_file.exists(),
            "the hook must run once the first reclaim is confirmed"
        );
        assert!(rdr.has_reclaimed);
        assert_eq!(rdr.freed_total, original.len() as u64);
        assert_eq!(out, original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_reclaim_hook_written_after_confirmed_punch() {
        let dir = std::env::temp_dir().join(format!("rzr_reader_ahookok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vol = dir.join("vol.bin");
        let original: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        fs::write(&vol, &original).unwrap();
        let sentinel = dir.join("reclaim.sentinel");

        let aio = AsyncIo::spawn(vec![vol.clone()], 4096, 0, 0, 2, 0, false);
        let mut rdr =
            VolumeReader::new(vec![vol.clone()], 4096, false, original.len() as u64, false);
        rdr.async_io = Some(aio);
        rdr.mode = Mode::Punch;
        rdr.buf = Vec::new();
        let sentinel_file = sentinel.clone();
        rdr.set_on_first_reclaim(move || fs::write(&sentinel, b"x").map_err(io::Error::other));

        let mut first = vec![0u8; 4096];
        rdr.read_exact(&mut first).unwrap();
        assert_eq!(&first, &original[..4096]);
        let mut second = vec![0u8; 4096];
        rdr.read_exact(&mut second).unwrap();
        // This refill queued the first punch and its fence confirmed it, so
        // the hook has run by now.
        assert!(
            sentinel_file.exists(),
            "the hook must run once the first punch fence confirms it"
        );
        assert!(rdr.has_reclaimed);
        assert_eq!(&second, &original[4096..]);

        drop(rdr);
        let _ = fs::remove_dir_all(&dir);
    }
}
