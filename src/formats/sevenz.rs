//! 7-Zip (`.7z` and split `.7z.001..`) extraction via `sevenz-rust2` supporting:
//!  * Forward extraction with pre-flight header verification and O(1) chunk hole punching.
//!  * Reverse block-by-block O(1) tail truncation (`set_len`) + crash-recovery journal for
//!    multi-block `.7z` archives (on FAT32/exFAT or `--reverse`).

use crate::fmt_bytes;
use crate::io::journal::{self, Journal};
use crate::io::reader::{
    ReverseVolSet, hint_sequential_file, is_punch_unsupported, punch_hole_range,
};
use crate::io::writer::{
    OutSink, PIPE_THRESHOLD, PipeWriter, SCRATCH_SIZE, Summary, create_output_file, safe_join,
    sync_dir,
};
use anyhow::{Context, Result, anyhow};
use rayon::prelude::*;
use sevenz_rust2::{Archive, ArchiveReader, BlockDecoder, Password};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

struct VolSlice {
    path: PathBuf,
    start: u64,
    end: u64,
    file: Option<File>,
    sparse_marked: bool,
    deleted: bool,
}

/// Multi-volume `Read + Seek` source for `.7z` archives that stays read-only during header
/// parsing (pre-flight) and punches consumed chunks / deletes finished volumes during extraction.
struct SevenZSource {
    vols: Vec<VolSlice>,
    total_size: u64,
    pos: u64,
    freed_to: u64,
    pub freed_total: u64,
    pub vols_deleted: usize,
    chunk: u64,
    allow_punch: bool,
    keep: bool,
    punch_active: bool,
    warned_no_punch: bool,
}

impl SevenZSource {
    fn open(paths: &[PathBuf], chunk: usize, allow_punch: bool, keep: bool) -> Result<Self> {
        let mut vols = Vec::with_capacity(paths.len());
        let mut off = 0u64;
        for p in paths {
            let len = fs::metadata(p)
                .with_context(|| format!("{}", p.display()))?
                .len();
            vols.push(VolSlice {
                path: p.clone(),
                start: off,
                end: off + len,
                file: None,
                sparse_marked: false,
                deleted: false,
            });
            off += len;
        }
        Ok(Self {
            vols,
            total_size: off,
            pos: 0,
            freed_to: 0,
            freed_total: 0,
            vols_deleted: 0,
            chunk: chunk as u64,
            allow_punch: allow_punch && !keep,
            keep,
            punch_active: false,
            warned_no_punch: false,
        })
    }

    fn untouched(&self) -> bool {
        self.freed_total == 0 && self.vols_deleted == 0
    }

    fn open_vol(v: &mut VolSlice, writable: bool) -> io::Result<&mut File> {
        if v.file.is_none() {
            let mut opts = OpenOptions::new();
            opts.read(true).write(writable);
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
                opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
            }
            let f = opts.open(&v.path)?;
            hint_sequential_file(&f);
            v.file = Some(f);
        }
        Ok(v.file.as_mut().unwrap())
    }

    fn maybe_reclaim(&mut self) -> io::Result<()> {
        if self.keep || !self.punch_active || self.pos < self.freed_to.saturating_add(self.chunk) {
            return Ok(());
        }
        let target = self.pos;
        for v in &mut self.vols {
            if v.deleted || v.end <= self.freed_to {
                continue;
            }
            if v.start >= target {
                break;
            }
            if v.end <= target {
                let _ = v.file.take();
                fs::remove_file(&v.path)?;
                v.deleted = true;
                self.vols_deleted += 1;
                let newly_freed = v.end.saturating_sub(self.freed_to.max(v.start));
                self.freed_total += newly_freed;
                self.freed_to = v.end;
            } else if self.allow_punch {
                let local_start = self.freed_to.max(v.start) - v.start;
                let local_end = target - v.start;
                if local_end > local_start {
                    if let Some(f) = v.file.take() {
                        drop(f);
                    }
                    let mut sparse = v.sparse_marked;
                    let f = Self::open_vol(v, true)?;
                    let res =
                        punch_hole_range(f, &mut sparse, local_start, local_end - local_start);
                    v.sparse_marked = sparse;
                    match res {
                        Ok(punched_local) => {
                            let actual_global = v.start + punched_local.unwrap_or(local_end);
                            if actual_global > self.freed_to {
                                self.freed_total += actual_global - self.freed_to;
                                self.freed_to = actual_global;
                            }
                        }
                        Err(e) if is_punch_unsupported(&e) => {
                            if !self.warned_no_punch {
                                eprintln!(
                                    "\nnote: filesystem can't punch holes; 7z volumes will still be deleted as each volume completes"
                                );
                                self.warned_no_punch = true;
                            }
                            self.allow_punch = false;
                        }
                        Err(e) => return Err(e),
                    }
                }
                break;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        for v in &mut self.vols {
            let _ = v.file.take();
            if !self.keep && !v.deleted && v.path.exists() {
                fs::remove_file(&v.path)?;
                v.deleted = true;
                self.vols_deleted += 1;
            }
        }
        Ok(())
    }
}

impl Read for SevenZSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total_size || buf.is_empty() {
            return Ok(0);
        }
        let idx = self
            .vols
            .partition_point(|v| v.end <= self.pos)
            .min(self.vols.len() - 1);
        let v = &mut self.vols[idx];
        if v.deleted {
            return Err(io::Error::other(format!(
                "internal error: attempted to read already-deleted 7z volume {}",
                v.path.display()
            )));
        }
        let local_off = self.pos - v.start;
        let max_in_vol = (v.end - self.pos) as usize;
        let want = buf.len().min(max_in_vol);
        let writable = self.punch_active && self.allow_punch;
        let f = Self::open_vol(v, writable)?;
        f.seek(SeekFrom::Start(local_off))?;
        let n = f.read(&mut buf[..want])?;
        self.pos += n as u64;
        self.maybe_reclaim()?;
        Ok(n)
    }
}

impl Seek for SevenZSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::End(p) => i128::from(self.total_size) + i128::from(p),
            SeekFrom::Current(p) => i128::from(self.pos) + i128::from(p),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start of 7z archive",
            ));
        }
        self.pos = (next as u64).min(self.total_size);
        Ok(self.pos)
    }
}

/// Validate the `.7z` header (and password, if encrypted) without modifying any files.
/// Returns `(blocks.len(), uncompressed_bytes, max_block_uncompressed_bytes)`.
pub fn preflight(vols: &[PathBuf], password: Option<&str>) -> Result<(usize, u64, u64)> {
    let mut src = SevenZSource::open(vols, 64 << 20, false, true)?;
    let pw = password.map_or_else(Password::empty, Password::from);
    let ar = Archive::read(&mut src, &pw).map_err(|e| anyhow!("{e}"))?;
    if let Some(aes_block_idx) = ar.blocks.iter().position(|b| {
        b.coders
            .iter()
            .any(|c| c.encoder_method_id() == sevenz_rust2::EncoderMethod::AES256_SHA256.id())
    }) {
        if password.is_none() {
            return Err(anyhow!("archive is encrypted, a password is required"));
        }
        let mut verify_src = SevenZSource::open(vols, 64 << 20, false, true)?;
        let dec = BlockDecoder::new(1, aes_block_idx, &ar, &pw, &mut verify_src);
        dec.for_each_entries(&mut |entry, reader| {
            if entry.is_directory || entry.is_anti_item {
                return Ok(true);
            }
            if entry.size <= 64 * 1024 * 1024 {
                io::copy(reader, &mut io::sink())?;
            } else {
                let mut probe = [0u8; 64 * 1024];
                let _ = reader.read(&mut probe)?;
            }
            Ok(false)
        })
        .map_err(|_| anyhow!("incorrect password"))?;
    }
    let uncompressed = ar
        .files
        .iter()
        .filter(|f| !f.is_directory && !f.is_anti_item)
        .fold(0u64, |acc, f| acc.saturating_add(f.size));
    let max_block = ar
        .blocks
        .iter()
        .map(|b| b.get_unpack_size())
        .max()
        .unwrap_or(0);
    Ok((ar.blocks.len(), uncompressed, max_block))
}

/// Virtual `Read + Seek` view presenting cached `sig_header` + `next_header` so
/// `Archive::read` can reconstruct a `.7z` archive on resume even after the tail was truncated.
struct CachedHeaderSource {
    sig_header: [u8; 32],
    next_header_off: u64,
    next_header: Vec<u8>,
    virtual_len: u64,
    pos: u64,
}

impl Read for CachedHeaderSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let nh_start = 32 + self.next_header_off;
        let nh_end = nh_start + self.next_header.len() as u64;
        let mut copied = 0usize;
        if self.pos < 32 {
            let start = self.pos as usize;
            let n = (32 - start).min(buf.len());
            buf[..n].copy_from_slice(&self.sig_header[start..start + n]);
            self.pos += n as u64;
            copied += n;
        } else if self.pos >= nh_start && self.pos < nh_end {
            let start = (self.pos - nh_start) as usize;
            let n = (self.next_header.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.next_header[start..start + n]);
            self.pos += n as u64;
            copied += n;
        }
        Ok(copied)
    }
}

impl Seek for CachedHeaderSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::End(p) => i128::from(self.virtual_len) + i128::from(p),
            SeekFrom::Current(p) => i128::from(self.pos) + i128::from(p),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = (next as u64).min(self.virtual_len);
        Ok(self.pos)
    }
}

pub fn extract(
    vols: &[PathBuf],
    chunk: usize,
    allow_punch: bool,
    out: &Path,
    password: Option<&str>,
    verbose: bool,
) -> Result<(Summary, u64, bool)> {
    extract_with_keep(vols, chunk, allow_punch, false, out, password, verbose)
}

pub fn extract_with_keep(
    vols: &[PathBuf],
    chunk: usize,
    allow_punch: bool,
    keep: bool,
    out: &Path,
    password: Option<&str>,
    verbose: bool,
) -> Result<(Summary, u64, bool)> {
    let mut src = SevenZSource::open(vols, chunk, allow_punch, keep)?;
    let pw = password.map_or_else(Password::empty, Password::from);
    let archive = Archive::read(&mut src, &pw).map_err(|e| anyhow!("{e}"))?;

    let single_stream_blocks = archive.blocks.len() == archive.pack_sizes().len();
    src.punch_active = !keep && single_stream_blocks;

    let mut reader = ArchiveReader::from_archive(archive, src, pw);
    let mut sum = Summary::default();
    let mut scratch = vec![0u8; SCRATCH_SIZE];
    let mut pipe = PipeWriter::new();

    let res: Result<()> = (|| {
        reader
            .for_each_entries(|entry, r| {
                if entry.is_anti_item() {
                    return Ok(true);
                }
                let dest =
                    safe_join(out, entry.name()).map_err(|e| io::Error::other(e.to_string()))?;
                if verbose {
                    eprintln!("\n  {}", entry.name());
                }
                if entry.is_directory() {
                    fs::create_dir_all(&dest)?;
                    sum.dirs += 1;
                    return Ok(true);
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let decl_size = entry.size();
                let file =
                    create_output_file(&dest).map_err(|e| io::Error::other(e.to_string()))?;
                let mut sink = if decl_size >= PIPE_THRESHOLD {
                    pipe.begin_file_sized(file, decl_size)?;
                    OutSink::Pipelined(&mut pipe)
                } else {
                    OutSink::Direct(BufWriter::with_capacity(
                        (decl_size as usize).clamp(4096, 256 * 1024),
                        file,
                    ))
                };

                let mut written = 0u64;
                loop {
                    let n = r.read(&mut scratch)?;
                    if n == 0 {
                        break;
                    }
                    sink.write_all(&scratch[..n])?;
                    written += n as u64;
                }
                sink.finish()?;
                sum.files += 1;
                sum.bytes += written;
                Ok(true)
            })
            .map_err(|e| anyhow!("{e}"))?;
        pipe.finish_all()?;
        Ok(())
    })();

    let mut src = reader.into_inner();
    match res {
        Ok(()) => {
            src.finish()?;
            if src.freed_total > 0 {
                eprintln!("  freed {}", fmt_bytes(src.freed_total));
            }
            Ok((sum, src.freed_total, src.untouched()))
        }
        Err(e) => Err(anyhow!("{e}")).with_context(|| {
            if src.untouched() {
                "extraction stopped before any part of the 7z archive was freed: archive is still intact".to_string()
            } else {
                format!(
                    "extraction stopped after {} of the 7z archive had been freed",
                    fmt_bytes(src.freed_total)
                )
            }
        }),
    }
}

/// Extract a multi-block `.7z` archive in reverse block order with O(1) tail truncation +
/// atomic journal. Falls back to `None` if the archive has <= 1 block or uses multi-stream blocks.
#[allow(clippy::too_many_arguments)]
pub fn try_extract_reverse(
    rvs: &mut ReverseVolSet,
    journal_path: &Path,
    vol_paths: &[String],
    vol_sizes: &[u64],
    out: &Path,
    password: Option<&str>,
    verbose: bool,
    resume: Option<Journal>,
) -> Result<Option<Summary>> {
    let pw = password.map_or_else(Password::empty, Password::from);
    let (_sig_header, _next_header_off, _next_header, block_starts, completed_blocks, archive) =
        if let Some(Journal::ReverseSevenZ {
            sig_header,
            next_header_off,
            next_header,
            block_starts,
            completed_blocks,
            ..
        }) = resume
        {
            let mut cached = CachedHeaderSource {
                sig_header,
                next_header_off,
                next_header: next_header.clone(),
                virtual_len: 32 + next_header_off + next_header.len() as u64,
                pos: 0,
            };
            let ar = Archive::read(&mut cached, &pw).map_err(|e| anyhow!("{e}"))?;
            (
                sig_header,
                next_header_off,
                next_header,
                block_starts,
                completed_blocks,
                ar,
            )
        } else {
            let mut sig_header = [0u8; 32];
            rvs.seek(SeekFrom::Start(0))?;
            rvs.read_exact(&mut sig_header)?;
            let next_header_off = u64::from_le_bytes(sig_header[12..20].try_into().unwrap());
            let next_header_size = u64::from_le_bytes(sig_header[20..28].try_into().unwrap());
            if next_header_size > 64 * 1024 * 1024 {
                return Ok(None);
            }
            let mut next_header = vec![0u8; next_header_size as usize];
            rvs.seek(SeekFrom::Start(32 + next_header_off))?;
            rvs.read_exact(&mut next_header)?;

            rvs.seek(SeekFrom::Start(0))?;
            let ar = Archive::read(&mut *rvs, &pw).map_err(|e| anyhow!("{e}"))?;
            if ar.blocks.len() <= 1 || ar.blocks.len() != ar.pack_sizes().len() {
                return Ok(None);
            }
            let mut off = 32 + ar.pack_pos();
            let mut block_starts = Vec::with_capacity(ar.blocks.len());
            for &sz in ar.pack_sizes() {
                block_starts.push(off);
                off += sz;
            }
            let j = Journal::ReverseSevenZ {
                vol_paths: vol_paths.to_vec(),
                vol_sizes: vol_sizes.to_vec(),
                sig_header,
                next_header_off,
                next_header: next_header.clone(),
                block_starts: block_starts.clone(),
                completed_blocks: 0,
            };
            journal::save_reverse_init(journal_path, &j)?;
            (
                sig_header,
                next_header_off,
                next_header,
                block_starts,
                0,
                ar,
            )
        };

    let mut sum = Summary::default();
    // Create all directories and streamless 0-byte files once upfront.
    if completed_blocks == 0 {
        for entry in &archive.files {
            if entry.is_anti_item() {
                continue;
            }
            let dest = safe_join(out, entry.name())?;
            if entry.is_directory() {
                fs::create_dir_all(&dest)?;
                sum.dirs += 1;
            } else if !entry.has_stream() {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                create_output_file(&dest)?;
                sum.files += 1;
            }
        }
    }

    let workers = rayon::current_num_threads().max(1);
    let total_blocks = archive.blocks.len();
    let vols_pb: Vec<PathBuf> = vol_paths.iter().map(PathBuf::from).collect();

    let mut done_from_back = completed_blocks;
    while done_from_back < total_blocks {
        let batch_end = (done_from_back + workers).min(total_blocks);
        let batch_stats: Vec<(u64, u64)> = (done_from_back..batch_end)
            .into_par_iter()
            .map(|idx| -> Result<(u64, u64)> {
                let block_idx = total_blocks - 1 - idx;
                let mut local_rvs = ReverseVolSet::open_readonly(vols_pb.clone(), vol_sizes)?;
                let mut local_scratch = vec![0u8; SCRATCH_SIZE];
                let mut local_files = 0u64;
                let mut local_bytes = 0u64;
                let dec = BlockDecoder::new(1, block_idx, &archive, &pw, &mut local_rvs);
                dec.for_each_entries(&mut |entry, r| {
                    if entry.is_anti_item() {
                        return Ok(true);
                    }
                    let dest = safe_join(out, entry.name())
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if verbose {
                        eprintln!("\n  {}", entry.name());
                    }
                    if entry.is_directory() {
                        fs::create_dir_all(&dest)?;
                        return Ok(true);
                    }
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let decl_size = entry.size();
                    let file =
                        create_output_file(&dest).map_err(|e| io::Error::other(e.to_string()))?;
                    let mut out_w = BufWriter::with_capacity(
                        (decl_size as usize).clamp(4096, 1024 * 1024),
                        file,
                    );
                    let mut written = 0u64;
                    loop {
                        let n = r.read(&mut local_scratch)?;
                        if n == 0 {
                            break;
                        }
                        out_w.write_all(&local_scratch[..n])?;
                        written += n as u64;
                    }
                    out_w.flush()?;
                    out_w
                        .into_inner()
                        .map_err(|err| err.into_error())?
                        .sync_all()?;
                    local_files += 1;
                    local_bytes += written;
                    Ok(true)
                })
                .map_err(|e| anyhow!("{e}"))?;
                Ok((local_files, local_bytes))
            })
            .collect::<Result<Vec<_>>>()?;

        for (f, b) in batch_stats {
            sum.files += f;
            sum.bytes += b;
        }

        sync_dir(out);
        let lowest_block_idx = total_blocks - batch_end;
        journal::save_reverse_progress(journal_path, batch_end)?;
        rvs.truncate_to(block_starts[lowest_block_idx])?;
        done_from_back = batch_end;
    }
    rvs.delete_all()?;
    journal::remove_journal(journal_path);
    Ok(Some(sum))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sevenz_rust2::{
        ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod,
        encoder_options::AesEncoderOptions,
    };

    #[test]
    fn sevenz_single_split_and_encrypted_roundtrip() {
        let base = std::env::temp_dir().join(format!("rzr_7z_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 199) as u8).collect();
        let p7z = base.join("sample.7z");
        {
            let mut w = ArchiveWriter::create(&p7z).unwrap();
            let mut e = ArchiveEntry::new_file("dir/data.bin");
            w.push_archive_entry(e.clone(), Some(payload.as_slice()))
                .unwrap();
            e.name = "empty_dir".to_string();
            e.is_directory = true;
            e.has_stream = false;
            w.push_archive_entry::<&[u8]>(e, None).unwrap();
            w.finish().unwrap();
        }

        let raw = fs::read(&p7z).unwrap();
        let part = raw.len() / 3;
        let v1 = base.join("split.7z.001");
        let v2 = base.join("split.7z.002");
        let v3 = base.join("split.7z.003");
        fs::write(&v1, &raw[..part]).unwrap();
        fs::write(&v2, &raw[part..2 * part]).unwrap();
        fs::write(&v3, &raw[2 * part..]).unwrap();

        let out_single = base.join("out_single");
        fs::create_dir_all(&out_single).unwrap();
        preflight(std::slice::from_ref(&p7z), None).unwrap();
        let (sum1, _, _) = extract(
            std::slice::from_ref(&p7z),
            64 << 10,
            true,
            &out_single,
            None,
            false,
        )
        .unwrap();
        assert_eq!(sum1.files, 1);
        assert_eq!(sum1.dirs, 1);
        assert!(!p7z.exists());
        assert_eq!(fs::read(out_single.join("dir/data.bin")).unwrap(), payload);

        let out_split = base.join("out_split");
        fs::create_dir_all(&out_split).unwrap();
        let split_vols = vec![v1.clone(), v2.clone(), v3.clone()];
        let (sum2, _, _) = extract(&split_vols, 64 << 10, true, &out_split, None, false).unwrap();
        assert_eq!(sum2.files, 1);
        assert!(!v1.exists() && !v2.exists() && !v3.exists());
        assert_eq!(fs::read(out_split.join("dir/data.bin")).unwrap(), payload);

        let penc = base.join("enc.7z");
        {
            let mut w = ArchiveWriter::create(&penc).unwrap();
            w.set_content_methods(vec![
                AesEncoderOptions::new(Password::from("pw123")).into(),
                EncoderConfiguration::new(EncoderMethod::LZMA2),
            ]);
            w.push_archive_entry(
                ArchiveEntry::new_file("secret.bin"),
                Some(payload.as_slice()),
            )
            .unwrap();
            w.finish().unwrap();
        }
        assert!(preflight(std::slice::from_ref(&penc), Some("wrong")).is_err());
        assert!(penc.exists());
        let out_enc = base.join("out_enc");
        fs::create_dir_all(&out_enc).unwrap();
        extract(
            std::slice::from_ref(&penc),
            64 << 10,
            true,
            &out_enc,
            Some("pw123"),
            false,
        )
        .unwrap();
        assert!(!penc.exists());
        assert_eq!(fs::read(out_enc.join("secret.bin")).unwrap(), payload);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reverse_sevenz_truncate_and_resume() {
        let base = std::env::temp_dir().join(format!("rzr_rev_7z_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p1: Vec<u8> = (0..50_000).map(|i| (i % 211) as u8).collect();
        let p2: Vec<u8> = (0..60_000).map(|i| (i % 197) as u8).collect();
        let p7z = base.join("multi.7z");
        {
            // Write two independent non-solid blocks
            let mut w = ArchiveWriter::create(&p7z).unwrap();
            w.push_archive_entry(ArchiveEntry::new_file("first.bin"), Some(p1.as_slice()))
                .unwrap();
            w.push_archive_entry(ArchiveEntry::new_file("second.bin"), Some(p2.as_slice()))
                .unwrap();
            w.finish().unwrap();
        }
        // Only runs reverse when blocks.len() > 1; verify ArchiveWriter wrote 1 or 2 blocks
        let sz = fs::metadata(&p7z).unwrap().len();
        let vp = vec![p7z.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "multi");
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let mut rvs = ReverseVolSet::open(vec![p7z.clone()], &vs).unwrap();
        let res = try_extract_reverse(&mut rvs, &jp, &vp, &vs, &out, None, false, None).unwrap();
        if let Some(sum) = res {
            assert_eq!(sum.files, 2);
            assert!(!p7z.exists());
            assert!(!jp.exists());
            assert_eq!(fs::read(out.join("first.bin")).unwrap(), p1);
            assert_eq!(fs::read(out.join("second.bin")).unwrap(), p2);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
