//! ZIP extraction supporting both:
//!  * **Forward O(1) hole punching** (reclaims every `-c` chunk even inside a single 50 GB entry,
//!    with atomic crash-recovery checkpoints for entry boundaries and mid-`Stored` chunks).
//!  * **Reverse O(1) tail truncation** (for FAT32/exFAT or `--reverse`: extracts from the last
//!    entry backward using the Central Directory and shrinks the archive with `set_len()`,
//!    with full atomic crash-recovery journaling).

use crate::ProgressEvent;
use crate::io::journal::{self, Journal, ZipEntryMeta};
use crate::io::progress::LiveReporter;
use crate::io::reader::{ReverseVolSet, VolumeReader};
use crate::io::simd::xor_in_place;
use crate::io::writer::{
    OutSink, PIPE_THRESHOLD, PipeWriter, SCRATCH_SIZE, Summary, create_output_file,
    ensure_no_symlink_ancestors, finish_lazy_pipe, lazy_pipe, open_resume_output_file, safe_join,
    sync_dir,
};
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{Context, Result, anyhow, bail};
use crossbeam_channel::Sender;
use hmac::{Hmac, Mac};
use rayon::prelude::*;
use sha1::Sha1;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_DESC: u32 = 0x0807_4b50;
const SIG_SPAN: u32 = 0x0807_4b50; // spanning marker at the start of .z01 (same bytes as SIG_DESC)
const SIG_SPAN_TEMP: u32 = 0x3030_4b50; // "PK00"
const SIG_CD: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_EOCD64: u32 = 0x0606_4b50;
const SIG_EOCD64_LOC: u32 = 0x0706_4b50;
const SIG_DIGSIG: u32 = 0x0505_4b50;

/// Scan `tail` backward for the end-of-central-directory record and return its offset.
/// A candidate only counts when its declared comment length lands exactly at the end of
/// `tail`, which rejects signature bytes that merely happen to occur inside entry data.
fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    for i in (0..=tail.len() - 22).rev() {
        if tail[i..i + 4] == SIG_EOCD.to_le_bytes() {
            let clen = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + clen == tail.len() {
                return Some(i);
            }
        }
    }
    None
}

/// True when an entry name ends with a separator, i.e. it describes a directory.
fn is_dir_name(name: &str) -> bool {
    name.ends_with('/') || name.ends_with('\\')
}

#[derive(Clone, Copy)]
struct AesInfo {
    version: u16, // 1 = AE-1 (verify CRC), 2 = AE-2 (CRC is 0, HMAC authenticates)
    strength: u8, // 1 = AES-128, 2 = AES-192, 3 = AES-256
    real_method: u16,
}

struct Hdr {
    flags: u16,
    method: u16,
    time: u16,
    crc: u32,
    csize: u64,
    usize_: u64,
    zip64: bool,
    aes: Option<AesInfo>,
}

impl Hdr {
    #[inline]
    fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    #[inline]
    fn has_desc(&self) -> bool {
        self.flags & 8 != 0
    }

    #[inline]
    fn effective_method(&self) -> u16 {
        self.aes.map_or(self.method, |a| a.real_method)
    }

    fn validate(&self, name: &str, pw: Option<&[u8]>) -> Result<()> {
        if self.flags & 0x40 != 0 {
            bail!("{name}: strong encryption is not supported");
        }
        if self.method == 99 && self.aes.is_none() {
            bail!("{name}: missing WinZip AES extra field (0x9901)");
        }
        if let Some(a) = self.aes {
            if !matches!(a.version, 1 | 2) {
                bail!("{name}: unsupported WinZip AES version {}", a.version);
            }
            if !matches!(a.strength, 1..=3) {
                bail!("{name}: unsupported WinZip AES key strength {}", a.strength);
            }
        }
        let eff = self.effective_method();
        if !matches!(eff, 0 | 8 | 9 | 12 | 14 | 93) {
            bail!(
                "{name}: unsupported compression method {eff} (supported: stored, deflate, deflate64, bzip2, lzma, zstd)"
            );
        }
        if self.encrypted() && pw.is_none() {
            bail!("{name}: entry is encrypted, a password is required");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- forward extraction + checkpointing

pub struct ForwardResume {
    pub entry_idx: usize,
    pub entry_global_start: u64,
    pub entry_data_start: u64,
    pub entry_written: u64,
    pub entry_crc: u32,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub cur_meta: Option<ZipEntryMeta>,
}

struct CheckpointCtx<'a> {
    path: &'a Path,
    vol_paths: &'a [String],
    vol_sizes: &'a [u64],
    entry_idx: usize,
    files: u64,
    dirs: u64,
    bytes: u64,
    resumable: bool,
}

fn apply_unix_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// Extract forward from `rdr` into `out`, optionally resuming from a saved `ForwardResume`
/// checkpoint and saving crash-recovery checkpoints before each chunk punch.
#[allow(clippy::too_many_arguments)]
pub fn extract_forward(
    rdr: &mut VolumeReader,
    out: &Path,
    password: Option<&[u8]>,
    verbose: bool,
    journal_path: Option<&Path>,
    vol_paths: &[String],
    vol_sizes: &[u64],
    resume: Option<ForwardResume>,
    unix_modes: Option<&HashMap<String, u32>>,
) -> Result<Summary> {
    let mut sum = Summary::default();
    let mut scratch = vec![0u8; SCRATCH_SIZE];
    let mut pipe: Option<PipeWriter> = None;
    let mut entry_idx = 0usize;
    let mut first = resume.is_none();

    if let Some(res) = resume {
        sum.files = res.files;
        sum.dirs = res.dirs;
        sum.bytes = res.bytes;
        entry_idx = res.entry_idx;

        if res.entry_written > 0
            && let Some(meta) = res.cur_meta
        {
            let hdr = hdr_from_meta(&meta);
            hdr.validate(&meta.name, password)?;
            let dest = safe_join(out, &meta.name)?;
            if verbose {
                eprintln!(
                    "\n  {} (resuming from {} bytes)",
                    meta.name, res.entry_written
                );
            }
            ensure_no_symlink_ancestors(out, &dest, true)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let file = open_resume_output_file(&dest, res.entry_written)?;
            let use_pipe = hdr.has_desc() || hdr.usize_ >= PIPE_THRESHOLD;
            let mut sink = if use_pipe {
                lazy_pipe(&mut pipe).begin_file_sized(file, hdr.usize_)?;
                OutSink::Pipelined(lazy_pipe(&mut pipe))
            } else {
                OutSink::Direct(BufWriter::with_capacity(256 * 1024, file))
            };

            let mut ck = journal_path.map(|jp| CheckpointCtx {
                path: jp,
                vol_paths,
                vol_sizes,
                entry_idx,
                files: sum.files,
                dirs: sum.dirs,
                bytes: sum.bytes,
                resumable: true,
            });
            let remaining = hdr.csize.saturating_sub(res.entry_written);
            let mut hasher = crc32fast::Hasher::new_with_initial(res.entry_crc);
            let (crc, added) = pump_stored_direct_resumable(
                rdr,
                remaining,
                &mut sink,
                &mut hasher,
                &mut ck,
                res.entry_global_start,
                res.entry_data_start,
                res.entry_written,
                &meta,
            )?;
            let total_written = res.entry_written + added;
            let (exp_crc, exp_size) = if hdr.has_desc() {
                read_descriptor(rdr, hdr.zip64)?
            } else {
                (hdr.crc, hdr.usize_)
            };
            if crc != exp_crc {
                bail!("{}: CRC mismatch", meta.name);
            }
            if total_written != exp_size {
                bail!(
                    "{}: size mismatch (got {total_written}, expected {exp_size})",
                    meta.name
                );
            }
            sink.finish()
                .with_context(|| format!("{}: write failed", meta.name))?;
            sum.files += 1;
            sum.bytes += total_written;
            entry_idx += 1;
        }
    }

    let mut resumable = true;
    loop {
        if resumable
            && rdr.will_reclaim_on_refill()
            && let Some(jp) = journal_path
        {
            if let Some(p) = pipe.as_mut() {
                p.flush_for_checkpoint()?;
            }
            rdr.sync_reclaimed()?;
            let j = Journal::ForwardZip {
                vol_paths: vol_paths.to_vec(),
                vol_sizes: vol_sizes.to_vec(),
                entry_idx,
                entry_global_start: rdr.global_pos(),
                entry_data_start: rdr.global_pos(),
                entry_written: 0,
                entry_crc: 0,
                archive_freed_to: rdr.global_pos(),
                files: sum.files,
                dirs: sum.dirs,
                bytes: sum.bytes,
                cur_meta: None,
            };
            journal::save(jp, &j)?;
            // The checkpoint is durable: everything before global_pos() may now be
            // punched, so release the clamp up to that point.
            rdr.mark_checkpoint_durable(rdr.global_pos());
        }

        let mut sig = [0u8; 4];
        if !read_exact_or_eof(rdr, &mut sig)? {
            bail!("archive ended without a central directory (truncated or missing last volume)");
        }
        match u32::from_le_bytes(sig) {
            SIG_LOCAL => {
                let mut ck = journal_path.filter(|_| resumable).map(|jp| CheckpointCtx {
                    path: jp,
                    vol_paths,
                    vol_sizes,
                    entry_idx,
                    files: sum.files,
                    dirs: sum.dirs,
                    bytes: sum.bytes,
                    resumable,
                });
                entry_forward(
                    rdr,
                    out,
                    password,
                    &mut scratch,
                    &mut pipe,
                    &mut sum,
                    verbose,
                    &mut ck,
                )?;
                if let Some(c) = ck {
                    resumable = c.resumable;
                }
                entry_idx += 1;
            }
            SIG_SPAN | SIG_SPAN_TEMP if first => {}
            SIG_CD | SIG_EOCD | SIG_EOCD64 | SIG_DIGSIG => {
                finish_lazy_pipe(&mut pipe)?;
                if let Some(modes) = unix_modes {
                    for (name, &mode) in modes {
                        if let Ok(dest) = safe_join(out, name) {
                            apply_unix_mode(&dest, mode);
                        }
                    }
                }
                sync_dir(out);
                return Ok(sum);
            }
            other => {
                bail!(
                    "unexpected data (signature {other:#010x}) where a ZIP entry should start; corrupt archive or not a ZIP"
                );
            }
        }
        first = false;
    }
}

fn read_exact_or_eof(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..])?;
        if n == 0 {
            return if got == 0 {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        got += n;
    }
    Ok(true)
}

fn parse_zip64_and_aes(
    extra: &[u8],
    cs32: u32,
    us32: u32,
    lh32: Option<u32>,
    disk16: Option<u16>,
) -> (u64, u64, u64, u32, bool, Option<AesInfo>) {
    let mut csize = cs32 as u64;
    let mut usize_ = us32 as u64;
    let mut lh_off = lh32.unwrap_or(0) as u64;
    let mut disk = disk16.unwrap_or(0) as u32;
    let mut zip64 = false;
    let mut aes_info = None;

    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let sz = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        let body = extra.get(i + 4..i + 4 + sz).unwrap_or(&[]);
        if id == 0x0001 {
            zip64 = true;
            let mut p = 0;
            let next64 = |p: &mut usize| -> Option<u64> {
                let b = body.get(*p..*p + 8)?;
                *p += 8;
                Some(u64::from_le_bytes(b.try_into().unwrap()))
            };
            if us32 == 0xFFFF_FFFF {
                usize_ = next64(&mut p).unwrap_or(usize_);
            }
            if cs32 == 0xFFFF_FFFF {
                csize = next64(&mut p).unwrap_or(csize);
            }
            if lh32 == Some(0xFFFF_FFFF) {
                lh_off = next64(&mut p).unwrap_or(lh_off);
            }
            if disk16 == Some(0xFFFF)
                && let Some(b) = body.get(p..p + 4)
            {
                disk = u32::from_le_bytes(b.try_into().unwrap());
            }
        } else if id == 0x9901 && body.len() >= 7 {
            let version = u16::from_le_bytes([body[0], body[1]]);
            let vendor = &body[2..4];
            let strength = body[4];
            let real_method = u16::from_le_bytes([body[5], body[6]]);
            if vendor == b"AE" {
                aes_info = Some(AesInfo {
                    version,
                    strength,
                    real_method,
                });
            }
        }
        i += 4 + sz;
    }
    (csize, usize_, lh_off, disk, zip64, aes_info)
}

#[allow(clippy::too_many_arguments)]
fn entry_forward(
    rdr: &mut VolumeReader,
    out: &Path,
    pw: Option<&[u8]>,
    scratch: &mut [u8],
    pipe: &mut Option<PipeWriter>,
    sum: &mut Summary,
    verbose: bool,
    ck: &mut Option<CheckpointCtx<'_>>,
) -> Result<()> {
    let entry_global_start = rdr.global_pos().saturating_sub(4);
    let mut h = [0u8; 26];
    rdr.read_exact(&mut h)?;
    let u16at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let u32at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let (flags, method, time) = (u16at(2), u16at(4), u16at(6));
    let (crc, cs32, us32) = (u32at(10), u32at(14), u32at(18));
    let (nlen, elen) = (u16at(22) as usize, u16at(24) as usize);

    let mut raw_name = vec![0u8; nlen];
    rdr.read_exact(&mut raw_name)?;
    let mut extra = vec![0u8; elen];
    rdr.read_exact(&mut extra)?;
    let name = decode_name(&raw_name, flags);
    let entry_data_start = rdr.global_pos();

    let (csize, usize_, _, _, zip64, aes_info) =
        parse_zip64_and_aes(&extra, cs32, us32, None, None);

    let hdr = Hdr {
        flags,
        method,
        time,
        crc,
        csize,
        usize_,
        zip64,
        aes: aes_info,
    };
    hdr.validate(&name, pw)?;

    let is_dir = is_dir_name(&name);
    let dest = safe_join(out, &name)?;
    if verbose {
        eprintln!("\n  {name}");
    }
    if is_dir {
        ensure_no_symlink_ancestors(out, &dest, true)?;
        fs::create_dir_all(&dest)?;
        let mut sink = OutSink::Discard;
        let meta = meta_from_hdr(&name, &hdr, 0, entry_global_start);
        read_data_forward(
            rdr,
            &hdr,
            &meta,
            pw,
            &mut sink,
            scratch,
            ck,
            entry_global_start,
            entry_data_start,
        )?;
        sink.finish()?;
        sum.dirs += 1;
    } else {
        ensure_no_symlink_ancestors(out, &dest, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let use_pipe = hdr.has_desc() || hdr.usize_ >= PIPE_THRESHOLD;
        let file = create_output_file(&dest)?;
        let mut sink = if use_pipe {
            lazy_pipe(pipe).begin_file_sized(file, hdr.usize_)?;
            OutSink::Pipelined(lazy_pipe(pipe))
        } else {
            OutSink::Direct(BufWriter::with_capacity(
                (hdr.usize_ as usize).clamp(4096, 256 * 1024),
                file,
            ))
        };
        let meta = meta_from_hdr(&name, &hdr, 0, entry_global_start);
        let n = read_data_forward(
            rdr,
            &hdr,
            &meta,
            pw,
            &mut sink,
            scratch,
            ck,
            entry_global_start,
            entry_data_start,
        )?;
        sink.finish()
            .with_context(|| format!("{name}: write failed"))?;
        sum.files += 1;
        sum.bytes += n;
    }
    Ok(())
}

fn meta_from_hdr(name: &str, h: &Hdr, vol_idx: u32, global_lh_offset: u64) -> ZipEntryMeta {
    let (aes_version, aes_strength, aes_real_method) = h
        .aes
        .map_or((0, 0, 0), |a| (a.version, a.strength, a.real_method));
    ZipEntryMeta {
        name: name.to_owned(),
        flags: h.flags,
        method: h.method,
        time: h.time,
        crc: h.crc,
        csize: h.csize,
        usize_: h.usize_,
        zip64: h.zip64,
        aes_version,
        aes_strength,
        aes_real_method,
        vol_idx,
        lh_offset: global_lh_offset,
        global_lh_offset,
        unix_mode: None,
    }
}

fn hdr_from_meta(m: &ZipEntryMeta) -> Hdr {
    let aes = (m.aes_version != 0).then_some(AesInfo {
        version: m.aes_version,
        strength: m.aes_strength,
        real_method: m.aes_real_method,
    });
    Hdr {
        flags: m.flags,
        method: m.method,
        time: m.time,
        crc: m.crc,
        csize: m.csize,
        usize_: m.usize_,
        zip64: m.zip64,
        aes,
    }
}

// ---------------------------------------------------------------- reverse extraction + CD parsing

/// Parse the ZIP Central Directory (including Zip64 & multi-disk `.z01` offsets).
pub fn parse_central_directory(
    rvs: &mut ReverseVolSet,
    split_z: bool,
) -> Result<Vec<ZipEntryMeta>> {
    let total = rvs.total_orig_size();
    let tail_len = total.min(22 + 65535);
    rvs.seek(SeekFrom::Start(total - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    rvs.read_exact(&mut tail)?;

    let i =
        find_eocd(&tail).ok_or_else(|| anyhow!("no ZIP end-of-central-directory record found"))?;
    let rec = &tail[i..];
    let mut cd_disk = u16::from_le_bytes([rec[6], rec[7]]) as u32;
    let mut cd_size = u32::from_le_bytes(rec[12..16].try_into().unwrap()) as u64;
    let mut cd_off = u32::from_le_bytes(rec[16..20].try_into().unwrap()) as u64;

    if i >= 20 && tail[i - 20..i - 16] == SIG_EOCD64_LOC.to_le_bytes() {
        let eocd64_off = u64::from_le_bytes(tail[i - 12..i - 4].try_into().unwrap());
        let tail_start = total - tail_len;
        if let Some(rel) = eocd64_off.checked_sub(tail_start)
            && let Some(rec64) = tail.get(rel as usize..rel as usize + 56)
            && rec64[0..4] == SIG_EOCD64.to_le_bytes()
        {
            cd_disk = u32::from_le_bytes(rec64[20..24].try_into().unwrap());
            cd_size = u64::from_le_bytes(rec64[40..48].try_into().unwrap());
            cd_off = u64::from_le_bytes(rec64[48..56].try_into().unwrap());
        } else {
            let mut rec64 = [0u8; 56];
            rvs.seek(SeekFrom::Start(eocd64_off))?;
            rvs.read_exact(&mut rec64)?;
            if rec64[0..4] == SIG_EOCD64.to_le_bytes() {
                cd_disk = u32::from_le_bytes(rec64[20..24].try_into().unwrap());
                cd_size = u64::from_le_bytes(rec64[40..48].try_into().unwrap());
                cd_off = u64::from_le_bytes(rec64[48..56].try_into().unwrap());
            }
        }
    }

    let starts = rvs.starts().to_vec();
    let cd_global_off = if split_z && starts.len() > 1 {
        let base = *starts
            .get(cd_disk as usize)
            .ok_or_else(|| anyhow!("invalid central directory disk index {cd_disk}"))?;
        base.checked_add(cd_off)
            .ok_or_else(|| anyhow!("central directory offset overflows"))?
    } else {
        cd_off
    };
    // The CD must lie inside the volume set; a crafted cd_size must not
    // reserve a huge allocation before the read fails.
    if cd_global_off > total || cd_size > total - cd_global_off || cd_size > (1u64 << 31) {
        bail!(
            "central directory out of bounds (offset {cd_global_off}, size {cd_size}, total {total})"
        );
    }

    rvs.seek(SeekFrom::Start(cd_global_off))?;
    let mut cd = vec![0u8; cd_size as usize];
    rvs.read_exact(&mut cd)?;

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < cd.len() {
        if pos + 46 > cd.len() || cd[pos..pos + 4] != SIG_CD.to_le_bytes() {
            bail!("corrupt central directory entry at offset {pos}");
        }
        let u16at = |o: usize| u16::from_le_bytes([cd[pos + o], cd[pos + o + 1]]);
        let u32at = |o: usize| {
            u32::from_le_bytes([
                cd[pos + o],
                cd[pos + o + 1],
                cd[pos + o + 2],
                cd[pos + o + 3],
            ])
        };
        let version_made_by = u16at(4);
        let flags = u16at(8);
        let method = u16at(10);
        let time = u16at(12);
        let crc = u32at(16);
        let cs32 = u32at(20);
        let us32 = u32at(24);
        let nlen = u16at(28) as usize;
        let elen = u16at(30) as usize;
        let clen = u16at(32) as usize;
        let disk_start16 = u16at(34);
        let ext_attr = u32at(38);
        let lh_off32 = u32at(42);
        let creator_os = version_made_by >> 8;
        let unix_mode = if matches!(creator_os, 3 | 19) && (ext_attr >> 16) != 0 {
            Some((ext_attr >> 16) & 0o777)
        } else {
            None
        };

        let name_start = pos + 46;
        let extra_start = name_start + nlen;
        let comment_start = extra_start + elen;
        let next = comment_start + clen;
        if next > cd.len() {
            bail!("truncated central directory entry");
        }
        let name = decode_name(&cd[name_start..extra_start], flags);
        let extra = &cd[extra_start..comment_start];
        let (csize, usize_, lh_offset, disk, zip64, aes) =
            parse_zip64_and_aes(extra, cs32, us32, Some(lh_off32), Some(disk_start16));

        let (vol_idx, global_lh_offset) = if split_z && starts.len() > 1 {
            let base = *starts
                .get(disk as usize)
                .ok_or_else(|| anyhow!("invalid entry disk index {disk}"))?;
            (disk, base + lh_offset)
        } else {
            (0, lh_offset)
        };
        let (aes_version, aes_strength, aes_real_method) =
            aes.map_or((0, 0, 0), |a| (a.version, a.strength, a.real_method));

        entries.push(ZipEntryMeta {
            name,
            flags,
            method,
            time,
            crc,
            csize,
            usize_,
            zip64,
            aes_version,
            aes_strength,
            aes_real_method,
            vol_idx,
            lh_offset,
            global_lh_offset,
            unix_mode,
        });
        pos = next;
    }

    Ok(entries)
}

/// Extract entries in reverse offset order using O(1) tail truncation (`set_len`) + atomic journal.
#[allow(clippy::too_many_arguments)]
pub fn extract_reverse(
    rvs: &mut ReverseVolSet,
    mut entries: Vec<ZipEntryMeta>,
    completed: usize,
    journal_path: &Path,
    vol_paths: &[String],
    vol_sizes: &[u64],
    out: &Path,
    password: Option<&[u8]>,
    verbose: bool,
    progress_tx: Option<Sender<ProgressEvent>>,
) -> Result<Summary> {
    if completed == 0 {
        let mut seen = std::collections::HashSet::new();
        entries.reverse();
        let mut dedup_err = None;
        entries.retain(|e| match safe_join(out, &e.name) {
            Ok(p) => seen.insert(p),
            Err(err) => {
                dedup_err.get_or_insert(err);
                false
            }
        });
        if let Some(err) = dedup_err {
            return Err(err);
        }
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));
        // Validate every header before writing or truncating anything.
        for e in &entries {
            let hdr = hdr_from_meta(e);
            hdr.validate(&e.name, password)?;
            safe_join(out, &e.name)?;
        }
        sync_dir(out);
        let j = Journal::ReverseZip {
            vol_paths: vol_paths.to_vec(),
            vol_sizes: vol_sizes.to_vec(),
            entries: entries.clone(),
            completed: 0,
        };
        journal::save_reverse_init(journal_path, &j)?;
    }

    let mut sum = Summary::default();
    for e in &entries[..completed.min(entries.len())] {
        if is_dir_name(&e.name) {
            sum.dirs += 1;
        } else {
            sum.files += 1;
            sum.bytes += e.usize_;
        }
    }

    let workers = rayon::current_num_threads().max(1);
    let vols_pb: Vec<PathBuf> = vol_paths.iter().map(PathBuf::from).collect();
    let total_entries = entries.len();
    if completed > total_entries {
        anyhow::bail!("journal completed {completed} exceeds entry count {total_entries}");
    }
    let mut done = completed;
    const BATCH_BYTE_BUDGET: u64 = 64 << 20;
    let total_size: u64 = vol_sizes
        .iter()
        .try_fold(0u64, |a, &b| a.checked_add(b))
        .ok_or_else(|| anyhow!("volume sizes overflow u64"))?;
    let initial_done = if completed == 0 {
        0
    } else {
        let prev = entries
            .get(completed - 1)
            .ok_or_else(|| anyhow!("journal completed {completed} is out of bounds"))?;
        total_size.saturating_sub(prev.global_lh_offset)
    };
    // LiveReporter so the bar moves inside a batch too (see sevenz.rs).
    let reporter = std::sync::Arc::new(LiveReporter::new(progress_tx, total_size, initial_done));

    // Cap the batch at a few entries instead of `workers`: batching `workers`
    // entries at once (32 on this class of machine) would let a whole
    // 20-entry archive run as a single batch, so the progress reporter only
    // fires once at completion and the GUI never shows a live speed. Smaller
    // batches keep the extractor's parallelism while reporting every few
    // entries, which is what makes Speed/ETA visible.
    let batch_cap = workers.min(4);
    while done < total_entries {
        let mut batch_end = (done + batch_cap).min(total_entries);
        let mut batch_bytes: u64 = entries[done..batch_end]
            .iter()
            .map(|e| e.csize)
            .try_fold(0u64, |a, b| a.checked_add(b))
            .ok_or_else(|| anyhow!("batch byte budget overflow"))?;
        while batch_end < total_entries
            && batch_bytes < BATCH_BYTE_BUDGET
            && (batch_end - done) < batch_cap.saturating_mul(128)
        {
            batch_bytes = batch_bytes.saturating_add(entries[batch_end].csize);
            batch_end += 1;
        }

        // Pending syncs are deferred until after the batch joins so
        // concurrent sync_all calls do not serialize on the filesystem
        // commit path (see sevenz.rs). Each entry keeps its mode to apply
        // after its own sync, as before.
        type BatchResult = (u64, u64, u64, Option<(PathBuf, Option<u32>, File)>);
        let reporter = std::sync::Arc::clone(&reporter);
        let batch_stats: Vec<BatchResult> = (done..batch_end).into_par_iter().map_init(
                || -> (
                    Option<ReverseVolSet>,
                    Vec<u8>,
                    std::collections::HashSet<PathBuf>,
                ) {
                    (
                        ReverseVolSet::open_readonly(vols_pb.clone(), vol_sizes).ok(),
                        vec![0u8; SCRATCH_SIZE],
                        std::collections::HashSet::new(),
                    )
                },
                |(rvs_opt, scratch, seen_dirs), idx| -> Result<BatchResult> {
                    let local_rvs = match rvs_opt.as_mut() {
                        Some(r) => r,
                        None => {
                            let r = ReverseVolSet::open_readonly(vols_pb.clone(), vol_sizes)?;
                            rvs_opt.insert(r)
                        }
                    };
                    let e = &entries[idx];
                    let hdr = hdr_from_meta(e);
                    hdr.validate(&e.name, password)?;

                    let mut lfh = [0u8; 30];
                    local_rvs.seek(SeekFrom::Start(e.global_lh_offset))?;
                    local_rvs.read_exact(&mut lfh)?;
                    if lfh[0..4] != SIG_LOCAL.to_le_bytes() {
                        bail!(
                            "{}: invalid local header signature at offset {}",
                            e.name,
                            e.global_lh_offset
                        );
                    }
                    let lfh_nlen = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
                    let lfh_elen = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
                    let data_off = e.global_lh_offset + 30 + lfh_nlen + lfh_elen;

                    let is_dir = is_dir_name(&e.name);
                    let dest = safe_join(out, &e.name)?;
                    if verbose {
                        eprintln!("\n  {}", e.name);
                    }

                    local_rvs.seek(SeekFrom::Start(data_off))?;
                    // Entries run tail-first, so entry `idx` completes into
                    // its own local-header offset; before it starts the
                    // archive is still down to the previous entry's header
                    // (or the full archive, for the first entry).
                    let prev_cutoff = if idx == 0 {
                        total_size
                    } else {
                        entries[idx - 1].global_lh_offset
                    };
                    // Live reports interpolate between those two cutoffs on
                    // the same archive-offset scale the batch checkpoint
                    // uses, so `done` grows only as this entry's bytes are
                    // consumed. Reads go straight to the file, so reported
                    // bytes are real; nothing is freed until the batch's
                    // truncation runs.
                    let mut on_chunk: Option<Box<dyn FnMut(u64)>> = None;
                    if hdr.usize_ > 0 {
                        let reporter = std::sync::Arc::clone(&reporter);
                        let header_off = e.global_lh_offset;
                        on_chunk = Some(Box::new(move |consumed: u64| {
                            let frac = consumed.min(hdr.usize_) as f64 / hdr.usize_ as f64;
                            let cut = prev_cutoff
                                - (frac * (prev_cutoff as f64 - header_off as f64)) as u64;
                            reporter.report(total_size.saturating_sub(cut), 0);
                        }));
                    }
                    if is_dir {
                        ensure_no_symlink_ancestors(out, &dest, true)?;
                        if seen_dirs.insert(dest.clone()) {
                            fs::create_dir_all(&dest)?;
                        }
                        let mut take =
                            BufReader::with_capacity(64 * 1024, (&mut *local_rvs).take(hdr.csize));
                        let mut sink = OutSink::Discard;
                        let (crc, size) = decode_entry_stream(
                            &mut take,
                            &hdr,
                            password,
                            &mut sink,
                            scratch,
                            &mut on_chunk,
                        )
                        .with_context(|| e.name.clone())?;
                        sink.finish()?;
                        verify_entry_integrity(&hdr, &e.name, crc, size)?;
                        Ok((0, 1, 0, None))
                    } else {
                        ensure_no_symlink_ancestors(out, &dest, true)?;
                        if let Some(parent) = dest.parent()
                            && seen_dirs.insert(parent.to_path_buf())
                        {
                            fs::create_dir_all(parent)?;
                        }
                        let mut file = create_output_file(&dest)?;
                        if hdr.method == 0 && !hdr.encrypted() {
                            if hdr.usize_ > 0 {
                                let _ = file.set_len(hdr.usize_);
                            }
                            let mut hasher = crc32fast::Hasher::new();
                            let mut rem = hdr.csize;
                            let mut consumed = 0u64;
                            while rem > 0 {
                                let want = scratch.len().min(rem as usize);
                                let n = local_rvs.read(&mut scratch[..want])?;
                                if n == 0 {
                                    bail!("{}: unexpected EOF", e.name);
                                }
                                hasher.update(&scratch[..n]);
                                file.write_all(&scratch[..n])
                                    .with_context(|| format!("{}: write failed", e.name))?;
                                rem -= n as u64;
                                consumed += n as u64;
                                if let Some(cb) = on_chunk.as_mut() {
                                    cb(consumed);
                                }
                            }
                            verify_entry_integrity(&hdr, &e.name, hasher.finalize(), hdr.csize)?;
                            // Sync is deferred until after the batch joins
                            // (see above); the mode is applied there too.
                            Ok((1, 0, hdr.csize, Some((dest, e.unix_mode, file))))
                        } else {
                            let mut sink = OutSink::Direct(BufWriter::with_capacity(
                                (hdr.usize_ as usize).clamp(4096, 1024 * 1024),
                                file,
                            ));
                            let mut take = BufReader::with_capacity(
                                (hdr.csize as usize).clamp(4096, 1 << 20),
                                (&mut *local_rvs).take(hdr.csize),
                            );
                            let (crc, size) = decode_entry_stream(
                                &mut take,
                                &hdr,
                                password,
                                &mut sink,
                                scratch,
                                &mut on_chunk,
                            )
                            .with_context(|| e.name.clone())?;
                            verify_entry_integrity(&hdr, &e.name, crc, size)?;
                            // Flush only; the sequential sync runs after the
                            // batch joins (see above).
                            let file = sink
                                .flush_and_into_file()
                                .with_context(|| format!("{}: write failed", e.name))?;
                            Ok((1, 0, size, Some((dest, e.unix_mode, file))))
                        }
                    }
                },
            )
            .collect::<Result<Vec<_>>>()?;

        for (f, d, b, pending) in batch_stats {
            sum.files += f;
            sum.dirs += d;
            sum.bytes += b;
            if let Some((dest, mode, file)) = pending {
                file.sync_all()
                    .with_context(|| format!("{}: sync failed", dest.display()))?;
                if let Some(mode) = mode {
                    apply_unix_mode(&dest, mode);
                }
            }
        }

        sync_dir(out);
        journal::save_reverse_progress(journal_path, batch_end)?;
        rvs.truncate_to(entries[batch_end - 1].global_lh_offset)?;
        done = batch_end;
        reporter.checkpoint(
            total_size.saturating_sub(entries[batch_end - 1].global_lh_offset),
            rvs.reclaimed_total,
        );
    }

    rvs.delete_all()?;
    reporter.finish(total_size, rvs.reclaimed_total);
    let mut dir_modes: Vec<(PathBuf, u32)> = entries
        .iter()
        .filter(|e| is_dir_name(&e.name))
        .filter_map(|e| {
            let m = e.unix_mode?;
            safe_join(out, &e.name).ok().map(|p| (p, m))
        })
        .collect();
    dir_modes.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (dir, mode) in dir_modes {
        apply_unix_mode(&dir, mode);
    }
    journal::remove_journal(journal_path);
    Ok(sum)
}

/// Decode entry payload (AES, ZipCrypto, or plain) from an arbitrary `BufRead` bounded to `csize`.
/// Reverse-path decode with optional live progress: `on_chunk` is called
/// with the cumulative number of compressed bytes consumed from the
/// entry's data stream so far. Only the reverse extractor uses this; the
/// forward path reports through `VolumeReader`.
fn decode_entry_stream<R: BufRead>(
    r: &mut R,
    h: &Hdr,
    pw: Option<&[u8]>,
    sink: &mut OutSink<'_>,
    scratch: &mut [u8],
    on_chunk: &mut Option<Box<dyn FnMut(u64)>>,
) -> Result<(u32, u64)> {
    if let Some(aes_info) = h.aes {
        let mut take = r.take(h.csize);
        let mut br = BufReader::with_capacity(64 * 1024, &mut take);
        decode_aes(&mut br, h, aes_info, pw.unwrap(), sink, scratch, on_chunk)
    } else {
        let mut take = r.take(h.csize);
        let res = decode_legacy(&mut take, h, pw, sink, scratch, on_chunk)?;
        if take.limit() > 0 {
            io::copy(&mut take, &mut io::sink())?;
        }
        Ok(res)
    }
}

fn verify_entry_integrity(h: &Hdr, name: &str, crc: u32, size: u64) -> Result<()> {
    let check_crc = !matches!(h.aes, Some(a) if a.version == 2);
    if check_crc && crc != h.crc {
        bail!(
            "{name}: CRC mismatch (archive corrupt{})",
            if h.encrypted() {
                " or wrong password"
            } else {
                ""
            }
        );
    }
    if size != h.usize_ {
        bail!("{name}: size mismatch (got {size}, expected {})", h.usize_);
    }
    Ok(())
}

/// Decode an entry name. UTF-8 flag -> UTF-8; otherwise UTF-8 if it happens to be valid,
/// else GBK.
fn decode_name(raw: &[u8], flags: u16) -> String {
    if flags & 0x800 != 0 {
        return String::from_utf8_lossy(raw).into_owned();
    }
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => encoding_rs::GBK.decode(raw).0.into_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn read_data_forward(
    rdr: &mut VolumeReader,
    h: &Hdr,
    meta: &ZipEntryMeta,
    pw: Option<&[u8]>,
    sink: &mut OutSink<'_>,
    scratch: &mut [u8],
    ck: &mut Option<CheckpointCtx<'_>>,
    entry_global_start: u64,
    entry_data_start: u64,
) -> Result<u64> {
    let name = &meta.name;
    let (crc, size) = if h.method == 0 && !h.encrypted() {
        let mut hasher = crc32fast::Hasher::new();
        pump_stored_direct_resumable(
            rdr,
            h.csize,
            sink,
            &mut hasher,
            ck,
            entry_global_start,
            entry_data_start,
            0,
            meta,
        )
        .with_context(|| name.to_string())?
    } else {
        // Compressed / encrypted entries cannot resume mid-stream if punched mid-entry.
        // Mark the journal non-resumable BEFORE any chunk inside this entry can be punched.
        if let Some(c) = ck.as_mut() {
            c.resumable = false;
            // Resume is no longer possible, so the safe-to-free watermark no longer
            // applies. Release it: a stale watermark from earlier stored-entry
            // checkpoints would otherwise clamp every later punch and freeze
            // reclamation for the rest of the archive.
            rdr.release_punch_clamp();
            let j = Journal::DestructiveStarted {
                vol_paths: c.vol_paths.to_vec(),
                vol_sizes: c.vol_sizes.to_vec(),
                reason: format!("compressed/encrypted entry '{}'", meta.name),
            };
            if rdr.untouched() {
                let jp = c.path.to_path_buf();
                rdr.set_on_first_reclaim(move || journal::save(&jp, &j).map_err(io::Error::other));
            } else {
                journal::save(c.path, &j)?;
            }
        }
        if let Some(aes_info) = h.aes {
            let mut take = (&mut *rdr).take(h.csize);
            decode_aes(
                &mut take,
                h,
                aes_info,
                pw.unwrap(),
                sink,
                scratch,
                &mut None,
            )
            .with_context(|| name.to_string())?
        } else if h.method == 8 && h.has_desc() {
            let r: &mut dyn BufRead = &mut *rdr;
            decode_legacy(r, h, pw, sink, scratch, &mut None).with_context(|| name.to_string())?
        } else {
            let mut take = (&mut *rdr).take(h.csize);
            let res = decode_legacy(&mut take, h, pw, sink, scratch, &mut None)
                .with_context(|| name.to_string())?;
            if take.limit() > 0 {
                io::copy(&mut take, &mut io::sink())?;
            }
            res
        }
    };

    if let Some(c) = ck.as_mut()
        && !c.resumable
    {
        journal::remove_journal(c.path);
    }

    let (exp_crc, exp_size) = if h.has_desc() {
        read_descriptor(rdr, h.zip64)?
    } else {
        (h.crc, h.usize_)
    };

    let check_crc = !matches!(h.aes, Some(a) if a.version == 2);
    if check_crc && crc != exp_crc {
        bail!(
            "{name}: CRC mismatch (archive corrupt{})",
            if h.encrypted() {
                " or wrong password"
            } else {
                ""
            }
        );
    }
    if size != exp_size {
        bail!("{name}: size mismatch (got {size}, expected {exp_size})");
    }
    Ok(size)
}

#[allow(clippy::too_many_arguments)]
fn pump_stored_direct_resumable(
    rdr: &mut VolumeReader,
    mut remaining: u64,
    sink: &mut OutSink<'_>,
    hasher: &mut crc32fast::Hasher,
    ck: &mut Option<CheckpointCtx<'_>>,
    entry_global_start: u64,
    entry_data_start: u64,
    already_written: u64,
    meta: &ZipEntryMeta,
) -> Result<(u32, u64)> {
    let total = remaining;
    let mut written = already_written;
    while remaining > 0 {
        if rdr.will_reclaim_on_refill()
            && let Some(c) = ck.as_ref()
            && c.resumable
        {
            sink.flush_for_checkpoint()?;
            rdr.sync_reclaimed()?;
            let crc_so_far = hasher.clone().finalize();
            let j = Journal::ForwardZip {
                vol_paths: c.vol_paths.to_vec(),
                vol_sizes: c.vol_sizes.to_vec(),
                entry_idx: c.entry_idx,
                entry_global_start,
                entry_data_start,
                entry_written: written,
                entry_crc: crc_so_far,
                archive_freed_to: rdr.global_pos(),
                files: c.files,
                dirs: c.dirs,
                bytes: c.bytes,
                cur_meta: Some(meta.clone()),
            };
            journal::save(c.path, &j)?;
            // The checkpoint is durable: everything before global_pos() may now be
            // punched, so release the clamp up to that point.
            rdr.mark_checkpoint_durable(rdr.global_pos());
        }

        let avail = rdr.fill_buf()?;
        if avail.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let n = avail.len().min(remaining as usize);
        let chunk = &avail[..n];
        hasher.update(chunk);
        sink.write_all(chunk)?;
        rdr.consume(n);
        remaining -= n as u64;
        written += n as u64;
    }
    Ok((hasher.clone().finalize(), total))
}

fn read_descriptor(rdr: &mut VolumeReader, zip64: bool) -> Result<(u32, u64)> {
    let mut b4 = [0u8; 4];
    rdr.read_exact(&mut b4)?;
    let mut v = u32::from_le_bytes(b4);
    if v == SIG_DESC {
        rdr.read_exact(&mut b4)?;
        v = u32::from_le_bytes(b4);
    }
    let usize_ = if zip64 {
        let mut b = [0u8; 16];
        rdr.read_exact(&mut b)?;
        u64::from_le_bytes(b[8..16].try_into().unwrap())
    } else {
        let mut b = [0u8; 8];
        rdr.read_exact(&mut b)?;
        u32::from_le_bytes(b[4..8].try_into().unwrap()) as u64
    };
    Ok((v, usize_))
}

fn decode_legacy(
    raw: &mut dyn BufRead,
    h: &Hdr,
    pw: Option<&[u8]>,
    sink: &mut OutSink<'_>,
    scratch: &mut [u8],
    on_chunk: &mut Option<Box<dyn FnMut(u64)>>,
) -> Result<(u32, u64)> {
    if h.encrypted() {
        let mut dec = Decrypt::new(raw, pw.unwrap());
        let mut head = [0u8; 12];
        dec.read_exact(&mut head)?;
        let want = if h.has_desc() {
            (h.time >> 8) as u8
        } else {
            (h.crc >> 24) as u8
        };
        if head[11] != want {
            bail!("wrong password");
        }
        pump(&mut dec, h.method, h, sink, scratch, on_chunk, true)
    } else {
        pump(raw, h.method, h, sink, scratch, on_chunk, true)
    }
}

fn pump<R: BufRead>(
    mut r: R,
    method: u16,
    h: &Hdr,
    sink: &mut OutSink<'_>,
    scratch: &mut [u8],
    on_chunk: &mut Option<Box<dyn FnMut(u64)>>,
    check_crc: bool,
) -> Result<(u32, u64)> {
    // AE-2 entries store a zero CRC; integrity comes from the HMAC tag, so
    // skip the hasher entirely (callers already skip the CRC comparison).
    let mut hasher = if check_crc {
        Some(crc32fast::Hasher::new())
    } else {
        None
    };
    let mut size = 0u64;
    let mut src: Box<dyn Read + '_> = match method {
        0 => Box::new(r),
        8 => Box::new(flate2::bufread::DeflateDecoder::new(r)),
        9 => Box::new(deflate64::Deflate64Decoder::with_buffer(r)),
        12 => Box::new(bzip2::bufread::BzDecoder::new(r)),
        14 => {
            let mut hdr4 = [0u8; 4];
            r.read_exact(&mut hdr4)?;
            let prop_len = u16::from_le_bytes([hdr4[2], hdr4[3]]) as usize;
            if !(5..=64).contains(&prop_len) {
                bail!("invalid ZIP LZMA property size: {prop_len}");
            }
            let mut props = vec![0u8; prop_len];
            r.read_exact(&mut props)?;
            let dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
            let uncomp = if h.has_desc() || (h.flags & 2 != 0) {
                u64::MAX
            } else {
                h.usize_
            };
            let lzma = lzma_rust2::LzmaReader::new_with_props(r, uncomp, props[0], dict_size, None)
                .map_err(|e| anyhow!("invalid LZMA stream: {e}"))?;
            Box::new(lzma)
        }
        93 => Box::new(zstd::stream::read::Decoder::with_buffer(r)?),
        other => bail!("unsupported compression method {other}"),
    };
    let mut consumed = 0u64;
    loop {
        let n = src.read(scratch)?;
        if n == 0 {
            break;
        }
        let chunk = &scratch[..n];
        if let Some(hasher) = hasher.as_mut() {
            hasher.update(chunk);
        }
        sink.write_all(chunk)?;
        size += n as u64;
        // Report decoded bytes, not raw reads: the decompressor's look-
        // ahead buffer is a small bounded amount, and the sink is the
        // reverse path's direct writer, so this stays honest. (The
        // caller maps these decoded bytes onto `usize_` — the entry's
        // declared uncompressed size — since that is the scale these
        // bytes are counted in.)
        consumed += n as u64;
        if let Some(cb) = on_chunk.as_mut() {
            cb(consumed);
        }
    }
    Ok((hasher.map_or(0, |h| h.finalize()), size))
}

// ---------------------------------------------------------------- WinZip AES

enum AesCipher {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Self {
        match key.len() {
            16 => Self::A128(Aes128::new_from_slice(key).expect("16-byte AES key")),
            24 => Self::A192(Aes192::new_from_slice(key).expect("24-byte AES key")),
            32 => Self::A256(Aes256::new_from_slice(key).expect("32-byte AES key")),
            _ => unreachable!("invalid AES key length"),
        }
    }

    #[inline]
    fn encrypt_counters_8(&self, counter: &mut [u8; 16], out: &mut [u8; 128]) {
        let mut blocks = [Array::default(); 8];
        for blk in &mut blocks {
            *blk = Array::from(*counter);
            for b in counter.iter_mut() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        }
        match self {
            Self::A128(c) => c.encrypt_blocks(&mut blocks),
            Self::A192(c) => c.encrypt_blocks(&mut blocks),
            Self::A256(c) => c.encrypt_blocks(&mut blocks),
        }
        for (chunk, blk) in out.as_chunks_mut::<16>().0.iter_mut().zip(blocks.iter()) {
            chunk.copy_from_slice(blk.as_slice());
        }
    }
}

struct WinZipAesReader<R> {
    inner: R,
    cipher: AesCipher,
    hmac: Hmac<Sha1>,
    counter: [u8; 16],
    keystream: [u8; 128],
    ks_pos: usize,
}

impl<R: Read> WinZipAesReader<R> {
    fn new(inner: R, enc_key: &[u8], hmac_key: &[u8]) -> Self {
        let mut counter = [0u8; 16];
        counter[0] = 1; // WinZip AES-CTR uses 1-based little-endian counter
        Self {
            inner,
            cipher: AesCipher::new(enc_key),
            hmac: <Hmac<Sha1> as KeyInit>::new_from_slice(hmac_key).expect("HMAC accepts any key"),
            counter,
            keystream: [0u8; 128],
            ks_pos: 128,
        }
    }

    #[inline]
    fn refill_keystream(&mut self) {
        self.cipher
            .encrypt_counters_8(&mut self.counter, &mut self.keystream);
        self.ks_pos = 0;
    }

    fn finish_hmac(self) -> [u8; 10] {
        let tag = self.hmac.finalize().into_bytes();
        let mut out = [0u8; 10];
        out.copy_from_slice(&tag[..10]);
        out
    }
}

impl<R: Read> Read for WinZipAesReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        let slice = &mut buf[..n];
        self.hmac.update(slice);
        let mut rem = slice;
        while !rem.is_empty() {
            if self.ks_pos >= self.keystream.len() {
                self.refill_keystream();
            }
            let take = rem.len().min(self.keystream.len() - self.ks_pos);
            xor_in_place(
                &mut rem[..take],
                &self.keystream[self.ks_pos..self.ks_pos + take],
            );
            self.ks_pos += take;
            rem = &mut rem[take..];
        }
        Ok(n)
    }
}

fn decode_aes<R: BufRead>(
    rdr: &mut R,
    h: &Hdr,
    aes: AesInfo,
    pw: &[u8],
    sink: &mut OutSink<'_>,
    scratch: &mut [u8],
    on_chunk: &mut Option<Box<dyn FnMut(u64)>>,
) -> Result<(u32, u64)> {
    let key_len = match aes.strength {
        1 => 16usize,
        2 => 24,
        3 => 32,
        _ => bail!("unsupported AES strength"),
    };
    let salt_len = key_len / 2;
    let overhead = salt_len as u64 + 2 + 10;
    if h.csize < overhead {
        bail!(
            "corrupt AES entry (compressed size {} < {overhead})",
            h.csize
        );
    }
    let cipher_len = h.csize - overhead;

    let mut salt = vec![0u8; salt_len];
    rdr.read_exact(&mut salt)?;
    let mut pw_verify = [0u8; 2];
    rdr.read_exact(&mut pw_verify)?;

    let mut derived = vec![0u8; 2 * key_len + 2];
    pbkdf2::pbkdf2_hmac::<Sha1>(pw, &salt, 1000, &mut derived);
    let (enc_key, rest) = derived.split_at(key_len);
    let (hmac_key, expected_verify) = rest.split_at(key_len);
    if pw_verify != expected_verify[..2] {
        bail!("wrong password");
    }

    let mut raw_take = (&mut *rdr).take(cipher_len);
    let aes_rdr = WinZipAesReader::new(&mut raw_take, enc_key, hmac_key);
    let mut buf_aes = BufReader::with_capacity(256 * 1024, aes_rdr);
    let res = pump(
        &mut buf_aes,
        aes.real_method,
        h,
        sink,
        scratch,
        on_chunk,
        aes.version != 2,
    )?;
    io::copy(&mut buf_aes, &mut io::sink())?;
    let computed_tag = buf_aes.into_inner().finish_hmac();

    let mut stored_tag = [0u8; 10];
    rdr.read_exact(&mut stored_tag)?;
    let diff = computed_tag
        .iter()
        .zip(stored_tag.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        bail!("AES authentication tag mismatch (archive corrupt or tampered)");
    }
    Ok(res)
}

// ---------------------------------------------------------------- ZipCrypto

const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC_TABLE: [u32; 256] = make_table();

#[inline(always)]
fn crc_byte(crc: u32, b: u8) -> u32 {
    CRC_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8)
}

#[derive(Clone, Copy)]
struct Keys(u32, u32, u32);

impl Keys {
    fn new(pw: &[u8]) -> Self {
        let mut k = Keys(0x1234_5678, 0x2345_6789, 0x3456_7890);
        for &b in pw {
            k.update(b);
        }
        k
    }

    #[inline(always)]
    fn update(&mut self, b: u8) {
        self.0 = crc_byte(self.0, b);
        self.1 = self
            .1
            .wrapping_add(self.0 & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.2 = crc_byte(self.2, (self.1 >> 24) as u8);
    }

    #[inline(always)]
    fn decrypt(&mut self, c: u8) -> u8 {
        let t = (self.2 | 2) & 0xffff;
        let p = c ^ (((t * (t ^ 1)) >> 8) & 0xff) as u8;
        self.update(p);
        p
    }
}

struct Decrypt<'a> {
    inner: &'a mut dyn BufRead,
    keys: Keys,
    end_keys: Keys,
    plain: Vec<u8>,
    pos: usize,
}

impl<'a> Decrypt<'a> {
    fn new(inner: &'a mut dyn BufRead, pw: &[u8]) -> Self {
        let keys = Keys::new(pw);
        Decrypt {
            inner,
            end_keys: keys,
            keys,
            plain: Vec::with_capacity(64 * 1024),
            pos: 0,
        }
    }
}

impl Read for Decrypt<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for Decrypt<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.plain.len() {
            self.plain.clear();
            self.pos = 0;
            let src = self.inner.fill_buf()?;
            let n = src.len().min(64 * 1024);
            let mut k = self.keys;
            self.plain.extend(src[..n].iter().map(|&b| k.decrypt(b)));
            self.end_keys = k;
        }
        Ok(&self.plain[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        let amt = amt.min(self.plain.len() - self.pos);
        if self.pos + amt == self.plain.len() {
            self.keys = self.end_keys;
        } else {
            for &c in &self.plain[self.pos..self.pos + amt] {
                self.keys.update(c);
            }
        }
        self.pos += amt;
        self.inner.consume(amt);
    }
}

// ---------------------------------------------------------------- pre-flight

/// Read-only sanity check of a ZIP volume set, run *before* anything is freed or deleted.
pub fn preflight(vols: &[PathBuf], split_z: bool) -> Result<()> {
    let last = vols.last().ok_or_else(|| anyhow!("no volumes"))?;
    let mut f = File::open(last).with_context(|| format!("{}", last.display()))?;
    let len = f.metadata()?.len();
    let tail_len = len.min(22 + 65535);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;

    let i = find_eocd(&tail).ok_or_else(|| {
        anyhow!(
            "{}: no ZIP end-of-central-directory record found; the archive is incomplete, corrupt or not a ZIP",
            last.display()
        )
    })?;
    let rec = &tail[i..];
    let disk_no = u16::from_le_bytes([rec[4], rec[5]]);
    let cd_size = u32::from_le_bytes(rec[12..16].try_into().unwrap());
    let cd_off = u32::from_le_bytes(rec[16..20].try_into().unwrap());

    let mut total = 0u64;
    for v in vols {
        total += fs::metadata(v)?.len();
    }
    let eocd_abs = total - (tail.len() - i) as u64;

    let loc64 =
        (i >= 20 && tail[i - 20..i - 16] == SIG_EOCD64_LOC.to_le_bytes()).then(|| &tail[i - 20..i]);

    if split_z && vols.len() > 1 {
        if let Some(loc) = loc64 {
            let total_disks = u32::from_le_bytes(loc[16..20].try_into().unwrap());
            if total_disks != 0 && total_disks as usize != vols.len() {
                bail!(
                    "the archive says it has {total_disks} volumes but {} were found; a volume is missing",
                    vols.len()
                );
            }
            return Ok(());
        }
        if disk_no != 0xFFFF && disk_no as usize + 1 != vols.len() {
            bail!(
                "the archive says it has {} volumes but {} were found; a volume is missing",
                disk_no as usize + 1,
                vols.len()
            );
        }
        return Ok(());
    }

    if let Some(loc) = loc64 {
        let eocd64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
        let expected_cd_end = eocd64_off;
        let tail_start_abs = total - tail.len() as u64;
        if let Some(rel) = eocd64_off.checked_sub(tail_start_abs)
            && let Some(rec64) = tail.get(rel as usize..rel as usize + 56)
            && rec64[0..4] == SIG_EOCD64.to_le_bytes()
        {
            let cd_size64 = u64::from_le_bytes(rec64[40..48].try_into().unwrap());
            let cd_off64 = u64::from_le_bytes(rec64[48..56].try_into().unwrap());
            if cd_off64 + cd_size64 != expected_cd_end {
                bail!(
                    "archive Zip64 directory end ({}) doesn't match Zip64 EOCD offset ({expected_cd_end}); \
                     the download is incomplete or a volume is missing",
                    cd_off64 + cd_size64
                );
            }
            return Ok(());
        }
        if cd_off != 0xFFFF_FFFF
            && cd_size != 0xFFFF_FFFF
            && cd_off as u64 + cd_size as u64 != expected_cd_end
        {
            bail!(
                "total archive size ({total} bytes) doesn't match its own directory (which ends at {}); \
                 the download is incomplete or a volume is missing",
                cd_off as u64 + cd_size as u64
            );
        }
        return Ok(());
    }

    if cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || disk_no == 0xFFFF {
        return Ok(());
    }
    if cd_off as u64 + cd_size as u64 != eocd_abs {
        bail!(
            "total archive size ({total} bytes) doesn't match its own directory (which ends at {}); \
             the download is incomplete or a volume is missing",
            cd_off as u64 + cd_size as u64
        );
    }
    Ok(())
}

/// Verify an encrypted entry's password by decrypting its header/check bytes.
fn verify_zip_password(
    rvs: &mut ReverseVolSet,
    entries: &[ZipEntryMeta],
    password: Option<&str>,
) -> Result<bool> {
    let Some(enc) = entries
        .iter()
        .find(|e| (e.flags & 1 != 0) || e.aes_version != 0)
    else {
        return Ok(false);
    };
    let Some(pw) = password else {
        bail!("{}: entry is encrypted, a password is required", enc.name);
    };

    rvs.seek(SeekFrom::Start(enc.global_lh_offset))?;
    let mut lh = [0u8; 30];
    rvs.read_exact(&mut lh)?;
    if lh[..4] != SIG_LOCAL.to_le_bytes() {
        bail!("{}: invalid local file header", enc.name);
    }
    let name_len = u16::from_le_bytes([lh[26], lh[27]]) as i64;
    let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as i64;
    rvs.seek(SeekFrom::Current(name_len + extra_len))?;

    if enc.aes_version != 0 {
        let key_len: usize = match enc.aes_strength {
            1 => 16,
            2 => 24,
            3 => 32,
            _ => bail!(
                "{}: unsupported WinZip AES key strength {}",
                enc.name,
                enc.aes_strength
            ),
        };
        let salt_len = key_len / 2;
        let overhead = salt_len as u64 + 2 + 10;
        if enc.csize < overhead {
            bail!("{}: corrupt AES entry", enc.name);
        }
        let mut salt = vec![0u8; salt_len];
        rvs.read_exact(&mut salt)?;
        let mut pw_verify = [0u8; 2];
        rvs.read_exact(&mut pw_verify)?;
        let mut derived = vec![0u8; 2 * key_len + 2];
        pbkdf2::pbkdf2_hmac::<Sha1>(pw.as_bytes(), &salt, 1000, &mut derived);
        if pw_verify != derived[2 * key_len..] {
            bail!("wrong password");
        }
    } else {
        let mut buf = BufReader::new(rvs);
        let mut dec = Decrypt::new(&mut buf, pw.as_bytes());
        let mut head = [0u8; 12];
        dec.read_exact(&mut head)?;
        let want = if enc.flags & 8 != 0 {
            (enc.time >> 8) as u8
        } else {
            (enc.crc >> 24) as u8
        };
        if head[11] != want {
            bail!("wrong password");
        }
    }
    Ok(true)
}

pub fn preflight_with_size(
    vols: &[PathBuf],
    split_z: bool,
    password: Option<&str>,
) -> Result<(u64, u64, usize, bool)> {
    if let Some(first) = vols.first()
        && let Ok(mut f) = File::open(first)
    {
        let mut magic = [0u8; 4];
        if f.read_exact(&mut magic).is_ok() && magic == [0, 0, 0, 0] {
            bail!(
                "{}: archive header is zeroed (previously punched or corrupt); cannot extract",
                first.display()
            );
        }
    }
    preflight(vols, split_z)?;
    let vol_sizes: Vec<u64> = vols
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<io::Result<Vec<_>>>()?;
    let mut rvs = ReverseVolSet::open_readonly(vols.to_vec(), &vol_sizes)?;
    let entries = parse_central_directory(&mut rvs, split_z)?;
    let has_encrypted = verify_zip_password(&mut rvs, &entries, password)?;
    let mut total = 0u64;
    let mut max_entry = 0u64;
    for e in &entries {
        total = total.saturating_add(e.usize_);
        max_entry = max_entry.max(e.usize_);
    }
    Ok((total, max_entry, entries.len(), has_encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Append one Stored/Deflate entry (`data` with declared `csize`/`usize_`) to the
    /// archive file and its central-directory record to `cd`. Shared by the tests that
    /// hand-build ZIP fixtures so the header layouts cannot drift apart.
    #[allow(clippy::too_many_arguments)]
    fn write_ent(
        f: &mut File,
        cd: &mut Vec<u8>,
        name: &[u8],
        method: u16,
        crc: u32,
        csize: u32,
        usize_: u32,
        data: &[u8],
    ) {
        let off = f.stream_position().unwrap() as u32;
        let mut lh = Vec::new();
        lh.extend_from_slice(&SIG_LOCAL.to_le_bytes());
        lh.extend_from_slice(&20u16.to_le_bytes());
        lh.extend_from_slice(&0x800u16.to_le_bytes());
        lh.extend_from_slice(&method.to_le_bytes());
        lh.extend_from_slice(&0u32.to_le_bytes());
        lh.extend_from_slice(&crc.to_le_bytes());
        lh.extend_from_slice(&csize.to_le_bytes());
        lh.extend_from_slice(&usize_.to_le_bytes());
        lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes());
        lh.extend_from_slice(name);
        f.write_all(&lh).unwrap();
        f.write_all(data).unwrap();

        cd.extend_from_slice(&SIG_CD.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0x800u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&csize.to_le_bytes());
        cd.extend_from_slice(&usize_.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name);
    }

    #[test]
    fn crc32_initial_resume_matches() {
        let full = b"Hello world! Resuming CRC32 across a crash checkpoint works!";
        let mid = 23;
        let mut h1 = crc32fast::Hasher::new();
        h1.update(&full[..mid]);
        let crc_mid = h1.finalize();
        let mut h2 = crc32fast::Hasher::new_with_initial(crc_mid);
        h2.update(&full[mid..]);
        assert_eq!(h2.finalize(), crc32fast::hash(full));
    }

    #[test]
    fn zipcrypto_roundtrip_keys() {
        let pw = b"secret";
        let plain = b"Hello ZipCrypto world!";
        let mut enc_k = Keys::new(pw);
        let mut cipher = Vec::with_capacity(plain.len());
        for &b in plain {
            let t = (enc_k.2 | 2) & 0xffff;
            let kb = (((t * (t ^ 1)) >> 8) & 0xff) as u8;
            enc_k.update(b);
            cipher.push(b ^ kb);
        }

        let mut dec_k = Keys::new(pw);
        let decrypted: Vec<u8> = cipher.iter().map(|&c| dec_k.decrypt(c)).collect();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn winzip_aes_ctr_and_hmac_roundtrip() {
        let pw = b"s3cr3t";
        let salt = [0x11u8; 16];
        let plain = b"WinZip AES-256 CTR test payload with multiple 16-byte blocks!!";
        let mut derived = [0u8; 66];
        pbkdf2::pbkdf2_hmac::<Sha1>(pw, &salt, 1000, &mut derived);
        let (enc_key, rest) = derived.split_at(32);
        let (hmac_key, _) = rest.split_at(32);

        let cipher = AesCipher::new(enc_key);
        let mut hmac = <Hmac<Sha1> as KeyInit>::new_from_slice(hmac_key).unwrap();
        let mut ct = Vec::with_capacity(plain.len());
        let mut counter = [0u8; 16];
        counter[0] = 1;
        let mut ks_block = [0u8; 128];
        let mut ks_off = 128usize;
        for chunk in plain.chunks(16) {
            if ks_off >= 128 {
                cipher.encrypt_counters_8(&mut counter, &mut ks_block);
                ks_off = 0;
            }
            for (i, &p) in chunk.iter().enumerate() {
                ct.push(p ^ ks_block[ks_off + i]);
            }
            ks_off += 16;
        }
        hmac.update(&ct);
        let tag = hmac.finalize().into_bytes();

        let mut aes_rdr = WinZipAesReader::new(ct.as_slice(), enc_key, hmac_key);
        let mut out = Vec::new();
        aes_rdr.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);
        assert_eq!(aes_rdr.finish_hmac(), tag[..10]);
    }

    #[test]
    fn preflight_accepts_zip64_eocd_and_locator() {
        let mut p = std::env::temp_dir();
        p.push(format!("rzr_z64_preflight_{}.zip", std::process::id()));

        let cd_dummy = vec![0u8; 64];
        let mut eocd64 = [0u8; 56];
        eocd64[0..4].copy_from_slice(&SIG_EOCD64.to_le_bytes());
        eocd64[4..12].copy_from_slice(&44u64.to_le_bytes());
        eocd64[40..48].copy_from_slice(&(cd_dummy.len() as u64).to_le_bytes());
        eocd64[48..56].copy_from_slice(&0u64.to_le_bytes());

        let eocd64_off = cd_dummy.len() as u64;
        let mut loc = [0u8; 20];
        loc[0..4].copy_from_slice(&SIG_EOCD64_LOC.to_le_bytes());
        loc[8..16].copy_from_slice(&eocd64_off.to_le_bytes());
        loc[16..20].copy_from_slice(&1u32.to_le_bytes());

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&SIG_EOCD.to_le_bytes());
        eocd[12..16].copy_from_slice(&(cd_dummy.len() as u32).to_le_bytes());
        eocd[16..20].copy_from_slice(&0u32.to_le_bytes());

        let mut buf = Vec::new();
        buf.extend_from_slice(&cd_dummy);
        buf.extend_from_slice(&eocd64);
        buf.extend_from_slice(&loc);
        buf.extend_from_slice(&eocd);

        fs::write(&p, &buf).unwrap();
        let res = preflight(std::slice::from_ref(&p), false);
        let _ = fs::remove_file(&p);
        res.unwrap();
    }

    #[test]
    fn reverse_zip_truncate_and_resume() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        let base = std::env::temp_dir().join(format!("rzr_rev_zip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p1 = b"First entry stored data ".repeat(1000);
        let p2 = b"Second entry deflate data ".repeat(1000);
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&p2).unwrap();
        let p2_def = enc.finish().unwrap();

        let zp = base.join("rev.zip");
        {
            let mut f = File::create(&zp).unwrap();
            let mut cd = Vec::new();
            write_ent(
                &mut f,
                &mut cd,
                b"one.bin",
                0,
                crc32fast::hash(&p1),
                p1.len() as u32,
                p1.len() as u32,
                &p1,
            );
            write_ent(
                &mut f,
                &mut cd,
                b"two.bin",
                8,
                crc32fast::hash(&p2),
                p2_def.len() as u32,
                p2.len() as u32,
                &p2_def,
            );
            let cd_off = f.stream_position().unwrap() as u32;
            f.write_all(&cd).unwrap();
            f.write_all(&SIG_EOCD.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&2u16.to_le_bytes()).unwrap();
            f.write_all(&2u16.to_le_bytes()).unwrap();
            f.write_all(&(cd.len() as u32).to_le_bytes()).unwrap();
            f.write_all(&cd_off.to_le_bytes()).unwrap();
            f.write_all(&0u16.to_le_bytes()).unwrap();
        }

        let sz = fs::metadata(&zp).unwrap().len();
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "rev");
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();

        let mut rvs = ReverseVolSet::open(vec![zp.clone()], &vs).unwrap();
        let mut entries = parse_central_directory(&mut rvs, false).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));

        // Simulate completing entry 0 ("two.bin") + truncating + crashing before entry 1 ("one.bin")!
        let j0 = Journal::ReverseZip {
            vol_paths: vp.clone(),
            vol_sizes: vs.clone(),
            entries: entries.clone(),
            completed: 0,
        };
        journal::save(&jp, &j0).unwrap();
        // Extract only first entry (two.bin) via resuming at 0? Better: run full reverse on copy,
        // and simulate interrupted resume by pre-truncating EOCD + entry 0!
        rvs.truncate_to(entries[0].global_lh_offset).unwrap();
        drop(rvs);
        let j1 = Journal::ReverseZip {
            vol_paths: vp.clone(),
            vol_sizes: vs.clone(),
            entries: entries.clone(),
            completed: 1,
        };
        journal::save(&jp, &j1).unwrap();

        // Now resume from journal (note EOCD and two.bin are ALREADY gone from rev.zip!)
        let loaded = journal::load(&jp).unwrap().unwrap();
        if let Journal::ReverseZip {
            vol_paths,
            vol_sizes,
            entries,
            completed,
        } = loaded
        {
            let mut rvs2 =
                ReverseVolSet::open(vol_paths.iter().map(PathBuf::from).collect(), &vol_sizes)
                    .unwrap();
            let sum = extract_reverse(
                &mut rvs2, entries, completed, &jp, &vol_paths, &vol_sizes, &out, None, false, None,
            )
            .unwrap();
            assert_eq!(sum.files, 2);
        } else {
            panic!("wrong journal");
        }
        assert!(!zp.exists());
        assert!(!jp.exists());
        assert_eq!(fs::read(out.join("one.bin")).unwrap(), p1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unix_mode_parsed_from_central_directory_and_applied() {
        let base = std::env::temp_dir().join(format!("rzr_zip_mode_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let zp = base.join("exec.zip");
        let name = b"run.sh";
        let payload = b"#!/bin/sh\necho hi\n";
        let crc = crc32fast::hash(payload);

        // Build minimal Stored ZIP with Unix version_made_by (3 << 8 | 20) and mode 0o100755.
        let mut buf = Vec::new();
        // Local file header (30 + name)
        buf.extend_from_slice(&SIG_LOCAL.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // Stored
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(payload);

        let cd_off = buf.len() as u32;
        buf.extend_from_slice(&SIG_CD.to_le_bytes());
        buf.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes()); // Unix
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(0o100755u32 << 16).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(name);
        let cd_size = (buf.len() as u32) - cd_off;

        buf.extend_from_slice(&SIG_EOCD.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(&zp, &buf).unwrap();

        let sz = buf.len() as u64;
        let mut rvs = ReverseVolSet::open_readonly(vec![zp.clone()], &[sz]).unwrap();
        let entries = parse_central_directory(&mut rvs, false).unwrap();
        assert_eq!(entries[0].unix_mode, Some(0o755));

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let jp = base.join("exec.journal");
        let vp = vec![zp.to_string_lossy().into_owned()];
        let mut rvs_rw = ReverseVolSet::open(vec![zp], &[sz]).unwrap();
        extract_reverse(
            &mut rvs_rw,
            entries,
            0,
            &jp,
            &vp,
            &[sz],
            &out,
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(fs::read(out.join("run.sh")).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(out.join("run.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_first_reclaim_hook_aborts_the_run() {
        let base = std::env::temp_dir().join(format!("rzr_hook_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p = base.join("src.bin");
        let original = vec![0xABu8; 128 * 1024];
        fs::write(&p, &original).unwrap();

        let mut rdr = VolumeReader::new(
            vec![p.clone()],
            64 * 1024,
            false,
            original.len() as u64,
            false,
        );
        rdr.set_on_first_reclaim(|| Err(io::Error::other("simulated disk full")));

        let mut sink = Vec::new();
        let err = io::copy(&mut rdr, &mut sink).unwrap_err();
        assert!(err.to_string().contains("simulated disk full"));
        // The hook now runs after the first reclaim is confirmed (a failed
        // first punch must not lock out an intact archive), so the archive is
        // already modified when the hook error aborts the run. The error still
        // propagates and nothing further is touched.
        assert!(!rdr.untouched());
        assert_eq!(fs::read(&p).unwrap(), original[64 * 1024..]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reverse_zip_duplicate_entry_keeps_latest_and_strips_setuid() {
        let base = std::env::temp_dir().join(format!("rzr_zip_dup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let zp = base.join("dup.zip");
        let old = b"old";
        let new = b"latest-v2";

        let mut buf = Vec::new();
        let mut cd_records = Vec::new();
        for (name, payload) in [(&b"d/cfg"[..], &old[..]), (&b"d/./cfg"[..], &new[..])] {
            let lh_off = buf.len() as u32;
            let crc = crc32fast::hash(payload);
            buf.extend_from_slice(&SIG_LOCAL.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(name);
            buf.extend_from_slice(payload);

            cd_records.extend_from_slice(&SIG_CD.to_le_bytes());
            cd_records.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
            cd_records.extend_from_slice(&20u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&crc.to_le_bytes());
            cd_records.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd_records.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd_records.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&0u16.to_le_bytes());
            cd_records.extend_from_slice(&(0o104755u32 << 16).to_le_bytes()); // setuid
            cd_records.extend_from_slice(&lh_off.to_le_bytes());
            cd_records.extend_from_slice(name);
        }

        let cd_off = buf.len() as u32;
        buf.extend_from_slice(&cd_records);
        let cd_size = cd_records.len() as u32;
        buf.extend_from_slice(&SIG_EOCD.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(&zp, &buf).unwrap();

        let sz = buf.len() as u64;
        let mut rvs = ReverseVolSet::open(vec![zp.clone()], &[sz]).unwrap();
        let entries = parse_central_directory(&mut rvs, false).unwrap();
        assert_eq!(entries[0].unix_mode, Some(0o755));

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let jp = base.join("dup.journal");
        let vp = vec![zp.to_string_lossy().into_owned()];
        let sum = extract_reverse(
            &mut rvs,
            entries,
            0,
            &jp,
            &vp,
            &[sz],
            &out,
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(sum.files, 1);
        assert_eq!(fs::read(out.join("d/cfg")).unwrap(), new);

        let _ = fs::remove_dir_all(&base);
    }

    // Regression test for the forward-ZIP punch/checkpoint drift: when an entry's data
    // ends a few bytes before a chunk boundary, the read that fetches the next signature
    // crosses the boundary, and the refill used to punch the just-exhausted chunk in full.
    // That freed up to a whole chunk of entry tail the last journal checkpoint did not
    // cover yet; a crash after the punch made every resume read punched zeros and fail
    // with a CRC mismatch. The punch must stay clamped to the safe-to-free watermark,
    // i.e. the offset of the last durable checkpoint.
    #[test]
    fn forward_zip_crossing_punch_keeps_uncheckpointed_tail() {
        let base = std::env::temp_dir().join(format!("rzr_zip_punch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let chunk = 64 * 1024u64;
        let name = b"big.bin";
        // Entry data ends 3 bytes before the second chunk boundary:
        // 37 (local header) + 131032 = 131069 = 2 * 64 KiB - 3.
        let data = vec![0xABu8; (2 * chunk - 40) as usize];
        let crc = crc32fast::hash(&data);
        let zp = base.join("big.zip");
        {
            let mut f = File::create(&zp).unwrap();
            let mut lh = Vec::new();
            lh.extend_from_slice(&SIG_LOCAL.to_le_bytes());
            lh.extend_from_slice(&20u16.to_le_bytes());
            lh.extend_from_slice(&0x800u16.to_le_bytes());
            lh.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            lh.extend_from_slice(&0u32.to_le_bytes());
            lh.extend_from_slice(&crc.to_le_bytes());
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
            lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
            lh.extend_from_slice(&0u16.to_le_bytes());
            lh.extend_from_slice(name);
            f.write_all(&lh).unwrap();
            f.write_all(&data).unwrap();

            let mut cd = Vec::new();
            cd.extend_from_slice(&SIG_CD.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes()); // local header offset
            cd.extend_from_slice(name);
            let cd_off = 37 + data.len() as u32;
            f.write_all(&cd).unwrap();
            f.write_all(&SIG_EOCD.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&1u16.to_le_bytes()).unwrap();
            f.write_all(&1u16.to_le_bytes()).unwrap();
            f.write_all(&(cd.len() as u32).to_le_bytes()).unwrap();
            f.write_all(&cd_off.to_le_bytes()).unwrap();
            f.write_all(&0u16.to_le_bytes()).unwrap();
        }
        let original = fs::read(&zp).unwrap();
        let sz = original.len() as u64;
        assert_eq!(37 + data.len() as u64, 2 * chunk - 3);

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let jp = journal::journal_path(&base, "big");
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let mut rdr = VolumeReader::new(vec![zp.clone()], chunk as usize, true, sz, false);
        extract_forward(&mut rdr, &out, None, false, Some(&jp), &vp, &vs, None, None)
            .expect("extraction should reach the central directory");
        rdr.sync_reclaimed().unwrap();

        assert_eq!(fs::read(out.join("big.bin")).unwrap(), data);

        // The mid-entry checkpoint landed at the first chunk boundary.
        match journal::load(&jp).unwrap().unwrap() {
            Journal::ForwardZip {
                archive_freed_to,
                entry_written,
                ..
            } => {
                assert_eq!(archive_freed_to, chunk);
                assert_eq!(entry_written, chunk - 37);
            }
            other => panic!("unexpected journal: {other:?}"),
        }

        // Everything up to the checkpoint was reclaimed, but the entry tail between the
        // checkpoint and the end of the entry survived the boundary-crossing punch.
        let arch = fs::read(&zp).unwrap();
        assert!(arch[..chunk as usize].iter().all(|&b| b == 0));
        assert_eq!(&arch[chunk as usize..], &original[chunk as usize..]);

        let _ = fs::remove_dir_all(&base);
    }

    // A stored entry followed by a compressed entry turns the journal non-resumable
    // (DestructiveStarted). From that point on the safe-to-free watermark must be
    // released: a stale watermark from the stored entry's last checkpoint would clamp
    // every later punch and freeze reclamation for the rest of the archive.
    #[test]
    fn forward_zip_reclaim_continues_after_non_resumable_entry() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        let base = std::env::temp_dir().join(format!("rzr_zip_mixed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let pa = vec![0xABu8; 200 * 1024];
        let pb: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&pb).unwrap();
        let pb_def = enc.finish().unwrap();
        let pc = vec![0xCDu8; 200 * 1024];

        let zp = base.join("mixed.zip");
        let a_data_off: u64;
        let b_data_off: u64;
        {
            let mut f = File::create(&zp).unwrap();
            let mut cd = Vec::new();
            write_ent(
                &mut f,
                &mut cd,
                b"a.bin",
                0,
                crc32fast::hash(&pa),
                pa.len() as u32,
                pa.len() as u32,
                &pa,
            );
            a_data_off = f.stream_position().unwrap() as u64 - pa.len() as u64;
            write_ent(
                &mut f,
                &mut cd,
                b"b.bin",
                8,
                crc32fast::hash(&pb),
                pb_def.len() as u32,
                pb.len() as u32,
                &pb_def,
            );
            b_data_off = f.stream_position().unwrap() as u64 - pb_def.len() as u64;
            write_ent(
                &mut f,
                &mut cd,
                b"c.bin",
                0,
                crc32fast::hash(&pc),
                pc.len() as u32,
                pc.len() as u32,
                &pc,
            );
            let cd_off = f.stream_position().unwrap() as u32;
            f.write_all(&cd).unwrap();
            f.write_all(&SIG_EOCD.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&3u16.to_le_bytes()).unwrap();
            f.write_all(&3u16.to_le_bytes()).unwrap();
            f.write_all(&(cd.len() as u32).to_le_bytes()).unwrap();
            f.write_all(&cd_off.to_le_bytes()).unwrap();
            f.write_all(&0u16.to_le_bytes()).unwrap();
        }
        let original = fs::read(&zp).unwrap();
        let sz = original.len() as u64;

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let jp = journal::journal_path(&base, "mixed");
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let mut rdr = VolumeReader::new(vec![zp.clone()], 64 * 1024, true, sz, false);
        extract_forward(&mut rdr, &out, None, false, Some(&jp), &vp, &vs, None, None)
            .expect("extraction should reach the central directory");
        rdr.sync_reclaimed().unwrap();

        assert_eq!(fs::read(out.join("a.bin")).unwrap(), pa);
        assert_eq!(fs::read(out.join("b.bin")).unwrap(), pb);
        assert_eq!(fs::read(out.join("c.bin")).unwrap(), pc);

        // The stored entry's data was reclaimed, and so was the compressed entry's:
        // releasing the watermark at the DestructiveStarted transition keeps punches
        // flowing for the rest of the archive.
        let arch = fs::read(&zp).unwrap();
        let a_end = a_data_off + pa.len() as u64;
        assert!(
            arch[a_data_off as usize..a_end as usize]
                .iter()
                .all(|&b| b == 0)
        );
        let b_end = b_data_off + pb_def.len() as u64;
        assert!(
            arch[b_data_off as usize..b_end as usize]
                .iter()
                .all(|&b| b == 0)
        );

        let _ = fs::remove_dir_all(&base);
    }
}
