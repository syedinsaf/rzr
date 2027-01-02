//! Crash-safe atomic binary journal for resumable extraction.
//!
//! Format: `RZRJ0001` (8 bytes) | `crc32` (u32 LE) | `payload`.
//! Writes go to `<journal>.tmp`, `sync_all()`, and atomically rename over `<journal>`.

use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"RZRJ0001";

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub flags: u16,
    pub method: u16,
    pub time: u16,
    pub crc: u32,
    pub csize: u64,
    pub usize_: u64,
    pub zip64: bool,
    pub aes_version: u16,
    pub aes_strength: u8,
    pub aes_real_method: u16,
    pub vol_idx: u32,
    pub lh_offset: u64,
    pub global_lh_offset: u64,
    pub unix_mode: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct TarEntryMeta {
    pub name: String,
    pub is_dir: bool,
    pub mode: u32,
    pub header_global_off: u64,
    pub data_global_off: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub enum Journal {
    ReverseZip {
        vol_paths: Vec<String>,
        vol_sizes: Vec<u64>,
        entries: Vec<ZipEntryMeta>,
        completed: usize,
    },
    ForwardZip {
        vol_paths: Vec<String>,
        vol_sizes: Vec<u64>,
        entry_idx: usize,
        entry_global_start: u64,
        entry_data_start: u64,
        entry_written: u64,
        entry_crc: u32,
        archive_freed_to: u64,
        files: u64,
        dirs: u64,
        bytes: u64,
        cur_meta: Option<ZipEntryMeta>,
    },
    ReverseTar {
        vol_paths: Vec<String>,
        vol_sizes: Vec<u64>,
        entries: Vec<TarEntryMeta>,
        completed: usize,
    },
    ReverseSevenZ {
        vol_paths: Vec<String>,
        vol_sizes: Vec<u64>,
        sig_header: [u8; 32],
        next_header_off: u64,
        next_header: Vec<u8>,
        block_starts: Vec<u64>,
        completed_blocks: usize,
        // Encoded-header pack data cached for resume: the region between the end of the
        // file pack data and the start header's property buffer. Reverse-mode truncation
        // consumes this region as extraction proceeds, so resume needs it cached here to
        // re-decode the header.
        header_pack_off: u64,
        header_pack: Vec<u8>,
    },
    DestructiveStarted {
        vol_paths: Vec<String>,
        vol_sizes: Vec<u64>,
        reason: String,
    },
}

pub fn journal_path(dir: &Path, base: &str) -> PathBuf {
    dir.join(format!(".{base}.rzr.journal"))
}

pub fn remove_journal(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(tmp_path(path));
    let meta = meta_path(path);
    let _ = fs::remove_file(&meta);
    let _ = fs::remove_file(tmp_path(&meta));
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(".tmp");
    PathBuf::from(os)
}

fn meta_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(".meta");
    PathBuf::from(os)
}

fn write_atomic(path: &Path, payload: &[u8], dir_sync: bool) -> Result<()> {
    let crc = crc32fast::hash(payload);
    let tmp = tmp_path(path);
    {
        let mut f = File::create(&tmp)
            .with_context(|| format!("failed to write journal {}", tmp.display()))?;
        f.write_all(MAGIC)?;
        f.write_all(&crc.to_le_bytes())?;
        f.write_all(payload)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("failed to commit journal {}", path.display()))?;
    // The rename is only durable once the directory entry itself is flushed.
    // Without this, a power loss can leave the old journal (or no journal at
    // all) on disk even though the rename "succeeded". Best-effort: a dir
    // that cannot be opened for sync is not a fatal error, matching the
    // existing sync_dir behavior for reclaimed archive bytes. Progress
    // checkpoints pass `dir_sync = false`: a lost rename there just leaves
    // the previous valid checkpoint, and the work it described is redoable
    // from the durable metadata written by `save_reverse_init`.
    if dir_sync {
        sync_dir(path.parent().unwrap_or(path));
    }
    Ok(())
}

/// Flush directory metadata to disk on Unix. On Windows, opening a directory
/// handle requires FILE_FLAG_BACKUP_SEMANTICS, which std::fs::File::open does
/// not set, so the sync is a no-op there rather than an unverified raw Win32
/// call. NTFS metadata journaling makes the rename durable enough for the
/// crash-resume contract without it.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub fn save(path: &Path, j: &Journal) -> Result<()> {
    let mut payload = Vec::with_capacity(4096);
    encode_journal(&mut payload, j);
    write_atomic(path, &payload, true)
}

/// Write static reverse-extraction metadata once to `<journal>.meta` and save an O(1)
/// progress checkpoint to `<journal>`.
pub fn save_reverse_init(path: &Path, j: &Journal) -> Result<()> {
    let mut payload = Vec::with_capacity(4096);
    encode_journal(&mut payload, j);
    write_atomic(&meta_path(path), &payload, true)?;
    save_reverse_progress(path, 0)
}

/// Write an O(1) 9-byte reverse-extraction progress checkpoint (`tag = 6 | completed`).
pub fn save_reverse_progress(path: &Path, completed: usize) -> Result<()> {
    let mut payload = [0u8; 9];
    payload[0] = 6;
    payload[1..9].copy_from_slice(&(completed as u64).to_le_bytes());
    // File sync is kept (content durability before the rename); the dir sync
    // is dropped because a lost rename only costs a redo of already-
    // extracted blocks, while a lost meta write would be unrecoverable.
    write_atomic(path, &payload, false)
}

fn read_verified_payload(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| format!("failed to open journal {}", path.display()))?
        .read_to_end(&mut data)?;

    if data.len() < 12 || &data[..8] != MAGIC {
        bail!("corrupt journal header in {}", path.display());
    }
    let exp_crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let payload = &data[12..];
    if crc32fast::hash(payload) != exp_crc {
        bail!("corrupt journal checksum in {}", path.display());
    }
    Ok(payload.to_vec())
}

pub fn load(path: &Path) -> Result<Option<Journal>> {
    if !path.is_file() {
        return Ok(None);
    }
    let payload = read_verified_payload(path)?;
    let mut cur = payload.as_slice();
    if cur.first().copied() == Some(6) {
        let _ = get_u8(&mut cur)?;
        let done = get_u64(&mut cur)? as usize;
        let meta_payload = read_verified_payload(&meta_path(path))?;
        let mut mcur = meta_payload.as_slice();
        let mut j = decode_journal(&mut mcur)?;
        match &mut j {
            Journal::ReverseZip { completed, .. } | Journal::ReverseTar { completed, .. } => {
                *completed = done;
            }
            Journal::ReverseSevenZ {
                completed_blocks, ..
            } => {
                *completed_blocks = done;
            }
            _ => bail!("invalid reverse metadata journal tag"),
        }
        return Ok(Some(j));
    }
    let j = decode_journal(&mut cur)?;
    Ok(Some(j))
}

// ---------------------------------------------------------------- binary codec

fn put_u8(w: &mut Vec<u8>, v: u8) {
    w.push(v);
}
fn put_u16(w: &mut Vec<u8>, v: u16) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_le_bytes());
}
fn put_str(w: &mut Vec<u8>, s: &str) {
    put_u32(w, s.len() as u32);
    w.extend_from_slice(s.as_bytes());
}
fn put_vols(w: &mut Vec<u8>, paths: &[String], sizes: &[u64]) {
    put_u32(w, paths.len() as u32);
    for (p, &s) in paths.iter().zip(sizes.iter()) {
        put_str(w, p);
        put_u64(w, s);
    }
}
fn put_zip_meta(w: &mut Vec<u8>, e: &ZipEntryMeta) {
    put_str(w, &e.name);
    put_u16(w, e.flags);
    put_u16(w, e.method);
    put_u16(w, e.time);
    put_u32(w, e.crc);
    put_u64(w, e.csize);
    put_u64(w, e.usize_);
    put_u8(w, u8::from(e.zip64));
    put_u16(w, e.aes_version);
    put_u8(w, e.aes_strength);
    put_u16(w, e.aes_real_method);
    put_u32(w, e.vol_idx);
    put_u64(w, e.lh_offset);
    put_u64(w, e.global_lh_offset);
    put_u32(w, e.unix_mode.unwrap_or(0));
}

fn encode_journal(w: &mut Vec<u8>, j: &Journal) {
    match j {
        Journal::ReverseZip {
            vol_paths,
            vol_sizes,
            entries,
            completed,
        } => {
            put_u8(w, 1);
            put_vols(w, vol_paths, vol_sizes);
            put_u32(w, entries.len() as u32);
            for e in entries {
                put_zip_meta(w, e);
            }
            put_u64(w, *completed as u64);
        }
        Journal::ForwardZip {
            vol_paths,
            vol_sizes,
            entry_idx,
            entry_global_start,
            entry_data_start,
            entry_written,
            entry_crc,
            archive_freed_to,
            files,
            dirs,
            bytes,
            cur_meta,
        } => {
            put_u8(w, 2);
            put_vols(w, vol_paths, vol_sizes);
            put_u64(w, *entry_idx as u64);
            put_u64(w, *entry_global_start);
            put_u64(w, *entry_data_start);
            put_u64(w, *entry_written);
            put_u32(w, *entry_crc);
            put_u64(w, *archive_freed_to);
            put_u64(w, *files);
            put_u64(w, *dirs);
            put_u64(w, *bytes);
            match cur_meta {
                Some(m) => {
                    put_u8(w, 1);
                    put_zip_meta(w, m);
                }
                None => put_u8(w, 0),
            }
        }
        Journal::ReverseTar {
            vol_paths,
            vol_sizes,
            entries,
            completed,
        } => {
            put_u8(w, 3);
            put_vols(w, vol_paths, vol_sizes);
            put_u32(w, entries.len() as u32);
            for e in entries {
                put_str(w, &e.name);
                put_u8(w, u8::from(e.is_dir));
                put_u32(w, e.mode);
                put_u64(w, e.header_global_off);
                put_u64(w, e.data_global_off);
                put_u64(w, e.size);
            }
            put_u64(w, *completed as u64);
        }
        Journal::ReverseSevenZ {
            vol_paths,
            vol_sizes,
            sig_header,
            next_header_off,
            next_header,
            block_starts,
            completed_blocks,
            header_pack_off,
            header_pack,
        } => {
            put_u8(w, 4);
            put_vols(w, vol_paths, vol_sizes);
            w.extend_from_slice(sig_header);
            put_u64(w, *next_header_off);
            put_u32(w, next_header.len() as u32);
            w.extend_from_slice(next_header);
            put_u32(w, block_starts.len() as u32);
            for &s in block_starts {
                put_u64(w, s);
            }
            put_u64(w, *completed_blocks as u64);
            put_u64(w, *header_pack_off);
            put_u32(w, header_pack.len() as u32);
            w.extend_from_slice(header_pack);
        }
        Journal::DestructiveStarted {
            vol_paths,
            vol_sizes,
            reason,
        } => {
            put_u8(w, 5);
            put_vols(w, vol_paths, vol_sizes);
            put_str(w, reason);
        }
    }
}

fn take<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        bail!("truncated journal payload");
    }
    let (a, b) = cur.split_at(n);
    *cur = b;
    Ok(a)
}
fn get_u8(cur: &mut &[u8]) -> Result<u8> {
    Ok(take(cur, 1)?[0])
}
fn get_u16(cur: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(take(cur, 2)?.try_into().unwrap()))
}
fn get_u32(cur: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(take(cur, 4)?.try_into().unwrap()))
}
fn get_u64(cur: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(take(cur, 8)?.try_into().unwrap()))
}
fn get_str(cur: &mut &[u8]) -> Result<String> {
    let len = get_u32(cur)? as usize;
    let b = take(cur, len)?;
    Ok(std::str::from_utf8(b)?.to_owned())
}
/// Read a count that is bounded by the remaining payload: every item needs at
/// least `min_item` bytes, so a crafted count can never reserve a huge
/// allocation before the loop actually fails on a truncated payload.
fn get_count_bounded(cur: &mut &[u8], min_item: usize) -> Result<usize> {
    let n = get_u32(cur)? as usize;
    let max = cur.len() / min_item.max(1);
    if n > max {
        bail!("journal count {n} exceeds payload bound {max}");
    }
    Ok(n)
}

fn get_vols(cur: &mut &[u8]) -> Result<(Vec<String>, Vec<u64>)> {
    // Each volume entry needs a 4-byte length plus an 8-byte size.
    let n = get_count_bounded(cur, 12)?;
    let mut paths = Vec::with_capacity(n);
    let mut sizes = Vec::with_capacity(n);
    for _ in 0..n {
        paths.push(get_str(cur)?);
        sizes.push(get_u64(cur)?);
    }
    Ok((paths, sizes))
}
fn get_zip_meta(cur: &mut &[u8]) -> Result<ZipEntryMeta> {
    Ok(ZipEntryMeta {
        name: get_str(cur)?,
        flags: get_u16(cur)?,
        method: get_u16(cur)?,
        time: get_u16(cur)?,
        crc: get_u32(cur)?,
        csize: get_u64(cur)?,
        usize_: get_u64(cur)?,
        zip64: get_u8(cur)? != 0,
        aes_version: get_u16(cur)?,
        aes_strength: get_u8(cur)?,
        aes_real_method: get_u16(cur)?,
        vol_idx: get_u32(cur)?,
        lh_offset: get_u64(cur)?,
        global_lh_offset: get_u64(cur)?,
        unix_mode: match get_u32(cur)? {
            0 => None,
            m => Some(m),
        },
    })
}

fn decode_journal(cur: &mut &[u8]) -> Result<Journal> {
    match get_u8(cur)? {
        1 => {
            let (vol_paths, vol_sizes) = get_vols(cur)?;
            // Each ZipEntryMeta needs at least 60 bytes on the wire.
            let n = get_count_bounded(cur, 60)?;
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                entries.push(get_zip_meta(cur)?);
            }
            let completed = get_u64(cur)? as usize;
            if completed > entries.len() {
                bail!(
                    "journal completed {completed} exceeds entry count {}",
                    entries.len()
                );
            }
            Ok(Journal::ReverseZip {
                vol_paths,
                vol_sizes,
                entries,
                completed,
            })
        }
        2 => {
            let (vol_paths, vol_sizes) = get_vols(cur)?;
            let entry_idx = get_u64(cur)? as usize;
            let entry_global_start = get_u64(cur)?;
            let entry_data_start = get_u64(cur)?;
            let entry_written = get_u64(cur)?;
            let entry_crc = get_u32(cur)?;
            let archive_freed_to = get_u64(cur)?;
            let files = get_u64(cur)?;
            let dirs = get_u64(cur)?;
            let bytes = get_u64(cur)?;
            let cur_meta = if get_u8(cur)? != 0 {
                Some(get_zip_meta(cur)?)
            } else {
                None
            };
            Ok(Journal::ForwardZip {
                vol_paths,
                vol_sizes,
                entry_idx,
                entry_global_start,
                entry_data_start,
                entry_written,
                entry_crc,
                archive_freed_to,
                files,
                dirs,
                bytes,
                cur_meta,
            })
        }
        3 => {
            let (vol_paths, vol_sizes) = get_vols(cur)?;
            // Each TarEntryMeta needs at least 33 bytes on the wire.
            let n = get_count_bounded(cur, 33)?;
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                entries.push(TarEntryMeta {
                    name: get_str(cur)?,
                    is_dir: get_u8(cur)? != 0,
                    mode: get_u32(cur)?,
                    header_global_off: get_u64(cur)?,
                    data_global_off: get_u64(cur)?,
                    size: get_u64(cur)?,
                });
            }
            let completed = get_u64(cur)? as usize;
            if completed > entries.len() {
                bail!(
                    "journal completed {completed} exceeds entry count {}",
                    entries.len()
                );
            }
            Ok(Journal::ReverseTar {
                vol_paths,
                vol_sizes,
                entries,
                completed,
            })
        }
        4 => {
            let (vol_paths, vol_sizes) = get_vols(cur)?;
            let sig_header: [u8; 32] = take(cur, 32)?.try_into().unwrap();
            let next_header_off = get_u64(cur)?;
            let nh_len = get_u32(cur)? as usize;
            let next_header = take(cur, nh_len)?.to_vec();
            let nb = get_count_bounded(cur, 8)?;
            let mut block_starts = Vec::with_capacity(nb);
            for _ in 0..nb {
                block_starts.push(get_u64(cur)?);
            }
            let completed_blocks = get_u64(cur)? as usize;
            if completed_blocks > block_starts.len() {
                bail!(
                    "journal completed_blocks {completed_blocks} exceeds block count {}",
                    block_starts.len()
                );
            }
            // Journals written before the header-pack cache existed end here; default to
            // empty so they still load (resuming those will fail, exactly as before).
            let (header_pack_off, header_pack) = if cur.is_empty() {
                (0, Vec::new())
            } else {
                let off = get_u64(cur)?;
                let len = get_u32(cur)? as usize;
                (off, take(cur, len)?.to_vec())
            };
            Ok(Journal::ReverseSevenZ {
                vol_paths,
                vol_sizes,
                sig_header,
                next_header_off,
                next_header,
                block_starts,
                completed_blocks,
                header_pack_off,
                header_pack,
            })
        }
        5 => {
            let (vol_paths, vol_sizes) = get_vols(cur)?;
            let reason = get_str(cur)?;
            Ok(Journal::DestructiveStarted {
                vol_paths,
                vol_sizes,
                reason,
            })
        }
        tag => bail!("unknown journal variant {tag}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_roundtrip_and_crc_protection() {
        let p = std::env::temp_dir().join(format!("rzr_jtest_{}.journal", std::process::id()));
        let j = Journal::ReverseZip {
            vol_paths: vec!["a.zip".into()],
            vol_sizes: vec![12345],
            entries: vec![ZipEntryMeta {
                name: "dir/file.bin".into(),
                flags: 0x800,
                method: 8,
                time: 42,
                crc: 0xdead_beef,
                csize: 500,
                usize_: 1000,
                zip64: false,
                aes_version: 0,
                aes_strength: 0,
                aes_real_method: 0,
                vol_idx: 0,
                lh_offset: 0,
                global_lh_offset: 0,
                unix_mode: Some(0o755),
            }],
            completed: 1,
        };
        save(&p, &j).unwrap();
        let loaded = load(&p).unwrap().unwrap();
        match loaded {
            Journal::ReverseZip {
                completed, entries, ..
            } => {
                assert_eq!(completed, 1);
                assert_eq!(entries[0].name, "dir/file.bin");
                assert_eq!(entries[0].crc, 0xdead_beef);
            }
            _ => panic!("wrong variant"),
        }

        // Corrupt 1 byte -> must reject
        let mut raw = fs::read(&p).unwrap();
        raw[15] ^= 0x55;
        fs::write(&p, raw).unwrap();
        assert!(load(&p).is_err());

        remove_journal(&p);
    }

    #[test]
    fn reverse_init_and_o1_progress_roundtrip() {
        let p = std::env::temp_dir().join(format!("rzr_jrev_{}.journal", std::process::id()));
        remove_journal(&p);
        let j = Journal::ReverseTar {
            vol_paths: vec!["a.tar".into()],
            vol_sizes: vec![4096],
            entries: vec![TarEntryMeta {
                name: "x.bin".into(),
                is_dir: false,
                mode: 0o644,
                header_global_off: 0,
                data_global_off: 512,
                size: 100,
            }],
            completed: 0,
        };
        save_reverse_init(&p, &j).unwrap();
        save_reverse_progress(&p, 7).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().len(), 21);

        match load(&p).unwrap().unwrap() {
            Journal::ReverseTar {
                completed, entries, ..
            } => {
                assert_eq!(completed, 7);
                assert_eq!(entries[0].name, "x.bin");
            }
            _ => panic!("wrong variant"),
        }

        remove_journal(&p);
        assert!(!p.exists());
        assert!(!meta_path(&p).exists());
    }

    #[test]
    fn old_format_reverse_sevenz_journal_loads() {
        let p = std::env::temp_dir().join(format!("rzr_j7z_old_{}.journal", std::process::id()));
        remove_journal(&p);
        let j = Journal::ReverseSevenZ {
            vol_paths: vec!["a.7z".into()],
            vol_sizes: vec![4096],
            sig_header: [7u8; 32],
            next_header_off: 100,
            next_header: vec![1, 2, 3, 4],
            block_starts: vec![32, 64, 96],
            completed_blocks: 1,
            header_pack_off: 42,
            header_pack: vec![9, 9, 9],
        };
        // Encode the current format, then chop the trailing header-pack fields to
        // reproduce a journal written before the header cache existed.
        let mut payload = Vec::new();
        encode_journal(&mut payload, &j);
        let tail = 8 + 4 + 3; // header_pack_off + length prefix + 3 bytes
        let old_payload = payload[..payload.len() - tail].to_vec();
        write_atomic(&p, &old_payload, true).unwrap();

        match load(&p).unwrap().unwrap() {
            Journal::ReverseSevenZ {
                vol_paths,
                vol_sizes,
                sig_header,
                next_header_off,
                next_header,
                block_starts,
                completed_blocks,
                header_pack_off,
                header_pack,
            } => {
                assert_eq!(vol_paths, vec!["a.7z".to_string()]);
                assert_eq!(vol_sizes, vec![4096]);
                assert_eq!(sig_header, [7u8; 32]);
                assert_eq!(next_header_off, 100);
                assert_eq!(next_header, vec![1, 2, 3, 4]);
                assert_eq!(block_starts, vec![32, 64, 96]);
                assert_eq!(completed_blocks, 1);
                assert_eq!(header_pack_off, 0);
                assert!(header_pack.is_empty());
            }
            _ => panic!("wrong variant"),
        }
        remove_journal(&p);
    }
}
