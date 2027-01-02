//! TAR (and compressed TAR: .tar.gz, .tar.bz2, .tar.xz, .tar.lzma, .tar.zst) extraction:
//!  * Forward streaming via `VolumeReader` with O(1) hole punching.
//!  * Reverse O(1) tail truncation + atomic crash-recovery journal for uncompressed `.tar`
//!    (used on FAT32/exFAT or `--reverse`).

use crate::ProgressEvent;
use crate::formats::names::TarCompression;
use crate::io::journal::{self, Journal, TarEntryMeta};
use crate::io::progress::LiveReporter;
use crate::io::reader::{ReverseVolSet, VolumeReader};
use crate::io::writer::{
    OutSink, PIPE_THRESHOLD, SCRATCH_SIZE, Summary, create_output_file,
    ensure_no_symlink_ancestors as ensure_no_symlink_ancestors_writer, finish_lazy_pipe, lazy_pipe,
    safe_join, sync_dir,
};
use anyhow::{Context, Result, anyhow, bail};
use crossbeam_channel::Sender;
use rayon::prelude::*;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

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

/// Apply recorded directory modes shallowest-first, so a mode change on a parent
/// cannot be clobbered by a later chmod on a child that did not exist yet.
fn apply_dir_modes(modes: &[(PathBuf, u32)]) {
    let mut sorted: Vec<&(PathBuf, u32)> = modes.iter().collect();
    sorted.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (dir, mode) in sorted {
        apply_unix_mode(dir, *mode);
    }
}

fn create_symlink_safe(target: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    if dest.symlink_metadata().is_ok() {
        let _ = fs::remove_file(dest);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dest)
            .with_context(|| format!("failed to create symlink {}", dest.display()))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        let is_dir = target.is_dir();
        let res = if is_dir {
            std::os::windows::fs::symlink_dir(target, dest)
        } else {
            std::os::windows::fs::symlink_file(target, dest)
        };
        res.with_context(|| {
            format!(
                "failed to create symlink {} (on Windows enable Developer Mode or run with --keep)",
                dest.display()
            )
        })?;
        Ok(())
    }
}

fn ensure_no_symlink_ancestors(out: &Path, path: &Path, check_leaf: bool) -> Result<()> {
    let rel = path.strip_prefix(out).unwrap_or(path);
    let mut cur = out.to_path_buf();
    let total = rel.components().count();
    let limit = if check_leaf {
        total
    } else {
        total.saturating_sub(1)
    };
    for comp in rel.components().take(limit) {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing to traverse or link symlinked path: {}",
                cur.display()
            );
        }
    }
    Ok(())
}

fn resolve_symlink_target(out: &Path, dest: &Path, link_raw: &str) -> Result<PathBuf> {
    let link_path = Path::new(link_raw);
    if link_path.is_absolute()
        || link_raw.starts_with('/')
        || link_raw.starts_with('\\')
        || link_raw.contains('\0')
    {
        bail!("refusing absolute or invalid symlink target: {link_raw:?}");
    }
    let bytes = link_raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("refusing drive-prefixed symlink target: {link_raw:?}");
    }

    let dest_rel = dest.strip_prefix(out).unwrap_or(dest);
    let parent_rel = dest_rel.parent().unwrap_or_else(|| Path::new(""));
    let depth = parent_rel
        .to_string_lossy()
        .replace('\\', "/")
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .count();

    let mut leading_ups = 0usize;
    let mut seen_normal = false;
    for part in link_raw.replace('\\', "/").split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if seen_normal {
                    bail!("unsafe symlink target with non-leading '..' component: {link_raw:?}");
                }
                leading_ups += 1;
                if leading_ups > depth {
                    bail!("unsafe symlink target escaping output directory: {link_raw:?}");
                }
            }
            _ => seen_normal = true,
        }
    }
    Ok(link_path.to_path_buf())
}

fn is_dot_root(name: &str) -> bool {
    let mut saw_dot = false;
    for part in name.replace('\\', "/").split('/') {
        match part {
            "" => {}
            "." => saw_dot = true,
            _ => return false,
        }
    }
    saw_dot
}

fn check_pax_sparse<R: Read>(ent: &mut tar::Entry<'_, R>, raw_path: &str) -> Result<()> {
    if let Ok(Some(exts)) = ent.pax_extensions() {
        for ext in exts.flatten() {
            if let Ok(key) = ext.key()
                && key.starts_with("GNU.sparse.")
            {
                bail!(
                    "{raw_path}: PAX GNU.sparse.* sparse files are not supported (cannot reconstruct sparse map safely)"
                );
            }
        }
    }
    Ok(())
}

/// Reject entry types that destructive extraction cannot represent safely. Shared by every
/// scan/extract path so the four of them cannot drift apart on what they refuse.
fn reject_unsafe_entry(etype: EntryType, raw_path: &str) -> Result<()> {
    if matches!(etype, EntryType::Fifo | EntryType::Char | EntryType::Block) {
        bail!("{raw_path}: special device/FIFO tar entries are not supported in destructive mode");
    }
    if etype.is_gnu_sparse() {
        bail!(
            "{raw_path}: GNU sparse tar entries are not supported (expansion could fill the disk)"
        );
    }
    Ok(())
}

/// Wrap `r` in the decompressor matching `comp`. Kept in one place because the same
/// dispatch is needed by every entry point that reads a (possibly compressed) TAR stream.
fn open_tar_decoder<R: Read + std::io::BufRead>(
    r: &mut R,
    comp: TarCompression,
) -> Result<Box<dyn Read + '_>> {
    let src: Box<dyn Read + '_> = match comp {
        TarCompression::None => Box::new(&mut *r),
        TarCompression::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(&mut *r)),
        TarCompression::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(&mut *r)),
        TarCompression::Xz => Box::new(lzma_rust2::XzReader::new(&mut *r, true)),
        TarCompression::Lzma => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(&mut *r, u32::MAX, None)
                .map_err(|e| anyhow!("invalid LZMA stream: {e}"))?,
        ),
        TarCompression::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(&mut *r)?),
    };
    Ok(src)
}

/// Pre-validate TAR stream entries (paths, symlinks, special files, PAX sparse) without writing or freeing.
pub fn prevalidate_stream(vols: &[PathBuf], comp: TarCompression, out: &Path) -> Result<()> {
    let total_size: u64 = vols
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .sum();
    let mut rdr = VolumeReader::new_keep(vols.to_vec(), 256 << 10, total_size, false);
    let src = open_tar_decoder(&mut rdr, comp)?;
    let mut ar = Archive::new(src);
    for ent in ar.entries()? {
        let mut ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();
        reject_unsafe_entry(etype, &raw_path)?;
        check_pax_sparse(&mut ent, &raw_path)?;
        if etype.is_dir() && is_dot_root(&raw_path) {
            continue;
        }
        let dest = safe_join(out, &raw_path)?;
        if etype == EntryType::Symlink {
            let link_raw = ent
                .link_name()?
                .ok_or_else(|| anyhow!("{raw_path}: symlink missing target"))?
                .to_string_lossy()
                .into_owned();
            let _ = resolve_symlink_target(out, &dest, &link_raw)?;
        } else if etype == EntryType::Link {
            let link_raw = ent
                .link_name()?
                .ok_or_else(|| anyhow!("{raw_path}: hardlink missing target"))?
                .to_string_lossy()
                .into_owned();
            let _ = safe_join(out, &link_raw)?;
        }
    }
    Ok(())
}

pub fn extract(
    rdr: &mut VolumeReader,
    comp: TarCompression,
    out: &Path,
    verbose: bool,
) -> Result<Summary> {
    let mut sum = Summary::default();
    let mut scratch = vec![0u8; SCRATCH_SIZE];
    let mut pipe: Option<crate::io::writer::PipeWriter> = None;
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    let src = open_tar_decoder(rdr, comp)?;

    let mut ar = Archive::new(src);
    for ent in ar.entries()? {
        let mut ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();

        reject_unsafe_entry(etype, &raw_path)?;
        check_pax_sparse(&mut ent, &raw_path)?;

        if etype.is_dir() && is_dot_root(&raw_path) {
            fs::create_dir_all(out)?;
            sum.dirs += 1;
            continue;
        }

        let dest = safe_join(out, &raw_path)?;
        if verbose {
            eprintln!("\n  {raw_path}");
        }

        if etype == EntryType::Symlink {
            ensure_no_symlink_ancestors(out, &dest, false)?;
            let link_raw = ent
                .link_name()?
                .ok_or_else(|| anyhow!("{raw_path}: symlink missing target"))?
                .to_string_lossy()
                .into_owned();
            let target = resolve_symlink_target(out, &dest, &link_raw)?;
            create_symlink_safe(&target, &dest)?;
            continue;
        }

        if etype == EntryType::Link {
            ensure_no_symlink_ancestors(out, &dest, true)?;
            let link_raw = ent
                .link_name()?
                .ok_or_else(|| anyhow!("{raw_path}: hardlink missing target"))?
                .to_string_lossy()
                .into_owned();
            let target = safe_join(out, &link_raw)?;
            ensure_no_symlink_ancestors(out, &target, true)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            if dest.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dest);
            }
            fs::hard_link(&target, &dest)
                .with_context(|| format!("{raw_path}: hardlink to {} failed", target.display()))?;
            sum.files += 1;
            continue;
        }

        ensure_no_symlink_ancestors(out, &dest, true)?;
        if etype.is_dir() {
            fs::create_dir_all(&dest)?;
            if let Ok(mode) = ent.header().mode() {
                deferred_dir_modes.push((dest, mode));
            }
            sum.dirs += 1;
            continue;
        }

        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mode = ent.header().mode().unwrap_or(0o644);
        let decl_size = ent.size();
        let file = create_output_file(&dest)?;
        let mut sink = if decl_size >= PIPE_THRESHOLD {
            lazy_pipe(&mut pipe).begin_file_sized(file, decl_size)?;
            OutSink::Pipelined(lazy_pipe(&mut pipe))
        } else {
            OutSink::Direct(BufWriter::with_capacity(
                (decl_size as usize).clamp(4096, 256 * 1024),
                file,
            ))
        };

        let mut written = 0u64;
        loop {
            let n = ent.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            sink.write_all(&scratch[..n])?;
            written += n as u64;
        }
        sink.finish()
            .with_context(|| format!("{raw_path}: write failed"))?;
        apply_unix_mode(&dest, mode);
        sum.files += 1;
        sum.bytes += written;
    }

    // Drain any trailing zero blocks and verify compressed stream checksum trailers.
    let mut inner = ar.into_inner();
    io::copy(&mut inner, &mut io::sink())?;
    finish_lazy_pipe(&mut pipe)?;
    apply_dir_modes(&deferred_dir_modes);
    sync_dir(out);

    Ok(sum)
}

/// Sum uncompressed file sizes of an uncompressed `.tar` volume set without modifying any files.
/// Returns `(total_uncompressed, max_entry_uncompressed, entry_count)`.
pub fn preflight_size(vols: &[PathBuf]) -> Result<(u64, u64, usize)> {
    let vol_sizes: Vec<u64> = vols
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<io::Result<Vec<_>>>()?;
    let mut rvs = ReverseVolSet::open_readonly(vols.to_vec(), &vol_sizes)?;
    rvs.seek(SeekFrom::Start(0))?;
    let mut ar = Archive::new(&mut rvs);
    let mut total = 0u64;
    let mut max_entry = 0u64;
    let mut entry_count = 0usize;
    for ent in ar.entries_with_seek()? {
        let mut ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();
        reject_unsafe_entry(etype, &raw_path)?;
        check_pax_sparse(&mut ent, &raw_path)?;
        if !etype.is_dir() || !is_dot_root(&raw_path) {
            let dest = safe_join(Path::new("."), &raw_path)?;
            if etype == EntryType::Symlink {
                let link_raw = ent
                    .link_name()?
                    .ok_or_else(|| anyhow!("{raw_path}: symlink missing target"))?
                    .to_string_lossy()
                    .into_owned();
                let _ = resolve_symlink_target(Path::new("."), &dest, &link_raw)?;
            } else if etype == EntryType::Link {
                let link_raw = ent
                    .link_name()?
                    .ok_or_else(|| anyhow!("{raw_path}: hardlink missing target"))?
                    .to_string_lossy()
                    .into_owned();
                let _ = safe_join(Path::new("."), &link_raw)?;
            }
        }
        if !etype.is_dir() && !matches!(etype, EntryType::Symlink | EntryType::Link) {
            let sz = ent.size();
            total = total.saturating_add(sz);
            max_entry = max_entry.max(sz);
            entry_count += 1;
        }
    }
    Ok((total, max_entry, entry_count))
}

/// Fast O(entries) header scan of an uncompressed `.tar` using `Seek` (skips reading payloads).
pub fn scan_plain_tar(rvs: &mut ReverseVolSet) -> Result<Vec<TarEntryMeta>> {
    rvs.seek(SeekFrom::Start(0))?;
    let mut ar = Archive::new(&mut *rvs);
    let mut out = Vec::new();
    let mut next_group_start = 0u64;

    for ent in ar.entries_with_seek()? {
        let mut ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();
        let data_off = ent.raw_file_position();
        let size = ent.size();
        let padded_end = data_off + size.div_ceil(512) * 512;
        let header_off = next_group_start;
        next_group_start = padded_end;

        reject_unsafe_entry(etype, &raw_path)?;
        check_pax_sparse(&mut ent, &raw_path)?;
        if matches!(etype, EntryType::Symlink | EntryType::Link) {
            // Plain TAR reverse mode cannot safely defer arbitrary links if truncated mid-way;
            // bail in scan_plain_tar so caller falls back to forward tar::extract.
            bail!("{raw_path}: plain tar contains symlinks/hardlinks; requires forward extraction");
        }
        if etype.is_dir() && is_dot_root(&raw_path) {
            continue;
        }
        let mode = ent
            .header()
            .mode()
            .unwrap_or(if etype.is_dir() { 0o755 } else { 0o644 });
        out.push(TarEntryMeta {
            name: raw_path,
            is_dir: etype.is_dir(),
            mode,
            header_global_off: header_off,
            data_global_off: data_off,
            size,
        });
    }
    Ok(out)
}

/// Extract an uncompressed `.tar` in reverse offset order with O(1) tail truncation + journal.
#[allow(clippy::too_many_arguments)]
pub fn extract_reverse(
    rvs: &mut ReverseVolSet,
    mut entries: Vec<TarEntryMeta>,
    completed: usize,
    journal_path: &Path,
    vol_paths: &[String],
    vol_sizes: &[u64],
    out: &Path,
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
        entries.sort_by_key(|a| std::cmp::Reverse(a.header_global_off));
        sync_dir(out);
        let j = Journal::ReverseTar {
            vol_paths: vol_paths.to_vec(),
            vol_sizes: vol_sizes.to_vec(),
            entries: entries.clone(),
            completed: 0,
        };
        journal::save_reverse_init(journal_path, &j)?;
    }

    let mut sum = Summary::default();
    for e in &entries[..completed.min(entries.len())] {
        if e.is_dir {
            sum.dirs += 1;
        } else {
            sum.files += 1;
            sum.bytes += e.size;
        }
    }

    let workers = rayon::current_num_threads().max(1);
    let vols_pb: Vec<PathBuf> = vol_paths.iter().map(PathBuf::from).collect();
    let total_entries = entries.len();
    if completed > total_entries {
        anyhow::bail!("journal completed {completed} exceeds entry count {total_entries}");
    }
    let mut done = completed;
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
        total_size.saturating_sub(prev.header_global_off)
    };
    // LiveReporter so the bar moves inside a batch too (see sevenz.rs).
    let reporter = std::sync::Arc::new(LiveReporter::new(progress_tx, total_size, initial_done));

    // Cap batches at a few entries (see zip.rs): `workers` entries per batch
    // would run a small archive as one batch with no live progress events.
    let batch_cap = workers.min(4);
    while done < total_entries {
        let batch_end = (done + batch_cap).min(total_entries);
        let reporter = std::sync::Arc::clone(&reporter);
        // Copy the entry out of the parallel closure so the sync can run
        // after the batch joins: concurrent sync_all calls serialize on
        // the filesystem commit path (see sevenz.rs).
        type BatchResult = (u64, u64, u64, Option<(PathBuf, u32, File)>);
        let batch_stats: Vec<BatchResult> = (done..batch_end)
            .into_par_iter()
            .map(|idx| -> Result<BatchResult> {
                let e = &entries[idx];
                let dest = safe_join(out, &e.name)?;
                if verbose {
                    eprintln!("\n  {}", e.name);
                }
                ensure_no_symlink_ancestors_writer(out, &dest, true)?;
                if e.is_dir {
                    fs::create_dir_all(&dest)?;
                    return Ok((0, 1, 0, None));
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut local_rvs = ReverseVolSet::open_readonly(vols_pb.clone(), vol_sizes)?;
                local_rvs.seek(SeekFrom::Start(e.data_global_off))?;
                let mut file = create_output_file(&dest)?;
                if e.size > 0 {
                    let _ = file.set_len(e.size);
                }
                let mut scratch = vec![0u8; SCRATCH_SIZE];
                let mut rem = e.size;
                let mut written = 0u64;
                let mut since_report = 0u64;
                // Map this entry's bytes onto the batch's cutoff range
                // (the entry's own header offset is the batch's true
                // `done` when the entry finishes). Writes go straight
                // to the file, so reported bytes are real. Nothing is
                // freed until the batch truncates.
                let report_entry = |written: u64| {
                    if e.size == 0 {
                        return;
                    }
                    // Entries run tail-first, so entry `idx` completes
                    // into its own header offset; before it starts the
                    // archive is still down to the previous entry's
                    // header (or the full archive, for the first
                    // entry). Interpolate between the two, so `done`
                    // grows only as this entry's bytes are consumed.
                    let prev_cutoff = if idx == 0 {
                        total_size
                    } else {
                        entries[idx - 1].header_global_off
                    };
                    let frac = written.min(e.size) as f64 / e.size as f64;
                    let cut = prev_cutoff
                        - (frac * (prev_cutoff as f64 - e.header_global_off as f64)) as u64;
                    reporter.report(total_size.saturating_sub(cut), 0);
                };
                while rem > 0 {
                    let want = scratch.len().min(rem as usize);
                    let n = local_rvs.read(&mut scratch[..want])?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    file.write_all(&scratch[..n])
                        .with_context(|| format!("{}: write failed", e.name))?;
                    written += n as u64;
                    rem -= n as u64;
                    since_report += n as u64;
                    if since_report >= 1 << 20 {
                        since_report = 0;
                        report_entry(written);
                    }
                }
                // Report the entry's final <1 MiB before syncing: the next
                // event would otherwise be the batch checkpoint after all
                // entries' sync_all calls, which is the "stuck" tail the
                // GUI shows.
                report_entry(written);
                Ok((1, 0, e.size, Some((dest, e.mode, file))))
            })
            .collect::<Result<Vec<_>>>()?;

        for (f, d, b, pending) in batch_stats {
            sum.files += f;
            sum.dirs += d;
            sum.bytes += b;
            if let Some((dest, mode, file)) = pending {
                file.sync_all()
                    .with_context(|| format!("{}: sync failed", dest.display()))?;
                apply_unix_mode(&dest, mode);
            }
        }

        sync_dir(out);
        journal::save_reverse_progress(journal_path, batch_end)?;
        rvs.truncate_to(entries[batch_end - 1].header_global_off)?;
        done = batch_end;
        reporter.checkpoint(
            total_size.saturating_sub(entries[batch_end - 1].header_global_off),
            rvs.reclaimed_total,
        );
    }

    rvs.delete_all()?;
    reporter.finish(total_size, rvs.reclaimed_total);
    let dir_modes: Vec<(PathBuf, u32)> = entries
        .iter()
        .filter(|e| e.is_dir)
        .filter_map(|e| safe_join(out, &e.name).ok().map(|p| (p, e.mode)))
        .collect();
    apply_dir_modes(&dir_modes);
    journal::remove_journal(journal_path);
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_root_allows_cur_dir_only() {
        assert!(is_dot_root("."));
        assert!(is_dot_root("./"));
        assert!(is_dot_root(".\\"));
        assert!(!is_dot_root(""));
        assert!(!is_dot_root("../"));
        assert!(!is_dot_root("./file.txt"));
    }

    #[test]
    fn tar_zst_roundtrip() {
        let base = std::env::temp_dir().join(format!("rzr_tar_zst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 173) as u8).collect();
        let p = base.join("archive.tar.zst");
        {
            let mut tar_buf = Vec::new();
            {
                let mut tb = tar::Builder::new(&mut tar_buf);
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(payload.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, "nested/file.bin", payload.as_slice())
                    .unwrap();
                tb.finish().unwrap();
            }
            let zst = zstd::stream::encode_all(tar_buf.as_slice(), 3).unwrap();
            fs::write(&p, zst).unwrap();
        }

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let total = fs::metadata(&p).unwrap().len();
        let mut rdr = VolumeReader::new(vec![p.clone()], 64 << 10, true, total, false);
        let sum = extract(&mut rdr, TarCompression::Zstd, &out, false).unwrap();
        rdr.finish().unwrap();
        assert_eq!(sum.files, 1);
        assert!(!p.exists());
        assert_eq!(fs::read(out.join("nested/file.bin")).unwrap(), payload);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reverse_tar_truncate_and_resume() {
        let base = std::env::temp_dir().join(format!("rzr_rev_tar_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p1 = b"First tar entry payload ".repeat(500);
        let p2 = b"Second tar entry payload ".repeat(500);
        let tp = base.join("rev.tar");
        {
            let mut tb = tar::Builder::new(fs::File::create(&tp).unwrap());
            for (name, data) in [("a.bin", &p1), ("b.bin", &p2)] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, name, data.as_slice()).unwrap();
            }
            tb.finish().unwrap();
        }

        let sz = fs::metadata(&tp).unwrap().len();
        let vp = vec![tp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "rev");
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();

        let mut rvs = ReverseVolSet::open(vec![tp.clone()], &vs).unwrap();
        let mut entries = scan_plain_tar(&mut rvs).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.header_global_off));

        // Truncate tail + entry 0 ("b.bin") as if crashed right after completing entry 0.
        rvs.truncate_to(entries[0].header_global_off).unwrap();
        drop(rvs);
        let j = Journal::ReverseTar {
            vol_paths: vp.clone(),
            vol_sizes: vs.clone(),
            entries: entries.clone(),
            completed: 1,
        };
        journal::save(&jp, &j).unwrap();

        let loaded = journal::load(&jp).unwrap().unwrap();
        if let Journal::ReverseTar {
            vol_paths,
            vol_sizes,
            entries,
            completed,
        } = loaded
        {
            let mut rvs2 = ReverseVolSet::open(
                vol_paths.iter().map(std::path::PathBuf::from).collect(),
                &vol_sizes,
            )
            .unwrap();
            let sum = extract_reverse(
                &mut rvs2, entries, completed, &jp, &vol_paths, &vol_sizes, &out, false, None,
            )
            .unwrap();
            assert_eq!(sum.files, 2);
        } else {
            panic!("wrong journal");
        }
        assert!(!tp.exists());
        assert!(!jp.exists());
        assert_eq!(fs::read(out.join("a.bin")).unwrap(), p1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn relative_symlink_resolves_lexically_within_out_dir() {
        let out = Path::new("out_root");
        assert_eq!(
            resolve_symlink_target(out, &out.join("bin/tool"), "../lib/a.bin").unwrap(),
            PathBuf::from("../lib/a.bin")
        );
        assert_eq!(
            resolve_symlink_target(out, &out.join("a/b/c"), "../../d/e").unwrap(),
            PathBuf::from("../../d/e")
        );
        assert_eq!(
            resolve_symlink_target(out, &out.join("d/up"), "..").unwrap(),
            PathBuf::from("..")
        );
        assert!(resolve_symlink_target(out, &out.join("esc"), "d/up/..").is_err());
        assert!(resolve_symlink_target(out, &out.join("bin/tool"), "../../etc/passwd").is_err());
        assert!(resolve_symlink_target(out, &out.join("bin/tool"), "/etc/passwd").is_err());
    }

    #[test]
    fn symlink_chain_escape_archive_is_rejected() {
        let base = std::env::temp_dir().join(format!("rzr_sym_escape_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tp = base.join("escape.tar");
        {
            let f = fs::File::create(&tp).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(EntryType::Symlink);
            h1.set_size(0);
            h1.set_mode(0o777);
            b.append_link(&mut h1, "d/up", "..").unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(EntryType::Symlink);
            h2.set_size(0);
            h2.set_mode(0o777);
            b.append_link(&mut h2, "esc", "d/up/..").unwrap();

            let payload = b"pwned";
            let mut h3 = tar::Header::new_gnu();
            h3.set_size(payload.len() as u64);
            h3.set_mode(0o644);
            h3.set_cksum();
            b.append_data(&mut h3, "esc/PWNED", &payload[..]).unwrap();
            b.finish().unwrap();
        }

        // Pre-flight rejects the chained non-leading '..' symlink before touching anything.
        assert!(preflight_size(std::slice::from_ref(&tp)).is_err());

        // Forward extract also rejects it and never writes PWNED outside output dir.
        let out = base.join("escape");
        fs::create_dir_all(&out).unwrap();
        let sz = fs::metadata(&tp).unwrap().len();
        let mut rdr = VolumeReader::new_keep(vec![tp], 64 << 10, sz, false);
        assert!(extract(&mut rdr, TarCompression::None, &out, false).is_err());
        assert!(!base.join("PWNED").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn duplicate_entries_keep_latest_and_readonly_dir_and_no_setuid() {
        let base = std::env::temp_dir().join(format!("rzr_tar_dup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tp = base.join("dup.tar");
        {
            let f = fs::File::create(&tp).unwrap();
            let mut b = tar::Builder::new(f);

            let mut d = tar::Header::new_gnu();
            d.set_entry_type(EntryType::Directory);
            d.set_size(0);
            d.set_mode(0o555);
            d.set_cksum();
            b.append_data(&mut d, "ro/", &b""[..]).unwrap();

            let old = b"old-data";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(old.len() as u64);
            h1.set_mode(0o4755); // setuid bit must be stripped
            h1.set_cksum();
            b.append_data(&mut h1, "ro/file.txt", &old[..]).unwrap();

            let new = b"new-data-v2";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(new.len() as u64);
            h2.set_mode(0o4755);
            h2.set_cksum();
            b.append_data(&mut h2, "ro/file.txt", &new[..]).unwrap();
            b.finish().unwrap();
        }

        let sz = fs::metadata(&tp).unwrap().len();
        let vs = vec![sz];
        let vp = vec![tp.to_string_lossy().into_owned()];
        let out = base.join("out");
        let jp = base.join("dup.journal");
        fs::create_dir_all(&out).unwrap();

        let mut rvs = ReverseVolSet::open(vec![tp], &vs).unwrap();
        let entries = scan_plain_tar(&mut rvs).unwrap();
        let sum = extract_reverse(&mut rvs, entries, 0, &jp, &vp, &vs, &out, false, None).unwrap();
        assert_eq!(sum.files, 1);
        assert_eq!(fs::read(out.join("ro/file.txt")).unwrap(), b"new-data-v2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = fs::metadata(out.join("ro/file.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(fmode & 0o7777, 0o755);
            let dmode = fs::metadata(out.join("ro")).unwrap().permissions().mode();
            assert_eq!(dmode & 0o777, 0o555);
            let _ = fs::set_permissions(out.join("ro"), fs::Permissions::from_mode(0o755));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gnu_sparse_entry_bails_out_of_scan_plain_tar() {
        let base = std::env::temp_dir().join(format!("rzr_tar_sparse_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tp = base.join("sparse.tar");
        {
            let f = fs::File::create(&tp).unwrap();
            let mut b = tar::Builder::new(f);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::GNUSparse);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "vm.img", &b""[..]).unwrap();
            b.finish().unwrap();
        }

        let sz = fs::metadata(&tp).unwrap().len();
        let mut rvs = ReverseVolSet::open_readonly(vec![tp], &[sz]).unwrap();
        assert!(scan_plain_tar(&mut rvs).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gnu_sparse_entry_rejected_in_forward_paths() {
        let base = std::env::temp_dir().join(format!("rzr_gnu_sparse_fwd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Hand-rolled old-GNU-format sparse entry with the same layout
        // `tar --sparse` writes: typeflag 'S', size field = on-disk size
        // (1024), realsize = logical size (4608), data blocks at offsets 0
        // and 4096 with a hole between them. tar-rs expands holes into zero
        // padding when reading, so an unguarded forward extraction writes
        // 4608 bytes from this ~2.5 KiB archive.
        let tp = base.join("sparse.tar");
        {
            let f = fs::File::create(&tp).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::GNUSparse);
            h.set_size(1024);
            h.set_mode(0o644);
            {
                let gnu = h.as_gnu_mut().unwrap();
                gnu.set_real_size(4608);
                gnu.sparse[0].set_offset(0);
                gnu.sparse[0].set_length(512);
                gnu.sparse[1].set_offset(4096);
                gnu.sparse[1].set_length(512);
                gnu.set_is_extended(false);
            }
            h.set_cksum();

            let mut payload = vec![b'A'; 512];
            payload.extend_from_slice(&vec![b'B'; 512]);
            b.append_data(&mut h, "vm.img", payload.as_slice()).unwrap();
            b.finish().unwrap();
        }

        let sz = fs::metadata(&tp).unwrap().len();

        // Every forward entry point must reject it before touching anything.
        let err = preflight_size(std::slice::from_ref(&tp))
            .unwrap_err()
            .to_string();
        assert!(err.contains("GNU sparse"), "unexpected: {err}");

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let err = prevalidate_stream(std::slice::from_ref(&tp), TarCompression::None, &out)
            .unwrap_err()
            .to_string();
        assert!(err.contains("GNU sparse"), "unexpected: {err}");

        let mut rdr = VolumeReader::new_keep(vec![tp], 64 << 10, sz, false);
        let res = extract(&mut rdr, TarCompression::None, &out, false);
        let err = match res {
            Ok(_) => panic!("forward extract accepted a GNU sparse entry"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("GNU sparse"), "unexpected: {err}");
        assert!(!out.join("vm.img").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pax_gnu_sparse_rejected_in_preflight_and_extract() {
        let base = std::env::temp_dir().join(format!("rzr_pax_sparse_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tp = base.join("pax_sparse.tar");
        {
            let f = fs::File::create(&tp).unwrap();
            let mut b = tar::Builder::new(f);

            let pax_rec = b"22 GNU.sparse.major=1\n";
            let mut px = tar::Header::new_ustar();
            px.set_entry_type(EntryType::XHeader);
            px.set_size(pax_rec.len() as u64);
            px.set_mode(0o644);
            px.set_cksum();
            b.append_data(&mut px, "PaxHeader/disk.img", &pax_rec[..])
                .unwrap();

            let mut fh = tar::Header::new_ustar();
            fh.set_size(4);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "GNUSparseFile.1/disk.img", &b"data"[..])
                .unwrap();
            b.finish().unwrap();
        }

        let err = preflight_size(std::slice::from_ref(&tp))
            .unwrap_err()
            .to_string();
        assert!(err.contains("GNU.sparse."), "unexpected: {err}");

        let sz = fs::metadata(&tp).unwrap().len();
        let mut rvs = ReverseVolSet::open_readonly(vec![tp.clone()], &[sz]).unwrap();
        assert!(scan_plain_tar(&mut rvs).is_err());

        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();
        let mut rdr = VolumeReader::new_keep(vec![tp], 64 << 10, sz, false);
        assert!(extract(&mut rdr, TarCompression::None, &out, false).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
