//! TAR (and compressed TAR: .tar.gz, .tar.bz2, .tar.xz, .tar.lzma, .tar.zst) extraction:
//!  * Forward streaming via `VolumeReader` with O(1) hole punching.
//!  * Reverse O(1) tail truncation + atomic crash-recovery journal for uncompressed `.tar`
//!    (used on FAT32/exFAT or `--reverse`).

use crate::formats::names::TarCompression;
use crate::io::journal::{self, Journal, TarEntryMeta};
use crate::io::reader::{ReverseVolSet, VolumeReader};
use crate::io::writer::{
    OutSink, PIPE_THRESHOLD, PipeWriter, SCRATCH_SIZE, Summary, create_output_file, safe_join,
};
use anyhow::{Context, Result, anyhow};
use std::fs;
use std::io::{self, BufWriter, Read, Seek, SeekFrom};
use std::path::Path;
use tar::{Archive, EntryType};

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

pub fn extract(
    rdr: &mut VolumeReader,
    comp: TarCompression,
    out: &Path,
    verbose: bool,
) -> Result<Summary> {
    let mut sum = Summary::default();
    let mut scratch = vec![0u8; SCRATCH_SIZE];
    let mut pipe = PipeWriter::new();

    let src: Box<dyn Read + '_> = match comp {
        TarCompression::None => Box::new(&mut *rdr),
        TarCompression::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(&mut *rdr)),
        TarCompression::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(&mut *rdr)),
        TarCompression::Xz => Box::new(lzma_rust2::XzReader::new(&mut *rdr, true)),
        TarCompression::Lzma => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(&mut *rdr, u32::MAX, None)
                .map_err(|e| anyhow!("invalid LZMA stream: {e}"))?,
        ),
        TarCompression::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(&mut *rdr)?),
    };

    let mut ar = Archive::new(src);
    for ent in ar.entries()? {
        let mut ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();

        if matches!(
            etype,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Fifo
                | EntryType::Char
                | EntryType::Block
        ) {
            if verbose {
                eprintln!("\n  [skipping non-regular entry: {raw_path}]");
            }
            continue;
        }

        if etype.is_dir() && is_dot_root(&raw_path) {
            fs::create_dir_all(out)?;
            sum.dirs += 1;
            continue;
        }

        let dest = safe_join(out, &raw_path)?;
        if verbose {
            eprintln!("\n  {raw_path}");
        }

        if etype.is_dir() {
            fs::create_dir_all(&dest)?;
            sum.dirs += 1;
            continue;
        }

        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let decl_size = ent.header().size().unwrap_or(0);
        let file = create_output_file(&dest)?;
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
            let n = ent.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            sink.write_all(&scratch[..n])?;
            written += n as u64;
        }
        sink.finish()
            .with_context(|| format!("{raw_path}: write failed"))?;
        sum.files += 1;
        sum.bytes += written;
    }

    // Drain any trailing zero blocks and verify compressed stream checksum trailers.
    let mut inner = ar.into_inner();
    io::copy(&mut inner, &mut io::sink())?;
    pipe.finish_all()?;

    Ok(sum)
}

/// Fast O(entries) header scan of an uncompressed `.tar` using `Seek` (skips reading payloads).
pub fn scan_plain_tar(rvs: &mut ReverseVolSet) -> Result<Vec<TarEntryMeta>> {
    rvs.seek(SeekFrom::Start(0))?;
    let mut ar = Archive::new(&mut *rvs);
    let mut out = Vec::new();
    let mut next_group_start = 0u64;

    for ent in ar.entries_with_seek()? {
        let ent = ent?;
        let raw_path = ent.path()?.to_string_lossy().into_owned();
        let etype = ent.header().entry_type();
        let data_off = ent.raw_file_position();
        let size = ent.header().size()?;
        let padded_end = data_off + size.div_ceil(512) * 512;
        let header_off = next_group_start;
        next_group_start = padded_end;

        if matches!(
            etype,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Fifo
                | EntryType::Char
                | EntryType::Block
        ) || (etype.is_dir() && is_dot_root(&raw_path))
        {
            continue;
        }
        out.push(TarEntryMeta {
            name: raw_path,
            is_dir: etype.is_dir(),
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
) -> Result<Summary> {
    if completed == 0 {
        entries.sort_by_key(|a| std::cmp::Reverse(a.header_global_off));
        for e in &entries {
            safe_join(out, &e.name)?;
        }
        let j = Journal::ReverseTar {
            vol_paths: vol_paths.to_vec(),
            vol_sizes: vol_sizes.to_vec(),
            entries: entries.clone(),
            completed: 0,
        };
        journal::save(journal_path, &j)?;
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

    let mut scratch = vec![0u8; SCRATCH_SIZE];
    let mut pipe = PipeWriter::new();

    for (idx, e) in entries.iter().enumerate().skip(completed) {
        let dest = safe_join(out, &e.name)?;
        if verbose {
            eprintln!("\n  {}", e.name);
        }
        if e.is_dir {
            fs::create_dir_all(&dest)?;
            sum.dirs += 1;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            rvs.seek(SeekFrom::Start(e.data_global_off))?;
            let file = create_output_file(&dest)?;
            let mut sink = if e.size >= PIPE_THRESHOLD {
                pipe.begin_file_sized(file, e.size)?;
                OutSink::Pipelined(&mut pipe)
            } else {
                OutSink::Direct(BufWriter::with_capacity(
                    (e.size as usize).clamp(4096, 256 * 1024),
                    file,
                ))
            };
            let mut rem = e.size;
            while rem > 0 {
                let want = scratch.len().min(rem as usize);
                let n = rvs.read(&mut scratch[..want])?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                sink.write_all(&scratch[..n])?;
                rem -= n as u64;
            }
            sink.finish()
                .with_context(|| format!("{}: write failed", e.name))?;
            sum.files += 1;
            sum.bytes += e.size;
        }

        pipe.flush_for_checkpoint()?;
        let j = Journal::ReverseTar {
            vol_paths: vol_paths.to_vec(),
            vol_sizes: vol_sizes.to_vec(),
            entries: entries.clone(),
            completed: idx + 1,
        };
        journal::save(journal_path, &j)?;
        rvs.truncate_to(e.header_global_off)?;
    }

    pipe.finish_all()?;
    rvs.delete_all()?;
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
                &mut rvs2, entries, completed, &jp, &vol_paths, &vol_sizes, &out, false,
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
}
