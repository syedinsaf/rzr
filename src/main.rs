use mimalloc::MiMalloc;

// Use MiMalloc for lower allocation overhead across extraction and pipelined I/O.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

mod formats;
mod io;

use anyhow::{Context, Result};
use clap::Parser;
use formats::names::{self, Family, TarCompression};
use formats::{rar, sevenz, tar as tarstream, zip as zipstream};
use io::journal::{self, Journal};
use io::{reader, simd, writer};
use std::fs;
use std::io as std_io;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "rzr",
    version,
    about = "RZR: Extract huge ZIP/RAR/7z/TAR archives on a nearly-full disk by freeing consumed data as it goes",
    after_help = "WARNING: the source archive is DESTROYED as it is extracted. If extraction fails midway,\nresumable modes can continue from the saved journal; otherwise the archive cannot be restarted."
)]
struct Opts {
    /// Any volume of the set (.zip, .z01, .zip.001, .rar, .part1.rar, .7z, .7z.001, .tar, .tar.gz, .tar.xz, .tar.zst, ...)
    #[arg(value_name = "ARCHIVE")]
    archive: PathBuf,

    /// Read buffer / reclaim granularity (e.g. 64M, 512M, 1G, 10485760). Must be >= 64K
    #[arg(short = 'c', long = "chunk-size", default_value = "64M", value_parser = parse_chunk_size)]
    chunk: usize,

    /// RAM streaming budget for read-ahead and write-behind pools (e.g. 64M, 512M, 2G) [default: auto]
    #[arg(long = "ram-budget", value_name = "SIZE", value_parser = parse_ram_budget)]
    ram_budget: Option<u64>,

    /// Password (ZipCrypto/AES zip, rar, 7z). Also read from $RZR_PASSWORD
    #[arg(short = 'p', long = "password")]
    password: Option<String>,

    /// Automatically start extraction without prompting (still prints archive details)
    #[arg(short = 'y', long = "yes")]
    yes: bool,

    /// Show what would be processed and exit
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,

    /// Print every extracted entry
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,

    /// unrar executable for .rar archives [default: unrar / WinRAR UnRAR.exe]
    #[arg(long = "unrar", value_name = "PATH")]
    unrar: Option<PathBuf>,

    /// Don't use hole punching (uses O(1) reverse truncation when possible, else shift-and-truncate)
    #[arg(long = "no-punch")]
    no_punch: bool,

    /// Prefer O(1) reverse tail truncation + entry-level crash-recovery journal (ZIP, plain TAR, multi-block 7z)
    #[arg(long = "reverse")]
    reverse: bool,
}

pub fn fmt_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut v, mut i) = (n as f64, 0);
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn parse_bytes(s: &str, min: u64, max: u64, label: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let t = lower.trim_end_matches("ib").trim_end_matches('b');
    let (num, mult) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1u64 << 10),
        Some('m') => (&t[..t.len() - 1], 1u64 << 20),
        Some('g') => (&t[..t.len() - 1], 1u64 << 30),
        _ => (t, 1),
    };
    let n: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid size: {s:?}"))?;
    if !n.is_finite() || n < 0.0 {
        return Err(format!("invalid size: {s:?}"));
    }
    let bytes = (n * mult as f64) as u64;
    if bytes < min {
        return Err(format!("{label} must be at least {}", fmt_bytes(min)));
    }
    if bytes > max {
        return Err(format!("{label} must be at most {}", fmt_bytes(max)));
    }
    Ok(bytes)
}

fn parse_chunk_size(s: &str) -> Result<usize, String> {
    parse_bytes(s, 64 << 10, 4 << 30, "chunk size").map(|b| b as usize)
}

fn parse_ram_budget(s: &str) -> Result<u64, String> {
    parse_bytes(s, 16 << 20, 4 << 30, "RAM budget")
}

fn is_confirmed(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn confirm() -> Result<bool> {
    eprint!("Extract and DELETE the archive as it goes? (y/n): ");
    std_io::stderr().flush()?;
    let mut s = String::new();
    std_io::stdin().read_line(&mut s)?;
    Ok(is_confirmed(&s))
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn unrar_candidates_in_dir(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names
        .iter()
        .map(|name| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn resolve_unrar_with(exe_dir: Option<&Path>, winrar_dirs: &[PathBuf]) -> PathBuf {
    if cfg!(windows) {
        if let Some(p) = unrar_candidates_in_dir(Path::new("."), &["unrar.exe", "UnRAR.exe"]) {
            return p;
        }
        if let Some(dir) = exe_dir
            && let Some(p) = unrar_candidates_in_dir(dir, &["unrar.exe", "UnRAR.exe"])
        {
            return p;
        }
        if let Some(p) = find_in_path(&["unrar.exe", "UnRAR.exe", "unrar"]) {
            return p;
        }
        for dir in winrar_dirs {
            if let Some(p) = unrar_candidates_in_dir(dir, &["UnRAR.exe", "unrar.exe"]) {
                return p;
            }
        }
        PathBuf::from("unrar")
    } else {
        if let Some(dir) = exe_dir
            && let Some(p) = unrar_candidates_in_dir(dir, &["unrar"])
        {
            return p;
        }
        find_in_path(&["unrar"]).unwrap_or_else(|| PathBuf::from("unrar"))
    }
}

fn default_unrar() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let mut winrar_dirs = Vec::new();
    if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(var) {
                winrar_dirs.push(PathBuf::from(base).join("WinRAR"));
            }
        }
        if let Some(local) = std::env::var_os("LocalAppData") {
            winrar_dirs.push(PathBuf::from(local).join("Programs").join("WinRAR"));
        }
        for fallback in [r"C:\Program Files\WinRAR", r"C:\Program Files (x86)\WinRAR"] {
            let p = PathBuf::from(fallback);
            if !winrar_dirs.contains(&p) {
                winrar_dirs.push(p);
            }
        }
    }
    resolve_unrar_with(exe_dir.as_deref(), &winrar_dirs)
}

fn check_unrar_available(unrar: &Path) -> Result<()> {
    let found = if unrar.components().count() > 1 || (cfg!(windows) && unrar.is_file()) {
        unrar.is_file()
    } else if let Some(name) = unrar.to_str() {
        if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = format!("{name}.exe");
            find_in_path(&[&with_exe, name]).is_some()
        } else {
            find_in_path(&[name]).is_some()
        }
    } else {
        false
    };
    if !found {
        anyhow::bail!(
            "could not find '{}'\n(install unrar/WinRAR, or point to it with --unrar PATH)",
            unrar.display()
        );
    }
    Ok(())
}

fn journal_vols(j: &Journal) -> (&[String], &[u64]) {
    match j {
        Journal::ReverseZip {
            vol_paths,
            vol_sizes,
            ..
        }
        | Journal::ForwardZip {
            vol_paths,
            vol_sizes,
            ..
        }
        | Journal::ReverseTar {
            vol_paths,
            vol_sizes,
            ..
        }
        | Journal::ReverseSevenZ {
            vol_paths,
            vol_sizes,
            ..
        } => (vol_paths, vol_sizes),
    }
}

fn run_resume(
    o: &Opts,
    jpath: &Path,
    j: Journal,
    out_dir: &Path,
    password: Option<&str>,
) -> Result<bool> {
    let (vpaths, vsizes) = journal_vols(&j);
    let total_orig: u64 = vsizes.iter().sum();
    eprintln!(
        "Resuming interrupted extraction from journal ({}, {} original volume(s)):",
        fmt_bytes(total_orig),
        vpaths.len()
    );
    eprintln!("Output folder: {}", out_dir.display());
    if o.dry_run {
        return Ok(true);
    }
    if !o.yes && !confirm()? {
        eprintln!("Aborted, nothing was changed.");
        return Ok(false);
    }
    fs::create_dir_all(out_dir)?;

    let vols: Vec<PathBuf> = vpaths.iter().map(PathBuf::from).collect();
    let vpaths_owned = vpaths.to_vec();
    let vsizes_owned = vsizes.to_vec();

    match j {
        Journal::ReverseZip {
            entries, completed, ..
        } => {
            let mut rvs = reader::ReverseVolSet::open(vols, &vsizes_owned)?;
            let sum = zipstream::extract_reverse(
                &mut rvs,
                entries,
                completed,
                jpath,
                &vpaths_owned,
                &vsizes_owned,
                out_dir,
                password.map(str::as_bytes),
                o.verbose,
            )?;
            eprintln!(
                "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                sum.files,
                sum.dirs,
                fmt_bytes(sum.bytes)
            );
            Ok(true)
        }
        Journal::ForwardZip {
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
            ..
        } => {
            let mut rdr = reader::VolumeReader::new_resumed(
                vols,
                &vsizes_owned,
                archive_freed_to,
                o.chunk,
                !o.no_punch,
                true,
            )?;
            let res = zipstream::extract_forward(
                &mut rdr,
                out_dir,
                password.map(str::as_bytes),
                o.verbose,
                Some(jpath),
                &vpaths_owned,
                &vsizes_owned,
                Some(zipstream::ForwardResume {
                    entry_idx,
                    entry_global_start,
                    entry_data_start,
                    entry_written,
                    entry_crc,
                    files,
                    dirs,
                    bytes,
                    cur_meta,
                }),
            );
            finish_stream(&mut rdr, res, Some(jpath))
        }
        Journal::ReverseTar {
            entries, completed, ..
        } => {
            let mut rvs = reader::ReverseVolSet::open(vols, &vsizes_owned)?;
            let sum = tarstream::extract_reverse(
                &mut rvs,
                entries,
                completed,
                jpath,
                &vpaths_owned,
                &vsizes_owned,
                out_dir,
                o.verbose,
            )?;
            eprintln!(
                "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                sum.files,
                sum.dirs,
                fmt_bytes(sum.bytes)
            );
            Ok(true)
        }
        j @ Journal::ReverseSevenZ { .. } => {
            let mut rvs = reader::ReverseVolSet::open(vols, &vsizes_owned)?;
            let sum = sevenz::try_extract_reverse(
                &mut rvs,
                jpath,
                &vpaths_owned,
                &vsizes_owned,
                out_dir,
                password,
                o.verbose,
                Some(j),
            )?
            .ok_or_else(|| anyhow::anyhow!("7z reverse resume failed"))?;
            eprintln!(
                "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                sum.files,
                sum.dirs,
                fmt_bytes(sum.bytes)
            );
            Ok(true)
        }
    }
}

fn run(o: Opts) -> Result<bool> {
    simd::init_stream_budget(o.chunk, o.ram_budget);

    let password = o
        .password
        .clone()
        .or_else(|| std::env::var("RZR_PASSWORD").ok())
        .or_else(|| std::env::var("DWU_PASSWORD").ok());

    if let Some(fname) = o.archive.file_name().and_then(|s| s.to_str())
        && let Some(me) = names::classify(fname)
    {
        let dir = match o.archive.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let jpath = journal::journal_path(&dir, &me.base);
        if let Some(j) = journal::load(&jpath)? {
            let out_dir = dir.join(&me.base);
            return run_resume(&o, &jpath, j, &out_dir, password.as_deref());
        }
    }

    let set = names::discover(&o.archive)?;
    let out_dir = set.dir.join(&set.base);
    let jpath = journal::journal_path(&set.dir, &set.base);

    eprintln!(
        "Archive set ({} volume(s), {}):",
        set.vols.len(),
        fmt_bytes(set.total_size)
    );
    for v in &set.vols {
        eprintln!("  {}", v.display());
    }
    eprintln!(
        "Output folder: {}{}",
        out_dir.display(),
        if out_dir.exists() {
            "  (exists; files with the same name will be overwritten)"
        } else {
            ""
        }
    );
    eprintln!(
        "These files will be DELETED as they are extracted. Resumable checkpoints are saved to journal when supported."
    );
    let resolved_unrar =
        (set.family == Family::Rar).then(|| o.unrar.clone().unwrap_or_else(default_unrar));
    if set.family == Family::Zip {
        zipstream::preflight(&set.vols, set.style == names::Style::ZipZ)
            .context("pre-flight check failed, nothing was touched")?;
        eprintln!("Pre-flight check passed (archive directory matches the volume set).");
    } else if set.family == Family::SevenZ {
        sevenz::preflight(&set.vols, password.as_deref())
            .context("pre-flight check failed, nothing was touched")?;
        eprintln!("Pre-flight check passed (7z header and password verified).");
    } else if let Some(ref unrar) = resolved_unrar {
        check_unrar_available(unrar).context("pre-flight check failed, nothing was touched")?;
        eprintln!(
            "Pre-flight check passed (using unrar at {}).",
            unrar.display()
        );
    }
    if o.dry_run {
        return Ok(true);
    }
    if !o.yes && !confirm()? {
        eprintln!("Aborted, nothing was changed.");
        return Ok(false);
    }
    fs::create_dir_all(&out_dir)?;

    let punch_ok = !o.no_punch && reader::probe_punch_supported(&set.dir);
    let prefer_reverse = o.reverse || !punch_ok;

    let vol_paths: Vec<String> = set
        .vols
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let vol_sizes: Vec<u64> = set
        .vols
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<std_io::Result<Vec<_>>>()?;

    match set.family {
        Family::Zip => {
            if prefer_reverse {
                let split_z = set.style == names::Style::ZipZ;
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                let entries = zipstream::parse_central_directory(&mut rvs, split_z)?;
                if o.reverse || entries.len() > 1 {
                    eprintln!(
                        "Using O(1) reverse tail-truncation mode (with crash-recovery journal)."
                    );
                    let sum = zipstream::extract_reverse(
                        &mut rvs,
                        entries,
                        0,
                        &jpath,
                        &vol_paths,
                        &vol_sizes,
                        &out_dir,
                        password.as_deref().map(str::as_bytes),
                        o.verbose,
                    )?;
                    eprintln!(
                        "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                        sum.files,
                        sum.dirs,
                        fmt_bytes(sum.bytes)
                    );
                    return Ok(true);
                }
            }

            let mut rdr = reader::VolumeReader::new(
                set.vols.clone(),
                o.chunk,
                punch_ok,
                set.total_size,
                true,
            );
            let res = zipstream::extract_forward(
                &mut rdr,
                &out_dir,
                password.as_deref().map(str::as_bytes),
                o.verbose,
                punch_ok.then_some(jpath.as_path()),
                &vol_paths,
                &vol_sizes,
                None,
            );
            finish_stream(&mut rdr, res, Some(&jpath))
        }
        Family::Tar(comp) => {
            if comp == TarCompression::None && prefer_reverse {
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                let entries = tarstream::scan_plain_tar(&mut rvs)?;
                if o.reverse || entries.len() > 1 {
                    eprintln!(
                        "Using O(1) reverse tail-truncation mode (with crash-recovery journal)."
                    );
                    let sum = tarstream::extract_reverse(
                        &mut rvs, entries, 0, &jpath, &vol_paths, &vol_sizes, &out_dir, o.verbose,
                    )?;
                    eprintln!(
                        "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                        sum.files,
                        sum.dirs,
                        fmt_bytes(sum.bytes)
                    );
                    return Ok(true);
                }
            }
            let mut rdr = reader::VolumeReader::new(
                set.vols.clone(),
                o.chunk,
                punch_ok,
                set.total_size,
                true,
            );
            let res = tarstream::extract(&mut rdr, comp, &out_dir, o.verbose);
            finish_stream(&mut rdr, res, None)
        }
        Family::SevenZ => {
            if prefer_reverse {
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                if let Some(sum) = sevenz::try_extract_reverse(
                    &mut rvs,
                    &jpath,
                    &vol_paths,
                    &vol_sizes,
                    &out_dir,
                    password.as_deref(),
                    o.verbose,
                    None,
                )? {
                    eprintln!(
                        "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                        sum.files,
                        sum.dirs,
                        fmt_bytes(sum.bytes)
                    );
                    return Ok(true);
                }
            }
            match sevenz::extract(
                &set.vols,
                o.chunk,
                punch_ok,
                &out_dir,
                password.as_deref(),
                o.verbose,
            ) {
                Ok((sum, _, _)) => {
                    eprintln!(
                        "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                        sum.files,
                        sum.dirs,
                        fmt_bytes(sum.bytes)
                    );
                    Ok(true)
                }
                Err(e) => {
                    eprintln!("\nERROR: {e:#}");
                    Ok(false)
                }
            }
        }
        Family::Rar => {
            let unrar = resolved_unrar.unwrap_or_else(default_unrar);
            let main = set.vols.first().cloned().unwrap_or(o.archive);
            match rar::run(rar::RarOpts {
                unrar: &unrar,
                style: set.style,
                main: &main,
                vols: &set.vols,
                out: &out_dir,
                chunk: o.chunk,
                allow_punch: punch_ok,
                total_size: set.total_size,
                password: password.as_deref(),
                verbose: o.verbose,
            }) {
                Ok(()) => {
                    eprintln!("Done. Archive deleted.");
                    Ok(true)
                }
                Err(e) => {
                    eprintln!("\nERROR: {e:#}");
                    Ok(false)
                }
            }
        }
    }
}

fn finish_stream(
    rdr: &mut reader::VolumeReader,
    res: Result<writer::Summary>,
    jpath: Option<&Path>,
) -> Result<bool> {
    match res {
        Ok(sum) => {
            rdr.finish()?;
            if let Some(jp) = jpath {
                journal::remove_journal(jp);
            }
            eprintln!(
                "Done: {} file(s), {} folder(s), {} written. Archive deleted.",
                sum.files,
                sum.dirs,
                fmt_bytes(sum.bytes)
            );
            Ok(true)
        }
        Err(e) => {
            eprintln!("\nERROR: {e:#}");
            if rdr.untouched() {
                if let Some(jp) = jpath {
                    journal::remove_journal(jp);
                }
                eprintln!(
                    "Extraction stopped before any part of the archive was freed: the archive is still intact."
                );
            } else if jpath.is_some_and(|p| p.exists()) {
                eprintln!(
                    "Extraction stopped after {} was freed. Crash-recovery journal was saved; re-run the same command to resume.",
                    fmt_bytes(rdr.freed_total)
                );
            } else {
                eprintln!(
                    "Extraction stopped. {} of the archive had already been freed, so it can't be extracted again from the start; \
                     nothing further was deleted.",
                    fmt_bytes(rdr.freed_total)
                );
            }
            Ok(false)
        }
    }
}

fn main() -> ExitCode {
    let opts = Opts::parse();
    match run(opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_y_or_n() {
        assert!(is_confirmed("y\n"));
        assert!(is_confirmed("Y"));
        assert!(is_confirmed(" yes "));
        assert!(!is_confirmed("n\n"));
        assert!(!is_confirmed("N"));
        assert!(!is_confirmed(""));
        assert!(!is_confirmed("maybe"));
    }

    #[test]
    fn cli_yes_flag() {
        let o =
            Opts::try_parse_from(["rzr", "-y", "--reverse", "--ram-budget", "256M", "game.zip"])
                .unwrap();
        assert!(o.yes);
        assert!(o.reverse);
        assert_eq!(o.ram_budget, Some(256 << 20));
        assert_eq!(o.archive, PathBuf::from("game.zip"));
    }

    #[test]
    fn resolve_unrar_prefers_exe_dir_and_checks_availability() {
        let tmp = std::env::temp_dir().join(format!("rzr_unrar_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let exe_dir = tmp.join("exe");
        let winrar_dir = tmp.join("winrar");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&winrar_dir).unwrap();

        let bin_name = if cfg!(windows) { "unrar.exe" } else { "unrar" };
        let fake_bin = exe_dir.join(bin_name);
        fs::write(&fake_bin, b"").unwrap();

        let resolved = resolve_unrar_with(Some(&exe_dir), std::slice::from_ref(&winrar_dir));
        assert_eq!(resolved, fake_bin);
        assert!(check_unrar_available(&resolved).is_ok());

        if cfg!(windows) {
            let winrar_bin = winrar_dir.join("UnRAR.exe");
            fs::write(&winrar_bin, b"").unwrap();
            let resolved_winrar = resolve_unrar_with(None, &[winrar_dir]);
            assert!(resolved_winrar.is_file());
            assert!(
                resolved_winrar == winrar_bin
                    || resolved_winrar
                        .file_name()
                        .is_some_and(|n| n.eq_ignore_ascii_case("UnRAR.exe"))
            );
        }

        let missing = tmp.join("missing_unrar");
        assert!(check_unrar_available(&missing).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
