use anyhow::Result;
use clap::Parser;
use mimalloc::MiMalloc;
use rzr::{ExtractOptions, fmt_bytes, parse_bytes, probe_archive_with_options};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

// Use MiMalloc for lower allocation overhead across extraction and pipelined I/O.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "rzr",
    version,
    about = "RZR: Extract huge ZIP/RAR/7z/TAR archives on a nearly-full disk by freeing consumed data as it goes",
    after_help = "WARNING: the source archive is DESTROYED as it is extracted. If extraction fails midway,\nresumable modes can continue from the saved journal; otherwise the archive cannot be restarted."
)]
struct Opts {
    /// Any volume of the set (.zip, .z01, .zip.001, .rar, .part1.rar, .7z, .7z.001, .tar, .tar.gz, .tar.xz, .tar.zst, ...)
    #[arg(value_name = "ARCHIVE", required_unless_present = "install_unrar")]
    archive: Option<PathBuf>,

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

    /// Skip pre-flight disk capacity check (ZIP, 7z, plain TAR, RAR)
    #[arg(long = "ignore-space")]
    ignore_space: bool,

    /// Keep the source archive intact instead of deleting/freeing consumed blocks
    #[arg(short = 'k', long = "keep")]
    keep: bool,

    /// Allow destructive extraction on non-resumable archives (compressed TAR, solid 7z, RAR, single-entry compressed/encrypted ZIP)
    #[arg(long = "allow-unrecoverable")]
    allow_unrecoverable: bool,

    /// Overwrite existing files if the destination folder is not empty
    #[arg(long = "replace")]
    replace: bool,

    /// Install unrar / WinRAR (or download standalone UnRAR.exe on Windows) and exit
    #[arg(long = "install-unrar")]
    install_unrar: bool,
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
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(is_confirmed(&s))
}

fn run(o: Opts) -> Result<bool> {
    if o.install_unrar {
        let path = rzr::install_unrar()?;
        eprintln!("UnRAR ready at: {}", path.display());
        return Ok(true);
    }

    let archive = o.archive.expect("required unless --install-unrar");
    let password = o
        .password
        .clone()
        .or_else(|| std::env::var("RZR_PASSWORD").ok())
        .or_else(|| std::env::var("DWU_PASSWORD").ok());

    let probe = probe_archive_with_options(
        &archive,
        password.as_deref(),
        o.unrar.as_deref(),
        o.keep,
        o.ignore_space,
        o.replace,
        o.chunk as u64,
    )?;

    if probe.is_resume {
        eprintln!(
            "Resuming interrupted extraction from journal ({}, {} original volume(s)):",
            fmt_bytes(probe.total_size),
            probe.vols.len()
        );
        eprintln!("Output folder: {}", probe.out_dir.display());
    } else {
        eprintln!(
            "Archive set ({} volume(s), {}):",
            probe.vols.len(),
            fmt_bytes(probe.total_size)
        );
        for v in &probe.vols {
            eprintln!("  {}", v.display());
        }
        eprintln!(
            "Output folder: {}{}",
            probe.out_dir.display(),
            if probe.out_exists {
                "  (exists; files with the same name will be overwritten)"
            } else {
                ""
            }
        );
        if o.keep {
            eprintln!("Source archive will be KEPT (--keep).");
        } else if probe.preflight_msg.contains("non-resumable") {
            eprintln!(
                "These files will be DELETED as they are extracted (WARNING: this archive CANNOT be resumed if interrupted)."
            );
        } else {
            eprintln!(
                "These files will be DELETED as they are extracted. Resumable checkpoints are saved to journal when supported."
            );
        }
        eprintln!("{}", probe.preflight_msg);
    }

    if o.dry_run {
        return Ok(true);
    }
    if !o.yes && !o.keep && !confirm()? {
        eprintln!("Aborted, nothing was changed.");
        return Ok(false);
    }

    let extract_opts = ExtractOptions {
        archive,
        chunk: o.chunk,
        ram_budget: o.ram_budget,
        password,
        verbose: o.verbose,
        unrar: o.unrar,
        no_punch: o.no_punch,
        reverse: o.reverse,
        keep: o.keep,
        allow_unrecoverable: o.allow_unrecoverable || (!o.yes && !o.keep),
        replace: o.replace,
        ignore_space: o.ignore_space,
        skip_preflight: true,
        show_cli_progress: true,
    };

    match rzr::extract_with_progress(&extract_opts, None) {
        Ok(sum) => {
            let tail = if o.keep {
                "Archive kept."
            } else {
                "Archive deleted."
            };
            if sum.files == 0 && sum.dirs == 0 && sum.bytes == 0 {
                eprintln!("Done. {tail}");
            } else {
                eprintln!(
                    "Done: {} file(s), {} folder(s), {} written. {tail}",
                    sum.files,
                    sum.dirs,
                    fmt_bytes(sum.bytes)
                );
            }
            Ok(true)
        }
        Err(e) => {
            eprintln!("\nERROR: {e:#}");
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
    use std::fs;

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
        assert_eq!(o.archive, Some(PathBuf::from("game.zip")));

        let install = Opts::try_parse_from(["rzr", "--install-unrar"]).unwrap();
        assert!(install.install_unrar);
        assert!(install.archive.is_none());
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

        let resolved = rzr::resolve_unrar_with(Some(&exe_dir), std::slice::from_ref(&winrar_dir));
        assert_eq!(resolved, fake_bin);
        assert!(rzr::check_unrar_available(&resolved).is_ok());

        if cfg!(windows) {
            let winrar_bin = winrar_dir.join("UnRAR.exe");
            fs::write(&winrar_bin, b"").unwrap();
            let resolved_winrar = rzr::resolve_unrar_with(None, &[winrar_dir]);
            assert!(resolved_winrar.is_file());
            assert!(
                resolved_winrar == winrar_bin
                    || resolved_winrar
                        .file_name()
                        .is_some_and(|n| n.eq_ignore_ascii_case("UnRAR.exe"))
            );
        }

        let missing = tmp.join("missing_unrar");
        assert!(rzr::check_unrar_available(&missing).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
