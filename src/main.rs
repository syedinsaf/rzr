use anyhow::Result;
use clap::Parser;
use mimalloc::MiMalloc;
use rzr::{
    ExtractOptions, ProbeOptions, ProbeReport, fmt_bytes, io::color, parse_bytes,
    probe_archive_with_options,
};
use std::io::{self, IsTerminal, Write};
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

fn is_strict_yes(input: &str) -> bool {
    input.trim().eq_ignore_ascii_case("yes")
}

fn confirm_unrecoverable(family_label: &str) -> Result<bool> {
    eprintln!();
    eprintln!(
        "This {family_label} archive is NON-RESUMABLE: if extraction is interrupted, the blocks already freed cannot be restored and the archive cannot be restarted."
    );
    eprint!("Type 'yes' to allow unrecoverable extraction (any other input aborts): ");
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(is_strict_yes(&s))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum UnrecoverableGate {
    /// The flag was passed, or the run does not need it: proceed with the flag value.
    Proceed(bool),
    /// Interactive run that needs the override: the destructive-reclaim confirm
    /// does not grant it, so require a typed 'yes' in a separate prompt.
    AskTypedYes,
    /// Non-interactive run missing the flag: pass false through and let
    /// extract_with_progress bail before touching anything with a clear
    /// "pass --allow-unrecoverable" error.
    DeferToLibrary,
}

fn unrecoverable_gate(flag: bool, needs: bool, interactive: bool) -> UnrecoverableGate {
    if !needs || flag {
        UnrecoverableGate::Proceed(flag)
    } else if interactive {
        UnrecoverableGate::AskTypedYes
    } else {
        UnrecoverableGate::DeferToLibrary
    }
}

fn needs_unrecoverable(keep: bool, probe: &ProbeReport) -> bool {
    !keep && !probe.is_resume && probe.preflight_msg.contains("non-resumable")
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
        ProbeOptions {
            password: password.as_deref(),
            unrar_override: o.unrar.as_deref(),
            keep: o.keep,
            ignore_space: o.ignore_space,
            replace: o.replace,
            headroom: o.chunk as u64,
            reverse: o.reverse,
            no_punch: o.no_punch,
        },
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
                "These files will be {} (WARNING: this archive CANNOT be resumed if interrupted).",
                color::wrap(33, "DELETED as they are extracted")
            );
        } else {
            eprintln!(
                "These files will be {} Resumable checkpoints are saved to journal when supported.",
                color::wrap(33, "DELETED as they are extracted.")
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

    // The destructive-reclaim confirm above does not grant the unrecoverable
    // override. Interactive runs get a separate typed-'yes' prompt; non-
    // interactive runs (-y or non-TTY) only honor the explicit flag, and the
    // library bails before touching anything when a run needs it.
    let interactive = !o.yes && io::stdin().is_terminal() && io::stderr().is_terminal();
    let allow_unrecoverable = match unrecoverable_gate(
        o.allow_unrecoverable,
        needs_unrecoverable(o.keep, &probe),
        interactive,
    ) {
        UnrecoverableGate::Proceed(v) => v,
        UnrecoverableGate::AskTypedYes => {
            if confirm_unrecoverable(&probe.family_label)? {
                eprintln!(
                    "Unrecoverable override granted interactively for this run (same effect as --allow-unrecoverable)."
                );
                true
            } else {
                eprintln!("Aborted, nothing was changed.");
                return Ok(false);
            }
        }
        UnrecoverableGate::DeferToLibrary => false,
    };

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
        allow_unrecoverable,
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
            eprintln!("\n{}", color::wrap(31, &format!("ERROR: {e:#}")));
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
            eprintln!("{}", color::wrap(31, &format!("error: {e:#}")));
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

    // The destructive-reclaim confirm must not grant the unrecoverable
    // override: only the explicit flag, or a separate typed-'yes' prompt in
    // an interactive run, may enable it.
    #[test]
    fn unrecoverable_gate_never_auto_grants() {
        // Non-interactive (-y or non-TTY) never auto-grants.
        assert_eq!(
            unrecoverable_gate(false, true, false),
            UnrecoverableGate::DeferToLibrary
        );
        // Interactive runs that need the override get a separate typed-yes prompt.
        assert_eq!(
            unrecoverable_gate(false, true, true),
            UnrecoverableGate::AskTypedYes
        );
        // The explicit flag always wins.
        assert_eq!(
            unrecoverable_gate(true, true, true),
            UnrecoverableGate::Proceed(true)
        );
        assert_eq!(
            unrecoverable_gate(true, true, false),
            UnrecoverableGate::Proceed(true)
        );
        // Runs that do not need the override proceed unchanged.
        assert_eq!(
            unrecoverable_gate(false, false, true),
            UnrecoverableGate::Proceed(false)
        );
        assert_eq!(
            unrecoverable_gate(false, false, false),
            UnrecoverableGate::Proceed(false)
        );
    }

    #[test]
    fn unrecoverable_second_gate_requires_typed_yes() {
        // A bare 'y' (which satisfies the first confirm) must not satisfy the
        // unrecoverable gate, and empty input aborts.
        assert!(!is_strict_yes("y\n"));
        assert!(!is_strict_yes("Y"));
        assert!(!is_strict_yes("\n"));
        assert!(!is_strict_yes(""));
        assert!(!is_strict_yes("no"));
        assert!(!is_strict_yes("yeah"));
        assert!(is_strict_yes("yes\n"));
        assert!(is_strict_yes("YES"));
        assert!(is_strict_yes(" yes "));
    }

    #[test]
    fn needs_unrecoverable_ignores_keep_and_resume() {
        let make = |is_resume: bool, msg: &str| ProbeReport {
            archive: PathBuf::from("a.zip"),
            out_dir: PathBuf::from("out"),
            out_exists: false,
            is_resume,
            vols: vec![],
            total_size: 0,
            family_label: "ZIP".into(),
            preflight_msg: msg.into(),
            resolved_unrar: None,
        };
        let marker = "Pre-flight check passed (non-resumable if interrupted, pass --allow-unrecoverable or -k/--keep).";
        assert!(needs_unrecoverable(false, &make(false, marker)));
        assert!(
            !needs_unrecoverable(true, &make(false, marker)),
            "keep mode never needs the override"
        );
        assert!(
            !needs_unrecoverable(false, &make(true, marker)),
            "resume runs go through the journal path"
        );
        assert!(
            !needs_unrecoverable(
                false,
                &make(false, "Pre-flight check passed (TAR stream ready).")
            ),
            "resumable archives need no gate"
        );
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
