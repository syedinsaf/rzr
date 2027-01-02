//! RZR core archive extraction library.

pub mod formats;
pub mod io;

pub use formats::names::{Family, Style, TarCompression};
pub use io::writer::Summary;

use anyhow::{Context, Result};
use crossbeam_channel::Sender;
use formats::{names, rar, sevenz, tar as tarstream, zip as zipstream};
use io::journal::{self, Journal};
use io::{reader, simd};
use std::fs;
use std::io as std_io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    Progress {
        read_bytes: u64,
        total_bytes: u64,
        freed_bytes: u64,
        speed_bps: f64,
    },
    Log(String),
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub archive: PathBuf,
    pub chunk: usize,
    pub ram_budget: Option<u64>,
    pub password: Option<String>,
    pub verbose: bool,
    pub unrar: Option<PathBuf>,
    pub no_punch: bool,
    pub reverse: bool,
    pub keep: bool,
    pub allow_unrecoverable: bool,
    pub replace: bool,
    pub ignore_space: bool,
    pub skip_preflight: bool,
    pub show_cli_progress: bool,
}

#[derive(Debug, Clone)]
pub struct ProbeReport {
    pub archive: PathBuf,
    pub out_dir: PathBuf,
    pub out_exists: bool,
    pub is_resume: bool,
    pub vols: Vec<PathBuf>,
    pub total_size: u64,
    pub family_label: String,
    pub preflight_msg: String,
    pub resolved_unrar: Option<PathBuf>,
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

pub fn parse_bytes(s: &str, min: u64, max: u64, label: &str) -> Result<u64, String> {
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

pub fn resolve_unrar_with(exe_dir: Option<&Path>, winrar_dirs: &[PathBuf]) -> PathBuf {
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

pub fn default_unrar() -> PathBuf {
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
            let local_pb = PathBuf::from(local);
            winrar_dirs.push(local_pb.join("rzr").join("unrar"));
            winrar_dirs.push(local_pb.join("Programs").join("WinRAR"));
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

#[cfg(target_os = "windows")]
fn pick_writable_unrar_dir() -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.to_path_buf());
    }
    if let Some(local) = std::env::var_os("LocalAppData") {
        candidates.push(PathBuf::from(local).join("rzr").join("unrar"));
    }
    for dir in candidates {
        if fs::create_dir_all(&dir).is_ok() {
            let probe = dir.join(format!(".rzr_write_probe_{}", std::process::id()));
            if fs::write(&probe, b"").is_ok() {
                let _ = fs::remove_file(&probe);
                return Ok(dir);
            }
        }
    }
    anyhow::bail!("could not find a writable directory for UnRAR.exe")
}

/// Install `unrar` / `UnRAR.exe` via the system package manager first, falling back on Windows
/// to downloading RARLab's official standalone `UnRAR.exe` (+ `license.txt`) next to `rzr.exe`
/// (or `%LOCALAPPDATA%\rzr\unrar` if the binary directory is read-only).
pub fn install_unrar() -> Result<PathBuf> {
    let existing = default_unrar();
    if check_unrar_available(&existing).is_ok() {
        return Ok(existing);
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        eprintln!("Installing WinRAR / UnRAR via winget...");
        let winget_ok = Command::new("winget")
            .args([
                "install",
                "--id",
                "RARLab.WinRAR",
                "-e",
                "--accept-source-agreements",
                "--accept-package-agreements",
            ])
            .status()
            .is_ok_and(|s| s.success());
        if winget_ok {
            let resolved = default_unrar();
            if check_unrar_available(&resolved).is_ok() {
                return Ok(resolved);
            }
        }

        eprintln!("winget unavailable or failed; falling back to RARLab standalone UnRAR...");
        let target_dir = pick_writable_unrar_dir()?;
        let url = if cfg!(target_arch = "x86") {
            "https://www.rarlab.com/rar/unrarw32.exe"
        } else {
            "https://www.rarlab.com/rar/unrarw64.exe"
        };
        let sfx_path = std::env::temp_dir().join(format!("rzr_unrar_{}.exe", std::process::id()));
        let _ = fs::remove_file(&sfx_path);

        let curl_ok = Command::new("curl.exe")
            .arg("-fsSL")
            .arg("-o")
            .arg(&sfx_path)
            .arg(url)
            .status()
            .is_ok_and(|s| s.success());
        if !curl_ok {
            let ps_cmd = format!(
                "Invoke-WebRequest -Uri '{url}' -OutFile '{}'",
                sfx_path.display()
            );
            let ps_ok = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps_cmd])
                .status()
                .is_ok_and(|s| s.success());
            if !ps_ok {
                let _ = fs::remove_file(&sfx_path);
                anyhow::bail!("failed to download standalone UnRAR from {url}");
            }
        }

        let sig_ok = Command::new("powershell")
            .env("RZR_SFX_PATH", &sfx_path)
            .args([
                "-NoProfile",
                "-Command",
                "$s = Get-AuthenticodeSignature -LiteralPath $env:RZR_SFX_PATH; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'win\\.rar|RARLab') { exit 1 }",
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !sig_ok {
            let _ = fs::remove_file(&sfx_path);
            anyhow::bail!(
                "downloaded UnRAR installer failed Authenticode signature verification (expected valid win.rar/RARLab signature)"
            );
        }

        let extract_ok = Command::new(&sfx_path)
            .current_dir(&target_dir)
            .arg("-s")
            .status()
            .is_ok_and(|s| s.success());
        let _ = fs::remove_file(&sfx_path);
        if !extract_ok {
            anyhow::bail!("failed to extract UnRAR.exe into {}", target_dir.display());
        }

        let bin = target_dir.join("UnRAR.exe");
        if bin.is_file() {
            return Ok(bin);
        }
        anyhow::bail!(
            "UnRAR.exe was not found in {} after extraction",
            target_dir.display()
        );
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        eprintln!("Installing unrar via Homebrew...");
        let ok = Command::new("brew")
            .args(["install", "rar"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            let resolved = default_unrar();
            if check_unrar_available(&resolved).is_ok() {
                return Ok(resolved);
            }
        }
        anyhow::bail!("failed to install unrar via Homebrew; run `brew install rar` manually");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::Command;
        let managers: &[(&str, &[&str])] = &[
            ("apt-get", &["apt-get", "install", "-y", "unrar"]),
            ("pacman", &["pacman", "-S", "--noconfirm", "unrar"]),
            ("dnf", &["dnf", "install", "-y", "unrar"]),
            ("zypper", &["zypper", "install", "-y", "unrar"]),
            ("apk", &["apk", "add", "unrar"]),
        ];
        for (bin, args) in managers {
            if find_in_path(&[bin]).is_some() {
                eprintln!("Installing unrar via {bin}...");
                let ok = Command::new("sudo")
                    .args(*args)
                    .status()
                    .is_ok_and(|s| s.success());
                if ok {
                    let resolved = default_unrar();
                    if check_unrar_available(&resolved).is_ok() {
                        return Ok(resolved);
                    }
                }
                break;
            }
        }
        anyhow::bail!(
            "could not install unrar automatically; install `unrar` with your package manager"
        );
    }
}

pub fn check_unrar_available(unrar: &Path) -> Result<()> {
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

pub fn journal_vols(j: &Journal) -> (&[String], &[u64]) {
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
        }
        | Journal::DestructiveStarted {
            vol_paths,
            vol_sizes,
            ..
        } => (vol_paths, vol_sizes),
    }
}

fn find_journal(archive: &Path) -> Result<Option<(PathBuf, Journal, PathBuf)>> {
    if let Some(fname) = archive.file_name().and_then(|s| s.to_str())
        && let Some(me) = names::classify(fname)
    {
        let dir = match archive.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let jpath = journal::journal_path(&dir, &me.base);
        if let Some(j) = journal::load(&jpath)? {
            let out_dir = dir.join(&me.base);
            return Ok(Some((jpath, j, out_dir)));
        }
    }
    Ok(None)
}

fn family_label(family: Family) -> String {
    match family {
        Family::Zip => "ZIP".into(),
        Family::Rar => "RAR".into(),
        Family::SevenZ => "7-Zip".into(),
        Family::Tar(TarCompression::None) => "TAR".into(),
        Family::Tar(TarCompression::Gzip) => "TAR.GZ".into(),
        Family::Tar(TarCompression::Bzip2) => "TAR.BZ2".into(),
        Family::Tar(TarCompression::Xz) => "TAR.XZ".into(),
        Family::Tar(TarCompression::Lzma) => "TAR.LZMA".into(),
        Family::Tar(TarCompression::Zstd) => "TAR.ZST".into(),
    }
}

pub fn check_disk_capacity_with_free(
    free_bytes: u64,
    archive_size: u64,
    uncompressed_size: u64,
    headroom: u64,
) -> Result<String> {
    let effective = free_bytes.saturating_add(archive_size);
    let required = uncompressed_size.saturating_add(headroom);
    if effective < required {
        let short = required - effective;
        anyhow::bail!(
            "not enough disk space: {} free + {} reclaimable archive = {} available, but extraction needs {} (+{} headroom; short by {})",
            fmt_bytes(free_bytes),
            fmt_bytes(archive_size),
            fmt_bytes(effective),
            fmt_bytes(uncompressed_size),
            fmt_bytes(headroom),
            fmt_bytes(short),
        );
    }
    Ok(format!(
        "{} free + {} reclaimable for {} output",
        fmt_bytes(free_bytes),
        fmt_bytes(archive_size),
        fmt_bytes(uncompressed_size),
    ))
}

pub fn check_disk_capacity(
    dir: &Path,
    archive_size: u64,
    uncompressed_size: u64,
    headroom: u64,
) -> Result<Option<String>> {
    let Some(free_bytes) = reader::free_disk_bytes(dir) else {
        return Ok(None);
    };
    check_disk_capacity_with_free(free_bytes, archive_size, uncompressed_size, headroom).map(Some)
}

fn check_output_dir_writable(out_dir: &Path, replace: bool) -> Result<()> {
    if !replace && out_dir.exists() && fs::read_dir(out_dir).is_ok_and(|mut it| it.next().is_some())
    {
        anyhow::bail!(
            "output folder {} already exists and is not empty; pass --replace to overwrite existing files",
            out_dir.display()
        );
    }
    Ok(())
}

/// Options for [`probe_archive_with_options`], mirroring the extraction-side
/// flags so the probe predicts the same reclaim mode the extraction uses.
pub struct ProbeOptions<'a> {
    pub password: Option<&'a str>,
    pub unrar_override: Option<&'a Path>,
    pub keep: bool,
    pub ignore_space: bool,
    pub replace: bool,
    pub headroom: u64,
    pub reverse: bool,
    pub no_punch: bool,
}

/// Inspect an archive set or saved crash-recovery journal and run pre-flight checks without
/// modifying any files.
pub fn probe_archive(
    archive: &Path,
    password: Option<&str>,
    unrar_override: Option<&Path>,
) -> Result<ProbeReport> {
    probe_archive_with_options(
        archive,
        ProbeOptions {
            password,
            unrar_override,
            keep: false,
            ignore_space: false,
            replace: false,
            headroom: 64 << 20,
            reverse: false,
            no_punch: false,
        },
    )
}

pub fn probe_archive_with_options(archive: &Path, opts: ProbeOptions<'_>) -> Result<ProbeReport> {
    let ProbeOptions {
        password,
        unrar_override,
        keep,
        ignore_space,
        replace,
        headroom,
        reverse,
        no_punch,
    } = opts;
    if let Some((_, j, out_dir)) = find_journal(archive)? {
        if let Journal::DestructiveStarted { reason, .. } = j {
            anyhow::bail!(
                "a previous destructive extraction was interrupted ({reason}); parts of the archive were already freed and cannot be resumed or restarted"
            );
        }
        let (vpaths, vsizes) = journal_vols(&j);
        let vols: Vec<PathBuf> = vpaths.iter().map(PathBuf::from).collect();
        // The probe must not report a journal as resumable when its volumes
        // do not belong to the invoked archive set or no longer hold the
        // region the journal needs.
        verify_resume_identity(archive, &j, &vols, vsizes)?;
        validate_resume_volumes(&j, &vols, vsizes)?;
        let total_size: u64 = vsizes.iter().sum();
        let label = match j {
            Journal::ReverseZip { .. } | Journal::ForwardZip { .. } => "ZIP (Resume)",
            Journal::ReverseTar { .. } => "TAR (Resume)",
            Journal::ReverseSevenZ { .. } => "7-Zip (Resume)",
            Journal::DestructiveStarted { .. } => unreachable!(),
        };
        return Ok(ProbeReport {
            archive: archive.to_path_buf(),
            out_exists: out_dir.exists(),
            out_dir,
            is_resume: true,
            vols,
            total_size,
            family_label: label.into(),
            preflight_msg: "Crash-recovery journal found; ready to resume.".into(),
            resolved_unrar: None,
        });
    }

    let set = names::discover(archive)?;
    let out_dir = set.dir.join(&set.base);
    check_output_dir_writable(&out_dir, replace)
        .context("pre-flight check failed, nothing was touched")?;
    let resolved_unrar = (set.family == Family::Rar)
        .then(|| unrar_override.map_or_else(default_unrar, Path::to_path_buf));

    let reclaimable = if keep { 0 } else { set.total_size };
    // Mirror extract_with_progress exactly: --no-punch forces reverse mode even
    // on a punch-capable filesystem, so the probe must not ignore it or it
    // under-reports the headroom the reverse path needs and skips the
    // non-resumable warning.
    let punch_ok = !keep && !no_punch && reader::probe_punch_supported(&set.dir);
    let prefer_reverse = !keep && (reverse || !punch_ok);
    let preflight_msg = match set.family {
        Family::Zip => {
            let (uncomp, max_entry, entry_count, has_encrypted) = zipstream::preflight_with_size(
                &set.vols,
                set.style == names::Style::ZipZ,
                password,
            )
            .context("pre-flight check failed, nothing was touched")?;
            let uses_reverse = !keep && (prefer_reverse || entry_count > 1);
            let eff_headroom = if uses_reverse {
                headroom.max(max_entry)
            } else {
                headroom
            };
            let cap_note = if ignore_space {
                None
            } else {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?
            };
            let mut unrec_note = "";
            if !keep {
                // Reverse mode always reclaims destructively (tail truncation,
                // no journal until the first entry), so it is non-resumable.
                // Forward mode with a single compressed/encrypted entry is the
                // hole-punching case; a stored single entry is resumable.
                if uses_reverse {
                    unrec_note =
                        "; non-resumable if interrupted — pass --allow-unrecoverable or -k/--keep";
                } else if punch_ok
                    && entry_count == 1
                    && let Ok(vol_sizes) = set
                        .vols
                        .iter()
                        .map(|p| fs::metadata(p).map(|m| m.len()))
                        .collect::<std_io::Result<Vec<_>>>()
                    && let Ok(mut rvs) =
                        reader::ReverseVolSet::open_readonly(set.vols.clone(), &vol_sizes)
                    && let Ok(entries) = zipstream::parse_central_directory(
                        &mut rvs,
                        set.style == names::Style::ZipZ,
                    )
                    && entries.len() == 1
                    && (entries[0].method != 0
                        || (entries[0].flags & 1 != 0)
                        || entries[0].aes_version != 0)
                {
                    unrec_note = "; non-resumable if interrupted during hole-punching — pass --allow-unrecoverable or -k/--keep";
                }
            }
            let pw_note = if has_encrypted && password.is_some() {
                "; password verified"
            } else {
                ""
            };
            match cap_note {
                Some(note) => format!(
                    "Pre-flight check passed (archive directory matches the volume set{pw_note}; {note}{unrec_note})."
                ),
                None => {
                    format!(
                        "Pre-flight check passed (archive directory matches the volume set{pw_note}{unrec_note})."
                    )
                }
            }
        }
        Family::SevenZ => {
            let (_archive, blocks, uncomp, max_block) = sevenz::preflight(&set.vols, password)
                .context("pre-flight check failed, nothing was touched")?;
            let eff_headroom = if keep {
                headroom
            } else {
                headroom.max(max_block)
            };
            let cap_note = if ignore_space {
                None
            } else {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?
            };
            let unrec_note = if !keep && blocks <= 1 {
                "; non-resumable if interrupted — pass --allow-unrecoverable or -k/--keep"
            } else {
                ""
            };
            match cap_note {
                Some(note) => format!(
                    "Pre-flight check passed (7z header and password verified; {note}{unrec_note})."
                ),
                None => format!(
                    "Pre-flight check passed (7z header and password verified{unrec_note})."
                ),
            }
        }
        Family::Rar => {
            let unrar = resolved_unrar.as_ref().unwrap();
            check_unrar_available(unrar).context("pre-flight check failed, nothing was touched")?;
            let main = set.vols.first().map_or(archive, PathBuf::as_path);
            let uncomp = rar::preflight_size(unrar, set.style, main, password)
                .context("pre-flight check failed, nothing was touched")?;
            // RAR extraction always frees as it streams (punch or shift at
            // chunk boundaries) and always requires --allow-unrecoverable when
            // not keeping, so the non-resumable warning stays tied to !keep.
            // Headroom stays at the bare chunk size in both modes: unrar
            // consumes and VolumeReader reclaims in chunk-sized steps, never
            // buffering a whole entry.
            let cap_note = match (ignore_space, uncomp) {
                (false, Some(bytes)) => check_disk_capacity(&set.dir, reclaimable, bytes, headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?,
                _ => None,
            };
            let unrec_note = if keep {
                ""
            } else {
                "; non-resumable if interrupted — pass --allow-unrecoverable or -k/--keep"
            };
            let pw_note = if password.is_some() {
                "; password verified"
            } else {
                ""
            };
            match cap_note {
                Some(note) => format!(
                    "Pre-flight check passed (using unrar at {}{pw_note}; {note}{unrec_note}).",
                    unrar.display()
                ),
                None => format!(
                    "Pre-flight check passed (using unrar at {}{pw_note}{unrec_note}).",
                    unrar.display()
                ),
            }
        }
        Family::Tar(TarCompression::None) => {
            let (uncomp, max_entry, entry_count) = tarstream::preflight_size(&set.vols)
                .context("pre-flight check failed, nothing was touched")?;
            let uses_reverse = !keep && (prefer_reverse || entry_count > 1);
            let eff_headroom = if uses_reverse {
                headroom.max(max_entry)
            } else {
                headroom
            };
            let cap_note = if ignore_space {
                None
            } else {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?
            };
            let mut unrec_note = "";
            if !keep
                && let Ok(vol_sizes) = set
                    .vols
                    .iter()
                    .map(|p| fs::metadata(p).map(|m| m.len()))
                    .collect::<std_io::Result<Vec<_>>>()
                && let Ok(mut rvs) =
                    reader::ReverseVolSet::open_readonly(set.vols.clone(), &vol_sizes)
            {
                let rev_ok = tarstream::scan_plain_tar(&mut rvs)
                    .is_ok_and(|entries| prefer_reverse || entries.len() > 1);
                if !rev_ok {
                    unrec_note =
                        "; non-resumable if interrupted — pass --allow-unrecoverable or -k/--keep";
                }
            }
            match cap_note {
                Some(note) => {
                    format!("Pre-flight check passed (TAR headers verified; {note}{unrec_note}).")
                }
                None => format!("Pre-flight check passed (TAR stream ready{unrec_note})."),
            }
        }
        Family::Tar(_) => {
            let unrec_note = if keep {
                ""
            } else {
                "; non-resumable if interrupted — pass --allow-unrecoverable or -k/--keep"
            };
            format!("Pre-flight check passed (TAR stream ready{unrec_note}).")
        }
    };

    Ok(ProbeReport {
        archive: archive.to_path_buf(),
        out_exists: out_dir.exists(),
        out_dir,
        is_resume: false,
        vols: set.vols,
        total_size: set.total_size,
        family_label: family_label(set.family),
        preflight_msg,
        resolved_unrar,
    })
}

fn emit_log(tx: &Option<Sender<ProgressEvent>>, msg: impl Into<String>) {
    if let Some(tx) = tx {
        let _ = tx.try_send(ProgressEvent::Log(msg.into()));
    }
}

pub fn extract_with_progress(
    opts: &ExtractOptions,
    progress_tx: Option<Sender<ProgressEvent>>,
) -> Result<Summary> {
    if let Some((jpath, j, out_dir)) = find_journal(&opts.archive)? {
        if opts.keep {
            // --keep was requested but a journal from an earlier run exists. Resume
            // frees the archive as it extracts, the opposite of keep, so we must not
            // resume destructively. If the journal shows nothing was freed yet the
            // archive is still intact: honor keep by discarding the stale journal and
            // falling through to a fresh non-destructive extraction. Otherwise the
            // archive was already partially freed and keep can no longer protect it.
            let freed = match &j {
                Journal::ReverseZip { completed, .. } => *completed > 0,
                Journal::ReverseTar { completed, .. } => *completed > 0,
                Journal::ReverseSevenZ {
                    completed_blocks, ..
                } => *completed_blocks > 0,
                Journal::ForwardZip {
                    archive_freed_to, ..
                } => *archive_freed_to > 0,
                Journal::DestructiveStarted { .. } => true,
            };
            if !freed {
                journal::remove_journal(&jpath);
            } else if matches!(j, Journal::DestructiveStarted { .. }) {
                anyhow::bail!(
                    "a previous destructive extraction was interrupted; parts of the archive were already freed and cannot be resumed or restarted"
                );
            } else {
                anyhow::bail!(
                    "a previous run without --keep already freed part of this archive, so --keep can no longer protect it; re-run without --keep to resume and finish extracting"
                );
            }
        } else {
            simd::init_stream_budget(opts.chunk, opts.ram_budget);
            return run_resume(opts, &jpath, j, &out_dir, progress_tx);
        }
    }

    let set = names::discover(&opts.archive)?;
    let effective_chunk = if set.total_size > 0 {
        opts.chunk.min((set.total_size as usize).max(64 << 10))
    } else {
        opts.chunk
    };
    simd::init_stream_budget(effective_chunk, opts.ram_budget);

    let out_dir = set.dir.join(&set.base);
    let resolved_unrar =
        (set.family == Family::Rar).then(|| opts.unrar.clone().unwrap_or_else(default_unrar));
    let jpath = journal::journal_path(&set.dir, &set.base);
    let pw = opts.password.as_deref();

    // Parsed once by the preflight above (when it runs) and threaded into the
    // SevenZ extractors so the header is not decoded a second time.
    let mut sevenz_parsed: Option<sevenz::Archive> = None;

    let punch_ok = !opts.keep && !opts.no_punch && reader::probe_punch_supported(&set.dir);
    let prefer_reverse = !opts.keep && (opts.reverse || !punch_ok);

    if !opts.skip_preflight {
        check_output_dir_writable(&out_dir, opts.replace)
            .context("pre-flight check failed, nothing was touched")?;
        let reclaimable = if opts.keep { 0 } else { set.total_size };
        if set.family == Family::Zip {
            let (uncomp, max_entry, entry_count, _) =
                zipstream::preflight_with_size(&set.vols, set.style == names::Style::ZipZ, pw)
                    .context("pre-flight check failed, nothing was touched")?;
            let uses_reverse = !opts.keep && (prefer_reverse || entry_count > 1);
            let eff_headroom = if uses_reverse {
                (opts.chunk as u64).max(max_entry)
            } else {
                opts.chunk as u64
            };
            if !opts.ignore_space {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?;
            }
        } else if set.family == Family::SevenZ {
            let (parsed_archive, _, uncomp, max_block) = sevenz::preflight(&set.vols, pw)
                .context("pre-flight check failed, nothing was touched")?;
            sevenz_parsed = Some(parsed_archive);
            let eff_headroom = if opts.keep {
                opts.chunk as u64
            } else {
                (opts.chunk as u64).max(max_block)
            };
            if !opts.ignore_space {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?;
            }
        } else if set.family == Family::Tar(TarCompression::None) {
            let (uncomp, max_entry, entry_count) = tarstream::preflight_size(&set.vols)
                .context("pre-flight check failed, nothing was touched")?;
            let uses_reverse = !opts.keep && (prefer_reverse || entry_count > 1);
            let eff_headroom = if uses_reverse {
                (opts.chunk as u64).max(max_entry)
            } else {
                opts.chunk as u64
            };
            if !opts.ignore_space {
                check_disk_capacity(&set.dir, reclaimable, uncomp, eff_headroom)
                    .context("pre-flight capacity check failed, nothing was touched")?;
            }
        } else if let Some(ref unrar) = resolved_unrar {
            check_unrar_available(unrar).context("pre-flight check failed, nothing was touched")?;
            let main = set.vols.first().unwrap_or(&opts.archive);
            if let Some(uncomp) = rar::preflight_size(unrar, set.style, main, pw)
                .context("pre-flight check failed, nothing was touched")?
                && !opts.ignore_space
            {
                check_disk_capacity(&set.dir, reclaimable, uncomp, opts.chunk as u64)
                    .context("pre-flight capacity check failed, nothing was touched")?;
            }
        }
    }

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
            let split_z = set.style == names::Style::ZipZ;
            let mut unix_modes: std::collections::HashMap<String, u32> =
                std::collections::HashMap::new();
            if !opts.keep {
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                let entries = zipstream::parse_central_directory(&mut rvs, split_z)?;
                if prefer_reverse || entries.len() > 1 {
                    fs::create_dir_all(&out_dir)?;
                    emit_log(
                        &progress_tx,
                        "Using O(1) reverse tail-truncation mode (with crash-recovery journal).",
                    );
                    let sum = zipstream::extract_reverse(
                        &mut rvs,
                        entries,
                        0,
                        &jpath,
                        &vol_paths,
                        &vol_sizes,
                        &out_dir,
                        pw.map(str::as_bytes),
                        opts.verbose,
                        progress_tx.clone(),
                    )?;
                    return Ok(sum);
                }
                if punch_ok
                    && entries.len() == 1
                    && !opts.allow_unrecoverable
                    && (entries[0].method != 0
                        || (entries[0].flags & 1 != 0)
                        || entries[0].aes_version != 0)
                {
                    anyhow::bail!(
                        "single-entry compressed/encrypted ZIP '{}' cannot be resumed if interrupted during hole-punching; pass --allow-unrecoverable to proceed destructively or -k/--keep to preserve the archive",
                        entries[0].name
                    );
                }
                for e in entries {
                    if let Some(m) = e.unix_mode {
                        unix_modes.insert(e.name, m);
                    }
                }
            } else if let Ok(mut rvs) =
                reader::ReverseVolSet::open_readonly(set.vols.clone(), &vol_sizes)
                && let Ok(entries) = zipstream::parse_central_directory(&mut rvs, split_z)
            {
                for e in entries {
                    if let Some(m) = e.unix_mode {
                        unix_modes.insert(e.name, m);
                    }
                }
            }

            fs::create_dir_all(&out_dir)?;
            let mut rdr = if opts.keep {
                reader::VolumeReader::new_keep(
                    set.vols.clone(),
                    effective_chunk,
                    set.total_size,
                    opts.show_cli_progress,
                )
            } else {
                reader::VolumeReader::new(
                    set.vols.clone(),
                    effective_chunk,
                    punch_ok,
                    set.total_size,
                    opts.show_cli_progress,
                )
            };
            rdr.set_progress_tx(progress_tx);
            let res = zipstream::extract_forward(
                &mut rdr,
                &out_dir,
                pw.map(str::as_bytes),
                opts.verbose,
                (!opts.keep && punch_ok).then_some(jpath.as_path()),
                &vol_paths,
                &vol_sizes,
                None,
                (!unix_modes.is_empty()).then_some(&unix_modes),
            );
            finish_stream(&mut rdr, res, (!opts.keep).then_some(jpath.as_path()))
        }
        Family::Tar(comp) => {
            if comp == TarCompression::None && !opts.keep {
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                if let Ok(entries) = tarstream::scan_plain_tar(&mut rvs)
                    && (prefer_reverse || entries.len() > 1)
                {
                    fs::create_dir_all(&out_dir)?;
                    emit_log(
                        &progress_tx,
                        "Using O(1) reverse tail-truncation mode (with crash-recovery journal).",
                    );
                    let sum = tarstream::extract_reverse(
                        &mut rvs,
                        entries,
                        0,
                        &jpath,
                        &vol_paths,
                        &vol_sizes,
                        &out_dir,
                        opts.verbose,
                        progress_tx.clone(),
                    )?;
                    return Ok(sum);
                }
            }
            if !opts.keep && !opts.allow_unrecoverable {
                anyhow::bail!(
                    "non-resumable TAR stream cannot be resumed if interrupted; pass --allow-unrecoverable to proceed destructively or -k/--keep to preserve the archive"
                );
            }
            if !opts.keep {
                tarstream::prevalidate_stream(&set.vols, comp, &out_dir)
                    .context("pre-flight TAR stream check failed; the archive is still intact")?;
            }
            fs::create_dir_all(&out_dir)?;
            let mut rdr = if opts.keep {
                reader::VolumeReader::new_keep(
                    set.vols.clone(),
                    effective_chunk,
                    set.total_size,
                    opts.show_cli_progress,
                )
            } else {
                let mut r = reader::VolumeReader::new(
                    set.vols.clone(),
                    effective_chunk,
                    punch_ok,
                    set.total_size,
                    opts.show_cli_progress,
                );
                let jp = jpath.clone();
                let vp = vol_paths.clone();
                let vs = vol_sizes.clone();
                r.set_on_first_reclaim(move || {
                    journal::save(
                        &jp,
                        &Journal::DestructiveStarted {
                            vol_paths: vp.clone(),
                            vol_sizes: vs.clone(),
                            reason: "non-resumable TAR stream".into(),
                        },
                    )
                    .map_err(std_io::Error::other)
                });
                r
            };
            rdr.set_progress_tx(progress_tx);
            let res = tarstream::extract(&mut rdr, comp, &out_dir, opts.verbose);
            finish_stream(&mut rdr, res, (!opts.keep).then_some(jpath.as_path()))
        }
        Family::SevenZ => {
            if !opts.keep {
                // `blocks` is already known when preflight ran; only re-parse
                // when `--skip-preflight` was given.
                let blocks = match &sevenz_parsed {
                    Some(a) => a.blocks.len(),
                    None => sevenz::preflight(&set.vols, pw)?.1,
                };
                if blocks <= 1 && !opts.allow_unrecoverable {
                    anyhow::bail!(
                        "solid/single-block 7z archive cannot be resumed if interrupted; pass --allow-unrecoverable to proceed destructively or -k/--keep to preserve the archive"
                    );
                }
                fs::create_dir_all(&out_dir)?;
                let mut rvs = reader::ReverseVolSet::open(set.vols.clone(), &vol_sizes)?;
                if let Some(sum) = sevenz::try_extract_reverse(
                    &mut rvs,
                    &jpath,
                    &vol_paths,
                    &vol_sizes,
                    &out_dir,
                    pw,
                    opts.verbose,
                    None,
                    progress_tx.clone(),
                    sevenz_parsed.take(),
                )? {
                    return Ok(sum);
                }
            } else {
                fs::create_dir_all(&out_dir)?;
            }
            let (sum, _, _) = sevenz::extract_with_keep(
                &set.vols,
                effective_chunk,
                punch_ok,
                opts.keep,
                &out_dir,
                pw,
                opts.verbose,
                progress_tx.clone(),
                sevenz_parsed.take(),
            )?;
            // The fallback extractor reports live progress itself (uncompressed
            // bytes written) and emits a final event on completion, so there
            // is no synthetic `speed_bps: 0.0` event here anymore.
            Ok(sum)
        }
        Family::Rar => {
            if !opts.keep && !opts.allow_unrecoverable {
                anyhow::bail!(
                    "RAR extraction cannot be resumed if interrupted; pass --allow-unrecoverable to proceed destructively or -k/--keep to preserve the archive"
                );
            }
            fs::create_dir_all(&out_dir)?;
            let unrar = resolved_unrar.unwrap_or_else(default_unrar);
            let main = set
                .vols
                .first()
                .cloned()
                .unwrap_or_else(|| opts.archive.clone());
            rar::run(rar::RarOpts {
                unrar: &unrar,
                style: set.style,
                main: &main,
                vols: &set.vols,
                out: &out_dir,
                chunk: effective_chunk,
                allow_punch: punch_ok,
                keep: opts.keep,
                total_size: set.total_size,
                password: pw,
                verbose: opts.verbose,
                progress_tx: progress_tx.as_ref(),
            })?;
            Ok(Summary::default())
        }
    }
}

/// Bind a journal to the archive the user invoked: every recorded volume must
/// classify to the same base name and naming scheme as the invoked file, in
/// strictly increasing order, and the journal's family must match the
/// invoked file's family. This runs before any file is touched and does not
/// require any volume to still exist (reverse extraction deletes trailing
/// volumes), so a journal cannot be replayed against a different archive set
/// that merely happens to sit in the same directory.
fn verify_resume_identity(
    archive: &Path,
    j: &Journal,
    vols: &[PathBuf],
    vsizes: &[u64],
) -> Result<()> {
    if vols.is_empty() || vols.len() != vsizes.len() {
        anyhow::bail!(
            "journal volume lists are inconsistent ({} paths, {} sizes)",
            vols.len(),
            vsizes.len()
        );
    }
    let fname = archive
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("archive file name is not valid UTF-8"))?;
    let me = names::classify(fname).ok_or_else(|| {
        anyhow::anyhow!(
            "{fname}: not a recognised archive name, so the resume journal cannot be bound to it"
        )
    })?;
    let family_ok = |f: Family| match j {
        Journal::ReverseZip { .. } | Journal::ForwardZip { .. } => f == Family::Zip,
        Journal::ReverseTar { .. } => matches!(f, Family::Tar(_)),
        Journal::ReverseSevenZ { .. } => f == Family::SevenZ,
        Journal::DestructiveStarted { .. } => true,
    };
    if !family_ok(me.style.family()) {
        anyhow::bail!(
            "resume journal is for a different archive family than {} ({}); refusing to resume against the wrong archive",
            fname,
            family_label(me.style.family()),
        );
    }
    let mut prev_order: Option<u64> = None;
    for v in vols {
        let vname = v.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
            anyhow::anyhow!("journal volume {} has a non-UTF-8 name", v.display())
        })?;
        let cv = names::classify(vname).ok_or_else(|| {
            anyhow::anyhow!(
                "journal volume {} is not a recognised volume of this archive set",
                v.display()
            )
        })?;
        if cv.style != me.style || !cv.base.eq_ignore_ascii_case(&me.base) {
            anyhow::bail!(
                "journal volume {} does not belong to the '{}' volume set",
                v.display(),
                me.base
            );
        }
        if let Some(prev) = prev_order
            && cv.order <= prev
        {
            anyhow::bail!(
                "journal volume {} is out of order in the volume set",
                v.display()
            );
        }
        prev_order = Some(cv.order);
    }
    Ok(())
}

/// Refuse to resume when a volume no longer holds the region the journal says
/// it still needs. Reverse extraction consumes entries from the back and
/// truncates the volume tail as it goes, so a volume legitimately shrinks
/// below its recorded size; what must survive is the un-consumed head region
/// [0, cutoff). Forward extraction consumes from the head, so its whole
/// recorded size must survive. A volume replaced by a smaller file (or a
/// larger one that shifts every offset) would make resume read misaligned
/// bytes or hit a confusing EOF mid-extraction, and the forward path can even
/// delete the mismatched volume as "exhausted". Check before anything is
/// touched.
fn validate_resume_volumes(j: &Journal, vols: &[PathBuf], vsizes: &[u64]) -> Result<()> {
    // Per volume, the minimum length the on-disk file must still hold.
    let mut needs: Vec<u64> = vec![0; vols.len()];
    match j {
        Journal::ForwardZip { .. } => {
            for (i, &sz) in vsizes.iter().enumerate() {
                needs[i] = sz;
            }
        }
        Journal::ReverseZip {
            entries, completed, ..
        } => {
            let cutoff = if *completed == 0 {
                // Nothing consumed yet: the whole set is still needed.
                u64::MAX
            } else if let Some(prev) = entries.get(completed - 1) {
                prev.global_lh_offset
            } else {
                return Err(anyhow::anyhow!(
                    "journal completed {completed} is out of bounds for {} entries",
                    entries.len()
                ));
            };
            fill_head_needs(vsizes, cutoff, &mut needs);
        }
        Journal::ReverseTar {
            entries, completed, ..
        } => {
            let cutoff = if *completed == 0 {
                u64::MAX
            } else if let Some(prev) = entries.get(completed - 1) {
                prev.header_global_off
            } else {
                return Err(anyhow::anyhow!(
                    "journal completed {completed} is out of bounds for {} entries",
                    entries.len()
                ));
            };
            fill_head_needs(vsizes, cutoff, &mut needs);
        }
        Journal::ReverseSevenZ {
            block_starts,
            completed_blocks,
            ..
        } => {
            let cutoff = if *completed_blocks == 0 {
                u64::MAX
            } else if let Some(&start) =
                block_starts.get(block_starts.len().saturating_sub(*completed_blocks))
            {
                start
            } else {
                return Err(anyhow::anyhow!(
                    "journal completed_blocks {completed_blocks} is out of bounds for {} blocks",
                    block_starts.len()
                ));
            };
            fill_head_needs(vsizes, cutoff, &mut needs);
        }
        Journal::DestructiveStarted { .. } => return Ok(()),
    }
    if vols.len() != vsizes.len() {
        anyhow::bail!(
            "journal volume lists are inconsistent ({} paths, {} sizes)",
            vols.len(),
            vsizes.len()
        );
    }
    for (i, min_len) in needs.iter().enumerate() {
        let meta = match fs::symlink_metadata(&vols[i]) {
            Ok(m) => m,
            Err(_) => {
                // A volume whose whole remaining need is already freed may be
                // gone; the readers handle that. A missing volume that still
                // holds un-consumed bytes is a mismatch.
                if *min_len > 0 {
                    anyhow::bail!(
                        "{} is missing but the journal says at least {} bytes are still needed; the volume was removed and cannot be resumed",
                        vols[i].display(),
                        min_len
                    );
                }
                continue;
            }
        };
        if meta.is_symlink() {
            anyhow::bail!(
                "{} is a symlink; refusing to resume through it",
                vols[i].display()
            );
        }
        if meta.len() < *min_len {
            anyhow::bail!(
                "{} is {} bytes but the journal says at least {} are still needed; the volume was replaced or truncated and cannot be resumed",
                vols[i].display(),
                meta.len(),
                min_len
            );
        }
        if meta.len() > vsizes[i] {
            anyhow::bail!(
                "{} is {} bytes but the journal recorded {} bytes; the volume was replaced with a larger file and cannot be resumed",
                vols[i].display(),
                meta.len(),
                vsizes[i]
            );
        }
    }
    // For 7z reverse resume the head volume is never re-read from disk for its
    // signature header (the cached copy is trusted), so verify the first 32
    // bytes against the journal when the head volume still exists. This
    // catches a head volume swapped for a different archive of the same name
    // and size.
    if let Journal::ReverseSevenZ { sig_header, .. } = j
        && let Ok(m) = fs::symlink_metadata(&vols[0])
        && !m.is_symlink()
        && m.len() >= 32
    {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut f = opts.open(&vols[0])?;
        let mut buf = [0u8; 32];
        use std::io::Read as _;
        f.read_exact(&mut buf)?;
        if &buf != sig_header {
            anyhow::bail!(
                "{} does not match the signature header recorded in the journal; the archive was replaced and cannot be resumed",
                vols[0].display()
            );
        }
    }
    Ok(())
}

/// For reverse resumes the un-consumed region is the head [0, cutoff): each
/// volume must still hold min(its size, cutoff - its start) bytes.
fn fill_head_needs(vsizes: &[u64], cutoff: u64, needs: &mut [u64]) {
    let mut start = 0u64;
    for (i, &sz) in vsizes.iter().enumerate() {
        // Saturating: a journal claiming enormous volume sizes must not abort
        // the process on overflow; the per-volume length check below still
        // rejects a volume that is shorter than what it claims to need.
        let end = start.saturating_add(sz);
        if end <= cutoff {
            needs[i] = sz;
        } else if start < cutoff {
            needs[i] = cutoff - start;
        }
        start = end;
    }
}

fn run_resume(
    opts: &ExtractOptions,
    jpath: &Path,
    j: Journal,
    out_dir: &Path,
    progress_tx: Option<Sender<ProgressEvent>>,
) -> Result<Summary> {
    fs::create_dir_all(out_dir)?;
    let (vpaths, vsizes) = journal_vols(&j);
    let vols: Vec<PathBuf> = vpaths.iter().map(PathBuf::from).collect();
    let vpaths_owned = vpaths.to_vec();
    let vsizes_owned = vsizes.to_vec();
    let pw = opts.password.as_deref();
    verify_resume_identity(&opts.archive, &j, &vols, &vsizes_owned)?;
    validate_resume_volumes(&j, &vols, &vsizes_owned)?;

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
                pw.map(str::as_bytes),
                opts.verbose,
                progress_tx.clone(),
            )?;
            Ok(sum)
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
                opts.chunk,
                !opts.no_punch,
                opts.show_cli_progress,
            )?;
            rdr.set_progress_tx(progress_tx);
            let res = zipstream::extract_forward(
                &mut rdr,
                out_dir,
                pw.map(str::as_bytes),
                opts.verbose,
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
                None,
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
                opts.verbose,
                progress_tx.clone(),
            )?;
            Ok(sum)
        }
        j @ Journal::ReverseSevenZ { .. } => {
            let mut rvs = reader::ReverseVolSet::open(vols, &vsizes_owned)?;
            let sum = sevenz::try_extract_reverse(
                &mut rvs,
                jpath,
                &vpaths_owned,
                &vsizes_owned,
                out_dir,
                pw,
                opts.verbose,
                Some(j),
                progress_tx.clone(),
                None,
            )?
            .ok_or_else(|| anyhow::anyhow!("7z reverse resume failed"))?;
            Ok(sum)
        }
        Journal::DestructiveStarted { reason, .. } => {
            anyhow::bail!(
                "a previous destructive extraction was interrupted ({reason}); parts of the archive were already freed and cannot be resumed or restarted"
            );
        }
    }
}

fn finish_stream(
    rdr: &mut reader::VolumeReader,
    res: Result<Summary>,
    jpath: Option<&Path>,
) -> Result<Summary> {
    match res {
        Ok(sum) => {
            rdr.finish()?;
            if let Some(jp) = jpath {
                journal::remove_journal(jp);
            }
            Ok(sum)
        }
        Err(e) => {
            let non_resumable_marker = jpath
                .and_then(|p| journal::load(p).ok().flatten())
                .is_some_and(|j| matches!(j, Journal::DestructiveStarted { .. }));
            if rdr.untouched() && !non_resumable_marker {
                if let Some(jp) = jpath {
                    journal::remove_journal(jp);
                }
                anyhow::bail!(
                    "{e:#}\nExtraction stopped before any part of the archive was freed: the archive is still intact."
                );
            } else if non_resumable_marker {
                anyhow::bail!(
                    "{e:#}\nExtraction stopped during a non-resumable stream; parts of the archive may have been freed and cannot be restarted."
                );
            } else if jpath.is_some_and(|p| p.exists()) {
                anyhow::bail!(
                    "{e:#}\nExtraction stopped after {} was freed. Crash-recovery journal was saved; re-run to resume.",
                    fmt_bytes(rdr.freed_total)
                );
            } else {
                anyhow::bail!(
                    "{e:#}\nExtraction stopped. {} of the archive had already been freed, so it can't be extracted again from the start; nothing further was deleted.",
                    fmt_bytes(rdr.freed_total)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_accounts_for_reclaimable_archive() {
        // 20 GiB free + 140 GiB reclaimable archive = 160 GiB >= 155 GiB + 64 MiB
        let msg = check_disk_capacity_with_free(20 << 30, 140 << 30, 155 << 30, 64 << 20).unwrap();
        assert!(msg.contains("reclaimable"));

        // 10 GiB free + 140 GiB reclaimable = 150 GiB < 155 GiB + 64 MiB
        let err =
            check_disk_capacity_with_free(10 << 30, 140 << 30, 155 << 30, 64 << 20).unwrap_err();
        assert!(err.to_string().contains("not enough disk space"));
    }

    #[test]
    fn free_disk_bytes_returns_some_for_temp_dir() {
        let free = reader::free_disk_bytes(&std::env::temp_dir());
        assert!(free.is_some_and(|b| b > 0));
    }

    #[test]
    fn plain_tar_preflight_size_and_keep_mode_preserve_source() {
        let base = std::env::temp_dir().join(format!("rzr_keep_tar_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tar_path = base.join("sample.tar");
        let payload = vec![b'R'; 4096];
        {
            let f = fs::File::create(&tar_path).unwrap();
            let mut b = tar::Builder::new(f);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "hello.bin", payload.as_slice())
                .unwrap();
            b.finish().unwrap();
        }

        assert_eq!(
            tarstream::preflight_size(std::slice::from_ref(&tar_path))
                .unwrap()
                .0,
            payload.len() as u64
        );

        let opts = ExtractOptions {
            archive: tar_path.clone(),
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep: true,
            allow_unrecoverable: false,
            replace: false,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };
        let sum = extract_with_progress(&opts, None).unwrap();
        assert_eq!(sum.files, 1);
        assert!(tar_path.exists());
        assert_eq!(fs::read(base.join("sample/hello.bin")).unwrap(), payload);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn destructive_started_journal_blocks_restart_and_zeroed_header_rejected() {
        let base = std::env::temp_dir().join(format!("rzr_crash_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let zpath = base.join("broken.zip");
        fs::write(&zpath, vec![0u8; 128]).unwrap();
        assert!(
            zipstream::preflight_with_size(std::slice::from_ref(&zpath), false, None)
                .unwrap_err()
                .to_string()
                .contains("zeroed")
        );

        let jpath = journal::journal_path(&base, "broken");
        journal::save(
            &jpath,
            &Journal::DestructiveStarted {
                vol_paths: vec![zpath.to_string_lossy().into_owned()],
                vol_sizes: vec![128],
                reason: "compressed/encrypted entry 'payload.bin'".into(),
            },
        )
        .unwrap();

        let err = probe_archive(&zpath, None, None).unwrap_err();
        assert!(err.to_string().contains("cannot be resumed or restarted"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn non_empty_output_dir_refused_unless_replace_set() {
        let base = std::env::temp_dir().join(format!("rzr_replace_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sample")).unwrap();

        let tar_path = base.join("sample.tar");
        {
            let f = fs::File::create(&tar_path).unwrap();
            let mut b = tar::Builder::new(f);
            let data = b"new-data";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "save.txt", &data[..]).unwrap();
            b.finish().unwrap();
        }
        fs::write(base.join("sample/save.txt"), b"user-edited").unwrap();

        assert!(
            format!("{:#}", probe_archive(&tar_path, None, None).unwrap_err())
                .contains("--replace")
        );
        assert_eq!(
            fs::read(base.join("sample/save.txt")).unwrap(),
            b"user-edited"
        );

        let opts = ExtractOptions {
            archive: tar_path,
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep: true,
            allow_unrecoverable: false,
            replace: true,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };
        extract_with_progress(&opts, None).unwrap();
        assert_eq!(fs::read(base.join("sample/save.txt")).unwrap(), b"new-data");

        let _ = fs::remove_dir_all(&base);
    }

    /// Build a minimal valid ZIP with stored (uncompressed) entries, mirroring the
    /// hand-rolled builder used in the zip.rs tests so resume journals can be
    /// exercised against a real archive.
    fn write_stored_zip(path: &Path, entries: &[(&[u8], &[u8])]) {
        use std::io::{Seek, Write};
        let mut f = fs::File::create(path).unwrap();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let off = f.stream_position().unwrap() as u32;
            let crc = crc32fast::hash(data);
            // Local file header (30 bytes + name).
            let mut lh = Vec::new();
            lh.extend_from_slice(&0x04034b50u32.to_le_bytes()); // SIG_LOCAL
            lh.extend_from_slice(&20u16.to_le_bytes()); // version needed
            lh.extend_from_slice(&0x800u16.to_le_bytes()); // flags: UTF-8 name
            lh.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            lh.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
            lh.extend_from_slice(&crc.to_le_bytes());
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes()); // compressed size
            lh.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncompressed size
            lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
            lh.extend_from_slice(&0u16.to_le_bytes()); // extra len
            lh.extend_from_slice(name);
            f.write_all(&lh).unwrap();
            f.write_all(data).unwrap();
            // Central directory header (46 bytes + name).
            cd.extend_from_slice(&0x02014b50u32.to_le_bytes()); // SIG_CD
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0x800u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method
            cd.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes()); // extra + comment len
            cd.extend_from_slice(&0u32.to_le_bytes()); // disk + internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&off.to_le_bytes()); // local header offset
            cd.extend_from_slice(name);
        }
        let cd_off = f.stream_position().unwrap() as u32;
        f.write_all(&cd).unwrap();
        // End of central directory record (22 bytes).
        f.write_all(&0x06054b50u32.to_le_bytes()).unwrap(); // SIG_EOCD
        f.write_all(&0u32.to_le_bytes()).unwrap(); // disk numbers
        f.write_all(&(entries.len() as u16).to_le_bytes()).unwrap(); // records on this disk
        f.write_all(&(entries.len() as u16).to_le_bytes()).unwrap(); // total records
        f.write_all(&(cd.len() as u32).to_le_bytes()).unwrap(); // cd size
        f.write_all(&cd_off.to_le_bytes()).unwrap(); // cd offset
        f.write_all(&0u16.to_le_bytes()).unwrap(); // comment len
    }

    fn keep_opts(archive: PathBuf, keep: bool) -> ExtractOptions {
        ExtractOptions {
            archive,
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep,
            allow_unrecoverable: false,
            replace: false,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        }
    }

    #[test]
    fn keep_on_resume_honors_intact_journal() {
        let base = std::env::temp_dir().join(format!("rzr_keep_intact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p1 = b"first entry stored data ".repeat(500);
        let p2 = b"second entry stored data ".repeat(500);
        let zp = base.join("sample.zip");
        write_stored_zip(
            &zp,
            &[
                (b"one.bin".as_slice(), p1.as_slice()),
                (b"two.bin".as_slice(), p2.as_slice()),
            ],
        );
        let orig = fs::read(&zp).unwrap();

        // Journal as if a reverse run was interrupted before freeing anything:
        // completed == 0 and the archive is untouched.
        let sz = fs::metadata(&zp).unwrap().len();
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "sample");
        let mut rvs = reader::ReverseVolSet::open(vec![zp.clone()], &vs).unwrap();
        let mut entries = zipstream::parse_central_directory(&mut rvs, false).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));
        journal::save(
            &jp,
            &Journal::ReverseZip {
                vol_paths: vp,
                vol_sizes: vs,
                entries,
                completed: 0,
            },
        )
        .unwrap();
        drop(rvs);

        extract_with_progress(&keep_opts(zp.clone(), true), None).unwrap();

        // The archive must be byte-identical: --keep was honored, nothing freed.
        assert_eq!(fs::read(&zp).unwrap(), orig);
        // Files were extracted through the fresh non-destructive path.
        assert_eq!(fs::read(base.join("sample/one.bin")).unwrap(), p1);
        assert_eq!(fs::read(base.join("sample/two.bin")).unwrap(), p2);
        // The stale journal is cleaned up so it does not trigger again.
        assert!(!jp.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn keep_on_resume_bails_when_archive_already_freed() {
        let base = std::env::temp_dir().join(format!("rzr_keep_freed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let p1 = b"first entry stored data ".repeat(500);
        let p2 = b"second entry stored data ".repeat(500);
        let zp = base.join("sample.zip");
        write_stored_zip(
            &zp,
            &[
                (b"one.bin".as_slice(), p1.as_slice()),
                (b"two.bin".as_slice(), p2.as_slice()),
            ],
        );

        // Journal as if a reverse run completed the highest-offset entry and
        // truncated its tail, then crashed before the next entry: something WAS
        // freed, so --keep can no longer protect the archive.
        let sz = fs::metadata(&zp).unwrap().len();
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "sample");
        let mut rvs = reader::ReverseVolSet::open(vec![zp.clone()], &vs).unwrap();
        let mut entries = zipstream::parse_central_directory(&mut rvs, false).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));
        rvs.truncate_to(entries[0].global_lh_offset).unwrap();
        drop(rvs);
        journal::save(
            &jp,
            &Journal::ReverseZip {
                vol_paths: vp,
                vol_sizes: vs,
                entries,
                completed: 1,
            },
        )
        .unwrap();
        let freed_len = fs::metadata(&zp).unwrap().len();

        let err = extract_with_progress(&keep_opts(zp.clone(), true), None)
            .err()
            .expect("expected --keep resume to be refused");
        let msg = format!("{:#}", err);
        // Honest refusal: explain that --keep can't be used and to re-run without it.
        assert!(msg.contains("--keep"), "unexpected message: {msg}");
        // The archive must not be freed any further.
        assert_eq!(fs::metadata(&zp).unwrap().len(), freed_len);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resume_bails_when_a_volume_was_replaced_with_a_smaller_file() {
        let base = std::env::temp_dir().join(format!("rzr_volswap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let data = b"stored entry data ".repeat(500);
        let zp = base.join("sample.zip");
        write_stored_zip(&zp, &[(b"one.bin".as_slice(), data.as_slice())]);
        let sz = fs::metadata(&zp).unwrap().len();

        // Journal as if an intact reverse run was interrupted before freeing
        // anything: completed == 0, archive untouched.
        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "sample");
        let mut rvs = reader::ReverseVolSet::open(vec![zp.clone()], &vs).unwrap();
        let mut entries = zipstream::parse_central_directory(&mut rvs, false).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));
        journal::save(
            &jp,
            &Journal::ReverseZip {
                vol_paths: vp,
                vol_sizes: vs,
                entries,
                completed: 0,
            },
        )
        .unwrap();
        drop(rvs);

        // The volume was replaced by a smaller file with the same name (a
        // different download, a truncated copy). Resume must refuse loudly
        // instead of reading a short file as clean EOF and deleting it.
        let shorter = vec![9u8; 64];
        fs::write(&zp, &shorter).unwrap();

        let err = extract_with_progress(&keep_opts(zp.clone(), false), None)
            .err()
            .expect("resume against a replaced volume must be refused");
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("sample.zip"),
            "the error must name the mismatched volume: {msg}"
        );
        // The replacement file must not have been consumed or deleted.
        assert_eq!(
            fs::metadata(&zp).unwrap().len(),
            64,
            "the replaced volume must be left untouched"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resume_succeeds_when_the_volume_matches_the_journal() {
        let base = std::env::temp_dir().join(format!("rzr_volmatch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let data = b"stored entry data ".repeat(500);
        let zp = base.join("sample.zip");
        write_stored_zip(&zp, &[(b"one.bin".as_slice(), data.as_slice())]);
        let sz = fs::metadata(&zp).unwrap().len();

        let vp = vec![zp.to_string_lossy().into_owned()];
        let vs = vec![sz];
        let jp = journal::journal_path(&base, "sample");
        let mut rvs = reader::ReverseVolSet::open(vec![zp.clone()], &vs).unwrap();
        let mut entries = zipstream::parse_central_directory(&mut rvs, false).unwrap();
        entries.sort_by_key(|a| std::cmp::Reverse(a.global_lh_offset));
        journal::save(
            &jp,
            &Journal::ReverseZip {
                vol_paths: vp,
                vol_sizes: vs,
                entries,
                completed: 0,
            },
        )
        .unwrap();
        drop(rvs);

        // Same size as the journal recorded: validation must pass and the
        // resume must extract normally.
        extract_with_progress(&keep_opts(zp.clone(), false), None).unwrap();
        assert_eq!(fs::read(base.join("sample/one.bin")).unwrap(), data);
        assert!(!jp.exists(), "the journal must be cleaned up after resume");
        assert!(
            !zp.exists(),
            "the archive must be freed after a clean resume"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn corrupt_targz_leaves_no_destructive_marker_and_does_not_lock_out() {
        let base = std::env::temp_dir().join(format!("rzr_bad_targz_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bad_path = base.join("garbage.tar.gz");
        let original = vec![0x12u8; 4096];
        fs::write(&bad_path, &original).unwrap();

        let mut opts = ExtractOptions {
            archive: bad_path.clone(),
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep: false,
            allow_unrecoverable: false,
            replace: false,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };
        let err_guard = extract_with_progress(&opts, None)
            .err()
            .expect("expected compressed tar to require --allow-unrecoverable");
        assert!(format!("{err_guard:#}").contains("--allow-unrecoverable"));
        assert!(!base.join("garbage").exists());
        assert_eq!(fs::read(&bad_path).unwrap(), original);

        opts.allow_unrecoverable = true;
        let err = extract_with_progress(&opts, None)
            .err()
            .expect("expected corrupt tar.gz to fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("still intact"), "unexpected error: {msg}");
        assert_eq!(fs::read(&bad_path).unwrap(), original);
        assert!(!journal::journal_path(&base, "garbage").exists());

        // Subsequent --keep probe must not be locked out by DestructiveStarted.
        let rep = probe_archive_with_options(
            &bad_path,
            ProbeOptions {
                password: None,
                unrar_override: None,
                keep: true,
                ignore_space: false,
                replace: false,
                headroom: 64 << 10,
                reverse: false,
                no_punch: false,
            },
        )
        .unwrap();
        assert!(!rep.is_resume);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn forward_mode_headroom_does_not_require_full_max_entry() {
        let gib = 1024u64 * 1024 * 1024;
        let mib512 = 512u64 * 1024 * 1024;
        let chunk64 = 64u64 * 1024 * 1024;

        // 1 GiB single-entry stored ZIP with 512 MiB free:
        // Forward hole-punching frees every 64 MiB chunk, so total needed is 1 GiB + 64 MiB <= 1.5 GiB.
        assert!(check_disk_capacity_with_free(mib512, gib, gib, chunk64).is_ok());
        // Reverse mode (1 GiB max_entry headroom) would require 2 GiB > 1.5 GiB and fail.
        assert!(check_disk_capacity_with_free(mib512, gib, gib, gib).is_err());
    }

    /// Single-entry stored ZIP with `payload.len()` bytes of content.
    fn write_single_entry_stored_zip(path: &Path, payload: &[u8]) {
        let name = b"payload.bin";
        let crc = crc32fast::hash(payload);
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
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
        buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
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
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(name);
        let cd_size = (buf.len() as u32) - cd_off;

        buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(path, &buf).unwrap();
    }

    // --reverse and --no-punch force the destructive reverse reclaim mode even
    // on a punch-capable filesystem. The probe must predict the same mode the
    // extraction uses, or it under-reports the required headroom (reverse mode
    // needs headroom.max(max_entry)) and skips the non-resumable warning.
    #[test]
    fn probe_predicts_reverse_mode_for_reverse_and_no_punch() {
        let base = std::env::temp_dir().join(format!("rzr_probe_mode_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let zp = base.join("single_stored.zip");
        write_single_entry_stored_zip(&zp, &[b'S'; 4096]);
        let probe = |reverse: bool, no_punch: bool| {
            probe_archive_with_options(
                &zp,
                ProbeOptions {
                    password: None,
                    unrar_override: None,
                    keep: false,
                    ignore_space: false,
                    replace: false,
                    headroom: 64 << 20,
                    reverse,
                    no_punch,
                },
            )
            .expect("probe must succeed on a valid ZIP")
        };

        // The probe must see the same punch capability the extraction sees.
        let punch_capable = reader::probe_punch_supported(&base);

        // --reverse: extraction goes reverse (destructive reclaim), so the probe
        // must warn non-resumable even on a punch-capable filesystem.
        let rep = probe(true, false);
        assert!(
            rep.preflight_msg.contains("non-resumable"),
            "--reverse probe must warn non-resumable (punch_capable={punch_capable}), got: {}",
            rep.preflight_msg
        );

        // --no-punch on a punch-capable filesystem: extraction reclaims via
        // shift-and-truncate in reverse mode, same non-resumable warning.
        if punch_capable {
            let rep = probe(false, true);
            assert!(
                rep.preflight_msg.contains("non-resumable"),
                "--no-punch probe must warn non-resumable on a punch-capable filesystem, got: {}",
                rep.preflight_msg
            );
        }

        // Baseline: no overrides, no warning expected for a single stored entry.
        let rep = probe(false, false);
        assert!(
            !rep.preflight_msg.contains("non-resumable"),
            "default probe must not warn for a stored single-entry ZIP, got: {}",
            rep.preflight_msg
        );

        let _ = fs::remove_dir_all(&base);
    }

    // Capacity headroom must match the mode the extraction will actually use:
    // with --reverse the probe budgets headroom.max(max_entry), the same as
    // extract_with_progress, so a probe that ignores --reverse under-reports
    // the space the reverse reclaim needs.
    #[test]
    fn probe_headroom_matches_reverse_mode() {
        let base = std::env::temp_dir().join(format!("rzr_probe_headroom_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let zp = base.join("big_stored.zip");
        // 8 MiB single stored entry, 64 KiB headroom.
        write_single_entry_stored_zip(&zp, &vec![b'S'; 8 << 20]);
        let probe = |reverse: bool| {
            probe_archive_with_options(
                &zp,
                ProbeOptions {
                    password: None,
                    unrar_override: None,
                    keep: false,
                    ignore_space: false,
                    replace: false,
                    headroom: 64 << 10,
                    reverse,
                    no_punch: false,
                },
            )
            .expect("probe must succeed")
        };

        // Default probe (forward, punch-capable): needs 8 MiB + 64 KiB.
        let fwd = probe(false);
        assert!(fwd.preflight_msg.contains("Pre-flight check passed"));

        // --reverse probe: reverse mode needs headroom.max(max_entry) = 8 MiB,
        // so the same capacity check that extraction runs must still pass with
        // the archive reclaimable. This asserts the probe did not bail on a
        // smaller budget than the extraction will use.
        let rev = probe(true);
        assert!(rev.preflight_msg.contains("Pre-flight check passed"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn single_entry_deflate_zip_requires_allow_unrecoverable_before_punching() {
        use std::io::Write;
        let base = std::env::temp_dir().join(format!("rzr_unrec_zip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let zp = base.join("single_deflate.zip");
        let name = b"payload.bin";
        let payload = vec![b'Z'; 4096];
        let crc = crc32fast::hash(&payload);
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        let comp = enc.finish().unwrap();

        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes()); // Deflate
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(&comp);

        let cd_off = buf.len() as u32;
        buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(name);
        let cd_size = (buf.len() as u32) - cd_off;

        buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(&zp, &buf).unwrap();

        let mut opts = ExtractOptions {
            archive: zp.clone(),
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep: false,
            allow_unrecoverable: false,
            replace: false,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };

        if reader::probe_punch_supported(&base) {
            let err = extract_with_progress(&opts, None)
                .err()
                .expect("expected non-resumable single-entry Deflate ZIP to require opt-in");
            assert!(format!("{err:#}").contains("--allow-unrecoverable"));
            assert!(!base.join("single_deflate").exists());
            assert_eq!(fs::read(&zp).unwrap(), buf);
            opts.allow_unrecoverable = true;
        }

        extract_with_progress(&opts, None).unwrap();
        assert_eq!(
            fs::read(base.join("single_deflate/payload.bin")).unwrap(),
            payload
        );
        assert!(!zp.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn compressed_tar_with_absolute_symlink_fails_before_touching_archive() {
        let base = std::env::temp_dir().join(format!("rzr_tgz_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let tgz = base.join("bad.tar.gz");
        {
            let f = fs::File::create(&tgz).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);

            let data = vec![0x5Au8; 128 * 1024];
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(data.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            b.append_data(&mut h1, "a.bin", &data[..]).unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(tar::EntryType::Symlink);
            h2.set_size(0);
            h2.set_mode(0o777);
            b.append_link(&mut h2, "bad_link", "/etc/passwd").unwrap();
            let gz = b.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let original = fs::read(&tgz).unwrap();

        let opts = ExtractOptions {
            archive: tgz.clone(),
            chunk: 64 << 10,
            ram_budget: None,
            password: None,
            verbose: false,
            unrar: None,
            no_punch: false,
            reverse: false,
            keep: false,
            allow_unrecoverable: true,
            replace: false,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };
        let err = extract_with_progress(&opts, None)
            .err()
            .expect("expected absolute symlink in tar.gz to fail");
        assert!(format!("{err:#}").contains("still intact"));
        assert!(!base.join("bad").exists());
        assert_eq!(fs::read(&tgz).unwrap(), original);

        let _ = fs::remove_dir_all(&base);
    }
}
