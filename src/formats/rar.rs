//! RAR (single, raw-split `.rar.001`, or native multi-volume `.partN.rar` / `.r00`)
//! extraction via the external `unrar` CLI.
//!
//! * Native multi-volume sets (`.part1.rar`, `.r00`) are passed directly to `unrar`; we monitor
//!   both `stdout` and `stderr`, deleting a finished volume only when `unrar` moves to the next
//!   one **and** no `stderr` error (such as wrong password / CRC error) has occurred.
//! * Raw byte-split sets (`.rar.001`, `.rar.002`, …) and single `.rar` files are streamed from
//!   `VolumeReader` into `unrar x -si -op<out>`, giving O(1) mid-file hole punching and seamless
//!   `.rar.001` reassembly.

use crate::formats::names::Style;
use crate::io::progress::ProgressReporter;
use crate::io::reader::VolumeReader;
use crate::{ProgressEvent, fmt_bytes};
use anyhow::{Context, Result, bail};
use crossbeam_channel::Sender;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

fn is_unrar_error_line(line: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "Incorrect password",
        "Checksum error",
        "CRC failed",
        "Corrupt",
        "Unexpected end of archive",
        "Cannot open",
        "Write error",
        "Read error",
        "No files to extract",
        "Total errors:",
    ];
    PATTERNS.iter().any(|p| line.contains(p))
}

fn spawn_stderr_watcher(
    mut stderr: std::process::ChildStderr,
    saw_error: Arc<AtomicBool>,
    wrong_pw: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        // Read raw chunks instead of waiting for '\n' because unrar often emits
        // `\rIncorrect password for ...` without a trailing newline right away.
        let mut buf = [0u8; 4096];
        let mut tail = String::new();
        loop {
            match stderr.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    eprint!("{chunk}");
                    tail.push_str(&chunk);
                    if tail.contains("Incorrect password") {
                        wrong_pw.store(true, Ordering::Release);
                        saw_error.store(true, Ordering::Release);
                    } else if is_unrar_error_line(&tail) {
                        saw_error.store(true, Ordering::Release);
                    }
                    if tail.len() > 512 {
                        let keep = tail.len() - 256;
                        let cut = tail.ceil_char_boundary(keep);
                        tail.drain(..cut);
                    }
                }
            }
        }
    })
}

fn base_cmd(unrar: &Path, password: Option<&str>) -> Command {
    let mut cmd = Command::new(unrar);
    cmd.arg("x").arg("-o+");
    match password {
        Some(p) => cmd.arg(format!("-p{p}")),
        None => cmd.arg("-p-"), // never block on an interactive password prompt
    };
    cmd
}

fn spawn_unrar(cmd: &mut Command, unrar: &Path) -> Result<Child> {
    cmd.spawn().with_context(|| {
        format!(
            "could not start '{}'\n(install unrar, or point to it with --unrar PATH)",
            unrar.display()
        )
    })
}

/// Kills and reaps the `unrar` child if the owning function returns early
/// (via `?` or panic) before its normal `wait()`, so unrar never keeps
/// extracting after an error has been reported. Call `disarm()` after the
/// normal wait to disable this.
struct UnrarGuard {
    child: Option<Child>,
    stop_feed: Option<Arc<AtomicBool>>,
}

impl UnrarGuard {
    /// Wait for unrar to exit after a normal run. Returns an error instead of
    /// panicking if the child is already gone (disarmed or reaped).
    fn wait(&mut self) -> Result<ExitStatus> {
        let Some(child) = self.child.as_mut() else {
            bail!("unrar child already reaped");
        };
        Ok(child.wait()?)
    }

    /// Kill unrar so it stops extracting at once. The child stays in place:
    /// the normal-path wait() or the Drop guard reaps it. Killing a child
    /// that already exited, or a disarmed guard, is a no-op.
    fn kill(&mut self) -> Result<()> {
        if let Some(child) = self.child.as_mut() {
            child.kill()?;
        }
        Ok(())
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

impl Drop for UnrarGuard {
    fn drop(&mut self) {
        if let Some(f) = &self.stop_feed {
            f.store(true, Ordering::Release);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub fn parse_unrar_lt_size(output: &str) -> u64 {
    let mut total = 0u64;
    let mut is_file = false;
    let mut split_before = false;
    let mut cur_size: Option<u64> = None;

    let flush = |is_file: &mut bool,
                 split_before: &mut bool,
                 cur_size: &mut Option<u64>,
                 total: &mut u64| {
        if *is_file
            && !*split_before
            && let Some(sz) = *cur_size
        {
            *total = total.saturating_add(sz);
        }
        *is_file = false;
        *split_before = false;
        *cur_size = None;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut is_file, &mut split_before, &mut cur_size, &mut total);
            continue;
        }
        if let Some(rest) = line.strip_prefix("Type:") {
            is_file = rest.trim().eq_ignore_ascii_case("File");
        } else if let Some(rest) = line.strip_prefix("Size:") {
            if let Ok(sz) = rest.trim().parse::<u64>() {
                cur_size = Some(sz);
            }
        } else if let Some(rest) = line.strip_prefix("Flags:")
            && rest.to_ascii_lowercase().contains("split before")
        {
            split_before = true;
        }
    }
    flush(&mut is_file, &mut split_before, &mut cur_size, &mut total);
    total
}

fn first_encrypted_file(output: &str) -> Option<(String, u64)> {
    let mut name: Option<String> = None;
    let mut is_file = false;
    let mut size: Option<u64> = None;
    let mut encrypted = false;

    for raw_line in output.lines().chain(std::iter::once("")) {
        let line = raw_line.trim();
        if line.is_empty() {
            if is_file
                && encrypted
                && let Some(n) = name.take()
            {
                return Some((n, size.unwrap_or(u64::MAX)));
            }
            name = None;
            is_file = false;
            size = None;
            encrypted = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("Name:") {
            name = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("Type:") {
            is_file = rest.trim().eq_ignore_ascii_case("File");
        } else if let Some(rest) = line.strip_prefix("Size:") {
            size = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("Flags:") {
            encrypted = rest.contains("encrypted");
        }
    }
    None
}

/// Classify the result of `unrar t` for one entry. Only unrar's explicit
/// password marker counts as a wrong password; any other failure is surfaced
/// with its real message so a corrupt archive is not blamed on the password.
fn classify_unrar_test_result(success: bool, stdout: &str, stderr: &str) -> Result<()> {
    if stderr.contains("Incorrect password") || stdout.contains("Incorrect password") {
        bail!("incorrect password");
    }
    if !success {
        let msg = stderr.trim();
        if msg.is_empty() {
            bail!("unrar archive test failed without details");
        }
        bail!("unrar archive test failed: {msg}");
    }
    Ok(())
}

fn verify_rar_password(
    unrar: &Path,
    main: &Path,
    pw: &str,
    entry_name: &str,
    entry_size: u64,
) -> Result<()> {
    if entry_size <= crate::formats::sevenz::FULL_VERIFY_LIMIT {
        let out = Command::new(unrar)
            .arg("t")
            .arg(format!("-p{pw}"))
            .arg("-y")
            .arg(main)
            .arg(entry_name)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("could not start '{}'", unrar.display()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        return classify_unrar_test_result(out.status.success(), &stdout, &stderr);
    }

    let mut child = Command::new(unrar)
        .arg("p")
        .arg(format!("-p{pw}"))
        .arg("-y")
        .arg(main)
        .arg(entry_name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("could not start '{}'", unrar.display()))?;
    // Read the first decrypted byte. A byte means the password was accepted
    // and unrar started producing output; EOF without a byte means the probe
    // failed before producing any. Deliberately no -inul here: it suppresses
    // unrar's error messages and would hide the real failure.
    let probe = if let Some(mut stdout) = child.stdout.take() {
        let mut buf = [0u8; 1];
        stdout.read(&mut buf)
    } else {
        Ok(0)
    };
    let _ = child.kill();
    let out = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("Incorrect password") {
        bail!("incorrect password");
    }
    // A failed probe must surface the real reason (corrupt data, missing
    // volume, unreadable archive) instead of a false Ok.
    if !matches!(probe, Ok(1)) {
        let msg = stderr.trim();
        if msg.is_empty() {
            bail!("unrar password probe failed ({})", out.status);
        }
        bail!("unrar password probe failed: {msg}");
    }
    Ok(())
}

/// Inspect a `.rar` / `.part1.rar` / `.r00` archive with `unrar lt` to get total uncompressed size.
/// Returns `Ok(None)` for raw-split `.rar.001` streams where `unrar` cannot seek directly.
pub fn preflight_size(
    unrar: &Path,
    style: Style,
    main: &Path,
    password: Option<&str>,
) -> Result<Option<u64>> {
    if style == Style::RarNum {
        return Ok(None);
    }
    let mut cmd = Command::new(unrar);
    cmd.arg("lt");
    match password {
        Some(p) => cmd.arg(format!("-p{p}")),
        None => cmd.arg("-p-"),
    };
    cmd.arg(main).stdin(Stdio::null());
    let out = cmd.output().with_context(|| {
        format!(
            "could not start '{}'\n(install unrar, or point to it with --unrar PATH)",
            unrar.display()
        )
    })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("Incorrect password") || stdout.contains("Incorrect password") {
        bail!("incorrect password");
    }
    if !out.status.success() {
        let msg = stderr.trim();
        if msg.is_empty() {
            bail!("unrar pre-flight listing failed ({})", out.status);
        }
        bail!("unrar pre-flight listing failed: {msg}");
    }
    if let Some((enc_name, enc_size)) = first_encrypted_file(&stdout) {
        match password {
            None => bail!("archive is encrypted, a password is required"),
            Some(pw) => verify_rar_password(unrar, main, pw, &enc_name, enc_size)?,
        }
    }
    Ok(Some(parse_unrar_lt_size(&stdout)))
}

pub struct RarOpts<'a> {
    pub unrar: &'a Path,
    pub style: Style,
    pub main: &'a Path,
    pub vols: &'a [PathBuf],
    pub out: &'a Path,
    pub chunk: usize,
    pub allow_punch: bool,
    pub keep: bool,
    pub total_size: u64,
    pub password: Option<&'a str>,
    pub verbose: bool,
    pub progress_tx: Option<&'a Sender<ProgressEvent>>,
}

pub fn run(opts: RarOpts<'_>) -> Result<()> {
    if opts.style == Style::RarNum || opts.vols.len() == 1 {
        return run_streamed(&opts);
    }
    run_multivol(&opts)
}

/// Stream single `.rar` or raw-split `.rar.001..` through `VolumeReader` into `unrar x -si`.
fn run_streamed(opts: &RarOpts<'_>) -> Result<()> {
    let mut op_arg = OsString::from("-op");
    op_arg.push(opts.out.as_os_str());

    let mut cmd = base_cmd(opts.unrar, opts.password);
    cmd.arg("-si")
        .arg(op_arg)
        .arg("archive.rar")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = spawn_unrar(&mut cmd, opts.unrar)?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let saw_error = Arc::new(AtomicBool::new(false));
    let wrong_pw = Arc::new(AtomicBool::new(false));
    let err_handle = spawn_stderr_watcher(stderr, Arc::clone(&saw_error), Arc::clone(&wrong_pw));

    let stop_feed = Arc::new(AtomicBool::new(false));
    let stop_feed_thr = Arc::clone(&stop_feed);
    // Guard the child: any early return from here on (e.g. a stdout read error)
    // must not leave unrar extracting or the feeder punching the archive.
    let mut guard = UnrarGuard {
        child: Some(child),
        stop_feed: Some(Arc::clone(&stop_feed)),
    };
    let saw_err_feed = Arc::clone(&saw_error);
    let vols_owned = opts.vols.to_vec();
    let chunk = opts.chunk;
    let allow_punch = opts.allow_punch && !opts.keep;
    let keep = opts.keep;
    let total_size = opts.total_size;
    let has_pw = opts.password.is_some();

    let progress_tx = opts.progress_tx.cloned();
    let feeder = thread::spawn(move || -> io::Result<VolumeReader> {
        let mut rdr = if keep {
            VolumeReader::new_keep(vols_owned, chunk, total_size, true)
        } else {
            VolumeReader::new(vols_owned, chunk, allow_punch, total_size, true)
        };
        rdr.set_progress_tx(progress_tx);
        let mut first_pw_check = has_pw;
        loop {
            if stop_feed_thr.load(Ordering::Acquire) || saw_err_feed.load(Ordering::Acquire) {
                break;
            }
            // Drive the feeder off `fill_buf()`/`consume()` so the reader's
            // chunk buffer is written straight into unrar's stdin instead of
            // being copied into a second 1 MiB buffer first.
            let n = {
                let avail = rdr.fill_buf()?;
                if avail.is_empty() {
                    break;
                }
                // On the first read of a password-protected archive, feed
                // <= 64 KiB first (never triggers chunk reclaim) and give
                // unrar a brief moment to validate PBKDF2 on the first
                // header before advancing into chunk 2.
                let n = if first_pw_check {
                    avail.len().min(64 << 10)
                } else {
                    avail.len()
                };
                if let Err(e) = stdin.write_all(&avail[..n]) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(rdr);
                    }
                    return Err(e);
                }
                n
            };
            rdr.consume(n);
            if first_pw_check {
                first_pw_check = false;
                let _ = stdin.flush();
                thread::sleep(Duration::from_millis(120));
            }
        }
        drop(stdin);
        Ok(rdr)
    });

    let mut lines = BufReader::new(stdout);
    let mut all_ok = false;
    let mut raw = Vec::new();
    loop {
        raw.clear();
        if lines.read_until(b'\n', &mut raw)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        if opts.verbose {
            eprint!("{line}");
        }
        if line.contains("All OK") {
            all_ok = true;
        }
        if wrong_pw.load(Ordering::Acquire) {
            stop_feed.store(true, Ordering::Release);
            let _ = guard.kill();
            break;
        }
    }

    stop_feed.store(true, Ordering::Release);
    let status = guard.wait()?;
    guard.disarm();
    let _ = err_handle.join();
    let mut rdr = feeder
        .join()
        .map_err(|_| anyhow::anyhow!("RAR feeder thread panicked"))??;

    if !status.success() || saw_error.load(Ordering::Acquire) || !all_ok {
        let reason = if wrong_pw.load(Ordering::Acquire) {
            "incorrect password".to_string()
        } else if !status.success() {
            format!("unrar failed ({status})")
        } else {
            "unrar did not report 'All OK'".to_string()
        };
        if rdr.untouched() {
            bail!(
                "{reason}; extraction stopped before any part of the archive was freed (archive is still intact)"
            );
        }
        bail!(
            "{reason}; {} of the archive had already been freed, nothing further was deleted",
            fmt_bytes(rdr.freed_total)
        );
    }

    rdr.finish()?;
    Ok(())
}

/// Native multi-volume RAR (`.part1.rar`, `.r00`), watching `stdout` and `stderr`.
fn run_multivol(opts: &RarOpts<'_>) -> Result<()> {
    let mut out_arg = opts.out.as_os_str().to_owned();
    out_arg.push(std::path::MAIN_SEPARATOR_STR); // unrar needs trailing separator to treat as directory

    let mut cmd = base_cmd(opts.unrar, opts.password);
    cmd.arg(opts.main)
        .arg(out_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = spawn_unrar(&mut cmd, opts.unrar)?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    // Guard the child: any early return from here on (e.g. a failed volume
    // deletion) must not leave unrar running.
    let mut guard = UnrarGuard {
        child: Some(child),
        stop_feed: None,
    };

    let saw_error = Arc::new(AtomicBool::new(false));
    let wrong_pw = Arc::new(AtomicBool::new(false));
    let err_handle = spawn_stderr_watcher(stderr, Arc::clone(&saw_error), Arc::clone(&wrong_pw));

    let mut lines = BufReader::new(stdout);
    let mut current: Option<PathBuf> = None;
    // Volumes finished during the loop are recorded here and only deleted
    // after unrar exits successfully with `All OK`: deleting one on the
    // next volume's announcement would destroy the archive if the run then
    // fails on the next volume (e.g. a wrong password reported late).
    let mut finished: Vec<(PathBuf, u64)> = Vec::new();
    let mut all_ok = false;
    let mut read_bytes = 0u64;
    let mut freed_bytes = 0u64;
    let mut raw = Vec::new();
    let mut reporter = ProgressReporter::new(opts.progress_tx.cloned(), opts.total_size, 0);
    loop {
        raw.clear();
        // unrar redraws progress with \r / \b, so split on \n only and search inside the line
        if lines.read_until(b'\n', &mut raw)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        if opts.verbose {
            eprint!("{line}");
        }
        if wrong_pw.load(Ordering::Acquire) {
            let _ = guard.kill();
            break;
        }
        if let Some(i) = line.find("Extracting from") {
            let announced = line[i + "Extracting from".len()..].trim();
            match match_volume_name(opts.vols, announced) {
                Some(v) if current.as_ref() != Some(v) => {
                    // Poll for a stderr error during the grace period (so the
                    // previous volume's handle closes and any stderr line
                    // flushes) instead of sleeping the whole 500 ms blindly;
                    // exit early as soon as an error is reported.
                    let deadline = std::time::Instant::now() + Duration::from_millis(500);
                    while std::time::Instant::now() < deadline && !saw_error.load(Ordering::Acquire)
                    {
                        thread::sleep(Duration::from_millis(20));
                    }
                    if saw_error.load(Ordering::Acquire) {
                        if wrong_pw.load(Ordering::Acquire) {
                            let _ = guard.kill();
                        }
                        break;
                    }
                    if let Some(prev) = current.replace(v.clone()) {
                        let vol_idx = opts
                            .vols
                            .iter()
                            .position(|x| *x == prev)
                            .map_or(0, |i| i + 1);
                        let sz = std::fs::metadata(&prev).map_or(0, |m| m.len());
                        read_bytes += sz;
                        if !opts.keep {
                            eprintln!(
                                "  [{}/{}] finished {}, pending deletion",
                                vol_idx,
                                opts.vols.len(),
                                prev.display()
                            );
                            finished.push((prev, sz));
                        }
                        reporter.report(read_bytes, freed_bytes);
                    }
                }
                Some(_) => {}
                None => {
                    eprintln!(
                        "warning: unrar mentioned a volume that is not in the set: {announced}"
                    )
                }
            }
        }
        if line.contains("All OK") {
            all_ok = true;
        }
    }

    let status = guard.wait()?;
    guard.disarm();
    let _ = err_handle.join();

    if wrong_pw.load(Ordering::Acquire) {
        bail!("incorrect password; no volumes were deleted");
    }
    if !status.success() || saw_error.load(Ordering::Acquire) {
        bail!("unrar failed ({status}); no volumes were deleted");
    }
    if !all_ok {
        bail!("unrar exited successfully but never reported 'All OK'; no volumes were deleted");
    }
    // Success only: delete every finished volume recorded during the loop
    // plus the last one unrar was reading.
    if !opts.keep {
        for (prev, sz) in &finished {
            let msg = format!("deleting finished volume {}", prev.display());
            eprintln!("  {msg}");
            if let Some(tx) = opts.progress_tx {
                let _ = tx.try_send(ProgressEvent::Log(msg));
            }
            fs_remove(prev)?;
            freed_bytes += sz;
        }
        if let Some(last) = current {
            // Capture the size before removal; reading it afterwards would
            // report 0 for the final volume.
            let last_sz = std::fs::metadata(&last).map_or(0, |m| m.len());
            fs_remove(&last)?;
            freed_bytes += last_sz;
        }
    }
    reporter.finish(opts.total_size, freed_bytes);
    if !opts.keep {
        let left: Vec<_> = opts.vols.iter().filter(|v| v.exists()).collect();
        if !left.is_empty() {
            eprintln!(
                "warning: these volumes were not announced by unrar and were left in place: {left:?}"
            );
        }
    }
    Ok(())
}

fn match_volume_name<'a>(vols: &'a [PathBuf], announced: &str) -> Option<&'a PathBuf> {
    let fname = announced
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(announced);
    vols.iter().find(|v| {
        v.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(fname))
    })
}

fn fs_remove(p: &Path) -> Result<()> {
    let mut attempts = 0usize;
    loop {
        match std::fs::remove_file(p) {
            Ok(()) => return Ok(()),
            Err(e)
                if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied && attempts < 5 =>
            {
                attempts += 1;
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e).with_context(|| format!("failed to delete {}", p.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_line_detection() {
        assert!(is_unrar_error_line("Incorrect password for secret.bin"));
        assert!(is_unrar_error_line("Checksum error in payload.bin"));
        assert!(is_unrar_error_line("CRC failed in archive.rar"));
        assert!(is_unrar_error_line("Unexpected end of archive"));
        assert!(is_unrar_error_line("Total errors: 1"));
        assert!(!is_unrar_error_line("Extracting from game.part01.rar"));
        assert!(!is_unrar_error_line("All OK"));
    }

    #[test]
    fn volume_matching_is_case_insensitive() {
        let vols = vec![
            PathBuf::from("game.part01.rar"),
            PathBuf::from("game.part02.rar"),
        ];
        let hit = match_volume_name(&vols, r"D:\Games\GAME.PART02.RAR");
        assert_eq!(hit, Some(&vols[1]));
        assert_eq!(match_volume_name(&vols, "other.part01.rar"), None);
    }

    #[test]
    fn base_cmd_sets_password_flag_safely() {
        let cmd_no_pw = base_cmd(Path::new("unrar"), None);
        let args_no_pw: Vec<_> = cmd_no_pw
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args_no_pw, vec!["x", "-o+", "-p-"]);

        let cmd_pw = base_cmd(Path::new("unrar"), Some("s3cr3t"));
        let args_pw: Vec<_> = cmd_pw
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args_pw, vec!["x", "-o+", "-ps3cr3t"]);
    }

    #[test]
    fn parse_unrar_lt_size_sums_files_and_skips_continuations() {
        let sample = "\
Name: folder
Type: Directory

Name: a.bin
Type: File
Size: 1000
Flags: solid

Name: b.bin
Type: File
Size: 2500
Flags: split after

Name: b.bin
Type: File
Size: 2500
Flags: split before
";
        assert_eq!(parse_unrar_lt_size(sample), 3500);
    }

    #[test]
    fn fs_remove_deletes_file_and_errors_on_missing() {
        let tmp = std::env::temp_dir().join(format!("rzr_rar_rm_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"abc").unwrap();
        fs_remove(&tmp).unwrap();
        assert!(!tmp.exists());
        assert!(fs_remove(&tmp).is_err());
    }

    #[test]
    fn unrar_test_result_classification() {
        // An explicit password marker is the only wrong-password signal.
        let e = classify_unrar_test_result(false, "", "Incorrect password").unwrap_err();
        assert_eq!(format!("{e:#}"), "incorrect password");
        let e = classify_unrar_test_result(false, "Incorrect password", "").unwrap_err();
        assert_eq!(format!("{e:#}"), "incorrect password");

        // Any other failure must surface the real message, not a password claim.
        let e = classify_unrar_test_result(false, "", "ERRORS: checksum error").unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "unrar archive test failed: ERRORS: checksum error"
        );
        let e = classify_unrar_test_result(false, "", "   ").unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "unrar archive test failed without details"
        );

        // Success is success.
        assert!(classify_unrar_test_result(true, "No errors", "").is_ok());
    }

    // The >64 MiB probe streams one decrypted byte via `unrar p`. It must
    // surface real failures (corrupt data, unreadable archive) instead of a
    // false Ok, and still classify a wrong password as such. A fake `unrar`
    // mimics the real one: `-inul` suppresses all stderr messages, the exit
    // code is the real one, and a correct password produces stdout bytes.
    #[cfg(unix)]
    #[test]
    fn large_entry_password_probe_surfaces_failures() {
        let dir = std::env::temp_dir().join(format!("rzr_rar_probe_{}_large", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let script = write_fake_unrar(
            &dir,
            "fake_unrar.sh",
            r#"#!/bin/sh
INUL=0
PW=""
for a in "$@"; do
  case "$a" in
    -inul) INUL=1;;
    -p*) PW="${a#-p}";;
  esac
done
case "$PW" in
  *wrong*)
    if [ "$INUL" -eq 0 ]; then echo "Incorrect password for archive" >&2; fi
    exit 11;;
  *corrupt*)
    if [ "$INUL" -eq 0 ]; then echo "Checksum error in payload.bin" >&2; fi
    exit 13;;
  *)
    printf 'DECRYPTEDDATA'
    sleep 1
    exit 0;;
esac
"#,
        );

        let main = dir.join("archive.rar");
        std::fs::write(&main, b"placeholder").unwrap();

        // Above 64 MiB selects the streaming probe path.
        let big = 100 * 1024 * 1024;

        // A corrupt archive is a non-password failure. It must surface the
        // real reason, not return a false Ok and not blame the password.
        let res =
            verify_rar_password_retrying_txtbsy(&script, &main, "corrupt", "payload.bin", big);
        assert!(
            res.is_err(),
            "corrupt archive must not return a false Ok from the >64 MiB probe"
        );
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("Checksum error"),
            "the real failure must surface: {msg}"
        );
        assert!(
            !msg.to_ascii_lowercase().contains("incorrect password"),
            "a corrupt archive must not be blamed on the password: {msg}"
        );

        // A wrong password must still be classified as a password error.
        let res = verify_rar_password_retrying_txtbsy(&script, &main, "wrong", "payload.bin", big);
        assert!(res.is_err(), "wrong password must fail the probe");
        assert_eq!(format!("{:#}", res.unwrap_err()), "incorrect password");

        // A correct password on a readable archive must pass.
        assert!(
            verify_rar_password_retrying_txtbsy(&script, &main, "good", "payload.bin", big).is_ok(),
            "correct password must pass the probe"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn run_multivol_kills_unrar_on_early_error() {
        let dir = std::env::temp_dir().join(format!("rzr_rar_orphan_{}.d", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("unrar.pid");
        let fake = write_fake_unrar(
            &dir,
            "fake-unrar.sh",
            &format!(
                "#!/bin/sh\necho \"$$\" > {}\necho \"Extracting from vol1.rar\"\necho \"Extracting from vol2.rar\"\nexec sleep 10\n",
                pidfile.display()
            ),
        );

        let vol1 = dir.join("vol1.rar");
        let vol2 = dir.join("vol2.rar");
        let vols = vec![vol1, vol2];
        let out = dir.join("out");
        let opts = RarOpts {
            unrar: &fake,
            style: Style::RarPart,
            main: &vols[0],
            vols: &vols,
            out: &out,
            chunk: 1 << 20,
            allow_punch: false,
            keep: false,
            total_size: 0,
            password: None,
            verbose: false,
            progress_tx: None,
        };

        // vol1.rar does not exist on disk, so deleting it once unrar announces
        // vol2 fails and run_multivol returns early. The unrar child must be
        // killed and reaped by then, not left running.
        let res = run_multivol_retrying_txtbsy(&opts);
        assert!(
            res.is_err(),
            "run_multivol must fail when the finished volume cannot be deleted"
        );

        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("fake unrar wrote its pid")
            .trim()
            .parse()
            .expect("pid is a number");
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "unrar child (pid {pid}) must be killed and reaped when run_multivol returns early, but it is still running"
        );
    }

    // run_streamed's early-exit path (a stdout read error) drops the guard
    // without disarming it. That drop must kill and reap the unrar child and
    // flip the feeder's stop flag, so nothing keeps extracting or punching
    // after the error is reported.
    #[cfg(target_os = "linux")]
    #[test]
    fn unrar_guard_kills_and_stops_feeder_on_early_drop() {
        let dir = std::env::temp_dir().join(format!("rzr_rar_guard_{}.d", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("unrar.pid");
        let fake = write_fake_unrar(
            &dir,
            "fake-unrar.sh",
            &format!(
                "#!/bin/sh\necho \"$$\" > {}\nexec sleep 10\n",
                pidfile.display()
            ),
        );

        // Retry the spawn while a transient external writer holds the script
        // open for writing (ETXTBSY), the same race that flaked run_streamed.
        let child = loop {
            match Command::new(fake.as_path()).spawn() {
                Ok(c) => break c,
                Err(e) => {
                    let wrapped = anyhow::Error::new(e);
                    if is_txtbsy(&wrapped) {
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    panic!("could not start fake unrar: {wrapped:#}");
                }
            }
        };
        let stop_feed = Arc::new(AtomicBool::new(false));
        let guard = UnrarGuard {
            child: Some(child),
            stop_feed: Some(Arc::clone(&stop_feed)),
        };

        // Give the script a moment to write its pid, then simulate the early
        // return: the guard drops without disarm().
        for _ in 0..200 {
            if pidfile.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("fake unrar wrote its pid")
            .trim()
            .parse()
            .expect("pid is a number");
        drop(guard);

        std::fs::remove_dir_all(&dir).ok();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the unrar child (pid {pid}) must be killed and reaped when the guard drops early, but it is still running"
        );
        assert!(
            stop_feed.load(Ordering::Acquire),
            "dropping the guard must flip the feeder stop flag"
        );
    }

    // The guard's Deref used to panic ("unrar child already reaped") if a
    // method was called after disarm(). Explicit methods must degrade
    // gracefully instead: wait errors, kill is a no-op.
    #[cfg(unix)]
    #[test]
    fn unrar_guard_methods_after_disarm_do_not_panic() {
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let mut guard = UnrarGuard {
            child: Some(child),
            stop_feed: None,
        };
        let status = guard.wait().unwrap();
        assert!(status.success());
        guard.disarm();

        assert!(
            guard.wait().is_err(),
            "wait on a disarmed guard must return an error, not panic"
        );
        assert!(
            guard.kill().is_ok(),
            "kill on a disarmed guard must be a no-op, not a panic"
        );
    }

    // The fake-unrar spawn can transiently race with a writer holding the
    // script open: execve then fails with ETXTBSY ("Text file busy", os
    // error 26). The wrong-password test hit this once in CI even though its
    // own write handle is closed before the spawn (an external process on the
    // runner held the file). Harden the harness two ways: create the script
    // atomically (write to a temp name, set the exec bit, rename into place,
    // so no partial script is ever visible and a stale inode cannot be exec'd)
    // and retry the run a bounded number of times while the spawn error is
    // ETXTBSY. Any other error, or persistent ETXTBSY, still fails the test.
    #[cfg(unix)]
    const ETXTBSY: i32 = 26;

    #[cfg(unix)]
    fn write_fake_unrar(dir: &Path, name: &str, content: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let tmp = dir.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, content).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let final_path = dir.join(name);
        std::fs::rename(&tmp, &final_path).unwrap();
        final_path
    }

    #[cfg(unix)]
    fn is_txtbsy(err: &anyhow::Error) -> bool {
        err.chain().any(|e| {
            e.downcast_ref::<io::Error>()
                .and_then(|io_err| io_err.raw_os_error())
                == Some(ETXTBSY)
        })
    }

    // Bounded ETXTBSY retry shared by every fake-unrar test entry point: the
    // spawn can transiently fail with ETXTBSY while a previous test's child
    // is still being reaped.
    #[cfg(unix)]
    fn retrying_txtbsy(mut f: impl FnMut() -> Result<()>) -> Result<()> {
        let mut res = f();
        let mut attempts = 0;
        loop {
            let retry = res.as_ref().err().is_some_and(is_txtbsy) && attempts < 10;
            if !retry {
                return res;
            }
            attempts += 1;
            thread::sleep(Duration::from_millis(100));
            res = f();
        }
    }

    #[cfg(target_os = "linux")]
    fn run_streamed_retrying_txtbsy(opts: &RarOpts<'_>) -> Result<()> {
        retrying_txtbsy(|| run_streamed(opts))
    }

    #[cfg(target_os = "linux")]
    fn run_multivol_retrying_txtbsy(opts: &RarOpts<'_>) -> Result<()> {
        retrying_txtbsy(|| run_multivol(opts))
    }

    // Same bounded retry for the >64 MiB password probe, whose first
    // fallible step is also the unrar spawn.
    #[cfg(unix)]
    fn verify_rar_password_retrying_txtbsy(
        unrar: &Path,
        main: &Path,
        pw: &str,
        entry_name: &str,
        entry_size: u64,
    ) -> Result<()> {
        retrying_txtbsy(|| verify_rar_password(unrar, main, pw, entry_name, entry_size))
    }

    // A wrong password must stop unrar quickly, reap it, and leave the
    // archive untouched. Exercises run_streamed end to end with the child
    // and the feeder thread alive.
    #[cfg(target_os = "linux")]
    #[test]
    fn run_streamed_kills_unrar_and_keeps_archive_on_wrong_password() {
        let dir = std::env::temp_dir().join(format!("rzr_rar_streamed_{}.d", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("unrar.pid");
        let fake = write_fake_unrar(
            &dir,
            "fake-unrar.sh",
            &format!(
                "#!/bin/sh\necho \"$$\" > {}\necho \"Incorrect password for payload.bin\" >&2\nsleep 0.5\necho \"extracting\"\nexec sleep 10\n",
                pidfile.display()
            ),
        );

        let vol = dir.join("archive.rar");
        let data = vec![7u8; 4096];
        std::fs::write(&vol, &data).unwrap();
        let vols = vec![vol.clone()];
        let out = dir.join("out");
        let opts = RarOpts {
            unrar: &fake,
            style: Style::RarOld,
            main: &vol,
            vols: &vols,
            out: &out,
            chunk: 1 << 20,
            allow_punch: false,
            keep: false,
            total_size: data.len() as u64,
            password: Some("wrong"),
            verbose: false,
            progress_tx: None,
        };

        let res = run_streamed_retrying_txtbsy(&opts);
        assert!(res.is_err(), "a wrong password must fail run_streamed");
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("incorrect password"),
            "the failure must be classified as a wrong password: {msg}"
        );

        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("fake unrar wrote its pid")
            .trim()
            .parse()
            .expect("pid is a number");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the unrar child (pid {pid}) must be killed and reaped, but it is still running"
        );
        assert!(
            std::fs::read(&vol).is_ok_and(|kept| kept == data),
            "the archive must be byte-identical after a wrong password"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // Deterministic repro of the one-off CI failure on the wrong-password
    // test: a writer thread holds the fake script open for writing while
    // run_streamed spawns it, so execve fails with ETXTBSY ("Text file
    // busy", os error 26), exactly like it did on the runner. The test's own
    // write handle is closed before the spawn, so an external transient
    // writer is the only possible source. The hardened harness must ride out
    // the window and still complete the wrong-password flow.
    #[cfg(target_os = "linux")]
    #[test]
    fn run_streamed_survives_transient_txtbsy_on_unrar_spawn() {
        use std::sync::mpsc;

        let dir = std::env::temp_dir().join(format!("rzr_rar_txtbsy_{}.d", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("unrar.pid");
        let fake = write_fake_unrar(
            &dir,
            "fake-unrar.sh",
            &format!(
                "#!/bin/sh\necho \"$$\" > {}\necho \"Incorrect password for payload.bin\" >&2\nsleep 0.5\necho \"extracting\"\nexec sleep 10\n",
                pidfile.display()
            ),
        );

        // Hold the script open for writing until the spawn attempts have run
        // their window, then close it.
        let (opened_tx, opened_rx) = mpsc::channel();
        let fake_w = fake.clone();
        let writer = thread::spawn(move || {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&fake_w)
                .unwrap();
            opened_tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(250));
            drop(f);
        });
        opened_rx.recv().unwrap(); // the script is now open for writing elsewhere

        let vol = dir.join("archive.rar");
        let data = vec![7u8; 4096];
        std::fs::write(&vol, &data).unwrap();
        let vols = vec![vol.clone()];
        let out = dir.join("out");
        let opts = RarOpts {
            unrar: &fake,
            style: Style::RarOld,
            main: &vol,
            vols: &vols,
            out: &out,
            chunk: 1 << 20,
            allow_punch: false,
            keep: false,
            total_size: data.len() as u64,
            password: Some("wrong"),
            verbose: false,
            progress_tx: None,
        };

        let res = run_streamed_retrying_txtbsy(&opts);
        writer.join().unwrap();
        assert!(res.is_err(), "a wrong password must fail run_streamed");
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("incorrect password"),
            "the harness must ride out the ETXTBSY window and still classify the wrong password: {msg}"
        );

        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("fake unrar wrote its pid")
            .trim()
            .parse()
            .expect("pid is a number");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the unrar child (pid {pid}) must be killed and reaped, but it is still running"
        );
        assert!(
            std::fs::read(&vol).is_ok_and(|kept| kept == data),
            "the archive must be byte-identical after a wrong password"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
