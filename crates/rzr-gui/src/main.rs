#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use crossbeam_channel::{Receiver, TryRecvError, bounded};
use gpui::{
    App, Bounds, ClipboardItem, Context, ExternalPaths, FocusHandle, Focusable, FontWeight,
    KeyDownEvent, MouseButton, PathPromptOptions, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, relative, rgb, size,
};
use gpui_platform::application;
use mimalloc::MiMalloc;
use rzr::{
    ExtractOptions, ProbeOptions, ProbeReport, ProgressEvent, Summary, fmt_bytes,
    probe_archive_with_options,
};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// Decode console output from a child process (reg.exe) that writes in the
/// current OEM codepage, not UTF-8. `decode_oem` maps OEM bytes to UTF-8;
/// the Windows build plugs in MultiByteToWideChar(CP_OEMCP). Reading OEM
/// bytes as UTF-8 mangles non-ASCII paths (e.g. C:\Users\Ünicode\...).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn decode_console_output(bytes: &[u8], decode_oem: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    String::from_utf8_lossy(&decode_oem(bytes)).into_owned()
}

#[cfg(target_os = "windows")]
fn decode_oem_cp(bytes: &[u8]) -> Vec<u8> {
    const CP_OEMCP: u32 = 1;
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_string: *const u8,
            cch_multi_byte: i32,
            lp_wide_char_string: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }

    if bytes.is_empty() {
        return Vec::new();
    }
    // First pass: how many UTF-16 units the conversion needs.
    let needed = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return bytes.to_vec();
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` has room for `needed` units and `bytes` is a valid buffer.
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return bytes.to_vec();
    }
    wide.truncate(written as usize);
    String::from_utf16_lossy(&wide).into_bytes()
}

#[cfg(target_os = "windows")]
mod win_shell {
    use crate::{decode_console_output, decode_oem_cp};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Output};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ARCHIVE_EXTS: &[&str] = &[
        ".zip", ".z01", ".001", ".rar", ".r00", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz",
        ".tbz2", ".xz", ".txz", ".lzma", ".tlz", ".zst", ".tzst",
    ];

    fn reg_cmd(args: &[&str]) -> std::io::Result<Output> {
        Command::new("reg.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(args)
            .output()
    }

    fn current_exe_clean() -> Option<String> {
        let p = std::env::current_exe().ok()?;
        let s = p.to_string_lossy();
        Some(s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned())
    }

    fn key_root(ext: &str) -> String {
        format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\RZR")
    }

    fn key_cmd(ext: &str) -> String {
        format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\RZR\command")
    }

    fn query_reg_sz(key: &str, value_flag: &str) -> Option<String> {
        let out = reg_cmd(&["query", key, value_flag]).ok()?;
        if !out.status.success() {
            return None;
        }
        // reg.exe writes console output in the current OEM codepage; decode
        // it so non-ASCII paths survive the round trip.
        let text = decode_console_output(&out.stdout, decode_oem_cp);
        for line in text.lines() {
            if let Some((_, rest)) = line.split_once("REG_SZ") {
                return Some(rest.trim().to_owned());
            }
        }
        None
    }

    fn parse_exe_from_command(cmd: &str) -> Option<String> {
        let trimmed = cmd.trim();
        if let Some(after_q) = trimmed.strip_prefix('"') {
            after_q.split('"').next().map(str::to_owned)
        } else {
            trimmed.split_whitespace().next().map(str::to_owned)
        }
    }

    fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
        let mut it = v.trim().split('.');
        let maj = it.next()?.parse().ok()?;
        let min = it.next()?.parse().ok()?;
        let pat = it.next()?.parse().ok()?;
        Some((maj, min, pat))
    }

    pub fn install() -> Result<(), String> {
        let exe = current_exe_clean()
            .ok_or_else(|| "could not determine rzr-gui executable path".to_owned())?;
        let cmd_val = format!("\"{exe}\" \"%1\"");
        let ver = env!("CARGO_PKG_VERSION");

        for ext in ARCHIVE_EXTS {
            let root = key_root(ext);
            let cmd_k = key_cmd(ext);
            let checks = [
                reg_cmd(&[
                    "add",
                    &root,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    "Open with RZR",
                    "/f",
                ]),
                reg_cmd(&["add", &root, "/v", "Icon", "/t", "REG_SZ", "/d", &exe, "/f"]),
                reg_cmd(&[
                    "add", &root, "/v", "Version", "/t", "REG_SZ", "/d", ver, "/f",
                ]),
                reg_cmd(&["add", &cmd_k, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f"]),
            ];
            for res in checks {
                match res {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        let _ = uninstall();
                        return Err(decode_console_output(&o.stderr, decode_oem_cp)
                            .trim()
                            .to_owned());
                    }
                    Err(e) => {
                        let _ = uninstall();
                        return Err(e.to_string());
                    }
                }
            }
        }
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        for ext in ARCHIVE_EXTS {
            let root = key_root(ext);
            let _ = reg_cmd(&["delete", &root, "/f"]);
        }
        Ok(())
    }

    /// Keep existing context menu pointed at the latest `rzr-gui.exe` if moved or upgraded.
    pub fn sync_if_installed() -> bool {
        let Some(cmd_raw) = query_reg_sz(&key_cmd(".zip"), "/ve") else {
            return false;
        };
        let Some(cur_exe) = current_exe_clean() else {
            return true;
        };
        let reg_exe = parse_exe_from_command(&cmd_raw).unwrap_or_default();
        let missing_old = !reg_exe.is_empty() && !Path::new(&reg_exe).is_file();
        let reg_ver = reg_cmd(&["query", &key_root(".zip"), "/v", "Version"])
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                decode_console_output(&o.stdout, decode_oem_cp)
                    .lines()
                    .find_map(|l| l.split_once("REG_SZ").map(|(_, r)| r.trim().to_owned()))
            })
            .unwrap_or_default();
        let is_newer = parse_semver(env!("CARGO_PKG_VERSION")) > parse_semver(&reg_ver);
        if (missing_old || (reg_exe != cur_exe && is_newer)) && install().is_err() {
            return true;
        }
        true
    }
}

const CHUNK_PRESETS: &[(&str, usize)] = &[
    ("64 MiB", 64 << 20),
    ("128 MiB", 128 << 20),
    ("256 MiB", 256 << 20),
    ("512 MiB", 512 << 20),
];

const RAM_PRESETS: &[(&str, Option<u64>)] = &[
    ("Auto", None),
    ("256 MiB", Some(256 << 20)),
    ("512 MiB", Some(512 << 20)),
    ("1 GiB", Some(1 << 30)),
    ("2 GiB", Some(2 << 30)),
];

fn prefs_path() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("rzr").join("gui.cfg"))
}

const DROP_HINT: &str =
    "Drop any archive volume here (.zip, .z01, .part1.rar, .7z, .tar.zst) or click Browse";

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// How a failure message relates to the archive password. Drives whether the
/// password modal opens and how the failure is worded.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum PwHint {
    /// Not a password-related failure.
    None,
    /// The password is required or was explicitly rejected; prompt for re-entry.
    Retry,
    /// A decode failure that may or may not be password-related; prompt for
    /// re-entry without asserting the password is wrong.
    Ambiguous,
}

fn classify_pw_error(msg: &str) -> PwHint {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("incorrect password")
        || lower.contains("wrong password")
        || lower.contains("password is required")
    {
        PwHint::Retry
    } else if lower.contains("password may be incorrect") {
        PwHint::Ambiguous
    } else {
        PwHint::None
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Stage {
    Idle,
    Probing,
    Ready,
    ConfirmDelete,
    ConfirmUnrecoverable,
    Extracting,
    Done,
    Error,
}

struct RzrApp {
    focus_handle: FocusHandle,
    password_focused: bool,
    selected_archive: Option<PathBuf>,
    probe: Option<ProbeReport>,
    probe_epoch: u64,
    password: String,
    pw_cursor: usize,
    pw_anchor: Option<usize>,
    show_password: bool,
    show_password_modal: bool,
    pw_verified_by_probe: bool,
    password_error: Option<String>,
    chunk_idx: usize,
    ram_idx: usize,
    reverse: bool,
    no_punch: bool,
    keep: bool,
    replace: bool,
    allow_unrecoverable: bool,
    context_menu: bool,
    context_menu_busy: bool,
    stage: Stage,
    status_text: String,
    logs: Vec<String>,
    read_bytes: u64,
    total_bytes: u64,
    freed_bytes: u64,
    speed_bps: f64,
    summary: Option<Summary>,
    hover_hint: Option<&'static str>,
}

impl RzrApp {
    fn save_prefs(&self) {
        let Some(path) = prefs_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "chunk_idx={}\nram_idx={}\nreverse={}\nno_punch={}\nkeep={}\n",
            self.chunk_idx, self.ram_idx, self.reverse, self.no_punch, self.keep,
        );
        let _ = fs::write(path, body);
    }

    fn new(initial_archive: Option<PathBuf>, cx: &mut Context<Self>) -> Self {
        let mut chunk_idx = 0usize;
        let mut ram_idx = 0usize;
        let mut reverse = false;
        let mut no_punch = false;
        let mut keep = false;

        if let Some(path) = prefs_path()
            && let Ok(text) = fs::read_to_string(path)
        {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "chunk_idx" => {
                            if let Ok(i) = v.trim().parse::<usize>() {
                                chunk_idx = i.min(CHUNK_PRESETS.len() - 1);
                            }
                        }
                        "ram_idx" => {
                            if let Ok(i) = v.trim().parse::<usize>() {
                                ram_idx = i.min(RAM_PRESETS.len() - 1);
                            }
                        }
                        "reverse" => reverse = v.trim() == "true",
                        "no_punch" => no_punch = v.trim() == "true",
                        "keep" => keep = v.trim() == "true",
                        _ => {}
                    }
                }
            }
        }

        let mut app = Self {
            focus_handle: cx.focus_handle(),
            password_focused: false,
            selected_archive: initial_archive.clone(),
            probe: None,
            probe_epoch: 0,
            password: String::new(),
            pw_cursor: 0,
            pw_anchor: None,
            show_password: false,
            show_password_modal: false,
            pw_verified_by_probe: false,
            password_error: None,
            chunk_idx,
            ram_idx,
            reverse,
            no_punch,
            keep,
            replace: false,
            allow_unrecoverable: false,
            context_menu: false,
            context_menu_busy: false,
            stage: Stage::Idle,
            status_text: DROP_HINT.into(),
            logs: Vec::new(),
            read_bytes: 0,
            total_bytes: 0,
            freed_bytes: 0,
            speed_bps: 0.0,
            summary: None,
            hover_hint: None,
        };
        #[cfg(target_os = "windows")]
        cx.spawn(async move |this, cx| {
            let installed = cx
                .background_spawn(async { win_shell::sync_if_installed() })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.context_menu = installed;
                cx.notify();
            });
        })
        .detach();

        if let Some(path) = initial_archive {
            app.start_probe(path, cx);
        }
        app
    }

    fn set_hint(&mut self, hovered: bool, msg: &'static str, cx: &mut Context<Self>) {
        if hovered {
            self.hover_hint = Some(msg);
        } else if self.hover_hint == Some(msg) {
            self.hover_hint = None;
        }
        cx.notify();
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        if self.logs.len() > 6 {
            let excess = self.logs.len() - 6;
            self.logs.drain(..excess);
        }
    }

    fn pw_selection(&self) -> Option<(usize, usize)> {
        let anchor = self.pw_anchor?;
        if anchor == self.pw_cursor {
            None
        } else {
            Some((anchor.min(self.pw_cursor), anchor.max(self.pw_cursor)))
        }
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        if idx == 0 {
            return 0;
        }
        let mut i = idx.saturating_sub(1).min(self.password.len());
        while i > 0 && !self.password.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        if idx >= self.password.len() {
            return self.password.len();
        }
        let mut i = idx + 1;
        while i < self.password.len() && !self.password.is_char_boundary(i) {
            i += 1;
        }
        i
    }

    fn pw_delete_selection(&mut self) -> bool {
        if let Some((start, end)) = self.pw_selection() {
            self.password.drain(start..end);
            self.pw_cursor = start;
            self.pw_anchor = None;
            true
        } else {
            false
        }
    }

    fn pw_insert(&mut self, text: &str) {
        self.pw_delete_selection();
        let pos = self.pw_cursor.min(self.password.len());
        self.password.insert_str(pos, text);
        self.pw_cursor = pos + text.len();
        self.pw_anchor = None;
    }

    fn pw_move(&mut self, next: usize, extend_sel: bool) {
        if extend_sel {
            if self.pw_anchor.is_none() {
                self.pw_anchor = Some(self.pw_cursor);
            }
            self.pw_cursor = next;
            if self.pw_anchor == Some(self.pw_cursor) {
                self.pw_anchor = None;
            }
        } else {
            self.pw_cursor = next;
            self.pw_anchor = None;
        }
    }

    fn pw_copy(&self, cx: &mut Context<Self>) {
        let text = if let Some((start, end)) = self.pw_selection() {
            self.password[start..end].to_string()
        } else if !self.password.is_empty() {
            self.password.clone()
        } else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    fn pw_paste(&mut self, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
        {
            let clean = text.trim_end_matches(['\r', '\n']);
            if !clean.is_empty() {
                self.pw_insert(clean);
            }
        }
    }

    fn begin_probe(&mut self, path: PathBuf) -> u64 {
        if self.selected_archive.as_ref() != Some(&path) {
            self.password.clear();
            self.pw_cursor = 0;
            self.pw_anchor = None;
            self.password_focused = false;
            self.show_password_modal = false;
            self.pw_verified_by_probe = false;
            self.password_error = None;
            self.allow_unrecoverable = false;
        }
        self.selected_archive = Some(path.clone());
        self.probe = None;
        self.summary = None;
        self.read_bytes = 0;
        self.total_bytes = 0;
        self.freed_bytes = 0;
        self.speed_bps = 0.0;
        self.stage = Stage::Probing;
        self.status_text = format!("Inspecting {}...", path.display());
        self.probe_epoch = self.probe_epoch.wrapping_add(1);
        self.probe_epoch
    }

    fn start_probe(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.stage == Stage::Extracting {
            return;
        }
        let epoch = self.begin_probe(path.clone());
        let pw = (!self.password.is_empty()).then(|| self.password.clone());
        let keep = self.keep;
        let replace = self.replace;
        let reverse = self.reverse;
        let no_punch = self.no_punch;
        let headroom = CHUNK_PRESETS[self.chunk_idx].1 as u64;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_spawn(async move {
                    probe_archive_with_options(
                        &path,
                        ProbeOptions {
                            password: pw.as_deref(),
                            unrar_override: None,
                            keep,
                            ignore_space: false,
                            replace,
                            headroom,
                            reverse,
                            no_punch,
                        },
                    )
                })
                .await;

            let _ = this.update(cx, |this, cx| {
                this.on_probe_result(epoch, res, cx);
            });
        })
        .detach();
    }

    fn on_probe_result(
        &mut self,
        epoch: u64,
        res: anyhow::Result<ProbeReport>,
        cx: &mut Context<Self>,
    ) {
        // A newer probe was started while this one was running, so this result
        // is stale. Applying it would overwrite the current selection and could
        // extract the wrong archive and delete its volumes.
        if self.probe_epoch != epoch {
            return;
        }
        match res {
            Ok(report) => {
                let had_pw_modal = self.show_password_modal && !self.password.is_empty();
                self.total_bytes = report.total_size;
                self.status_text = report.preflight_msg.replace(
                    "pass --allow-unrecoverable or -k/--keep",
                    "confirm Unrecoverable at extraction time, or use Keep Archive",
                );
                self.push_log(format!(
                    "Detected {} ({}, {} volume(s))",
                    report.family_label,
                    fmt_bytes(report.total_size),
                    report.vols.len()
                ));
                if had_pw_modal {
                    if self.pw_verified_by_probe
                        || report.preflight_msg.contains("password verified")
                    {
                        self.push_log("PASSWORD IS CORRECT — TO PROCEED YOU MUST CONFIRM".into());
                    } else {
                        self.push_log(
                            "Password entered (verified on extract). Click Extract & Confirm to proceed."
                                .into(),
                        );
                    }
                }
                // A fresh probe clears any unrecoverable grant from an earlier run.
                self.allow_unrecoverable = false;
                self.probe = Some(report);
                self.show_password_modal = false;
                self.password_error = None;
                self.password_focused = false;
                self.stage = Stage::Ready;
            }
            Err(e) => {
                let raw = format!("{e:#}");
                let pw_hint = classify_pw_error(&raw);
                let msg = if raw.contains("not a recognised archive name") {
                    "Not an archive — drop a .zip, .rar, .7z, or .tar file.".to_string()
                } else {
                    format!("Pre-flight failed: {raw}")
                };
                self.status_text = msg.clone();
                self.push_log(msg);
                self.stage = Stage::Error;
                if pw_hint != PwHint::None {
                    self.show_password_modal = true;
                    self.password_focused = true;
                    if self.password.is_empty() {
                        self.status_text = "Password detected — enter password to continue.".into();
                        self.push_log("PASSWORD DETECTED — PLEASE ENTER IT IN THE BOX".into());
                        self.password_error =
                            Some("Password detected. Please enter it in the box.".into());
                    } else {
                        self.pw_verified_by_probe = true;
                        if pw_hint == PwHint::Retry {
                            self.push_log("WRONG PASSWORD — PLEASE TRY AGAIN".into());
                            self.password_error =
                                Some("Incorrect password. Please try again.".into());
                        } else {
                            self.push_log(
                                "VERIFICATION FAILED: THE PASSWORD MAY BE INCORRECT, OR THE ARCHIVE MAY BE CORRUPTED".into(),
                            );
                            self.password_error = Some(capitalize_first(&raw));
                        }
                        self.pw_anchor = Some(0);
                        self.pw_cursor = self.password.len();
                    }
                }
            }
        }
        cx.notify();
    }

    fn pick_archive(&mut self, cx: &mut Context<Self>) {
        if self.stage == Stage::Extracting {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select any archive volume".into()),
        });

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(first) = paths.into_iter().next()
            {
                let _ = this.update(cx, |this, cx| {
                    this.start_probe(first, cx);
                });
            }
        })
        .detach();
    }

    fn unrecoverable_gate_needed(&self) -> bool {
        !self.keep
            && !self.allow_unrecoverable
            && self
                .probe
                .as_ref()
                .is_some_and(|p| !p.is_resume && p.preflight_msg.contains("non-resumable"))
    }

    fn proceed_unrecoverable(&mut self, cx: &mut Context<Self>) {
        self.allow_unrecoverable = true;
        self.push_log(
            "Unrecoverable override granted interactively (Proceed anyway); the archive will be freed without resume support.".into(),
        );
        self.start_extraction(cx);
    }

    fn start_extraction(&mut self, cx: &mut Context<Self>) {
        // Re-entrancy guard: a double-click (or a Proceed-anyway click while
        // a run is already active) must not spawn a second extraction worker
        // on the same archive, racing journals, hole-punching and deletion.
        if self.stage == Stage::Extracting {
            return;
        }
        let Some(ref probe) = self.probe else {
            return;
        };
        // A generic Start/Confirm click must not free a non-resumable archive.
        // Route to the dedicated unrecoverable confirmation first unless the
        // override was already granted interactively for this run.
        if self.unrecoverable_gate_needed() {
            self.stage = Stage::ConfirmUnrecoverable;
            self.status_text =
                "NON-RESUMABLE archive: freed blocks cannot be restored if interrupted.".into();
            self.push_log(format!("Unrecoverable reason: {}", probe.preflight_msg));
            cx.notify();
            return;
        }
        let archive = probe.archive.clone();
        let total = probe.total_size;
        let opts = ExtractOptions {
            archive,
            chunk: CHUNK_PRESETS[self.chunk_idx].1,
            ram_budget: RAM_PRESETS[self.ram_idx].1,
            password: (!self.password.is_empty()).then(|| self.password.clone()),
            verbose: false,
            unrar: probe.resolved_unrar.clone(),
            no_punch: self.no_punch,
            reverse: self.reverse,
            keep: self.keep,
            allow_unrecoverable: self.allow_unrecoverable,
            replace: self.replace,
            ignore_space: false,
            skip_preflight: false,
            show_cli_progress: false,
        };

        let keep = self.keep;
        self.stage = Stage::Extracting;
        self.read_bytes = 0;
        self.total_bytes = total;
        self.freed_bytes = 0;
        self.speed_bps = 0.0;
        self.summary = None;
        self.status_text = if keep {
            "Extracting (keeping source archive)...".into()
        } else {
            "Extracting & freeing consumed archive blocks...".into()
        };
        self.push_log("Extraction started".into());
        cx.notify();

        let (tx, mut rx): (_, Receiver<ProgressEvent>) = bounded(128);
        let (done_tx, mut done_rx) = bounded(1);
        cx.background_spawn(async move {
            // The CLI's release profile uses `panic = "abort"`, but the GUI
            // is built with `--profile gui-release` (`panic = "unwind"`), so a
            // panic here is catchable and can be surfaced as an error instead
            // of dying silently (the poll loop would otherwise report only
            // "worker died").
            let res: anyhow::Result<Summary> =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rzr::extract_with_progress(&opts, Some(tx))
                })) {
                    Ok(r) => r,
                    Err(payload) => {
                        let msg = payload
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_string())
                            .or_else(|| payload.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "unknown panic".to_string());
                        Err(anyhow::anyhow!("extraction panicked: {msg}"))
                    }
                };
            let _ = done_tx.send(res);
        })
        .detach();

        cx.spawn(async move |this, cx| {
            loop {
                let mut cont = true;
                let updated = this.update(cx, |this, cx| {
                    cont = this.poll_extraction(&mut rx, &mut done_rx, keep, cx);
                });
                // If the entity is gone the window has been closed; stop once
                // the worker reports a result or disconnects so the task does
                // not outlive it.
                if updated.is_err()
                    && matches!(done_rx.try_recv(), Ok(_) | Err(TryRecvError::Disconnected))
                {
                    break;
                }
                if !cont {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(40))
                    .await;
            }
        })
        .detach();
    }

    fn apply_progress_event(&mut self, ev: ProgressEvent) {
        match ev {
            ProgressEvent::Progress {
                read_bytes,
                total_bytes,
                freed_bytes,
                speed_bps,
            } => {
                self.read_bytes = read_bytes;
                // Adopt the emitter's total outright rather than taking the
                // max: the 7z fallback reports uncompressed totals, which
                // can be larger than the compressed `total_size` seeded by
                // the probe, and a stale max would leave the bar just short
                // of 100% and the ETA denominator wrong. Every emitter sends
                // a consistent total for the duration of a run.
                self.total_bytes = total_bytes;
                self.freed_bytes = freed_bytes;
                if speed_bps > 0.0 {
                    self.speed_bps = speed_bps;
                }
            }
            ProgressEvent::Log(line) => self.push_log(line),
        }
    }

    /// One tick of the extraction poll loop. Drains pending progress events,
    /// then checks the worker's result channel. Returns false when the loop
    /// should stop because the worker is done.
    fn poll_extraction(
        &mut self,
        progress_rx: &mut Receiver<ProgressEvent>,
        done_rx: &mut Receiver<anyhow::Result<Summary>>,
        keep: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        while let Ok(ev) = progress_rx.try_recv() {
            self.apply_progress_event(ev);
            cx.notify();
        }

        match done_rx.try_recv() {
            Ok(res) => {
                // Drain progress that arrived alongside the result so the
                // final state reflects every event the worker sent.
                while let Ok(ev) = progress_rx.try_recv() {
                    self.apply_progress_event(ev);
                }
                self.on_extraction_result(res, keep, cx);
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => {
                // The worker died without reporting (e.g. it panicked). Stop
                // polling and surface an error; otherwise the loop would spin
                // and the UI would stay on "Extracting..." forever.
                while let Ok(ev) = progress_rx.try_recv() {
                    self.apply_progress_event(ev);
                }
                self.on_worker_died(cx);
                false
            }
        }
    }

    fn on_worker_died(&mut self, cx: &mut Context<Self>) {
        self.stage = Stage::Error;
        self.status_text =
            "Failed: the extraction worker stopped unexpectedly. Retry to continue; interrupted runs can resume from their journal.".into();
        self.push_log(self.status_text.clone());
        cx.notify();
    }

    fn on_extraction_result(
        &mut self,
        res: anyhow::Result<Summary>,
        keep: bool,
        cx: &mut Context<Self>,
    ) {
        match res {
            Ok(sum) => {
                self.read_bytes = self.total_bytes;
                self.freed_bytes = if keep { 0 } else { self.total_bytes };
                self.stage = Stage::Done;
                let tail = if keep {
                    "Source archive kept."
                } else {
                    "Source archive deleted."
                };
                self.status_text = if sum.files == 0 && sum.dirs == 0 && sum.bytes == 0 {
                    format!("Done! {tail}")
                } else {
                    format!(
                        "Done: {} file(s), {} folder(s), {} written. {tail}",
                        sum.files,
                        sum.dirs,
                        fmt_bytes(sum.bytes)
                    )
                };
                self.push_log(self.status_text.clone());
                self.summary = Some(sum);
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let pw_hint = classify_pw_error(&msg);
                self.stage = Stage::Error;
                self.status_text = format!("Failed: {msg}");
                if pw_hint != PwHint::None {
                    self.show_password_modal = true;
                    self.password_focused = true;
                    if self.password.is_empty() {
                        self.push_log("PASSWORD DETECTED — PLEASE ENTER IT IN THE BOX".into());
                        self.password_error =
                            Some("Password detected. Please enter it in the box.".into());
                    } else {
                        if pw_hint == PwHint::Retry {
                            self.push_log(
                                "WRONG PASSWORD — EXTRACTION STOPPED (ARCHIVE IS STILL INTACT)"
                                    .into(),
                            );
                        } else {
                            self.push_log(
                                "VERIFICATION FAILED: THE PASSWORD MAY BE INCORRECT, OR THE ARCHIVE MAY BE CORRUPTED"
                                    .into(),
                            );
                        }
                        self.password_error = Some(capitalize_first(&msg));
                        self.pw_anchor = Some(0);
                        self.pw_cursor = self.password.len();
                    }
                } else {
                    self.push_log(format!("Error: {msg}"));
                }
            }
        }
        cx.notify();
    }

    fn handle_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.password_focused || self.stage == Stage::Extracting {
            return;
        }
        let ks = &ev.keystroke;
        let cmd = ks.modifiers.control || ks.modifiers.platform;
        let shift = ks.modifiers.shift;

        if cmd {
            match ks.key.to_ascii_lowercase().as_str() {
                "a" => {
                    if !self.password.is_empty() {
                        self.pw_anchor = Some(0);
                        self.pw_cursor = self.password.len();
                        cx.notify();
                    }
                    return;
                }
                "c" => {
                    self.pw_copy(cx);
                    return;
                }
                "x" => {
                    if self.pw_selection().is_some() {
                        self.pw_copy(cx);
                        self.pw_delete_selection();
                    } else if !self.password.is_empty() {
                        self.pw_copy(cx);
                        self.password.clear();
                        self.pw_cursor = 0;
                        self.pw_anchor = None;
                    }
                    cx.notify();
                    return;
                }
                "v" => {
                    self.pw_paste(cx);
                    cx.notify();
                    return;
                }
                _ => {}
            }
        }

        match ks.key.as_str() {
            "left" => {
                if !shift && let Some((start, _)) = self.pw_selection() {
                    self.pw_move(start, false);
                } else {
                    let next = self.prev_char_boundary(self.pw_cursor);
                    self.pw_move(next, shift);
                }
                cx.notify();
            }
            "right" => {
                if !shift && let Some((_, end)) = self.pw_selection() {
                    self.pw_move(end, false);
                } else {
                    let next = self.next_char_boundary(self.pw_cursor);
                    self.pw_move(next, shift);
                }
                cx.notify();
            }
            "home" => {
                self.pw_move(0, shift);
                cx.notify();
            }
            "end" => {
                self.pw_move(self.password.len(), shift);
                cx.notify();
            }
            "backspace" => {
                if !self.pw_delete_selection() && self.pw_cursor > 0 {
                    let prev = self.prev_char_boundary(self.pw_cursor);
                    self.password.drain(prev..self.pw_cursor);
                    self.pw_cursor = prev;
                }
                cx.notify();
            }
            "delete" => {
                if !self.pw_delete_selection() && self.pw_cursor < self.password.len() {
                    let next = self.next_char_boundary(self.pw_cursor);
                    self.password.drain(self.pw_cursor..next);
                }
                cx.notify();
            }
            "enter" => {
                self.password_focused = false;
                self.pw_anchor = None;
                if let Some(path) = self.selected_archive.clone() {
                    self.start_probe(path, cx);
                } else {
                    cx.notify();
                }
            }
            "escape" => {
                if self.pw_anchor.is_some() {
                    self.pw_anchor = None;
                } else if self.show_password_modal {
                    self.show_password_modal = false;
                    self.password_focused = false;
                    self.password_error = None;
                } else {
                    self.password_focused = false;
                }
                cx.notify();
            }
            _ => {
                if !cmd
                    && !ks.modifiers.alt
                    && let Some(ref ch) = ks.key_char
                    && !ch.chars().any(char::is_control)
                {
                    self.pw_insert(ch);
                    cx.notify();
                }
            }
        }
    }

    fn render_password_content(
        &self,
        accent: gpui::Rgba,
        text_muted: gpui::Rgba,
    ) -> gpui::AnyElement {
        if self.password.is_empty() {
            return div()
                .flex()
                .items_center()
                .gap_0p5()
                .when(self.password_focused, |d| {
                    d.child(div().w(px(2.)).h(px(15.)).bg(accent))
                })
                .child(
                    div()
                        .text_color(text_muted)
                        .child(if self.password_focused {
                            "Type password... (Ctrl+V to paste, Enter to verify)"
                        } else {
                            "Click here to type or Paste"
                        }),
                )
                .into_any_element();
        }

        // Map byte offsets in `self.password` to char indices so masked `•` slices align cleanly.
        let char_idx_of = |byte_idx: usize| -> usize {
            self.password[..byte_idx.min(self.password.len())]
                .chars()
                .count()
        };
        let display_chars: Vec<char> = if self.show_password {
            self.password.chars().collect()
        } else {
            vec!['•'; self.password.chars().count()]
        };

        if let Some((s_b, e_b)) = self.pw_selection() {
            let s = char_idx_of(s_b);
            let e = char_idx_of(e_b);
            let before: String = display_chars[..s].iter().collect();
            let selected: String = display_chars[s..e].iter().collect();
            let after: String = display_chars[e..].iter().collect();

            return div()
                .flex()
                .items_center()
                .text_color(rgb(0xFFFFFF))
                .when(!before.is_empty(), |d| d.child(before))
                .child(
                    div()
                        .px_0p5()
                        .rounded_xs()
                        .bg(rgb(0x286C1D))
                        .border_b_1()
                        .border_color(accent)
                        .text_color(rgb(0xFFFFFF))
                        .child(selected),
                )
                .when(!after.is_empty(), |d| d.child(after))
                .into_any_element();
        }

        let cur = char_idx_of(self.pw_cursor);
        let before: String = display_chars[..cur].iter().collect();
        let after: String = display_chars[cur..].iter().collect();

        div()
            .flex()
            .items_center()
            .text_color(rgb(0xFFFFFF))
            .when(!before.is_empty(), |d| d.child(before))
            .when(self.password_focused, |d| {
                d.child(div().w(px(2.)).h(px(15.)).bg(accent))
            })
            .when(!after.is_empty(), |d| d.child(after))
            .into_any_element()
    }
}

impl Focusable for RzrApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for RzrApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let accent = rgb(0x44D62C); // Razer green
        let bg_dark = rgb(0x0A0D10);
        let card_bg = rgb(0x12161B);
        let card_alt = rgb(0x171C23);
        let border_col = rgb(0x242C36);
        let text_main = rgb(0xF3F6F9);
        let text_muted = rgb(0x8B98A8);
        let warn_amber = rgb(0xF5A623);
        let danger_red = rgb(0xEF4444);

        let busy = self.stage == Stage::Extracting || self.stage == Stage::Probing;
        let pct = if self.total_bytes > 0 {
            (self.read_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let eta_text = if self.stage == Stage::Done {
            "Complete".into()
        } else if self.speed_bps > 1.0 && self.total_bytes > self.read_bytes {
            let secs = ((self.total_bytes - self.read_bytes) as f64 / self.speed_bps) as u64;
            format!("{}:{:02}", secs / 60, secs % 60)
        } else {
            "--:--".into()
        };

        let status_color = match self.stage {
            Stage::Error => danger_red,
            Stage::ConfirmDelete | Stage::ConfirmUnrecoverable => warn_amber,
            Stage::Done => accent,
            _ => text_main,
        };

        let has_pw = !self.password.is_empty();
        let has_sel = self.pw_selection().is_some();
        let pw_char_count = self.password.chars().count();
        let pw_bg = if self.password_focused || has_pw {
            rgb(0x1B232C)
        } else {
            rgb(0x14181E)
        };
        let pw_border = if self.password_focused {
            accent
        } else if has_pw {
            rgb(0x2F6B24)
        } else {
            border_col
        };

        let out_dir_for_open = self.probe.as_ref().map(|p| p.out_dir.clone());
        let can_verify = self.selected_archive.is_some() && !busy;
        let unrec_needed = !self.keep
            && self
                .probe
                .as_ref()
                .is_some_and(|p| !p.is_resume && p.preflight_msg.contains("non-resumable"));

        div()
            .id("rzr-root")
            .relative()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.password_focused || this.pw_anchor.is_some() {
                        this.password_focused = false;
                        this.pw_anchor = None;
                        cx.notify();
                    }
                }),
            )
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                if let Some(first) = paths.paths().first() {
                    this.start_probe(first.clone(), cx);
                }
            }))
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_5()
            .bg(bg_dark)
            .text_color(text_main)
            // Header
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pb_3()
                    .border_b_1()
                    .border_color(border_col)
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap_2()
                            .child(
                                div()
                                    .text_2xl()
                                    .font_weight(FontWeight::BOLD)
                                    .line_height(px(24.))
                                    .text_color(text_main)
                                    .child("RZR"),
                            )
                            .child(
                                div()
                                    .id("repo-link")
                                    .pb(px(1.))
                                    .flex()
                                    .items_end()
                                    .gap_1()
                                    .text_xs()
                                    .line_height(px(16.))
                                    .cursor_pointer()
                                    .hover(|s| s.underline())
                                    .on_click(|_, _, cx| {
                                        cx.open_url("https://github.com/syedinsaf/rzr");
                                    })
                                    .child(div().text_color(text_muted).child("by"))
                                    .child(
                                        div()
                                            .font_family("Georgia")
                                            .italic()
                                            .text_sm()
                                            .line_height(px(16.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(accent)
                                            .child("Syed Insaf"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(text_muted)
                            .child("SIMD + RAM Streaming Extractor"),
                    ),
            )
            // Drop Zone + Browse Bar
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .p_3()
                    .rounded_md()
                    .bg(card_bg)
                    .border_1()
                    .border_color(if self.probe.is_some() { accent } else { border_col })
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .child(match &self.selected_archive {
                                        Some(p) => p.display().to_string(),
                                        None => "Drop any archive volume here (.zip, .z01, .part1.rar, .7z, .tar.zst)".into(),
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(text_muted)
                                    .child(match &self.probe {
                                        Some(p) => format!(
                                            "{}  |  {} volume(s)  |  {}  ->  {}",
                                            p.family_label,
                                            p.vols.len(),
                                            fmt_bytes(p.total_size),
                                            p.out_dir.display()
                                        ),
                                        None => "Auto-detects multi-volume sets and crash-recovery journals".into(),
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("browse-btn")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(accent)
                                    .hover(|s| s.bg(rgb(0x5AE843)))
                                    .text_color(rgb(0x06080A))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_hover(cx.listener(|this, &hovered, _, cx| {
                                        this.set_hint(
                                            hovered,
                                            "Pick any archive or split volume (.zip, .z01, .rar, .7z, .tar) to inspect.",
                                            cx,
                                        );
                                    }))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.pick_archive(cx);
                                    }))
                                    .child("Browse"),
                            )
                            .child(
                                div()
                                    .id("recheck-btn")
                                    .px_3p5()
                                    .py_2()
                                    .rounded_md()
                                    .bg(card_alt)
                                    .border_1()
                                    .border_color(border_col)
                                    .text_sm()
                                    .text_color(if can_verify {
                                        text_main
                                    } else {
                                        rgb(0x4F5B68)
                                    })
                                    .when(can_verify, |d| {
                                        d.cursor_pointer().hover(|s| s.border_color(accent))
                                    })
                                    .on_hover(cx.listener(move |this, &hovered, _, cx| {
                                        let msg = if this.selected_archive.is_some() {
                                            "Re-run pre-flight checks (headers, password & disk space) without modifying files."
                                        } else {
                                            "Select a file first to run pre-flight verification."
                                        };
                                        this.set_hint(hovered, msg, cx);
                                    }))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.stage != Stage::Extracting
                                            && this.stage != Stage::Probing
                                            && let Some(path) = this.selected_archive.clone()
                                        {
                                            this.start_probe(path, cx);
                                        }
                                    }))
                                    .child("Verify"),
                            ),
                    ),
            )
            // Options Card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .bg(card_bg)
                    .border_1()
                    .border_color(border_col)
                    // Tuning & Mode Row
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("chunk-btn")
                                    .px_3()
                                    .py_1p5()
                                    .rounded_sm()
                                    .bg(card_alt)
                                    .border_1()
                                    .border_color(border_col)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_hover(cx.listener(|this, &hovered, _, cx| {
                                        this.set_hint(
                                            hovered,
                                            "Chunk size (Default: 64 MiB): reclaim & disk-headroom step. Lower on ultra-tight drives; raise for slow HDDs.",
                                            cx,
                                        );
                                    }))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.stage != Stage::Extracting {
                                            this.chunk_idx =
                                                (this.chunk_idx + 1) % CHUNK_PRESETS.len();
                                            this.save_prefs();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!("Chunk: {}", CHUNK_PRESETS[self.chunk_idx].0)),
                            )
                            .child(
                                div()
                                    .id("ram-btn")
                                    .px_3()
                                    .py_1p5()
                                    .rounded_sm()
                                    .bg(card_alt)
                                    .border_1()
                                    .border_color(border_col)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_hover(cx.listener(|this, &hovered, _, cx| {
                                        this.set_hint(
                                            hovered,
                                            "RAM budget (Default: Auto): async read/write buffer pool. Lower on low-RAM systems; raise on high-RAM desktops.",
                                            cx,
                                        );
                                    }))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.stage != Stage::Extracting {
                                            this.ram_idx = (this.ram_idx + 1) % RAM_PRESETS.len();
                                            this.save_prefs();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!("RAM: {}", RAM_PRESETS[self.ram_idx].0)),
                            )
                            .child(
                                div()
                                    .id("keep-btn")
                                    .px_3()
                                    .py_1p5()
                                    .rounded_sm()
                                    .bg(if self.keep { rgb(0x193818) } else { card_alt })
                                    .border_1()
                                    .border_color(if self.keep { accent } else { border_col })
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_hover(cx.listener(|this, &hovered, _, cx| {
                                        this.set_hint(
                                            hovered,
                                            "Keep Archive (Default: OFF — WARNING: source archive is deleted/freed as it unpacks). Turn ON to keep it intact.",
                                            cx,
                                        );
                                    }))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.stage != Stage::Extracting {
                                            this.keep = !this.keep;
                                            if this.keep {
                                                this.allow_unrecoverable = false;
                                            }
                                            this.save_prefs();
                                            if let Some(path) = this.selected_archive.clone() {
                                                this.start_probe(path, cx);
                                            } else {
                                                cx.notify();
                                            }
                                        }
                                    }))
                                    .child(if self.keep {
                                        "Keep Archive: ON"
                                    } else {
                                        "Keep Archive: OFF"
                                    }),
                            )
                            .child(
                                div()
                                    .id("replace-btn")
                                    .px_3()
                                    .py_1p5()
                                    .rounded_sm()
                                    .bg(if self.replace { rgb(0x382A14) } else { card_alt })
                                    .border_1()
                                    .border_color(if self.replace { warn_amber } else { border_col })
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_hover(cx.listener(|this, &hovered, _, cx| {
                                        this.set_hint(
                                            hovered,
                                            "Replace (Default: OFF): refuses to overwrite non-empty output folders. Turn ON to allow overwriting existing files.",
                                            cx,
                                        );
                                    }))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.stage != Stage::Extracting {
                                            this.replace = !this.replace;
                                            if let Some(path) = this.selected_archive.clone() {
                                                this.start_probe(path, cx);
                                            } else {
                                                cx.notify();
                                            }
                                        }
                                    }))
                                    .child(if self.replace {
                                        "Replace: ON"
                                    } else {
                                        "Replace: OFF"
                                    }),
                            )
                            .when(cfg!(target_os = "windows"), |row| {
                                row.child(
                                    div()
                                        .id("ctx-menu-btn")
                                        .px_3()
                                        .py_1p5()
                                        .rounded_sm()
                                        .bg(if self.context_menu {
                                            rgb(0x193818)
                                        } else {
                                            card_alt
                                        })
                                        .border_1()
                                        .border_color(if self.context_menu {
                                            accent
                                        } else {
                                            border_col
                                        })
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_hover(cx.listener(|this, &hovered, _, cx| {
                                            this.set_hint(
                                                hovered,
                                                "Context Menu (Default: OFF): adds 'Open with RZR' to Windows right-click menu (Win 11: 'Show more options'). Turn OFF before removing RZR, or the entry stays.",
                                                cx,
                                            );
                                        }))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            #[cfg(target_os = "windows")]
                                            if !this.context_menu_busy {
                                                let want = !this.context_menu;
                                                this.context_menu_busy = true;
                                                cx.notify();
                                                cx.spawn(async move |this, cx| {
                                                    let res = cx
                                                        .background_spawn(async move {
                                                            if want {
                                                                win_shell::install().map(|()| true)
                                                            } else {
                                                                win_shell::uninstall()
                                                                    .map(|()| false)
                                                            }
                                                        })
                                                        .await;
                                                    let _ = this.update(cx, |this, cx| {
                                                        this.context_menu_busy = false;
                                                        match res {
                                                            Ok(enabled) => {
                                                                this.context_menu = enabled;
                                                                this.push_log(if enabled {
                                                                    "Added 'Open with RZR' to Windows context menu."
                                                                        .into()
                                                                } else {
                                                                    "Removed 'Open with RZR' from Windows context menu."
                                                                        .into()
                                                                });
                                                            }
                                                            Err(e) => {
                                                                this.push_log(format!(
                                                                    "Context menu update failed: {e}"
                                                                ));
                                                            }
                                                        }
                                                        cx.notify();
                                                    });
                                                })
                                                .detach();
                                            }
                                            #[cfg(not(target_os = "windows"))]
                                            let _ = (this, cx);
                                        }))
                                        .child(if self.context_menu_busy {
                                            "Context Menu: ..."
                                        } else if self.context_menu {
                                            "Context Menu: ON"
                                        } else {
                                            "Context Menu: OFF"
                                        }),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if self.hover_hint.is_some() {
                                text_main
                            } else {
                                text_muted
                            })
                            .child(
                                self.hover_hint
                                    .unwrap_or("Hover any button for defaults, tips, and warnings."),
                            ),
                    ),
            )
            // Progress & Telemetry Card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .bg(card_bg)
                    .border_1()
                    .border_color(border_col)
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .justify_between()
                            .gap_3()
                            .text_xs()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_color(status_color)
                                    .child(self.status_text.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(accent)
                                    .child(format!("{:.1}%", pct * 100.0)),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(12.))
                            .rounded_sm()
                            .bg(rgb(0x1E252D))
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(pct as f32))
                                    .rounded_sm()
                                    .bg(accent),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .text_xs()
                            .text_color(text_muted)
                            .child(format!(
                                "Read: {} / {}",
                                fmt_bytes(self.read_bytes),
                                fmt_bytes(self.total_bytes)
                            ))
                            .child(format!("Freed: {}", fmt_bytes(self.freed_bytes)))
                            .child(format!("Speed: {}/s", fmt_bytes(self.speed_bps as u64)))
                            .child(format!("ETA: {eta_text}")),
                    ),
            )
            // Log Console
            .child(
                div()
                    .flex_1()
                    .min_h(px(72.))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .bg(card_bg)
                    .border_1()
                    .border_color(border_col)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(text_muted)
                                    .child("Console"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("copy-logs-btn")
                                            .px_2p5()
                                            .py_0p5()
                                            .rounded_sm()
                                            .bg(card_alt)
                                            .border_1()
                                            .border_color(border_col)
                                            .text_xs()
                                            .text_color(if self.logs.is_empty() {
                                                rgb(0x4F5B68)
                                            } else {
                                                text_main
                                            })
                                            .when(!self.logs.is_empty(), |d| {
                                                d.cursor_pointer().hover(|s| s.border_color(accent))
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if !this.logs.is_empty() {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        this.logs.join("\n"),
                                                    ));
                                                    this.hover_hint = Some(
                                                        "Copied console output to clipboard.",
                                                    );
                                                    cx.notify();
                                                }
                                            }))
                                            .child("Copy Console"),
                                    )
                                    .child(
                                        div()
                                            .id("clear-logs-btn")
                                            .px_2p5()
                                            .py_0p5()
                                            .rounded_sm()
                                            .bg(card_alt)
                                            .border_1()
                                            .border_color(border_col)
                                            .text_xs()
                                            .text_color(if self.logs.is_empty() {
                                                rgb(0x4F5B68)
                                            } else {
                                                text_main
                                            })
                                            .when(!self.logs.is_empty(), |d| {
                                                d.cursor_pointer().hover(|s| s.border_color(accent))
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.logs.clear();
                                                cx.notify();
                                            }))
                                            .child("Clear Console"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .text_xs()
                            .text_color(text_muted)
                            .children(if self.logs.is_empty() {
                                vec![div().child("Console cleared. Ready.").into_any_element()]
                            } else {
                                self.logs
                                    .iter()
                                    .map(|l| {
                                        if l.starts_with("WRONG PASSWORD") {
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(danger_red)
                                                .child(l.clone())
                                                .into_any_element()
                                        } else if l.starts_with("PASSWORD DETECTED") {
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(warn_amber)
                                                .child(l.clone())
                                                .into_any_element()
                                        } else if l.starts_with("PASSWORD IS CORRECT") {
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(accent)
                                                .child(l.clone())
                                                .into_any_element()
                                        } else {
                                            div().child(l.clone()).into_any_element()
                                        }
                                    })
                                    .collect()
                            }),
                    ),
            )
            // Bottom Action Bar
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(if self.keep { accent } else { warn_amber })
                            .child(if self.keep {
                                "Keep mode enabled: source archive will remain intact."
                            } else if unrec_needed {
                                "Non-resumable archive: extraction requires a separate unrecoverable confirmation."
                            } else {
                                "Source archive is DESTROYED during extraction."
                            }),
                    )
                    .child(match self.stage {
                        Stage::Ready if self.keep => div()
                            .id("keep-go-btn")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(accent)
                            .text_color(rgb(0x06080A))
                            .text_sm()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.start_extraction(cx);
                            }))
                            .child("Extract (Keep Source)")
                            .into_any_element(),
                        Stage::Ready => div()
                            .id("arm-btn")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(warn_amber)
                            .text_color(rgb(0x0A0D10))
                            .text_sm()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.stage = Stage::ConfirmDelete;
                                this.status_text =
                                    "Confirm: extraction will DELETE the source archive!".into();
                                cx.notify();
                            }))
                            .child("Extract & Delete Source")
                            .into_any_element(),
                        Stage::ConfirmDelete => div()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .id("cancel-confirm")
                                    .px_3()
                                    .py_2()
                                    .rounded_md()
                                    .bg(card_alt)
                                    .border_1()
                                    .border_color(border_col)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.stage = Stage::Ready;
                                        if let Some(ref p) = this.probe {
                                            this.status_text = p.preflight_msg.replace(
                                                "pass --allow-unrecoverable or -k/--keep",
                                                "confirm Unrecoverable at extraction time, or use Keep Archive",
                                            );
                                        }
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("confirm-go")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(danger_red)
                                    .text_color(text_main)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.start_extraction(cx);
                                    }))
                                    .child("CONFIRM DELETE & EXTRACT"),
                            )
                            .into_any_element(),
                        Stage::ConfirmUnrecoverable => div()
                            .flex()
                            .gap_2()
                            .child(
                                // Default choice: visually marked as Cancel. No keyboard
                                // activation is wired for these buttons, so Enter/Space
                                // cannot approve the override by muscle memory.
                                div()
                                    .id("cancel-unrec")
                                    .px_3()
                                    .py_2()
                                    .rounded_md()
                                    .bg(card_alt)
                                    .border_1()
                                    .border_color(accent)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.stage = Stage::Ready;
                                        if let Some(ref p) = this.probe {
                                            this.status_text = p.preflight_msg.replace(
                                                "pass --allow-unrecoverable or -k/--keep",
                                                "confirm Unrecoverable at extraction time, or use Keep Archive",
                                            );
                                        }
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            )
                            .child(
                                div()
                                    .id("proceed-unrec-anyway")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(warn_amber)
                                    .text_color(rgb(0x0A0D10))
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.proceed_unrecoverable(cx);
                                    }))
                                    .child("Proceed anyway"),
                            )
                            .into_any_element(),
                        Stage::Done => div()
                            .flex()
                            .gap_2()
                            .when_some(out_dir_for_open, |d, out| {
                                d.child(
                                    div()
                                        .id("open-out")
                                        .px_4()
                                        .py_2()
                                        .rounded_md()
                                        .bg(accent)
                                        .text_color(rgb(0x06080A))
                                        .text_sm()
                                        .cursor_pointer()
                                        .on_click(move |_, _, cx| {
                                            cx.open_with_system(&out);
                                        })
                                        .child("Open Output Folder"),
                                )
                            })
                            .into_any_element(),
                        Stage::Error if self.probe.is_some() => div()
                            .id("retry-extract-btn")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(warn_amber)
                            .text_color(rgb(0x0A0D10))
                            .text_sm()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.start_extraction(cx);
                            }))
                            .child("Retry Extraction")
                            .into_any_element(),
                        Stage::Error if self.selected_archive.is_some() => div()
                            .id("retry-probe-btn")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(accent)
                            .text_color(rgb(0x06080A))
                            .text_sm()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(path) = this.selected_archive.clone() {
                                    this.start_probe(path, cx);
                                }
                            }))
                            .child("Verify & Continue")
                            .into_any_element(),
                        _ if busy => div()
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(card_alt)
                            .text_color(text_muted)
                            .text_sm()
                            .child("Running...")
                            .into_any_element(),
                        _ => div()
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(card_alt)
                            .text_color(text_muted)
                            .text_sm()
                            .child("Select an Archive")
                            .into_any_element(),
                    }),
            )
            .when(self.show_password_modal, |root| {
                let archive_name = self
                    .selected_archive
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Archive".into());
                root.child(
                    div()
                        .id("pw-modal-backdrop")
                        .absolute()
                        .inset_0()
                        .bg(gpui::rgba(0x000000B8))
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .id("pw-modal-card")
                                .w(px(520.))
                                .p_4()
                                .rounded_md()
                                .bg(card_bg)
                                .border_1()
                                .border_color(accent)
                                .flex()
                                .flex_col()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .child("Password Required"),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(text_muted)
                                                        .child(archive_name),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id("pw-modal-close")
                                                .px_2()
                                                .py_1()
                                                .rounded_sm()
                                                .bg(card_alt)
                                                .border_1()
                                                .border_color(border_col)
                                                .text_xs()
                                                .cursor_pointer()
                                                .hover(|s| s.border_color(accent))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.show_password_modal = false;
                                                    this.password_focused = false;
                                                    this.password_error = None;
                                                    cx.notify();
                                                }))
                                                .child("Cancel"),
                                        ),
                                )
                                .when_some(self.password_error.clone(), |d, err| {
                                    d.child(
                                        div()
                                            .text_xs()
                                            .text_color(danger_red)
                                            .child(err),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .id("pw-box")
                                                .flex_1()
                                                .min_w(px(200.))
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap_2()
                                                .px_3()
                                                .py_1p5()
                                                .rounded_sm()
                                                .bg(pw_bg)
                                                .border_1()
                                                .border_color(pw_border)
                                                .text_sm()
                                                .cursor_text()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(
                                                        |this,
                                                         ev: &gpui::MouseDownEvent,
                                                         window,
                                                         cx| {
                                                            cx.stop_propagation();
                                                            this.password_focused = true;
                                                            if ev.click_count >= 2
                                                                && !this.password.is_empty()
                                                            {
                                                                this.pw_anchor = Some(0);
                                                                this.pw_cursor =
                                                                    this.password.len();
                                                            } else {
                                                                this.pw_anchor = None;
                                                                this.pw_cursor =
                                                                    this.password.len();
                                                            }
                                                            window.focus(&this.focus_handle, cx);
                                                            cx.notify();
                                                        },
                                                    ),
                                                )
                                                .child(
                                                    self.render_password_content(accent, text_muted),
                                                )
                                                .when(has_pw, |d| {
                                                    d.child(
                                                        div()
                                                            .text_xs()
                                                            .px_1p5()
                                                            .py_0p5()
                                                            .rounded_xs()
                                                            .bg(if has_sel {
                                                                rgb(0x286C1D)
                                                            } else {
                                                                rgb(0x162915)
                                                            })
                                                            .text_color(accent)
                                                            .child(if has_sel {
                                                                "SELECTED".into()
                                                            } else {
                                                                format!("{pw_char_count} ch")
                                                            }),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .id("pw-paste")
                                                .px_2p5()
                                                .py_1p5()
                                                .rounded_sm()
                                                .bg(card_alt)
                                                .border_1()
                                                .border_color(border_col)
                                                .text_xs()
                                                .cursor_pointer()
                                                .hover(|s| s.border_color(accent))
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation()
                                                })
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    if this.stage != Stage::Extracting {
                                                        this.password_focused = true;
                                                        window.focus(&this.focus_handle, cx);
                                                        this.pw_paste(cx);
                                                        cx.notify();
                                                    }
                                                }))
                                                .child("Paste"),
                                        )
                                        .when(has_pw, |d| {
                                            d.child(
                                                div()
                                                    .id("pw-clear")
                                                    .px_2p5()
                                                    .py_1p5()
                                                    .rounded_sm()
                                                    .bg(card_alt)
                                                    .border_1()
                                                    .border_color(border_col)
                                                    .text_xs()
                                                    .cursor_pointer()
                                                    .hover(|s| s.border_color(accent))
                                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                        cx.stop_propagation();
                                                    })
                                                    .on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            if this.stage != Stage::Extracting {
                                                                this.password.clear();
                                                                this.pw_cursor = 0;
                                                                this.pw_anchor = None;
                                                                this.password_focused = true;
                                                                window.focus(
                                                                    &this.focus_handle,
                                                                    cx,
                                                                );
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .child("Clear"),
                                            )
                                        })
                                        .child(
                                            div()
                                                .id("pw-eye")
                                                .px_2p5()
                                                .py_1p5()
                                                .rounded_sm()
                                                .bg(card_alt)
                                                .border_1()
                                                .border_color(border_col)
                                                .text_xs()
                                                .cursor_pointer()
                                                .hover(|s| s.border_color(accent))
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation()
                                                })
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.show_password = !this.show_password;
                                                    cx.notify();
                                                }))
                                                .child(if self.show_password {
                                                    "Hide"
                                                } else {
                                                    "Show"
                                                }),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_end()
                                        .gap_2()
                                        .child(
                                            div()
                                                .id("pw-modal-verify")
                                                .px_4()
                                                .py_1p5()
                                                .rounded_sm()
                                                .bg(accent)
                                                .hover(|s| s.bg(rgb(0x5AE843)))
                                                .text_color(rgb(0x06080A))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_xs()
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    if let Some(path) =
                                                        this.selected_archive.clone()
                                                    {
                                                        this.start_probe(path, cx);
                                                    }
                                                }))
                                                .child("Verify"),
                                        ),
                                ),
                        ),
                )
            })
            .also(|_| {
                let _ = window;
            })
    }
}

trait Also: Sized {
    fn also(self, f: impl FnOnce(&Self)) -> Self {
        f(&self);
        self
    }
}
impl<T> Also for T {}

fn main() {
    let arg1 = std::env::args_os().nth(1);
    #[cfg(target_os = "windows")]
    if let Some(ref flag) = arg1 {
        if flag == "--install-context-menu" {
            if let Err(e) = win_shell::install() {
                eprintln!("rzr-gui: failed to install context menu: {e}");
                std::process::exit(1);
            }
            return;
        }
        if flag == "--remove-context-menu" {
            if let Err(e) = win_shell::uninstall() {
                eprintln!("rzr-gui: failed to remove context menu: {e}");
                std::process::exit(1);
            }
            return;
        }
    }
    let initial = arg1.map(PathBuf::from);
    application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(860.), px(660.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(concat!("RZR v", env!("CARGO_PKG_VERSION")).into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |_, cx| cx.new(|cx| RzrApp::new(initial.clone(), cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::TestAppContext;

    // reg.exe writes console output in the current OEM codepage, not UTF-8,
    // so non-ASCII paths (e.g. C:\Users\Ünicode\rzr-gui.exe) get mojibake'd
    // when the bytes are read as UTF-8. The decoder must map OEM bytes
    // through the active codepage instead. This pure helper runs on every
    // platform so the decoding logic is verified on Linux CI too; the
    // Windows build plugs in MultiByteToWideChar(CP_OEMCP).
    #[test]
    fn decode_console_output_maps_oem_bytes_via_the_codepage() {
        // CP437 (en-US OEM): 0x81 is the single-byte character U+00C1 (Á),
        // which is 0xC3 0x81 in UTF-8. A faithful OEM decoder maps it to
        // those two bytes; reading the raw OEM byte as UTF-8 mangles it.
        let oem = [0x52u8, 0x5a, 0x52, 0x81];
        let decoded = decode_console_output(&oem, |bytes| {
            let mut out = Vec::new();
            for &b in bytes {
                match b {
                    0x81 => out.extend_from_slice(&[0xC3, 0x81]), // CP437 0x81 -> U+00C1
                    _ => out.push(b),
                }
            }
            out
        });
        assert_eq!(decoded, "RZRÁ");

        // The pre-fix behavior (read OEM bytes as UTF-8) mangles the same
        // input, which is exactly the bug being fixed.
        assert_ne!(String::from_utf8_lossy(&oem).to_string(), "RZRÁ");

        // Pure ASCII passes through unchanged.
        let ascii = b"HKCU\\Software\\Classes";
        assert_eq!(
            decode_console_output(ascii, |bytes| bytes.to_vec()),
            "HKCU\\Software\\Classes"
        );
    }

    #[test]
    fn pw_error_classification() {
        // Definitive password failures prompt a retry.
        assert_eq!(classify_pw_error("incorrect password"), PwHint::Retry);
        assert_eq!(classify_pw_error("wrong password"), PwHint::Retry);
        assert_eq!(
            classify_pw_error("incorrect password; remaining volumes were NOT deleted"),
            PwHint::Retry
        );
        assert_eq!(
            classify_pw_error("archive is encrypted, a password is required"),
            PwHint::Retry
        );
        assert_eq!(
            classify_pw_error("data.bin: entry is encrypted, a password is required"),
            PwHint::Retry
        );

        // Ambiguous decode failures prompt a retry without asserting the password
        // is wrong.
        assert_eq!(
            classify_pw_error(
                "archive data failed to decode; the password may be incorrect, or the archive may be corrupted"
            ),
            PwHint::Ambiguous
        );
        assert_eq!(
            classify_pw_error(
                "the password may be incorrect, or the archive header may be corrupted"
            ),
            PwHint::Ambiguous
        );

        // Corruption and other failures must not open the password modal.
        assert_eq!(
            classify_pw_error(
                "archive data failed verification; the archive appears corrupted or was modified after it was created"
            ),
            PwHint::None
        );
        assert_eq!(
            classify_pw_error(
                "single-entry compressed/encrypted ZIP cannot be resumed if interrupted during hole-punching; pass --allow-unrecoverable to proceed destructively or -k/--keep"
            ),
            PwHint::None
        );
        assert_eq!(
            classify_pw_error("unrar archive test failed: ERRORS: checksum error"),
            PwHint::None
        );
        assert_eq!(
            classify_pw_error("unrar pre-flight listing failed: cannot open file"),
            PwHint::None
        );
        assert_eq!(classify_pw_error("no space left on device"), PwHint::None);
    }

    fn probe_report_for(archive: &str) -> ProbeReport {
        ProbeReport {
            archive: PathBuf::from(archive),
            out_dir: PathBuf::from("/tmp/rzr-gui-probe-race-out"),
            out_exists: false,
            is_resume: false,
            vols: vec![PathBuf::from(archive)],
            total_size: 4096,
            family_label: "ZIP".into(),
            preflight_msg: String::new(),
            resolved_unrar: None,
        }
    }

    fn nonresumable_probe_report(archive: &str) -> ProbeReport {
        ProbeReport {
            archive: PathBuf::from(archive),
            out_dir: PathBuf::from("/tmp/rzr-gui-unrec-out"),
            out_exists: false,
            is_resume: false,
            vols: vec![PathBuf::from(archive)],
            total_size: 4096,
            family_label: "ZIP".into(),
            preflight_msg: "Pre-flight check passed (archive directory matches the volume set; non-resumable if interrupted during hole-punching, pass --allow-unrecoverable or -k/--keep).".into(),
            resolved_unrar: None,
        }
    }

    // A generic Start/Confirm click must not start a destructive run against
    // a non-resumable archive: the unrecoverable override needs its own
    // explicit step. Pre-fix, start_extraction went straight to Extracting.
    #[gpui::test]
    fn generic_confirm_does_not_start_unrecoverable_without_explicit_step(cx: &mut TestAppContext) {
        let window = cx.add_window(|_window, cx| RzrApp::new(None, cx));
        cx.run_until_parked();

        window
            .update(cx, |app, _, _| {
                app.probe = Some(nonresumable_probe_report("/tmp/rzr_unrec_gui.zip"));
                app.keep = false;
                app.allow_unrecoverable = false;
                app.stage = Stage::ConfirmDelete;
            })
            .unwrap();

        window
            .update(cx, |app, _, cx| app.start_extraction(cx))
            .unwrap();
        window
            .read_with(cx, |app, _| {
                assert!(
                    app.stage != Stage::Extracting,
                    "generic confirm must not start an unrecoverable run without the explicit step"
                );
                assert!(
                    !app.allow_unrecoverable,
                    "the unrecoverable override must not be auto-granted"
                );
            })
            .unwrap();
    }

    // The dedicated Proceed anyway step is the only way an unrecoverable run
    // starts: it grants the override interactively, and only then does the
    // gate let extraction begin.
    #[gpui::test]
    fn proceed_anyway_grants_and_starts_unrecoverable(cx: &mut TestAppContext) {
        let window = cx.add_window(|_window, cx| RzrApp::new(None, cx));
        cx.run_until_parked();

        window
            .update(cx, |app, _, _| {
                app.probe = Some(nonresumable_probe_report("/tmp/rzr_unrec_gui.zip"));
                app.keep = false;
                app.allow_unrecoverable = false;
                app.stage = Stage::ConfirmDelete;
            })
            .unwrap();

        // The gate is required before anything starts.
        window
            .update(cx, |app, _, cx| {
                assert!(app.unrecoverable_gate_needed());
                app.start_extraction(cx);
            })
            .unwrap();
        window
            .read_with(cx, |app, _| {
                assert!(
                    app.stage == Stage::ConfirmUnrecoverable,
                    "stage must be the dedicated unrecoverable confirmation"
                );
            })
            .unwrap();

        // Proceed anyway grants the override interactively and starts the run.
        window
            .update(cx, |app, _, cx| app.proceed_unrecoverable(cx))
            .unwrap();
        window
            .read_with(cx, |app, _| {
                assert!(app.allow_unrecoverable, "the grant must be recorded");
                assert!(
                    app.stage == Stage::Extracting,
                    "with the grant in place the run may start"
                );
                assert!(
                    !app.unrecoverable_gate_needed(),
                    "the grant must satisfy the gate"
                );
            })
            .unwrap();
    }

    // Reproduces the probe race: if the user selects archive B while archive A's
    // probe is still running, A's result must not land after B is selected.
    // Otherwise the UI shows B selected but extraction runs against A and
    // deletes A's volumes.
    #[gpui::test]
    fn stale_probe_result_does_not_overwrite_newer_selection(cx: &mut TestAppContext) {
        let window = cx.add_window(|_window, cx| RzrApp::new(None, cx));
        cx.run_until_parked();

        // The user picks archive A, then picks B before A's probe finishes.
        let epoch_a = window
            .update(cx, |app, _, _| app.begin_probe(PathBuf::from("/tmp/a.zip")))
            .unwrap();
        let epoch_b = window
            .update(cx, |app, _, _| app.begin_probe(PathBuf::from("/tmp/b.zip")))
            .unwrap();
        assert_eq!(epoch_a, 1);
        assert_eq!(epoch_b, 2);

        // A's (stale) probe result arrives after B has been selected.
        window
            .update(cx, |app, _, cx| {
                app.on_probe_result(epoch_a, Ok(probe_report_for("/tmp/a.zip")), cx);
            })
            .unwrap();

        // The stale result must be discarded: state must still reflect B with
        // the probe pending, not A's report.
        window
            .read_with(cx, |app, _| {
                assert!(
                    app.probe.is_none(),
                    "stale probe result must not be applied"
                );
                assert_eq!(app.selected_archive, Some(PathBuf::from("/tmp/b.zip")));
                assert!(app.stage == Stage::Probing, "stage must still be Probing");
            })
            .unwrap();

        // B's (current) probe result arrives and must be applied.
        window
            .update(cx, |app, _, cx| {
                app.on_probe_result(epoch_b, Ok(probe_report_for("/tmp/b.zip")), cx);
            })
            .unwrap();

        window
            .read_with(cx, |app, _| {
                assert_eq!(
                    app.probe.as_ref().map(|p| p.archive.clone()),
                    Some(PathBuf::from("/tmp/b.zip"))
                );
                assert!(app.stage == Stage::Ready, "stage must be Ready");
            })
            .unwrap();
    }

    // The extraction poll loop must stop and surface an error when the worker
    // dies without reporting (e.g. it panicked). Otherwise the UI stays on
    // "Extracting..." forever while the loop spins on a dead channel.
    #[gpui::test]
    fn poll_loop_surfaces_worker_death_instead_of_wedging(cx: &mut TestAppContext) {
        let window = cx.add_window(|_window, cx| RzrApp::new(None, cx));
        cx.run_until_parked();

        let (progress_tx, mut progress_rx): (_, Receiver<ProgressEvent>) = bounded(128);
        let (done_tx, mut done_rx) = bounded::<anyhow::Result<Summary>>(1);
        drop(progress_tx);
        drop(done_tx); // worker dies without reporting

        let cont = window
            .update(cx, |app, _, cx| {
                app.stage = Stage::Extracting;
                app.poll_extraction(&mut progress_rx, &mut done_rx, false, cx)
            })
            .unwrap();
        assert!(
            !cont,
            "the poll loop must stop when the worker channel disconnects"
        );
        window
            .read_with(cx, |app, _| {
                assert!(
                    app.stage == Stage::Error,
                    "stage must be Error after worker death, not stuck on Extracting"
                );
                assert!(
                    app.status_text.contains("worker"),
                    "status must mention the worker failure"
                );
            })
            .unwrap();
    }

    // Guard for the poll-loop refactor: a result reported by the worker must
    // still be applied and stop the loop.
    #[gpui::test]
    fn poll_loop_applies_worker_result_and_stops(cx: &mut TestAppContext) {
        let window = cx.add_window(|_window, cx| RzrApp::new(None, cx));
        cx.run_until_parked();

        let (progress_tx, mut progress_rx): (_, Receiver<ProgressEvent>) = bounded(128);
        let (done_tx, mut done_rx) = bounded::<anyhow::Result<Summary>>(1);
        progress_tx
            .send(ProgressEvent::Progress {
                read_bytes: 10,
                total_bytes: 100,
                freed_bytes: 5,
                speed_bps: 0.0,
            })
            .unwrap();
        done_tx.send(Ok(Summary::default())).unwrap();
        drop(progress_tx);
        drop(done_tx);

        let cont = window
            .update(cx, |app, _, cx| {
                app.stage = Stage::Extracting;
                app.poll_extraction(&mut progress_rx, &mut done_rx, false, cx)
            })
            .unwrap();
        assert!(!cont, "the poll loop must stop once the worker reports");
        window
            .read_with(cx, |app, _| {
                assert!(app.stage == Stage::Done, "stage must be Done");
                assert!(app.summary.is_some(), "summary must be stored");
                assert!(
                    app.freed_bytes == 100,
                    "progress event must feed the final state"
                );
            })
            .unwrap();
    }
}
