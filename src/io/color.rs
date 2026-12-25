//! Minimal terminal styling: raw SGR escapes, decided once per process.
//!
//! Only the basic 8-color SGR set (31/32/33/36, reset 0) is used — the one
//! subset guaranteed across every VT implementation, including Windows
//! terminals with virtual-terminal processing enabled. When colors are off
//! (piped output, logs, `NO_COLOR`), callers emit exactly the plain strings
//! they would have before this module existed.

use std::io::IsTerminal;
use std::sync::atomic::{AtomicU8, Ordering};

const UNKNOWN: u8 = 0;
const ON: u8 = 1;
const OFF: u8 = 2;
static ENABLED: AtomicU8 = AtomicU8::new(UNKNOWN);

/// True if `val` is set to a non-empty value (NO_COLOR / FORCE_COLOR
/// convention: any non-empty value counts, even `NO_COLOR=`).
fn env_set(val: &std::ffi::OsString) -> bool {
    !val.is_empty()
}

/// Whether ANSI colors should be emitted on stderr. Cached after first call.
///
/// Resolution order: `NO_COLOR` (any non-empty value) disables colors
/// unconditionally; otherwise `FORCE_COLOR` (any non-empty value) enables
/// them even when stderr is not a terminal; otherwise the tty check decides.
pub fn enabled() -> bool {
    match ENABLED.load(Ordering::Relaxed) {
        ON => return true,
        OFF => return false,
        _ => {}
    }
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| env_set(&v));
    let force = std::env::var_os("FORCE_COLOR").is_some_and(|v| env_set(&v));
    let on = !no_color && (force || std::io::stderr().is_terminal());
    ENABLED.store(if on { ON } else { OFF }, Ordering::Relaxed);
    on
}

/// Wrap text in an SGR sequence unless colors are off. Empty text stays empty.
pub fn wrap(code: u8, text: &str) -> String {
    if text.is_empty() || !enabled() {
        return text.to_string();
    }
    format!("\x1b[{code}m{text}\x1b[0m")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::IsTerminal;

    #[test]
    fn piped_stderr_means_colors_off() {
        // cargo test runs with piped stderr; no FORCE_COLOR in this process.
        if std::env::var_os("FORCE_COLOR").is_some() {
            return; // harness forced colors; skip the tty-dependent assertion
        }
        assert!(!std::io::stderr().is_terminal());
        assert!(!enabled());
        assert_eq!(wrap(31, "boom"), "boom");
        assert_eq!(wrap(31, ""), "");
    }
}
