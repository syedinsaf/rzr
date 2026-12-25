//! End-to-end CLI checks for the unrecoverable-extraction gates.
//!
//! These run the built binary against a real single-entry Deflate ZIP. On
//! filesystems that support hole punching the probe flags that archive as
//! non-resumable, so the CLI must refuse to free it without an explicit
//! opt-in.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn write_single_entry_deflate_zip(path: &Path) -> Vec<u8> {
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
    fs::write(path, &buf).unwrap();
    buf
}

fn rzr_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rzr"));
    cmd.stdin(Stdio::null());
    cmd
}

#[test]
fn y_without_flag_bails_on_unrecoverable_zip_before_touching_it() {
    let base = std::env::temp_dir().join(format!("rzr_cli_unrec_y_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let zp = base.join("single_deflate.zip");
    let bytes = write_single_entry_deflate_zip(&zp);

    // On filesystems without hole punching the ZIP falls back to the
    // resumable reverse mode, so there is nothing to gate there.
    let probe = rzr::probe_archive_with_options(
        &zp,
        rzr::ProbeOptions {
            password: None,
            unrar_override: None,
            keep: false,
            ignore_space: false,
            replace: false,
            headroom: 64 << 20,
            reverse: false,
            no_punch: false,
        },
    )
    .expect("probe must succeed on a valid ZIP");
    if !probe.preflight_msg.contains("non-resumable") {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let out = rzr_bin()
        .args(["-y", zp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "-y without --allow-unrecoverable must bail on a non-resumable archive"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--allow-unrecoverable"),
        "the bail must name the flag, got: {stderr}"
    );
    assert_eq!(
        fs::read(&zp).unwrap(),
        bytes,
        "the archive must be untouched"
    );
    assert!(
        !base.join("single_deflate").exists(),
        "nothing may be extracted before the opt-in"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn explicit_flag_proceeds_with_unrecoverable_zip() {
    let base = std::env::temp_dir().join(format!("rzr_cli_unrec_flag_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let zp = base.join("single_deflate.zip");
    write_single_entry_deflate_zip(&zp);

    let out = rzr_bin()
        .args(["-y", "--allow-unrecoverable", zp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the explicit flag must allow the run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(base.join("single_deflate/payload.bin")).unwrap(),
        vec![b'Z'; 4096]
    );
    assert!(
        !zp.exists(),
        "the destructive run deletes the archive on success"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn noninteractive_without_yes_aborts_at_first_gate() {
    let base = std::env::temp_dir().join(format!("rzr_cli_unrec_abort_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let zp = base.join("single_deflate.zip");
    let bytes = write_single_entry_deflate_zip(&zp);

    // No -y and no TTY: the confirm prompt gets EOF, which must abort.
    let out = rzr_bin().args([zp.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Aborted"),
        "EOF at the confirm prompt must abort, got: {stderr}"
    );
    assert_eq!(fs::read(&zp).unwrap(), bytes, "nothing may be touched");

    let _ = fs::remove_dir_all(&base);
}
