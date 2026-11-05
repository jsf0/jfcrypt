//! CLI-level integration tests driving the actual `jfcrypt` binary.
//! Covers the Nov 2026 audit fixes: the `--pass-fd` length cap, fd/env
//! passphrase precedence, and owner-only plaintext output permissions.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASS: &str = "cli-test-passphrase";

/// Create a temp dir; returns the keep-alive guard plus its path.
fn temp() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().to_path_buf();
    (t, p)
}

fn jfcrypt(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_jfcrypt"));
    c.current_dir(dir)
        .args(args)
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// Encrypt `name` in `dir` with a known passphrase via the env var,
/// producing `name.jfc`.
fn encrypt_with_pass(dir: &Path, name: &str) {
    std::fs::write(dir.join(name), b"cli test payload\n").unwrap();
    let st = jfcrypt(dir, &["-e", "-m=64M", name])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .status()
        .unwrap();
    assert!(st.success(), "encrypt of {} failed", name);
    assert!(dir.join(format!("{}.jfc", name)).exists());
}

fn mode_of(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

#[test]
fn pass_fd_roundtrip() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "pf.txt");
    // File-arg mode: stdin is free, so fd 0 can carry the passphrase.
    let mut child = jfcrypt(&dir, &["-d", "--pass-fd=0", "-o=pf.out", "pf.txt.jfc"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{}\n", PASS).as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("pf.out")).unwrap(),
        b"cli test payload\n"
    );
}

#[test]
fn pass_fd_overlong_rejected_and_no_partial_output() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("big.txt"), b"data\n").unwrap();
    let mut child = jfcrypt(&dir, &["-e", "-m=64M", "--pass-fd=0", "big.txt"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // 200 KiB with no trailing newline: far past the 64 KiB cap. The child
    // exits as soon as the cap is hit, so a broken pipe while writing the
    // rest is expected and ignored.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(&vec![b'a'; 200_000]);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "200 KiB passphrase must be rejected");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("exceeds maximum length"),
        "unexpected stderr: {}",
        err
    );
    assert!(
        !dir.join("big.txt.jfc").exists(),
        "partial ciphertext left behind after failed encrypt"
    );
}

#[test]
fn pass_fd_cap_boundary_roundtrip() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("cap.txt"), b"boundary\n").unwrap();
    // Exactly at the cap, EOF-terminated: must be accepted.
    let pass: Vec<u8> = vec![b'k'; 64 * 1024];
    let mut child = jfcrypt(&dir, &["-e", "-m=64M", "--pass-fd=0", "cap.txt"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(&pass);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "64 KiB passphrase must be accepted: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut child = jfcrypt(&dir, &["-d", "--pass-fd=0", "-o=cap.out", "cap.txt.jfc"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(&pass);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "decrypt with boundary-length passphrase failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("cap.out")).unwrap(),
        b"boundary\n"
    );
}

#[test]
fn pass_fd_takes_priority_over_env() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "e.txt");
    // WRONG passphrase via env, CORRECT one via fd: fd must win.
    let mut child = jfcrypt(&dir, &["-d", "--pass-fd=0", "-o=e.out", "e.txt.jfc"])
        .env("JFCRYPT_PASSPHRASE", "WRONG-passphrase")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{}\n", PASS).as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "fd passphrase must take priority over env: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("e.out")).unwrap(),
        b"cli test payload\n"
    );
}

#[test]
#[cfg(unix)]
fn auto_named_decrypted_output_is_owner_only() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "p.txt");
    // Remove the original so the auto-named output (p.txt) can be created.
    std::fs::remove_file(dir.join("p.txt")).unwrap();
    let st = jfcrypt(&dir, &["-d", "p.txt.jfc"])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .status()
        .unwrap();
    assert!(st.success(), "auto-name decrypt failed");
    assert_eq!(
        mode_of(&dir.join("p.txt")),
        0o600,
        "decrypted plaintext must be mode 600"
    );
}

#[test]
#[cfg(unix)]
fn explicit_output_decrypted_output_is_owner_only() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "q.txt");
    let st = jfcrypt(&dir, &["-d", "-o=q.out", "q.txt.jfc"])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .status()
        .unwrap();
    assert!(st.success(), "explicit-output decrypt failed");
    assert_eq!(
        mode_of(&dir.join("q.out")),
        0o600,
        "decrypted plaintext must be mode 600"
    );
}
