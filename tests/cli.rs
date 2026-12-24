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
        .env("HOME", dir)
        .env_remove("JFCRYPT_HOME")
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
    let st = jfcrypt(dir, &["encrypt", "-m=64M", name])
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

#[cfg(unix)]
fn assert_prompt_sigint_leaves_no_output(mut child: std::process::Child, output: &Path) {
    // No passphrase bytes are written: the child is blocked in the fd read.
    // Give it time to reach that read, then deliver the CLI's Ctrl-C signal.
    std::thread::sleep(std::time::Duration::from_millis(250));
    let existed_while_waiting = output.exists();
    assert!(
        child.try_wait().unwrap().is_none(),
        "child exited before the prompt-time interruption"
    );
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let result = child.wait_with_output().unwrap();
    let existed_after_sigint = output.exists();
    assert!(!result.status.success(), "SIGINT must not report success");
    assert!(
        !existed_while_waiting,
        "output was created before the passphrase arrived"
    );
    assert!(
        !existed_after_sigint,
        "output remained after SIGINT at the passphrase prompt"
    );
}

#[test]
#[cfg(unix)]
fn encrypt_prompt_sigint_leaves_no_output() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("interrupt.txt"), b"do not create ciphertext yet\n").unwrap();
    let child = jfcrypt(
        &dir,
        &[
            "encrypt",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
            "-o=interrupt.jfc",
            "interrupt.txt",
        ],
    )
    .stdin(Stdio::piped())
    .spawn()
    .unwrap();
    assert_prompt_sigint_leaves_no_output(child, &dir.join("interrupt.jfc"));
}

#[test]
#[cfg(unix)]
fn decrypt_prompt_sigint_leaves_no_output() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "interrupt.txt");
    let child = jfcrypt(
        &dir,
        &[
            "decrypt",
            "--pass-fd=0",
            "-o=interrupt.out",
            "interrupt.txt.jfc",
        ],
    )
    .stdin(Stdio::piped())
    .spawn()
    .unwrap();
    assert_prompt_sigint_leaves_no_output(child, &dir.join("interrupt.out"));
}

#[test]
fn encrypt_rejects_extra_input_files_without_output() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("first.txt"), b"first\n").unwrap();
    std::fs::write(dir.join("second.txt"), b"second\n").unwrap();
    std::fs::write(dir.join("k.key"), [0u8; 32]).unwrap();
    let output = jfcrypt(&dir, &["encrypt", "-k=k.key", "first.txt", "second.txt"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "extra input file was ignored");
    assert!(String::from_utf8_lossy(&output.stderr).contains("no more were expected"));
    assert!(!dir.join("first.txt.jfc").exists());
    assert!(!dir.join("second.txt.jfc").exists());
}

#[test]
fn decrypt_rejects_extra_input_files_without_output() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "first.txt");
    std::fs::write(dir.join("second.txt"), b"second\n").unwrap();
    let output = jfcrypt(
        &dir,
        &["decrypt", "-o=restored.txt", "first.txt.jfc", "second.txt"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(!output.status.success(), "extra input file was ignored");
    assert!(String::from_utf8_lossy(&output.stderr).contains("no more were expected"));
    assert!(!dir.join("restored.txt").exists());
}

#[test]
fn pass_fd_roundtrip() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "pf.txt");
    // File-arg mode: stdin is free, so fd 0 can carry the passphrase.
    let mut child = jfcrypt(&dir, &["decrypt", "--pass-fd=0", "-o=pf.out", "pf.txt.jfc"])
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
    let mut child = jfcrypt(&dir, &["encrypt", "-m=64M", "--pass-fd=0", "big.txt"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // 200 KiB with no trailing newline: far past the 64 KiB cap. The child
    // exits as soon as the cap is hit, so a broken pipe while writing the
    // rest is expected and ignored.
    let _ = child.stdin.take().unwrap().write_all(&vec![b'a'; 200_000]);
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
    let mut child = jfcrypt(&dir, &["encrypt", "-m=64M", "--pass-fd=0", "cap.txt"])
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
    let mut child = jfcrypt(
        &dir,
        &["decrypt", "--pass-fd=0", "-o=cap.out", "cap.txt.jfc"],
    )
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
    assert_eq!(std::fs::read(dir.join("cap.out")).unwrap(), b"boundary\n");
}

#[test]
fn pass_fd_takes_priority_over_env() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "e.txt");
    // WRONG passphrase via env, CORRECT one via fd: fd must win.
    let mut child = jfcrypt(&dir, &["decrypt", "--pass-fd=0", "-o=e.out", "e.txt.jfc"])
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
    let st = jfcrypt(&dir, &["decrypt", "p.txt.jfc"])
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
    let st = jfcrypt(&dir, &["decrypt", "-o=q.out", "q.txt.jfc"])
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

// --- --pubkey-fingerprint pinning -------------------------------------------

/// Generate an unencrypted identity `name` in `dir`; returns its identity
/// fingerprint as printed by keygen.
fn keygen(dir: &Path, name: &str) -> String {
    let out = jfcrypt(dir, &["keygen", "--no-passphrase", name])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find(|l| l.starts_with("Identity fingerprint: "))
        .expect("keygen output missing Identity fingerprint line");
    line["Identity fingerprint: ".len()..].trim().to_string()
}

/// A wrong but well-formed fingerprint: flip the first hex digit.
fn wrong_fingerprint(fp: &str) -> String {
    let first = fp.chars().next().unwrap();
    let alt = if first == 'a' { 'b' } else { 'a' };
    format!("{}{}", alt, &fp[1..])
}

#[test]
fn fingerprint_pin_correct_allows_encrypt_and_decrypt() {
    let (_tmp, dir) = temp();
    let fp = keygen(&dir, "pin");
    std::fs::write(dir.join("data.txt"), b"pin test payload\n").unwrap();
    // Correct pin, colon-separated as printed by --keygen.
    let st = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=pin.pub",
            &format!("--pubkey-fingerprint={}", fp),
            "data.txt",
        ],
    )
    .status()
    .unwrap();
    assert!(st.success(), "encrypt with correct pin failed");
    assert!(dir.join("data.txt.jfc").exists());

    // Pin also accepts uppercase and colon-free forms.
    std::fs::remove_file(dir.join("data.txt.jfc")).unwrap();
    let compact = fp.replace(':', "").to_uppercase();
    let st = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=pin.pub",
            &format!("--pubkey-fingerprint={}", compact),
            "data.txt",
        ],
    )
    .status()
    .unwrap();
    assert!(st.success(), "encrypt with uppercase colon-free pin failed");
    assert!(dir.join("data.txt.jfc").exists());

    // Round-trip with the (unencrypted) private key.
    std::fs::remove_file(dir.join("data.txt")).unwrap();
    let st = jfcrypt(&dir, &["decrypt", "--privkey=pin.key", "data.txt.jfc"])
        .status()
        .unwrap();
    assert!(st.success(), "decrypt failed");
    assert_eq!(
        std::fs::read(dir.join("data.txt")).unwrap(),
        b"pin test payload\n"
    );
}

#[test]
fn fingerprint_pin_mismatch_aborts_with_no_output() {
    let (_tmp, dir) = temp();
    let fp = keygen(&dir, "swap");
    std::fs::write(dir.join("data.txt"), b"must not leak\n").unwrap();
    let out = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=swap.pub",
            &format!("--pubkey-fingerprint={}", wrong_fingerprint(&fp)),
            "data.txt",
        ],
    )
    .output()
    .unwrap();
    assert!(!out.status.success(), "mismatched pin must abort");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("fingerprint mismatch"),
        "unexpected stderr: {}",
        stderr
    );
    assert!(
        !dir.join("data.txt.jfc").exists(),
        "no ciphertext may be produced on fingerprint mismatch"
    );
}

#[test]
fn fingerprint_pin_malformed_rejected() {
    let (_tmp, dir) = temp();
    keygen(&dir, "bad");
    std::fs::write(dir.join("data.txt"), b"x\n").unwrap();
    for bad in ["zz:00", "abcd", "0123456789abcdef0123456789abcdef0"] {
        let out = jfcrypt(
            &dir,
            &[
                "encrypt",
                "--pubkey=bad.pub",
                &format!("--pubkey-fingerprint={}", bad),
                "data.txt",
            ],
        )
        .output()
        .unwrap();
        assert!(
            !out.status.success(),
            "malformed pin {:?} must be rejected",
            bad
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("malformed fingerprint"),
            "unexpected stderr for {:?}: {}",
            bad,
            stderr
        );
    }
    assert!(!dir.join("data.txt.jfc").exists());
}

#[test]
fn fingerprint_pin_requires_pubkey() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("data.txt"), b"x\n").unwrap();
    let out = jfcrypt(&dir, &["encrypt", "--pubkey-fingerprint=ab", "data.txt"])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "--pubkey-fingerprint without --pubkey must be rejected"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires --pubkey"));
    assert!(!dir.join("data.txt.jfc").exists());
}

#[test]
fn help_writes_to_stdout() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["--help"]).output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Usage:"),
        "help was not written to stdout"
    );
    assert!(
        output.stderr.is_empty(),
        "explicit help should not write to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn command_help_is_available() {
    let (_tmp, dir) = temp();
    for (args, expected) in [
        (&["encrypt", "--help"][..], "jfcrypt encrypt"),
        (&["help", "decrypt"][..], "jfcrypt decrypt"),
    ] {
        let output = jfcrypt(&dir, args).output().unwrap();
        assert!(output.status.success(), "command help failed: {args:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(expected),
            "missing command help for {args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn separated_long_option_values_are_accepted() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("data.txt"), b"separated long options\n").unwrap();
    let output = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--memory",
            "1M",
            "--iterations",
            "1",
            "--output",
            "long.jfc",
            "data.txt",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "separated long options failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("long.jfc").exists());
}

#[test]
fn separated_short_option_values_are_accepted() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("data.txt"), b"separated short options\n").unwrap();
    let output = jfcrypt(
        &dir,
        &[
            "encrypt",
            "-m",
            "1M",
            "-i",
            "1",
            "-o",
            "short.jfc",
            "data.txt",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "separated short options failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("short.jfc").exists());
}

#[test]
fn missing_option_value_is_rejected() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["encrypt", "--output"]).output().unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("a value is required"),
        "unexpected error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn irrelevant_options_are_rejected() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(
        &dir,
        &["list-keys", "--jfcrypt-home=ring", "--output=ignored"],
    )
    .output()
    .unwrap();
    assert!(
        !output.status.success(),
        "irrelevant output option was ignored"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected argument '--output'"),
        "unexpected error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.join("ignored").exists());
}

#[test]
fn info_rejects_extra_input_files() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "info.txt");
    let output = jfcrypt(&dir, &["inspect", "info.txt.jfc", "missing"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "extra input file was ignored");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no more were expected"),
        "unexpected error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn keygen_rejects_extra_names() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["keygen", "--no-passphrase", "one", "two"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "extra key name was ignored");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no more were expected"),
        "unexpected error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.join("one.key").exists());
    assert!(!dir.join("two.key").exists());
}

#[test]
fn standalone_encryption_keygen_round_trips() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["keygen", "--encryption", "--no-passphrase", "rawx"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let fingerprint = stderr
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .expect("standalone keygen fingerprint")
        .trim()
        .to_string();
    std::fs::write(dir.join("raw.txt"), b"standalone raw X-Wing payload\n").unwrap();
    let encrypted = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=rawx.pub",
            &format!("--pubkey-fingerprint={fingerprint}"),
            "raw.txt",
        ],
    )
    .output()
    .unwrap();
    assert!(
        encrypted.status.success(),
        "{}",
        String::from_utf8_lossy(&encrypted.stderr)
    );
    std::fs::remove_file(dir.join("raw.txt")).unwrap();
    let decrypted = jfcrypt(&dir, &["decrypt", "--privkey=rawx.key", "raw.txt.jfc"])
        .output()
        .unwrap();
    assert!(
        decrypted.status.success(),
        "{}",
        String::from_utf8_lossy(&decrypted.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("raw.txt")).unwrap(),
        b"standalone raw X-Wing payload\n"
    );
}

#[test]
fn list_keys_rejects_extra_operands() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["list-keys", "--jfcrypt-home=ring", "extra"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "extra operand was ignored");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected argument 'extra'"),
        "unexpected error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn help_documents_cli_conventions() {
    let (_tmp, dir) = temp();
    let output = jfcrypt(&dir, &["--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("keygen"));
    assert!(help.contains("import-key"));
    assert!(help.contains("list-keys"));
    assert!(help.contains("--completions"));

    let output = jfcrypt(&dir, &["--man"]).output().unwrap();
    let man = String::from_utf8_lossy(&output.stdout);
    assert!(man.contains("jfcrypt encrypt --memory=auto backup.tar"));
    assert!(!man.contains("jfcrypt --memory=auto encrypt backup.tar"));
}

#[test]
fn informational_commands_reject_extra_arguments() {
    let (_tmp, dir) = temp();
    for args in [
        &["--man", "extra"][..],
        &["--completions", "bash", "extra"][..],
    ] {
        let output = jfcrypt(&dir, args).output().unwrap();
        assert!(
            !output.status.success(),
            "extra argument was ignored: {args:?}"
        );
    }
}

#[test]
fn unsigned_signed_name_decrypt_fails_without_plaintext() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    std::fs::write(dir.join("data.txt"), b"unsigned signed-name payload\n").unwrap();
    let encrypted = jfcrypt(
        &dir,
        &["encrypt", "-k=k.key", "--output=fake.signed", "data.txt"],
    )
    .output()
    .unwrap();
    assert!(
        encrypted.status.success(),
        "fixture encryption failed: {}",
        String::from_utf8_lossy(&encrypted.stderr)
    );

    let output = jfcrypt(
        &dir,
        &["decrypt", "-k=k.key", "--output=fake.out", "fake.signed"],
    )
    .output()
    .unwrap();
    assert!(
        !output.status.success(),
        "an unsigned .signed file must not silently use AEAD-only decryption"
    );
    assert!(!dir.join("fake.out").exists());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("signature"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn allow_unsigned_decrypt_is_explicitly_labeled_aead_only() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");
    std::fs::copy(dir.join("data.txt.jfc"), dir.join("fake.signed")).unwrap();

    let output = jfcrypt(
        &dir,
        &[
            "decrypt",
            "--allow-unsigned",
            "--output=legacy.out",
            "fake.signed",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "explicit legacy escape failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("legacy.out")).unwrap(),
        b"cli test payload\n"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("AEAD only; no creator signature checked"),
        "legacy output was not labelled: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn allow_unsigned_signed_name_auto_names_plaintext() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");
    std::fs::copy(dir.join("data.txt.jfc"), dir.join("data.txt.jfc.signed")).unwrap();
    std::fs::remove_file(dir.join("data.txt")).unwrap();

    let output = jfcrypt(
        &dir,
        &["decrypt", "--allow-unsigned", "data.txt.jfc.signed"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "auto-named legacy escape failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("data.txt")).unwrap(),
        b"cli test payload\n"
    );
}

#[test]
fn legacy_decrypt_without_keyring_is_labeled_aead_only() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");

    let output = jfcrypt(
        &dir,
        &["decrypt", "--output=ordinary-legacy.out", "data.txt.jfc"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "ordinary legacy decrypt failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("AEAD only; no creator signature checked"),
        "legacy output was not labelled: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn stripped_keyring_decrypt_requires_signature_by_default() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");
    std::fs::copy(dir.join("data.txt.jfc"), dir.join("stripped.jfc")).unwrap();

    let output = jfcrypt(
        &dir,
        &[
            "decrypt",
            "--jfcrypt-home=ring",
            "--output=stripped.out",
            "stripped.jfc",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        !output.status.success(),
        "a stripped envelope downgraded a keyring restore to AEAD-only success"
    );
    assert!(!dir.join("stripped.out").exists());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("signature"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn stripped_keyring_verify_requires_signature_by_default() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");
    std::fs::copy(dir.join("data.txt.jfc"), dir.join("stripped.jfc")).unwrap();

    let output = jfcrypt(&dir, &["verify", "--jfcrypt-home=ring", "stripped.jfc"])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a stripped envelope downgraded keyring verification to AEAD-only success"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("signature"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn allow_unsigned_verify_is_labeled_aead_only() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");
    std::fs::copy(dir.join("data.txt.jfc"), dir.join("stripped.jfc")).unwrap();

    let output = jfcrypt(
        &dir,
        &[
            "verify",
            "--allow-unsigned",
            "--jfcrypt-home=ring",
            "stripped.jfc",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "explicit legacy verification failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("AEAD only; no creator signature checked"),
        "legacy verification was not labelled: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn jf_crypt_home_environment_enables_signature_required_decrypt() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");

    let output = jfcrypt(
        &dir,
        &["decrypt", "--output=environment.out", "data.txt.jfc"],
    )
    .env("JFCRYPT_HOME", "ring")
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert!(!dir.join("environment.out").exists());
}

#[test]
fn empty_default_keyring_directory_preserves_ordinary_legacy_decrypt() {
    let (_tmp, dir) = temp();
    std::fs::create_dir_all(dir.join(".config/jfcrypt")).unwrap();
    encrypt_with_pass(&dir, "data.txt");

    let output = jfcrypt(
        &dir,
        &["decrypt", "--output=default-ring.out", "data.txt.jfc"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "an empty default keyring directory must not change legacy decrypt: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("default-ring.out").exists());
}

#[test]
fn legacy_sentinel_alone_does_not_select_keyring() {
    let (_tmp, dir) = temp();
    std::fs::create_dir_all(dir.join(".config/jfcrypt")).unwrap();
    std::fs::write(
        dir.join(".config/jfcrypt/sqlite-keyring-migration-v1"),
        b"jfcrypt-sqlite-keyring-durable-v1\n",
    )
    .unwrap();
    encrypt_with_pass(&dir, "data.txt");

    let output = jfcrypt(&dir, &["decrypt", "--output=ordinary.out", "data.txt.jfc"])
        .env("JFCRYPT_PASSPHRASE", PASS)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "legacy sentinel without keyring database changed decrypt: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("ordinary.out").exists());
}

#[test]
fn default_keyring_database_enables_signature_required_decrypt() {
    let (_tmp, dir) = temp();
    std::fs::create_dir_all(dir.join(".config/jfcrypt")).unwrap();
    std::fs::write(dir.join(".config/jfcrypt/keyring.sqlite"), []).unwrap();
    encrypt_with_pass(&dir, "data.txt");

    let output = jfcrypt(
        &dir,
        &["decrypt", "--output=default-db.out", "data.txt.jfc"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert!(!dir.join("default-db.out").exists());
}

#[test]
fn allow_unsigned_rejects_explicit_signature_requirements() {
    let (_tmp, dir) = temp();
    encrypt_with_pass(&dir, "data.txt");

    let decrypt = jfcrypt(
        &dir,
        &[
            "decrypt",
            "--allow-unsigned",
            "--require-signature",
            "--signature=missing.sig",
            "--output=conflict.out",
            "data.txt.jfc",
        ],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(!decrypt.status.success());
    assert!(!dir.join("conflict.out").exists());
    assert!(
        String::from_utf8_lossy(&decrypt.stderr).contains("cannot be combined"),
        "unexpected decrypt error: {}",
        String::from_utf8_lossy(&decrypt.stderr)
    );

    let verify = jfcrypt(
        &dir,
        &["verify", "--allow-unsigned", "missing.sig", "data.txt.jfc"],
    )
    .env("JFCRYPT_PASSPHRASE", PASS)
    .output()
    .unwrap();
    assert!(!verify.status.success());
    assert!(
        String::from_utf8_lossy(&verify.stderr).contains("cannot be combined"),
        "unexpected verify error: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn allow_unsigned_is_documented_in_help_man_and_completions() {
    let (_tmp, dir) = temp();
    for args in [
        &["decrypt", "--help"][..],
        &["verify", "--help"][..],
        &["--man"][..],
    ] {
        let output = jfcrypt(&dir, args).output().unwrap();
        assert!(
            output.status.success(),
            "documentation command failed: {args:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("--allow-unsigned"),
            "missing --allow-unsigned in {args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    for shell in ["bash", "zsh", "fish"] {
        let output = jfcrypt(&dir, &["--completions", shell]).output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("allow-unsigned"),
            "missing allow-unsigned in {shell} completions"
        );
    }
}

fn make_sparse(path: &Path, len: u64) {
    let file = std::fs::File::create(path).unwrap();
    file.set_len(len).unwrap();
}

#[test]
fn oversized_public_key_file_is_rejected_at_cap() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("data.txt"), b"public key cap\n").unwrap();
    make_sparse(&dir.join("sparse.pub"), 64 * 1024 * 1024);

    let output = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=sparse.pub",
            "--output=cap.jfc",
            "data.txt",
        ],
    )
    .output()
    .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("exceeds") && stderr.contains("cap"),
        "oversized public key did not fail at the explicit cap: {}",
        stderr
    );
    assert!(!dir.join("cap.jfc").exists());
}

#[test]
fn oversized_private_key_file_is_rejected_at_cap() {
    let (_tmp, dir) = temp();
    let _fingerprint = keygen(&dir, "capkey");
    std::fs::write(dir.join("data.txt"), b"private key cap\n").unwrap();
    let encrypted = jfcrypt(&dir, &["encrypt", "--pubkey=capkey.pub", "data.txt"])
        .output()
        .unwrap();
    assert!(encrypted.status.success());
    make_sparse(&dir.join("sparse.key"), 64 * 1024 * 1024);

    let output = jfcrypt(
        &dir,
        &[
            "decrypt",
            "--privkey=sparse.key",
            "--output=cap.out",
            "data.txt.jfc",
        ],
    )
    .output()
    .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("exceeds") && stderr.contains("cap"),
        "oversized private key did not fail at the explicit cap: {}",
        stderr
    );
    assert!(!dir.join("cap.out").exists());
}

#[cfg(unix)]
#[test]
fn direct_public_key_symlink_is_rejected() {
    let (_tmp, dir) = temp();
    let _fingerprint = keygen(&dir, "linkkey");
    std::os::unix::fs::symlink("linkkey.pub", dir.join("link.pub")).unwrap();
    std::fs::write(dir.join("data.txt"), b"symlink key\n").unwrap();

    let output = jfcrypt(
        &dir,
        &[
            "encrypt",
            "--pubkey=link.pub",
            "--output=link.jfc",
            "data.txt",
        ],
    )
    .output()
    .unwrap();
    assert!(!output.status.success(), "direct key symlink was followed");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("non-symlink"),
        "symlink was not rejected explicitly: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.join("link.jfc").exists());
}
