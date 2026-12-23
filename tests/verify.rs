//! Differential tests for `--verify` (parallel path) vs the streaming
//! decrypt path. Acceptance property: for every input — valid or
//! corrupted in any way — the parallel verifier's verdict must equal the
//! serial decrypt-to-null verdict.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use jfcrypt::crypto::{HEADER_LEN, TAG_SIZE, WIRE_FIRST_MAX};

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
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    c
}

/// Write a 32-byte keyfile, 3.5 MiB payload, and its keyfile encryption.
/// Returns (key_path, plaintext_path).
fn setup_multi_segment(dir: &Path) -> (PathBuf, PathBuf) {
    let key = dir.join("k.key");
    std::fs::write(&key, [0x42u8; 32]).unwrap();
    let pt = dir.join("data.bin");
    // 3.5 MiB: first segment (slightly less plaintext because the Tink
    // header shares it), two full middles, a tail, plus the final
    // tag-only segment on the wire.
    let mut v = Vec::with_capacity(3 * 1024 * 1024 + 512 * 1024);
    v.extend((0..3_670_016u32).map(|i| (i % 251) as u8));
    std::fs::write(&pt, &v).unwrap();
    let st = jfcrypt(dir, &["encrypt", "-k=k.key", "data.bin"])
        .status()
        .unwrap();
    assert!(st.success(), "keyfile encrypt failed");
    (key, pt)
}

/// Offset of the Tink stream header: just past the JSON header line.
fn stream_header_off(path: &Path) -> usize {
    let data = std::fs::read(path).unwrap();
    let nl = data
        .iter()
        .position(|b| *b == b'\n')
        .expect("no JSON header line");
    nl + 1
}

fn flip_byte(path: &Path, offset: usize) {
    let mut data = std::fs::read(path).unwrap();
    data[offset] ^= 0x80;
    std::fs::write(path, data).unwrap();
}

fn truncate_to(path: &Path, len: usize) {
    let data = std::fs::read(path).unwrap();
    assert!(
        len <= data.len(),
        "truncate len {} > file len {}",
        len,
        data.len()
    );
    std::fs::write(path, &data[..len]).unwrap();
}

fn copy(src: &Path, dst: &Path) {
    std::fs::write(dst, std::fs::read(src).unwrap()).unwrap();
}

/// The differential oracle: parallel `--verify` verdict must equal the
/// serial decrypt-to-null verdict. Returns the two verdicts for the
/// caller's assertion (true = authenticated cleanly).
fn verdicts(dir: &Path, file: &str, key: &str) -> (bool, bool) {
    let parallel = jfcrypt(dir, &["verify", &format!("-k={}", key), file])
        .output()
        .unwrap();
    let p_ok = parallel.status.success();
    // Serial path: streaming decryptor, stdout to null (the pre-existing
    // manual workaround).
    let mut serial = Command::new(env!("CARGO_BIN_EXE_jfcrypt"));
    serial
        .current_dir(dir)
        .args(["decrypt", &format!("-k={}", key)])
        .env("HOME", dir)
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(std::fs::File::open(dir.join(file)).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let s_ok = serial.output().unwrap().status.success();
    (p_ok, s_ok)
}

fn assert_both_fail(dir: &Path, file: &str, key: &str, what: &str) {
    let (p, s) = verdicts(dir, file, key);
    assert!(!p, "{what}: parallel --verify must fail");
    assert!(!s, "{what}: serial decrypt must fail");
    assert_eq!(p, s, "{what}: parallel and serial verdicts must agree");
}

fn assert_both_pass(dir: &Path, file: &str, key: &str, what: &str) {
    let (p, s) = verdicts(dir, file, key);
    assert!(p, "{what}: parallel --verify must pass");
    assert!(s, "{what}: serial decrypt must pass");
}

#[test]
fn verify_valid_multi_segment_file() {
    let (_tmp, dir) = temp();
    setup_multi_segment(&dir);
    assert_both_pass(&dir, "data.bin.jfc", "k.key", "valid multi-segment file");
}

#[test]
fn verify_valid_small_file() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("k.key"), [7u8; 32]).unwrap();
    std::fs::write(dir.join("s.txt"), b"tiny payload").unwrap();
    let st = jfcrypt(&dir, &["encrypt", "-k=k.key", "s.txt"])
        .status()
        .unwrap();
    assert!(st.success());
    // Single short segment: exercises the inline (no threads) path.
    assert_both_pass(&dir, "s.txt.jfc", "k.key", "valid single-segment file");
}

#[test]
fn verify_truncation_cases() {
    let (_tmp, dir) = temp();
    setup_multi_segment(&dir);
    let enc = dir.join("data.bin.jfc");
    let full_len = std::fs::metadata(&enc).unwrap().len() as usize;
    let hdr = stream_header_off(&enc);

    // 1. Truncate exactly at a segment boundary: everything after the
    //    first full segment is gone. The new final segment was tagged
    //    last=0; positional last=1 check must fail.
    copy(&enc, &dir.join("t1.jfc"));
    truncate_to(&dir.join("t1.jfc"), hdr + HEADER_LEN + WIRE_FIRST_MAX);
    assert_both_fail(&dir, "t1.jfc", "k.key", "truncated at segment boundary");

    // 2. Truncate mid-tail.
    copy(&enc, &dir.join("t2.jfc"));
    truncate_to(&dir.join("t2.jfc"), full_len - 100);
    assert_both_fail(&dir, "t2.jfc", "k.key", "truncated mid-segment");

    // 3. Truncate the final tag (16 bytes) exactly.
    copy(&enc, &dir.join("t3.jfc"));
    truncate_to(&dir.join("t3.jfc"), full_len - TAG_SIZE);
    assert_both_fail(&dir, "t3.jfc", "k.key", "final tag-only segment dropped");

    // 4. Segment shorter than a tag.
    copy(&enc, &dir.join("t4.jfc"));
    truncate_to(&dir.join("t4.jfc"), hdr + HEADER_LEN + 15);
    assert_both_fail(&dir, "t4.jfc", "k.key", "segment shorter than a tag");

    // 5. Only the JSON header remains.
    copy(&enc, &dir.join("t5.jfc"));
    truncate_to(&dir.join("t5.jfc"), hdr);
    assert_both_fail(&dir, "t5.jfc", "k.key", "headers only");

    // 6. Empty file.
    std::fs::write(dir.join("t6.jfc"), b"").unwrap();
    assert_both_fail(&dir, "t6.jfc", "k.key", "empty file");
}

#[test]
fn verify_bitflip_cases() {
    let (_tmp, dir) = temp();
    setup_multi_segment(&dir);
    let enc = dir.join("data.bin.jfc");
    let full_len = std::fs::metadata(&enc).unwrap().len() as usize;
    let hdr = stream_header_off(&enc);

    // 1. Middle of segment 1.
    copy(&enc, &dir.join("f1.jfc"));
    flip_byte(&dir.join("f1.jfc"), hdr + HEADER_LEN + WIRE_FIRST_MAX + 100);
    assert_both_fail(&dir, "f1.jfc", "k.key", "bitflip in segment 1");

    // 2. Inside the final tag.
    copy(&enc, &dir.join("f2.jfc"));
    flip_byte(&dir.join("f2.jfc"), full_len - 8);
    assert_both_fail(&dir, "f2.jfc", "k.key", "bitflip in final tag");

    // 3. In the Tink header salt (changes the derived key).
    copy(&enc, &dir.join("f3.jfc"));
    flip_byte(&dir.join("f3.jfc"), hdr + 1);
    assert_both_fail(&dir, "f3.jfc", "k.key", "bitflip in stream-header salt");

    // 4. In the nonce prefix.
    copy(&enc, &dir.join("f4.jfc"));
    flip_byte(&dir.join("f4.jfc"), hdr + 33);
    assert_both_fail(&dir, "f4.jfc", "k.key", "bitflip in nonce prefix");

    // 5. In the JSON header (KDF params -> wrong key).
    copy(&enc, &dir.join("f5.jfc"));
    flip_byte(&dir.join("f5.jfc"), hdr / 2);
    assert_both_fail(&dir, "f5.jfc", "k.key", "bitflip in JSON header");

    // 6. Segment 0 plaintext region.
    copy(&enc, &dir.join("f6.jfc"));
    flip_byte(&dir.join("f6.jfc"), hdr + HEADER_LEN + 500);
    assert_both_fail(&dir, "f6.jfc", "k.key", "bitflip in segment 0");
}

#[test]
fn verify_base64_file_uses_serial_fallback() {
    let (_tmp, dir) = temp();
    let key = dir.join("k.key");
    std::fs::write(&key, [9u8; 32]).unwrap();
    std::fs::write(dir.join("b.txt"), b"base64 verify me").unwrap();
    let st = jfcrypt(&dir, &["encrypt", "-b", "-k=k.key", "b.txt"])
        .status()
        .unwrap();
    assert!(st.success());
    let out = jfcrypt(&dir, &["verify", "-k=k.key", "b.txt.jfc"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "base64 verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut key_source = jfcrypt::KeySource::from_keyfile(&key).unwrap();
    let report = jfcrypt::verify_file(&dir.join("b.txt.jfc"), &mut key_source).unwrap();
    assert_eq!(report.segments, 1);
    assert_eq!(
        report.ciphertext_bytes,
        b"base64 verify me".len() as u64 + TAG_SIZE as u64
    );
    flip_byte(
        &dir.join("b.txt.jfc"),
        std::fs::metadata(dir.join("b.txt.jfc")).unwrap().len() as usize / 2,
    );
    let out = jfcrypt(&dir, &["verify", "-k=k.key", "b.txt.jfc"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "corrupted base64 must fail verify");
}

#[test]
fn verify_stdin_uses_serial_path() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("k.key"), [3u8; 32]).unwrap();
    std::fs::write(dir.join("p.txt"), b"stdin payload").unwrap();
    let st = jfcrypt(&dir, &["encrypt", "-k=k.key", "p.txt"])
        .status()
        .unwrap();
    assert!(st.success());

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_jfcrypt"));
    cmd.current_dir(&dir)
        .args(["verify", "-k=k.key"])
        .env("HOME", &dir)
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(std::fs::File::open(dir.join("p.txt.jfc")).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stdin verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut data = std::fs::read(dir.join("p.txt.jfc")).unwrap();
    let last = data.len() - 1;
    data[last] ^= 1;
    std::fs::write(dir.join("bad.jfc"), data).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_jfcrypt"));
    cmd.current_dir(&dir)
        .args(["verify", "-k=k.key"])
        .env("HOME", &dir)
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(std::fs::File::open(dir.join("bad.jfc")).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let out = cmd.output().unwrap();
    assert!(
        !out.status.success(),
        "corrupted stdin stream must fail verify"
    );
}

#[test]
fn verify_with_privkey_roundtrip() {
    let (_tmp, dir) = temp();
    let out = jfcrypt(&dir, &["keygen", "--no-passphrase", "v"])
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen failed");
    std::fs::write(dir.join("d.txt"), b"privkey verify payload").unwrap();
    let st = jfcrypt(&dir, &["encrypt", "--pubkey=v.pub", "d.txt"])
        .status()
        .unwrap();
    assert!(st.success());

    let out = jfcrypt(&dir, &["verify", "--privkey=v.key", "d.txt.jfc"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "privkey verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("OK: verified"),
        "unexpected verify output: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn verify_rejects_inapplicable_flags() {
    let (_tmp, dir) = temp();
    std::fs::write(dir.join("d.txt"), b"x").unwrap();

    // --pubkey with verify
    let out = jfcrypt(&dir, &["verify", "--pubkey=v.pub", "d.txt"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with verify"));

    // --output with verify
    let out = jfcrypt(&dir, &["verify", "-o=zzz", "d.txt"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--output cannot be used with verify"));
}

#[test]
fn verify_wrong_key_fails() {
    let (_tmp, dir) = temp();
    setup_multi_segment(&dir);
    std::fs::write(dir.join("wrong.key"), [1u8; 32]).unwrap();
    let out = jfcrypt(&dir, &["verify", "-k=wrong.key", "data.bin.jfc"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "wrong key must fail verify");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("segment"),
        "expected segment failure detail: {err}"
    );
}
