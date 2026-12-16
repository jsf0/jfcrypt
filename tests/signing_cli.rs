use jfcrypt::armor::{armor_decode, ArmorType};
use jfcrypt::signature_format::read_detached_signature;
use jfcrypt::signing::{
    decode_private_key, decode_public_key, decrypt_private_key, signing_fingerprint, verify_reader,
    verifying_key,
};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn temp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    (dir, path)
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_jfcrypt"));
    command
        .current_dir(dir)
        .args(args)
        .env_remove("JFCRYPT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    command(dir, args).output().unwrap()
}

#[test]
fn signing_keygen_creates_standard_owner_only_keys() {
    let (_tmp, dir) = temp();
    let output = run(&dir, &["--signing-keygen", "signer", "--no-passphrase"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let private = fs::read(dir.join("signer.key")).unwrap();
    let public = fs::read(dir.join("signer.pub")).unwrap();
    assert_eq!(private.len(), 54);
    assert_eq!(public.len(), 2614);
    let sk = decode_private_key(&private).unwrap();
    let vk = decode_public_key(&public).unwrap();
    assert_eq!(verifying_key(&sk).encode(), vk.encode());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("signer.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let expected = signing_fingerprint(&vk).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!("Fingerprint: {expected}")));
    assert_eq!(expected.len(), 128);
}

#[test]
fn signing_keygen_passphrase_fd_round_trip() {
    let (_tmp, dir) = temp();
    let mut child = command(
        &dir,
        &[
            "--signing-keygen",
            "encrypted",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
        ],
    );
    child.stdin(Stdio::piped());
    let mut child = child.spawn().unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct horse battery staple\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let sealed = fs::read(dir.join("encrypted.key")).unwrap();
    assert_ne!(sealed.len(), 54);
    assert_eq!(sealed[0], b'{');
    let sk = decrypt_private_key(&sealed, b"correct horse battery staple").unwrap();
    let public = fs::read(dir.join("encrypted.pub")).unwrap();
    assert_eq!(
        verifying_key(&sk).encode(),
        decode_public_key(&public).unwrap().encode()
    );
}

#[test]
fn signing_keygen_preserves_preexisting_files_and_symlinks() {
    let (_tmp, dir) = temp();
    fs::write(dir.join("signer.key"), b"private sentinel").unwrap();
    let output = run(&dir, &["--signing-keygen", "signer", "--no-passphrase"]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(dir.join("signer.key")).unwrap(),
        b"private sentinel"
    );
    assert!(!dir.join("signer.pub").exists());

    fs::remove_file(dir.join("signer.key")).unwrap();
    fs::write(dir.join("signer.pub"), b"public sentinel").unwrap();
    let output = run(&dir, &["--signing-keygen", "signer", "--no-passphrase"]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(dir.join("signer.pub")).unwrap(),
        b"public sentinel"
    );
    assert!(!dir.join("signer.key").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(dir.join("signer.pub")).unwrap();
        fs::write(dir.join("target.key"), b"symlink target").unwrap();
        symlink("target.key", dir.join("signer.key")).unwrap();
        let output = run(&dir, &["--signing-keygen", "signer", "--no-passphrase"]);
        assert!(!output.status.success());
        assert_eq!(fs::read(dir.join("target.key")).unwrap(), b"symlink target");
        assert!(!dir.join("signer.pub").exists());
    }
}

#[test]
fn concurrent_signing_keygen_preserves_one_complete_pair() {
    let (_tmp, dir) = temp();
    let children: Vec<std::process::Child> = (0..6)
        .map(|_| {
            command(&dir, &["--signing-keygen", "raced", "--no-passphrase"])
                .spawn()
                .unwrap()
        })
        .collect();
    let mut successes = 0;
    for child in children {
        if child.wait_with_output().unwrap().status.success() {
            successes += 1;
        }
    }
    assert_eq!(successes, 1);
    let private = fs::read(dir.join("raced.key")).unwrap();
    let public = fs::read(dir.join("raced.pub")).unwrap();
    assert_eq!(private.len(), 54);
    assert_eq!(public.len(), 2614);
    assert_eq!(
        verifying_key(&decode_private_key(&private).unwrap()).encode(),
        decode_public_key(&public).unwrap().encode()
    );
}

fn setup_ciphertext_and_signing_key(dir: &Path) {
    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    fs::write(
        dir.join("data.bin"),
        (0..100_000).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
    )
    .unwrap();
    assert!(run(dir, &["-e", "-k=k.key", "data.bin"]).status.success());
    assert!(run(dir, &["--signing-keygen", "signer", "--no-passphrase"])
        .status
        .success());
}

fn assert_detached_verifies(dir: &Path, signature_path: &Path, armored: bool) {
    let signature_data = fs::read(signature_path).unwrap();
    let signature_data = if armored {
        armor_decode(ArmorType::Signature, &signature_data).unwrap()
    } else {
        signature_data
    };
    let packet = read_detached_signature(&mut Cursor::new(&signature_data)).unwrap();
    let public = fs::read(dir.join("signer.pub")).unwrap();
    let vk = decode_public_key(&public).unwrap();
    let ciphertext = fs::read(dir.join("data.bin.jfc")).unwrap();
    assert!(verify_reader(&vk, &mut Cursor::new(&ciphertext), &packet).unwrap());
}

#[test]
fn detach_sign_binary_and_armored() {
    let (_tmp, dir) = temp();
    setup_ciphertext_and_signing_key(&dir);
    let output = run(
        &dir,
        &["--detach-sign", "data.bin.jfc", "--signing-key=signer.key"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_detached_verifies(&dir, &dir.join("data.bin.jfc.sig"), false);

    let output = run(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=signer.key",
            "--signature-output=detached.asc",
            "--signature-armor",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_detached_verifies(&dir, &dir.join("detached.asc"), true);

    let output = run(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=signer.key",
            "--signature-output=short-alias.asc",
            "-a",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_detached_verifies(&dir, &dir.join("short-alias.asc"), true);
}

#[test]
fn detach_sign_rejects_bad_key_and_missing_input_without_partial_output() {
    let (_tmp, dir) = temp();
    setup_ciphertext_and_signing_key(&dir);
    fs::write(dir.join("bad.key"), [0u8; 32]).unwrap();
    let output = run(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=bad.key",
            "--signature-output=bad.sig",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("bad.sig").exists());

    let output = run(
        &dir,
        &[
            "--detach-sign",
            "missing.jfc",
            "--signing-key=signer.key",
            "--signature-output=missing.sig",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("missing.sig").exists());
}

#[test]
fn detach_sign_wrong_passphrase_leaves_no_signature() {
    let (_tmp, dir) = temp();
    setup_ciphertext_and_signing_key(&dir);
    let mut child = command(
        &dir,
        &[
            "--signing-keygen",
            "encrypted",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
        ],
    );
    child.stdin(Stdio::piped());
    let mut child = child.spawn().unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct passphrase\n")
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let mut child = command(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=encrypted.key",
            "--signature-output=wrong.sig",
            "--pass-fd=0",
        ],
    );
    child.stdin(Stdio::piped());
    let mut child = child.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"wrong passphrase\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(!dir.join("wrong.sig").exists());
}

#[test]
fn detach_sign_refuses_existing_and_symlink_outputs() {
    let (_tmp, dir) = temp();
    setup_ciphertext_and_signing_key(&dir);
    fs::write(dir.join("data.bin.jfc.sig"), b"sentinel").unwrap();
    let output = run(
        &dir,
        &["--detach-sign", "data.bin.jfc", "--signing-key=signer.key"],
    );
    assert!(!output.status.success());
    assert_eq!(fs::read(dir.join("data.bin.jfc.sig")).unwrap(), b"sentinel");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(dir.join("data.bin.jfc.sig")).unwrap();
        fs::write(dir.join("target.sig"), b"target sentinel").unwrap();
        symlink("target.sig", dir.join("data.bin.jfc.sig")).unwrap();
        let output = run(
            &dir,
            &["--detach-sign", "data.bin.jfc", "--signing-key=signer.key"],
        );
        assert!(!output.status.success());
        assert_eq!(
            fs::read(dir.join("target.sig")).unwrap(),
            b"target sentinel"
        );
    }
}
