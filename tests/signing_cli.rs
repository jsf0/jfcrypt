use jfcrypt::signing::{
    decode_private_key, decode_public_key, decrypt_private_key, signing_fingerprint, verifying_key,
};
use std::fs;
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
