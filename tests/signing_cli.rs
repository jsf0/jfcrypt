use jfcrypt::armor::{armor_decode, ArmorType};
use jfcrypt::signature_format::{read_detached_signature, DetachedSignature, SignatureSuite};
use jfcrypt::signed_container::{inspect_attached, open_attached_payload, AttachedKind};
use jfcrypt::signing::{
    compute_mu_parts, decode_private_key, decode_public_key, decrypt_private_key,
    signing_fingerprint, signing_key_id, verify_reader, verifying_key,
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
        .env("HOME", dir)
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
    let output = run(&dir, &["keygen", "--signing", "signer", "--no-passphrase"]);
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

#[cfg(unix)]
#[test]
fn standalone_private_key_permissive_mode_warns_on_load_and_import() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, dir) = temp();
    assert!(run(&dir, &["keygen", "signer", "--no-passphrase"])
        .status
        .success());
    fs::set_permissions(dir.join("signer.key"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(dir.join("data.bin"), b"payload").unwrap();
    let warning = "jfcrypt: warning: private key file signer.key is group/world-accessible (0644); consider chmod 600";

    let output = run(
        &dir,
        &[
            "sign",
            "--detach",
            "data.bin",
            "--signing-key=signer.key",
            "--signature-output=permissive.sig",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(warning),
        "missing standalone load warning: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run_with_stdin(
        &dir,
        &[
            "import-key",
            "signer.key",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
            "-m=1M",
            "-i=1",
        ],
        b"import passphrase\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(warning),
        "missing import warning: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn signing_keygen_passphrase_fd_round_trip() {
    let (_tmp, dir) = temp();
    let mut child = command(
        &dir,
        &[
            "keygen",
            "--signing",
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
    let output = run(&dir, &["keygen", "--signing", "signer", "--no-passphrase"]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(dir.join("signer.key")).unwrap(),
        b"private sentinel"
    );
    assert!(!dir.join("signer.pub").exists());

    fs::remove_file(dir.join("signer.key")).unwrap();
    fs::write(dir.join("signer.pub"), b"public sentinel").unwrap();
    let output = run(&dir, &["keygen", "--signing", "signer", "--no-passphrase"]);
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
        let output = run(&dir, &["keygen", "--signing", "signer", "--no-passphrase"]);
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
            command(&dir, &["keygen", "--signing", "raced", "--no-passphrase"])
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
    assert!(run(dir, &["encrypt", "-k=k.key", "data.bin"])
        .status
        .success());
    assert!(
        run(dir, &["keygen", "--signing", "signer", "--no-passphrase"])
            .status
            .success()
    );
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
        &[
            "sign",
            "--detach",
            "data.bin.jfc",
            "--signing-key=signer.key",
        ],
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
            "sign",
            "--detach",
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
            "sign",
            "--detach",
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
            "sign",
            "--detach",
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
            "sign",
            "--detach",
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
            "keygen",
            "--signing",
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
            "sign",
            "--detach",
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
        &[
            "sign",
            "--detach",
            "data.bin.jfc",
            "--signing-key=signer.key",
        ],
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
            &[
                "sign",
                "--detach",
                "data.bin.jfc",
                "--signing-key=signer.key",
            ],
        );
        assert!(!output.status.success());
        assert_eq!(
            fs::read(dir.join("target.sig")).unwrap(),
            b"target sentinel"
        );
    }
}

fn signing_pin(dir: &Path) -> String {
    let public = fs::read(dir.join("signer.pub")).unwrap();
    signing_fingerprint(&decode_public_key(&public).unwrap()).unwrap()
}

fn prepare_detached(dir: &Path) {
    setup_ciphertext_and_signing_key(dir);
    assert!(run(
        dir,
        &[
            "sign",
            "--detach",
            "data.bin.jfc",
            "--signing-key=signer.key"
        ]
    )
    .status
    .success());
    assert!(run(
        dir,
        &[
            "sign",
            "--detach",
            "data.bin.jfc",
            "--signing-key=signer.key",
            "--signature-output=detached.asc",
            "--signature-armor",
        ],
    )
    .status
    .success());
}

#[test]
fn verify_signature_accepts_binary_and_armored_packets() {
    let (_tmp, dir) = temp();
    prepare_detached(&dir);
    let pin = signing_pin(&dir);
    for signature in ["data.bin.jfc.sig", "detached.asc"] {
        let output = run(
            &dir,
            &[
                "verify",
                "--signature",
                signature,
                "data.bin.jfc",
                "--verify-key=signer.pub",
                &format!("--verify-key-fingerprint={pin}"),
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&format!("Key ID: {pin}")));
        assert!(stderr.contains("OK: ML-DSA-87 signature verified"));
    }
}

#[test]
fn verify_signature_requires_pin_and_rejects_wrong_trust_or_key_id() {
    let (_tmp, dir) = temp();
    prepare_detached(&dir);
    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=signer.pub",
        ],
    );
    assert!(!output.status.success());

    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=signer.pub",
            "--verify-key-fingerprint=abcd",
        ],
    );
    assert!(!output.status.success());

    assert!(
        run(&dir, &["keygen", "--signing", "other", "--no-passphrase"])
            .status
            .success()
    );
    let other_public = fs::read(dir.join("other.pub")).unwrap();
    let other_pin = signing_fingerprint(&decode_public_key(&other_public).unwrap()).unwrap();
    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=other.pub",
            &format!("--verify-key-fingerprint={other_pin}"),
        ],
    );
    assert!(!output.status.success());

    let original = fs::read(dir.join("data.bin.jfc.sig")).unwrap();
    let packet = read_detached_signature(&mut Cursor::new(&original)).unwrap();
    let mut wrong_id = *packet.key_id();
    wrong_id[0] ^= 1;
    let wrong_packet = DetachedSignature::new(
        SignatureSuite::MlDsa87,
        wrong_id,
        packet.signature().to_vec(),
    )
    .unwrap();
    fs::write(dir.join("wrong-id.sig"), wrong_packet.encode()).unwrap();
    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
            "wrong-id.sig",
            "data.bin.jfc",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(&dir)),
        ],
    );
    assert!(!output.status.success());
}

#[test]
fn verify_signature_rejects_wrong_context_and_artifact_mutations() {
    let (_tmp, dir) = temp();
    prepare_detached(&dir);
    let pin = signing_pin(&dir);
    let private = fs::read(dir.join("signer.key")).unwrap();
    let public = fs::read(dir.join("signer.pub")).unwrap();
    let sk = decode_private_key(&private).unwrap();
    let vk = decode_public_key(&public).unwrap();
    let ciphertext = fs::read(dir.join("data.bin.jfc")).unwrap();
    let mu = compute_mu_parts(&vk, &[&ciphertext], b"wrong context").unwrap();
    let wrong_context = sk.expanded_key().sign_mu_deterministic(&mu);
    let packet = DetachedSignature::new(
        SignatureSuite::MlDsa87,
        signing_key_id(&vk).unwrap(),
        wrong_context.encode().to_vec(),
    )
    .unwrap();
    fs::write(dir.join("wrong-context.sig"), packet.encode()).unwrap();

    let mut bad_ciphertext = ciphertext.clone();
    bad_ciphertext[100] ^= 1;
    fs::write(dir.join("tampered.jfc"), bad_ciphertext).unwrap();
    let mut bad_signature = fs::read(dir.join("data.bin.jfc.sig")).unwrap();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 1;
    fs::write(dir.join("bad-signature.sig"), bad_signature).unwrap();
    let original = fs::read(dir.join("data.bin.jfc.sig")).unwrap();
    fs::write(dir.join("truncated.sig"), &original[..original.len() - 1]).unwrap();
    let mut appended = original.clone();
    appended.push(0);
    fs::write(dir.join("appended.sig"), appended).unwrap();

    for (signature, data) in [
        ("wrong-context.sig", "data.bin.jfc"),
        ("data.bin.jfc.sig", "tampered.jfc"),
        ("bad-signature.sig", "data.bin.jfc"),
        ("truncated.sig", "data.bin.jfc"),
        ("appended.sig", "data.bin.jfc"),
    ] {
        let output = run(
            &dir,
            &[
                "verify",
                "--signature",
                signature,
                data,
                "--verify-key=signer.pub",
                &format!("--verify-key-fingerprint={pin}"),
            ],
        );
        assert!(
            !output.status.success(),
            "{signature} unexpectedly verified"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("OK:"));
    }
}

#[test]
fn verify_signature_never_creates_an_output_file() {
    let (_tmp, dir) = temp();
    prepare_detached(&dir);
    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(&dir)),
            "--output=forbidden.out",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("forbidden.out").exists());
}

fn setup_plaintext_and_signing_key(dir: &Path) {
    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    fs::write(
        dir.join("data.bin"),
        (0..100_000).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
    )
    .unwrap();
    assert!(
        run(dir, &["keygen", "--signing", "signer", "--no-passphrase"])
            .status
            .success()
    );
}

fn assert_cli_signature(dir: &Path, signature: &str, data: &str) {
    let output = run(
        dir,
        &[
            "verify",
            "--signature",
            signature,
            data,
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(dir)),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_with_stdin(dir: &Path, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = command(dir, args);
    child.stdin(Stdio::piped());
    let mut child = child.spawn().unwrap();
    use std::io::Write;
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

#[test]
fn encrypt_file_creates_ciphertext_and_signature() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "data.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("data.bin.jfc").is_file());
    assert_cli_signature(&dir, "data.bin.jfc.sig", "data.bin.jfc");

    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signature-output=empty.sig",
            "--output=empty.jfc",
            "--signature-armor",
            "empty.bin",
        ],
    );
    assert!(!output.status.success()); // The input does not exist; no outputs may survive.
    assert!(!dir.join("empty.jfc").exists());
    assert!(!dir.join("empty.sig").exists());

    fs::write(dir.join("empty.bin"), []).unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signature-output=empty.sig",
            "--output=empty.jfc",
            "--signature-armor",
            "empty.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_cli_signature(&dir, "empty.sig", "empty.jfc");
}

#[test]
fn encrypt_stdout_requires_signature_output_before_reading_plaintext() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    let output = run(&dir, &["encrypt", "-k=k.key", "--signing-key=signer.key"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    fs::write(dir.join("existing.sig"), b"sentinel").unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signature-output=existing.sig",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(dir.join("existing.sig")).unwrap(), b"sentinel");

    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signature-output=stdout.sig",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signature = fs::read(dir.join("stdout.sig")).unwrap();
    let packet = read_detached_signature(&mut Cursor::new(&signature)).unwrap();
    let vk = decode_public_key(&fs::read(dir.join("signer.pub")).unwrap()).unwrap();
    assert!(verify_reader(&vk, &mut Cursor::new(&output.stdout), &packet).unwrap());
}

#[test]
fn tee_encryption_matches_sign_existing_verification() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    fs::write(
        dir.join("multi.bin"),
        (0..(2 * 1024 * 1024 + 17))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signature-output=multi.sig",
            "--output=multi.jfc",
            "multi.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_cli_signature(&dir, "multi.sig", "multi.jfc");

    let output = run(
        &dir,
        &[
            "sign",
            "--detach",
            "multi.jfc",
            "--signing-key=signer.key",
            "--signature-output=second.sig",
        ],
    );
    assert!(output.status.success());
    assert_cli_signature(&dir, "second.sig", "multi.jfc");
}

#[test]
fn signing_failure_removes_new_ciphertext_and_signature_when_signing_required() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    fs::write(dir.join("bad.key"), [0u8; 32]).unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=bad.key",
            "--output=bad.jfc",
            "--signature-output=bad.sig",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("bad.jfc").exists());
    assert!(!dir.join("bad.sig").exists());

    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--output=post-sign.jfc",
            "--signature-output=missing-parent/post-sign.sig",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("post-sign.jfc").exists());
    assert!(!dir.join("missing-parent/post-sign.sig").exists());
}

#[test]
fn existing_outputs_and_symlinks_fail_before_plaintext_read() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    let plaintext = fs::read(dir.join("data.bin")).unwrap();
    fs::write(dir.join("data.bin.jfc.sig"), b"signature sentinel").unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("data.bin.jfc").exists());
    assert_eq!(
        fs::read(dir.join("data.bin.jfc.sig")).unwrap(),
        b"signature sentinel"
    );
    assert_eq!(fs::read(dir.join("data.bin")).unwrap(), plaintext);

    fs::remove_file(dir.join("data.bin.jfc.sig")).unwrap();
    fs::write(dir.join("data.bin.jfc"), b"ciphertext sentinel").unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert_eq!(
        fs::read(dir.join("data.bin.jfc")).unwrap(),
        b"ciphertext sentinel"
    );
    assert!(!dir.join("data.bin.jfc.sig").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(dir.join("data.bin.jfc")).unwrap();
        fs::write(dir.join("target.sig"), b"target sentinel").unwrap();
        symlink("target.sig", dir.join("data.bin.jfc.sig")).unwrap();
        let output = run(
            &dir,
            &[
                "encrypt",
                "-k=k.key",
                "--signing-key=signer.key",
                "data.bin",
            ],
        );
        assert!(!output.status.success());
        assert!(!dir.join("data.bin.jfc").exists());
        assert_eq!(
            fs::read(dir.join("target.sig")).unwrap(),
            b"target sentinel"
        );
    }
}

#[test]
fn unsigned_encryption_behavior_is_unchanged() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    let output = run(
        &dir,
        &["encrypt", "-k=k.key", "--output=unsigned.jfc", "data.bin"],
    );
    assert!(output.status.success());
    assert!(!dir.join("unsigned.jfc.sig").exists());
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "--output=restored.bin",
            "unsigned.jfc",
        ],
    );
    assert!(output.status.success());
    assert_eq!(
        fs::read(dir.join("restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );
}

#[test]
fn encrypt_and_sign_supports_passphrase_xwing_and_base64() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    assert!(run(&dir, &["keygen", "recipient", "--no-passphrase"])
        .status
        .success());
    let output = run(
        &dir,
        &[
            "encrypt",
            "--pubkey=recipient.pub",
            "--signing-key=signer.key",
            "--output=xwing.jfc",
            "--signature-output=xwing.sig",
            "-a",
            "--signature-armor",
            "data.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_cli_signature(&dir, "xwing.sig", "xwing.jfc");

    let output = run_with_stdin(
        &dir,
        &[
            "encrypt",
            "--signing-key=signer.key",
            "--output=pass.jfc",
            "--signature-output=pass.sig",
            "--pass-fd=0",
            "-m=1M",
            "-i=1",
            "data.bin",
        ],
        b"encryption passphrase\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_cli_signature(&dir, "pass.sig", "pass.jfc");
}

fn prepare_signed_encryption(dir: &Path) {
    setup_plaintext_and_signing_key(dir);
    let output = run(
        dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "data.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn required_signature_verifies_before_plaintext_output_created() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let mut bad_signature = fs::read(dir.join("data.bin.jfc.sig")).unwrap();
    bad_signature[100] ^= 1;
    fs::write(dir.join("bad.sig"), bad_signature).unwrap();
    let pin = signing_pin(&dir);
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "data.bin.jfc",
            "--require-signature",
            "--signature=bad.sig",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
            "--output=forbidden.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("forbidden.bin").exists());

    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "data.bin.jfc",
            "--require-signature",
            "--signature=data.bin.jfc.sig",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
            "--output=required.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("required.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("required.bin"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn required_signature_rejects_stdin_and_stdout() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let pin = signing_pin(&dir);
    for extra in [[].as_slice(), ["--output=stdin.bin"].as_slice()] {
        let pin_arg = format!("--verify-key-fingerprint={pin}");
        let mut args = vec![
            "decrypt",
            "-k=k.key",
            "--require-signature",
            "--signature=data.bin.jfc.sig",
            "--verify-key=signer.pub",
            &pin_arg,
        ];
        args.extend_from_slice(extra);
        let output = run(&dir, &args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!dir.join("stdin.bin").exists());
    }
}

#[test]
fn missing_signature_or_trust_pin_fails_before_private_key_prompt() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let pin = signing_pin(&dir);
    let output = run(
        &dir,
        &[
            "decrypt",
            "--privkey=missing-private.key",
            "--output=must-not-exist.bin",
            "data.bin.jfc",
            "--require-signature",
            "--signature=data.bin.jfc.sig",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("must-not-exist.bin").exists());

    let output = run(
        &dir,
        &[
            "decrypt",
            "--privkey=missing-private.key",
            "--output=must-not-exist.bin",
            "data.bin.jfc",
            "--require-signature",
            "--signature=missing.sig",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing.sig"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("missing-private.key"));

    let output = run(
        &dir,
        &[
            "decrypt",
            "--privkey=missing-private.key",
            "--output=must-not-exist.bin",
            "data.bin.jfc",
            "--require-signature",
            "--signature=data.bin.jfc.sig",
            "--verify-key=signer.pub",
        ],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("fingerprint"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("missing-private.key"));
}

#[test]
fn second_signature_or_gcm_failure_deletes_partial_plaintext() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let mut ciphertext = fs::read(dir.join("data.bin.jfc")).unwrap();
    let last = ciphertext.len() - 2;
    ciphertext[last] ^= 1;
    fs::write(dir.join("gcm-failure.jfc"), ciphertext).unwrap();
    let output = run(
        &dir,
        &[
            "sign",
            "--detach",
            "gcm-failure.jfc",
            "--signing-key=signer.key",
            "--signature-output=gcm-failure.sig",
        ],
    );
    assert!(output.status.success());

    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "gcm-failure.jfc",
            "--require-signature",
            "--signature=gcm-failure.sig",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(&dir)),
            "--output=gcm-failure.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("gcm-failure.bin").exists());
}

fn verify_attached_with_pin(dir: &Path, artifact: &str) -> std::process::Output {
    run(
        dir,
        &[
            "verify",
            "--signature",
            artifact,
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(dir)),
        ],
    )
}

#[test]
fn sign_defaults_to_signed_and_signed_asc_names() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=signer.key",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("data.bin.jfc.signed").is_file());
    assert!(verify_attached_with_pin(&dir, "data.bin.jfc.signed")
        .status
        .success());

    let output = run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=signer.key",
            "-a",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.join("data.bin.jfc.signed.asc").is_file());
    assert!(verify_attached_with_pin(&dir, "data.bin.jfc.signed.asc")
        .status
        .success());
}

#[test]
fn signed_output_works_during_encryption() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    let output = run(
        &dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "--signed-output=encrypted.signed",
            "data.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.join("encrypted.signed.sig").exists());
    assert!(verify_attached_with_pin(&dir, "encrypted.signed")
        .status
        .success());
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "encrypted.signed",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(&dir)),
            "--output=attached-restored.bin",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("attached-restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );
}

fn prepare_identity_signed(dir: &Path) -> String {
    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    fs::write(
        dir.join("data.bin"),
        (0..100_000).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
    )
    .unwrap();
    let keygen = run(dir, &["keygen", "--no-passphrase", "ident"]);
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let stderr = String::from_utf8_lossy(&keygen.stderr);
    let pin = stderr
        .lines()
        .find_map(|line| line.strip_prefix("Identity fingerprint: "))
        .expect("identity fingerprint")
        .trim()
        .to_string();
    let output = run(
        dir,
        &["encrypt", "-k=k.key", "--signing-key=ident.key", "data.bin"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    pin
}

#[test]
fn attached_untrusted_or_bad_signature_fails_before_plaintext_creation() {
    let (_tmp, dir) = temp();
    let pin = prepare_identity_signed(&dir);
    assert!(run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=ident.key"
        ]
    )
    .status
    .success());
    assert!(
        run(&dir, &["import-key", "ident.pub", "--jfcrypt-home=ring"])
            .status
            .success()
    );
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "data.bin.jfc.signed",
            "--jfcrypt-home=ring",
            "--output=untrusted.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("untrusted.bin").exists());

    let mut bad = fs::read(dir.join("data.bin.jfc.signed")).unwrap();
    let index = bad.len() - 21;
    bad[index] ^= 1;
    fs::write(dir.join("bad.signed"), bad).unwrap();
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "bad.signed",
            "--verify-key=ident.pub",
            &format!("--verify-key-fingerprint={pin}"),
            "--output=bad.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("bad.bin").exists());
}

#[test]
fn verify_detached_signature_with_data_uses_keyring() {
    let (_tmp, dir) = temp();
    let pin = prepare_identity_signed(&dir);
    assert!(
        run(&dir, &["import-key", "ident.pub", "--jfcrypt-home=ring"])
            .status
            .success()
    );
    assert!(run(&dir, &["trust-key", &pin, "--jfcrypt-home=ring"])
        .status
        .success());
    let output = run(
        &dir,
        &[
            "verify",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--jfcrypt-home=ring",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn verify_attached_container_uses_keyring() {
    let (_tmp, dir) = temp();
    let pin = prepare_identity_signed(&dir);
    assert!(run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=ident.key"
        ]
    )
    .status
    .success());
    assert!(
        run(&dir, &["import-key", "ident.pub", "--jfcrypt-home=ring"])
            .status
            .success()
    );
    assert!(run(&dir, &["trust-key", &pin, "--jfcrypt-home=ring"])
        .status
        .success());
    let output = run(
        &dir,
        &["verify", "data.bin.jfc.signed", "--jfcrypt-home=ring"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn recognized_signature_input_never_falls_back_to_aead() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(&dir, &["verify", "data.bin.jfc.sig", "-k=k.key"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("DATA"));

    let mut bad = fs::read(dir.join("data.bin.jfc.sig")).unwrap();
    bad[100] ^= 1;
    fs::write(dir.join("bad.sig"), bad).unwrap();
    let output = run(&dir, &["verify", "bad.sig", "data.bin.jfc", "-k=k.key"]);
    assert!(!output.status.success());
}

#[test]
fn legacy_verify_with_decryption_key_is_unchanged() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(&dir, &["verify", "data.bin.jfc", "-k=k.key"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("authenticated"));
}

#[test]
fn verify_aead_explicit_mode_matches_legacy_behavior() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let legacy = run(&dir, &["verify", "data.bin.jfc", "-k=k.key"]);
    let explicit = run(&dir, &["verify", "--aead", "data.bin.jfc", "-k=k.key"]);
    assert_eq!(legacy.status.success(), explicit.status.success());
    assert!(explicit.status.success());
}

#[test]
fn verify_rejects_ambiguous_arguments_and_implicit_sibling_signatures() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(
        &dir,
        &["verify", "data.bin.jfc.sig", "data.bin.jfc", "extra"],
    );
    assert!(!output.status.success());
    // A sibling .sig must not change ordinary single-file AEAD verification.
    let output = run(&dir, &["verify", "data.bin.jfc", "-k=k.key"]);
    assert!(output.status.success());
}

#[test]
fn standalone_armor_alias_does_not_change_encrypt_armor_semantics() {
    let (_tmp, dir) = temp();
    setup_plaintext_and_signing_key(&dir);
    for (name, outer_armor) in [("inner.signed", false), ("both.signed.asc", true)] {
        let output_arg = format!("--signed-output={name}");
        let mut args = vec![
            "encrypt",
            "-a",
            "-k=k.key",
            "--signing-key=signer.key",
            &output_arg,
            "data.bin",
        ];
        if outer_armor {
            args.push("--signature-armor");
        }
        let output = run(&dir, &args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut file = fs::File::open(dir.join(name)).unwrap();
        let inspection = inspect_attached(&mut file).unwrap();
        assert_eq!(
            inspection.kind,
            if outer_armor {
                AttachedKind::Armored
            } else {
                AttachedKind::Binary
            }
        );
        let mut payload = open_attached_payload(&mut file, &inspection).unwrap();
        let mut header = Vec::new();
        let mut chunk = [0u8; 64];
        loop {
            let count = std::io::Read::read(&mut payload, &mut chunk).unwrap();
            if count == 0 {
                break;
            }
            header.extend_from_slice(&chunk[..count]);
            if header.contains(&b'\n') || header.len() >= 512 {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&header).contains("\"format\":\"base64\""),
            "unexpected inner header: {}",
            String::from_utf8_lossy(&header)
        );
    }
}

#[test]
fn all_success_messages_report_suite_and_full_key_id() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    assert!(run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=signer.key"
        ]
    )
    .status
    .success());
    let pin = signing_pin(&dir);
    let detached = verify_attached_with_pin(&dir, "data.bin.jfc.signed");
    let attached = run(
        &dir,
        &[
            "verify",
            "--signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    for output in [detached, attached] {
        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("ML-DSA-87"));
        assert!(stderr.contains(&pin));
    }
}

#[test]
fn legacy_decrypt_without_require_signature_is_unchanged() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(
        &dir,
        &["decrypt", "-k=k.key", "--output=legacy.bin", "data.bin.jfc"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(dir.join("legacy.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );
}

#[test]
fn attached_valid_signature_over_bad_gcm_deletes_partial_plaintext() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let mut ciphertext = fs::read(dir.join("data.bin.jfc")).unwrap();
    let index = ciphertext.len() - 2;
    ciphertext[index] ^= 1;
    fs::write(dir.join("attached-gcm.jfc"), ciphertext).unwrap();
    assert!(run(
        &dir,
        &[
            "sign",
            "--attached",
            "attached-gcm.jfc",
            "--signing-key=signer.key",
        ],
    )
    .status
    .success());
    let output = run(
        &dir,
        &[
            "decrypt",
            "-k=k.key",
            "attached-gcm.jfc.signed",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={}", signing_pin(&dir)),
            "--output=attached-gcm.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("attached-gcm.bin").exists());
}

#[test]
fn attached_output_write_failure_leaves_no_partial_container() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let output = run(
        &dir,
        &[
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=signer.key",
            "--signed-output=missing-parent/out.signed",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("missing-parent/out.signed").exists());
}

#[test]
fn legacy_verify_rejects_signature_requirements_instead_of_downgrading() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    for mode in [None, Some("--aead")] {
        let mut args = vec!["verify"];
        if let Some(mode) = mode {
            args.push(mode);
        }
        args.extend_from_slice(&[
            "data.bin.jfc",
            "-k=k.key",
            "--require-signature",
            "--signature=definitely-missing.sig",
        ]);
        let output = run(&dir, &args);
        assert!(
            !output.status.success(),
            "{args:?} silently downgraded an explicit signature requirement to AEAD"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("OK:"));
    }
}

#[test]
fn legacy_verify_rejects_offline_signer_options_without_signed_input() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let pin = signing_pin(&dir);
    let pin_arg = format!("--verify-key-fingerprint={pin}");
    for mode in [None, Some("--aead")] {
        let mut args = vec!["verify"];
        if let Some(mode) = mode {
            args.push(mode);
        }
        args.extend_from_slice(&[
            "data.bin.jfc",
            "-k=k.key",
            "--verify-key=signer.pub",
            &pin_arg,
        ]);
        let output = run(&dir, &args);
        assert!(
            !output.status.success(),
            "{args:?} silently ignored offline signer verification options"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("OK:"));
    }
}

#[test]
fn unsigned_decrypt_rejects_offline_signer_options_without_requirement() {
    let (_tmp, dir) = temp();
    prepare_signed_encryption(&dir);
    let pin = signing_pin(&dir);
    let output = run(
        &dir,
        &[
            "decrypt",
            "data.bin.jfc",
            "-k=k.key",
            "--verify-key=signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
            "--output=must-not-exist.bin",
        ],
    );
    assert!(
        !output.status.success(),
        "decrypt silently ignored offline signer verification options"
    );
    assert!(!dir.join("must-not-exist.bin").exists());
}
