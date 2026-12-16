use jfcrypt::signing::{decode_public_key, signing_fingerprint};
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
        .env_remove("JFCRYPT_HOME")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    command(dir, args).output().unwrap()
}

fn kr(dir: &Path, args: &[&str]) -> std::process::Output {
    let mut full = args.to_vec();
    full.push("--jfcrypt-home=ring");
    run(dir, &full)
}

fn run_input(dir: &Path, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = command(dir, args);
    child.stdin(Stdio::piped());
    let mut child = child.spawn().unwrap();
    use std::io::Write;
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

fn kr_input(dir: &Path, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut full = args.to_vec();
    full.push("--jfcrypt-home=ring");
    run_input(dir, &full, input)
}

fn signer_pin(dir: &Path) -> String {
    let public = fs::read(dir.join("signer.pub")).unwrap();
    signing_fingerprint(&decode_public_key(&public).unwrap()).unwrap()
}

fn setup_signed(dir: &Path) -> String {
    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    fs::write(dir.join("data.bin"), b"keyring integration plaintext").unwrap();
    assert!(run(dir, &["--signing-keygen", "signer", "--no-passphrase"])
        .status
        .success());
    assert!(run(
        dir,
        &["-e", "-k=k.key", "--signing-key=signer.key", "data.bin"]
    )
    .status
    .success());
    signer_pin(dir)
}

fn verify_with_keyring(dir: &Path) -> std::process::Output {
    kr(
        dir,
        &["--verify-signature", "data.bin.jfc.sig", "data.bin.jfc"],
    )
}

fn import_public(dir: &Path) -> std::process::Output {
    kr(dir, &["--import", "signer.pub"])
}

#[test]
fn import_defaults_to_untrusted_and_verification_fails() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let output = import_public(&dir);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = verify_with_keyring(&dir);
    assert!(!output.status.success());
}

#[test]
fn explicit_trust_enables_keyid_lookup() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    let output = verify_with_keyring(&dir);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn untrust_and_missing_trust_fail_closed() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    assert!(verify_with_keyring(&dir).status.success());
    assert!(kr(&dir, &["--untrust-key", &pin]).status.success());
    assert!(!verify_with_keyring(&dir).status.success());
    fs::remove_file(dir.join("ring/trust").join(&pin)).unwrap();
    assert!(!verify_with_keyring(&dir).status.success());
}

#[test]
fn import_never_changes_existing_trust() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    assert_eq!(
        fs::read(dir.join("ring/trust").join(&pin)).unwrap(),
        b"trusted\n"
    );
    assert!(import_public(&dir).status.success());
    assert_eq!(
        fs::read(dir.join("ring/trust").join(&pin)).unwrap(),
        b"trusted\n"
    );
}

#[test]
fn private_import_must_match_public_fingerprint() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let generated = run_input(
        &dir,
        &[
            "--signing-keygen",
            "protected",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
        ],
        b"private import passphrase\n",
    );
    assert!(generated.status.success());
    let imported = kr_input(
        &dir,
        &["--import", "protected.key", "--pass-fd=0"],
        b"private import passphrase\n",
    );
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let protected_pin = {
        let public = fs::read(dir.join("protected.pub")).unwrap();
        signing_fingerprint(&decode_public_key(&public).unwrap()).unwrap()
    };
    assert!(dir
        .join("ring/private")
        .join(&protected_pin)
        .with_extension("jfc")
        .is_file());
    assert!(dir
        .join("ring/public")
        .join(&protected_pin)
        .with_extension("der")
        .is_file());
    assert_ne!(protected_pin, pin);

    let public_path = dir
        .join("ring/public")
        .join(&protected_pin)
        .with_extension("der");
    let canonical = fs::read(&public_path).unwrap();
    fs::write(&public_path, b"tampered public key").unwrap();
    let imported = kr_input(
        &dir,
        &["--import", "protected.key", "--pass-fd=0"],
        b"private import passphrase\n",
    );
    assert!(!imported.status.success());
    assert_eq!(fs::read(&public_path).unwrap(), b"tampered public key");
    assert_ne!(canonical, b"tampered public key");
}

#[test]
fn reject_short_fingerprints_traversal_symlinks_and_nonregular_files() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(!kr(&dir, &["--trust-key", "abcd"]).status.success());
    assert!(!kr(&dir, &["--trust-key", "../{pin}"]).status.success());
    assert!(!kr(&dir, &["--import", "ring"]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("signer.pub", dir.join("linked.pub")).unwrap();
        assert!(!kr(&dir, &["--import", "linked.pub"]).status.success());
    }
    assert!(import_public(&dir).status.success());
    fs::write(dir.join("ring/public/unexpected"), b"bad").unwrap();
    assert!(!kr(&dir, &["--list-keys"]).status.success());
    assert!(pin.len() == 128);
}

#[test]
fn keyring_permissions_and_atomic_update_cleanup() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let children: Vec<std::process::Child> = (0..4)
        .map(|_| {
            command(&dir, &["--import", "signer.pub", "--jfcrypt-home=ring"])
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        assert!(child.wait_with_output().unwrap().status.success());
    }
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in ["ring", "ring/public", "ring/private", "ring/trust"] {
            assert_eq!(
                fs::metadata(dir.join(path)).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            fs::metadata(dir.join("ring/trust").join(&pin))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.join("ring/public").join(&pin).with_extension("der"))
                .unwrap()
                .permissions()
                .mode()
                & 0o022,
            0
        );
    }
    for entry in fs::read_dir(dir.join("ring/public")).unwrap() {
        assert!(!entry.unwrap().file_name().to_string_lossy().contains("tmp"));
    }
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
}

#[test]
fn default_key_and_local_user_require_matching_private_key() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        b"keyring private passphrase\n",
    );
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let stderr = String::from_utf8_lossy(&generated.stderr);
    let pin = stderr
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(pin.len(), 128);

    let output = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--local-user",
            &pin,
            "--signature-output=local.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"keyring private passphrase\n",
    );
    assert!(!output.status.success()); // --local-user requires its =FP form.
    let output = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin}"),
            "--signature-output=local.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"keyring private passphrase\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::write(dir.join("ring/config"), format!("default-key={pin}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("ring/config"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signature-output=default.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"keyring private passphrase\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(kr(&dir, &["--delete-secret-key", &pin]).status.success());
    let output = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin}"),
            "--signature-output=missing.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"keyring private passphrase\n",
    );
    assert!(!output.status.success());
}

#[test]
fn public_export_and_listings_never_expose_private_material() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        b"export private passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    let listing = kr(&dir, &["--list-keys"]);
    assert!(listing.status.success());
    assert!(String::from_utf8_lossy(&listing.stdout).contains(&pin));
    let secret_listing = kr(&dir, &["--list-secret-keys"]);
    assert!(secret_listing.status.success());
    assert!(String::from_utf8_lossy(&secret_listing.stdout).contains(&pin));
    assert!(kr(&dir, &["--fingerprint"]).status.success());
    assert!(kr(&dir, &["--export", &pin, "--output=export.der"])
        .status
        .success());
    assert_eq!(fs::read(dir.join("export.der")).unwrap().len(), 2614);
    assert!(!kr(&dir, &["--export-secret-key"]).status.success());
    assert!(
        kr(&dir, &["--export-secret-key", &pin, "--output=export.key"])
            .status
            .success()
    );
    let private = fs::read(dir.join("export.key")).unwrap();
    assert_eq!(private[0], b'{');
    assert!(!String::from_utf8_lossy(&listing.stdout).contains("PRIVATE KEY"));
}

#[test]
fn default_public_delete_fails_without_removing_key_material() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        b"default delete passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    fs::write(dir.join("ring/config"), format!("default-key={pin}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("ring/config"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(kr(&dir, &["--delete-secret-key", &pin]).status.success());
    assert!(!dir
        .join("ring/private")
        .join(&pin)
        .with_extension("jfc")
        .exists());
    assert!(!kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(dir
        .join("ring/public")
        .join(&pin)
        .with_extension("der")
        .exists());
}

#[test]
fn delete_secret_key_requires_explicit_secret_operation() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        b"delete private passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    assert!(!kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(kr(&dir, &["--delete-secret-key", &pin]).status.success());
    assert!(!dir
        .join("ring/private")
        .join(&pin)
        .with_extension("jfc")
        .exists());
    assert!(dir
        .join("ring/public")
        .join(&pin)
        .with_extension("der")
        .exists());
    assert!(kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(!dir
        .join("ring/public")
        .join(&pin)
        .with_extension("der")
        .exists());
}

#[test]
fn trust_file_substitution_and_symlinked_entries_fail_closed() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    assert!(verify_with_keyring(&dir).status.success());

    let trust_path = dir.join("ring/trust").join(&pin);
    fs::write(&trust_path, b"trusted").unwrap();
    assert!(!verify_with_keyring(&dir).status.success());
    fs::write(&trust_path, b"trusted\n").unwrap();
    assert!(verify_with_keyring(&dir).status.success());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let public_path = dir.join("ring/public").join(&pin).with_extension("der");
        fs::remove_file(&public_path).unwrap();
        symlink(dir.join("signer.pub"), &public_path).unwrap();
        assert!(!verify_with_keyring(&dir).status.success());
    }
}

#[test]
fn armored_public_export_works_as_offline_verification_key() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--export", &pin, "-a", "--output=signer.asc"])
        .status
        .success());

    let output = run(
        &dir,
        &[
            "--verify-signature",
            "data.bin.jfc.sig",
            "data.bin.jfc",
            "--verify-key=signer.asc",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(
        output.status.success(),
        "armored public export was not accepted: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn armored_public_reimport_preserves_explicit_trust_boundary() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--export", &pin, "-a", "--output=signer.asc"])
        .status
        .success());

    let imported = run(
        &dir,
        &["--import", "signer.asc", "--jfcrypt-home=reimported"],
    );
    assert!(
        imported.status.success(),
        "armored public reimport failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let verify_args = ["--verify-signature", "data.bin.jfc.sig", "data.bin.jfc"];
    let output = run(
        &dir,
        &[verify_args.as_slice(), &["--jfcrypt-home=reimported"]].concat(),
    );
    assert!(!output.status.success(), "reimport must remain untrusted");
    assert!(
        run(&dir, &["--trust-key", &pin, "--jfcrypt-home=reimported"],)
            .status
            .success()
    );
    let output = run(
        &dir,
        &[verify_args.as_slice(), &["--jfcrypt-home=reimported"]].concat(),
    );
    assert!(
        output.status.success(),
        "explicitly trusted reimport did not verify: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn armored_private_export_works_as_standalone_signing_key() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let passphrase = b"armored private export passphrase\n";
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        passphrase,
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    assert!(kr(&dir, &["--export", &pin, "--output=armored-signer.pub"])
        .status
        .success());
    assert!(kr(
        &dir,
        &[
            "--export-secret-key",
            &pin,
            "-a",
            "--output=armored-signer.key",
        ],
    )
    .status
    .success());

    let signed = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=armored-signer.key",
            "--signature-output=armored-private.sig",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(
        signed.status.success(),
        "armored private export could not sign: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let output = run(
        &dir,
        &[
            "--verify-signature",
            "armored-private.sig",
            "data.bin.jfc",
            "--verify-key=armored-signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(
        output.status.success(),
        "signature from armored private key did not verify: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn armored_private_reimport_stores_decoded_container_and_identity() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let passphrase = b"armored private reimport passphrase\n";
    let generated = kr_input(
        &dir,
        &["--generate-key", "-m=1M", "-i=1", "--pass-fd=0"],
        passphrase,
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    assert!(
        kr(&dir, &["--export", &pin, "--output=reimport-signer.pub"])
            .status
            .success()
    );
    assert!(kr(
        &dir,
        &["--export-secret-key", &pin, "--output=original-private.key"],
    )
    .status
    .success());
    assert!(kr(
        &dir,
        &[
            "--export-secret-key",
            &pin,
            "-a",
            "--output=armored-private.key",
        ],
    )
    .status
    .success());

    let imported = run_input(
        &dir,
        &[
            "--import",
            "armored-private.key",
            "--jfcrypt-home=reimported-private",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(
        imported.status.success(),
        "armored private reimport failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(
        fs::read(dir.join("original-private.key")).unwrap(),
        fs::read(
            dir.join("reimported-private/private")
                .join(format!("{pin}.jfc")),
        )
        .unwrap(),
        "keyring stored outer armor instead of the decoded protected container"
    );

    let signed = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin}"),
            "--jfcrypt-home=reimported-private",
            "--signature-output=reimported-private.sig",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(
        signed.status.success(),
        "reimported private key could not sign: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let output = run(
        &dir,
        &[
            "--verify-signature",
            "reimported-private.sig",
            "data.bin.jfc",
            "--verify-key=reimport-signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(output.status.success());
}
