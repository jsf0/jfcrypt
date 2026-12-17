use jfcrypt::keyring::Keyring;
use jfcrypt::signing::{decode_public_key, signing_fingerprint};
use rusqlite::{Connection, OptionalExtension};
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
        .env("HOME", dir)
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

fn keyring_db(dir: &Path) -> Connection {
    Connection::open(dir.join("ring/keyring.sqlite")).unwrap()
}

fn public_blob(dir: &Path, fingerprint: &str) -> Option<Vec<u8>> {
    keyring_db(dir)
        .query_row(
            "SELECT public_der FROM keys WHERE fingerprint = ?1",
            (fingerprint,),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .unwrap()
}

fn private_blob(dir: &Path, fingerprint: &str) -> Option<Vec<u8>> {
    keyring_db(dir)
        .query_row(
            "SELECT sealed_private FROM private_keys WHERE fingerprint = ?1",
            (fingerprint,),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .unwrap()
}

fn trust_state(dir: &Path, fingerprint: &str) -> Option<i64> {
    keyring_db(dir)
        .query_row(
            "SELECT trusted FROM trust WHERE fingerprint = ?1",
            (fingerprint,),
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn unsupported_sqlite_schema_version_fails_closed() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    keyring_db(&dir)
        .execute(
            "UPDATE metadata SET value = '999' WHERE key = 'schema-version'",
            (),
        )
        .unwrap();
    assert!(!kr(&dir, &["--list-keys"]).status.success());
    keyring_db(&dir)
        .execute(
            "UPDATE metadata SET value = '1' WHERE key = 'schema-version'",
            (),
        )
        .unwrap();
    assert!(kr(&dir, &["--list-keys"]).status.success());
}

#[test]
fn public_import_uses_sqlite_instead_of_legacy_key_files() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let imported = import_public(&dir);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(dir.join("ring/keyring.sqlite").is_file());
    assert!(!dir
        .join("ring/public")
        .join(pin)
        .with_extension("der")
        .exists());

    let listing = kr(&dir, &["--list-keys"]);
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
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
    keyring_db(&dir)
        .execute("DELETE FROM trust WHERE fingerprint = ?1", (&pin,))
        .unwrap();
    assert!(!verify_with_keyring(&dir).status.success());
}

#[test]
fn import_never_changes_existing_trust() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    assert_eq!(trust_state(&dir, &pin), Some(1));
    assert!(import_public(&dir).status.success());
    assert_eq!(trust_state(&dir, &pin), Some(1));
}

#[test]
fn keypair_import_rejects_unsealed_private_seed() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let ring = Keyring::new(&dir.join("ring"));
    let public = fs::read(dir.join("signer.pub")).unwrap();
    let raw_private = fs::read(dir.join("signer.key")).unwrap();
    assert_eq!(raw_private.len(), 54);
    let error = ring.import_keypair(&public, &raw_private).unwrap_err();
    assert!(error.to_string().contains("protected"));
    assert!(!dir.join("ring/keyring.sqlite").exists());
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
    assert!(private_blob(&dir, &protected_pin).is_some());
    let canonical = public_blob(&dir, &protected_pin).unwrap();
    assert_ne!(protected_pin, pin);

    keyring_db(&dir)
        .execute(
            "UPDATE keys SET public_der = zeroblob(2614) WHERE fingerprint = ?1",
            (&protected_pin,),
        )
        .unwrap();
    let imported = kr_input(
        &dir,
        &["--import", "protected.key", "--pass-fd=0"],
        b"private import passphrase\n",
    );
    assert!(!imported.status.success());
    assert_eq!(public_blob(&dir, &protected_pin).unwrap(), vec![0; 2614]);
    assert_ne!(canonical, vec![0; 2614]);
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
    keyring_db(&dir)
        .execute(
            "UPDATE keys SET public_der = zeroblob(2614) WHERE fingerprint = ?1",
            (&pin,),
        )
        .unwrap();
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
        assert_eq!(
            fs::metadata(dir.join("ring")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.join("ring/keyring.sqlite"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    for entry in fs::read_dir(dir.join("ring")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."));
        assert!(!name.ends_with("-journal"));
        assert!(!name.ends_with("-wal"));
    }
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let database = dir.join("ring/keyring.sqlite");
        fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!kr(&dir, &["--list-keys"]).status.success());
        fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(kr(&dir, &["--list-keys"]).status.success());
    }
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

    let configured = kr(&dir, &["--default-key", &pin]);
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stderr)
    );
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
fn orphan_database_rows_fail_listing_closed() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    let database = keyring_db(&dir);
    database.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    database
        .execute(
            "INSERT INTO private_keys(fingerprint, sealed_private) VALUES (?1, ?2)",
            ("f".repeat(128), b"{}".as_slice()),
        )
        .unwrap();
    assert!(!kr(&dir, &["--list-keys"]).status.success());
}

#[test]
fn substituted_private_blob_cannot_sign_under_another_identity() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let passphrase = b"shared private substitution passphrase\n";
    for name in ["identity-a", "identity-b"] {
        let generated = run_input(
            &dir,
            &["--signing-keygen", name, "-m=1M", "-i=1", "--pass-fd=0"],
            passphrase,
        );
        assert!(generated.status.success());
        let imported = kr_input(
            &dir,
            &["--import", &format!("{name}.key"), "--pass-fd=0"],
            passphrase,
        );
        assert!(imported.status.success());
    }
    let pin_a = signing_fingerprint(
        &decode_public_key(&fs::read(dir.join("identity-a.pub")).unwrap()).unwrap(),
    )
    .unwrap();
    let pin_b = signing_fingerprint(
        &decode_public_key(&fs::read(dir.join("identity-b.pub")).unwrap()).unwrap(),
    )
    .unwrap();
    let blob_b = private_blob(&dir, &pin_b).unwrap();
    keyring_db(&dir)
        .execute(
            "UPDATE private_keys SET sealed_private = ?1 WHERE fingerprint = ?2",
            (&blob_b, &pin_a),
        )
        .unwrap();

    let output = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin_a}"),
            "--signature-output=substituted.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("private/public"));
    assert!(!dir.join("substituted.sig").exists());
}

#[test]
fn private_blob_stays_sealed_and_public_operations_need_no_passphrase() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let raw_private = fs::read(dir.join("signer.key")).unwrap();
    assert_eq!(raw_private.len(), 54);
    let imported = kr_input(
        &dir,
        &["--import", "signer.key", "-m=1M", "-i=1", "--pass-fd=0"],
        b"sealed database private passphrase\n",
    );
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let sealed = private_blob(&dir, &pin).unwrap();
    assert_eq!(sealed.first(), Some(&b'{'));
    assert_ne!(sealed, raw_private);
    let database_bytes = fs::read(dir.join("ring/keyring.sqlite")).unwrap();
    assert!(!database_bytes
        .windows(raw_private.len())
        .any(|window| window == raw_private));

    for args in [
        &["--list-keys"][..],
        &["--list-secret-keys"][..],
        &["--export", &pin, "--output=public-without-passphrase.der"][..],
        &["--trust-key", &pin][..],
        &["--untrust-key", &pin][..],
        &[
            "--export-secret-key",
            &pin,
            "--output=sealed-without-passphrase.jfc",
        ][..],
    ] {
        let output = kr(&dir, args);
        assert!(
            output.status.success(),
            "passphrase-free operation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        fs::read(dir.join("sealed-without-passphrase.jfc")).unwrap(),
        sealed
    );

    let wrong = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin}"),
            "--signature-output=wrong-passphrase.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"wrong private passphrase\n",
    );
    assert!(!wrong.status.success());
    assert!(!dir.join("wrong-passphrase.sig").exists());

    let signed = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            &format!("--local-user={pin}"),
            "--signature-output=correct-passphrase.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"sealed database private passphrase\n",
    );
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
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
    let configured = kr(&dir, &["--default-key", &pin]);
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stderr)
    );
    assert!(kr(&dir, &["--delete-secret-key", &pin]).status.success());
    assert!(private_blob(&dir, &pin).is_none());
    assert!(!kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_some());
    assert!(kr(&dir, &["--clear-default-key"]).status.success());
    assert!(kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_none());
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
    assert!(private_blob(&dir, &pin).is_none());
    assert!(public_blob(&dir, &pin).is_some());
    assert!(kr(&dir, &["--delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_none());
}

#[test]
fn trust_tampering_and_symlinked_database_fail_closed() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["--trust-key", &pin]).status.success());
    assert!(verify_with_keyring(&dir).status.success());

    let database = keyring_db(&dir);
    database
        .pragma_update(None, "ignore_check_constraints", "ON")
        .unwrap();
    database
        .execute(
            "UPDATE trust SET trusted = 2 WHERE fingerprint = ?1",
            (&pin,),
        )
        .unwrap();
    assert!(!verify_with_keyring(&dir).status.success());
    keyring_db(&dir)
        .execute(
            "UPDATE trust SET trusted = 1 WHERE fingerprint = ?1",
            (&pin,),
        )
        .unwrap();
    assert!(verify_with_keyring(&dir).status.success());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let database = dir.join("ring/keyring.sqlite");
        fs::rename(&database, dir.join("ring/valid.sqlite")).unwrap();
        symlink("valid.sqlite", &database).unwrap();
        assert!(!verify_with_keyring(&dir).status.success());
    }
}

#[test]
fn concurrent_legacy_migration_converges_on_one_trusted_key() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    fs::create_dir(dir.join("ring")).unwrap();
    for name in ["public", "private", "trust"] {
        fs::create_dir(dir.join("ring").join(name)).unwrap();
    }
    fs::write(
        dir.join("ring/public").join(&pin).with_extension("der"),
        fs::read(dir.join("signer.pub")).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("ring/trust").join(&pin), b"trusted\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["", "public", "private", "trust"] {
            fs::set_permissions(
                dir.join("ring").join(name),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        fs::set_permissions(
            dir.join("ring/public").join(&pin).with_extension("der"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(
            dir.join("ring/trust").join(&pin),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let children: Vec<std::process::Child> = (0..16)
        .map(|_| {
            command(
                &dir,
                &[
                    "--verify-signature",
                    "data.bin.jfc.sig",
                    "data.bin.jfc",
                    "--jfcrypt-home=ring",
                ],
            )
            .spawn()
            .unwrap()
        })
        .collect();
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let database = keyring_db(&dir);
    assert_eq!(
        database
            .query_row("SELECT COUNT(*) FROM keys", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(trust_state(&dir, &pin), Some(1));
}

#[test]
fn malformed_legacy_record_aborts_before_any_key_import() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    fs::create_dir(dir.join("ring")).unwrap();
    for name in ["public", "private", "trust"] {
        fs::create_dir(dir.join("ring").join(name)).unwrap();
    }
    let public_path = dir.join("ring/public").join(&pin).with_extension("der");
    let public = fs::read(dir.join("signer.pub")).unwrap();
    fs::write(&public_path, &public).unwrap();
    fs::write(dir.join("ring/trust").join(&pin), b"trusted").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["", "public", "private", "trust"] {
            fs::set_permissions(
                dir.join("ring").join(name),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        fs::set_permissions(&public_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(
            dir.join("ring/trust").join(&pin),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    assert!(!kr(&dir, &["--list-keys"]).status.success());
    let database = keyring_db(&dir);
    assert_eq!(
        database
            .query_row("SELECT COUNT(*) FROM keys", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        database
            .query_row(
                "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "0"
    );
    assert_eq!(fs::read(public_path).unwrap(), public);
}

#[test]
fn legacy_file_keyring_migrates_atomically_and_remains_unchanged() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let passphrase = b"legacy keyring private passphrase\n";
    let generated = run_input(
        &dir,
        &[
            "--signing-keygen",
            "legacy-signer",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(generated.status.success());
    let public = fs::read(dir.join("legacy-signer.pub")).unwrap();
    let sealed = fs::read(dir.join("legacy-signer.key")).unwrap();
    let pin = signing_fingerprint(&decode_public_key(&public).unwrap()).unwrap();
    let signed = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signing-key=legacy-signer.key",
            "--signature-output=legacy.sig",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(signed.status.success());

    fs::create_dir(dir.join("ring")).unwrap();
    for name in ["public", "private", "trust"] {
        fs::create_dir(dir.join("ring").join(name)).unwrap();
    }
    fs::write(
        dir.join("ring/public").join(&pin).with_extension("der"),
        &public,
    )
    .unwrap();
    fs::write(
        dir.join("ring/private").join(&pin).with_extension("jfc"),
        &sealed,
    )
    .unwrap();
    fs::write(dir.join("ring/trust").join(&pin), b"trusted\n").unwrap();
    fs::write(dir.join("ring/config"), format!("default-key={pin}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["", "public", "private", "trust"] {
            fs::set_permissions(
                dir.join("ring").join(name),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        for name in ["public", "private", "trust", "config"] {
            let path = match name {
                "public" => dir.join("ring/public").join(&pin).with_extension("der"),
                "private" => dir.join("ring/private").join(&pin).with_extension("jfc"),
                "trust" => dir.join("ring/trust").join(&pin),
                _ => dir.join("ring/config"),
            };
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let listing = kr(&dir, &["--list-keys"]);
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let text = String::from_utf8_lossy(&listing.stdout);
    assert!(text.contains(&pin));
    assert!(text.contains("trusted private=yes"));

    let verified = kr(&dir, &["--verify-signature", "legacy.sig", "data.bin.jfc"]);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(kr(
        &dir,
        &["--export-secret-key", &pin, "--output=migrated-sealed.jfc",],
    )
    .status
    .success());
    assert_eq!(fs::read(dir.join("migrated-sealed.jfc")).unwrap(), sealed);

    let default_signed = run_input(
        &dir,
        &[
            "--detach-sign",
            "data.bin.jfc",
            "--signature-output=migrated-default.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        passphrase,
    );
    assert!(
        default_signed.status.success(),
        "{}",
        String::from_utf8_lossy(&default_signed.stderr)
    );
    assert_eq!(
        fs::read(dir.join("ring/public").join(&pin).with_extension("der")).unwrap(),
        public
    );
    assert_eq!(
        fs::read(dir.join("ring/private").join(&pin).with_extension("jfc")).unwrap(),
        sealed
    );
    assert_eq!(
        fs::read(dir.join("ring/trust").join(&pin)).unwrap(),
        b"trusted\n"
    );
    assert_eq!(
        keyring_db(&dir)
            .query_row(
                "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "1"
    );

    fs::write(dir.join("ring/trust").join(&pin), b"untrusted\n").unwrap();
    assert!(
        kr(&dir, &["--verify-signature", "legacy.sig", "data.bin.jfc"])
            .status
            .success()
    );

    let database = dir.join("ring/keyring.sqlite");
    fs::remove_file(&database).unwrap();
    let missing = kr(&dir, &["--list-keys"]);
    assert!(!missing.status.success());
    assert!(!database.exists());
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
    let reimported = Connection::open(dir.join("reimported-private/keyring.sqlite"))
        .unwrap()
        .query_row(
            "SELECT sealed_private FROM private_keys WHERE fingerprint = ?1",
            (&pin,),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .unwrap();
    assert_eq!(
        fs::read(dir.join("original-private.key")).unwrap(),
        reimported,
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
