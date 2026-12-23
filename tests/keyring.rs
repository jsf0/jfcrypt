use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use jfcrypt::crypto::HEADER_LEN;
use jfcrypt::keyring::Keyring;
use jfcrypt::signing::{
    decode_public_key, encode_public_key, generate_signing_key, protect_private_key,
    signing_fingerprint, verifying_key,
};
use jfcrypt::{parse_header, write_header, Format, Header, Options};
use rusqlite::{Connection, OptionalExtension};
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
    assert!(
        run(dir, &["keygen", "--signing", "signer", "--no-passphrase"])
            .status
            .success()
    );
    assert!(run(
        dir,
        &[
            "encrypt",
            "-k=k.key",
            "--signing-key=signer.key",
            "data.bin"
        ]
    )
    .status
    .success());
    signer_pin(dir)
}

fn verify_with_keyring(dir: &Path) -> std::process::Output {
    kr(
        dir,
        &["verify", "--signature", "data.bin.jfc.sig", "data.bin.jfc"],
    )
}

fn import_public(dir: &Path) -> std::process::Output {
    kr(dir, &["import-key", "signer.pub"])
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
    assert!(!kr(&dir, &["list-keys"]).status.success());
    keyring_db(&dir)
        .execute(
            "UPDATE metadata SET value = '1' WHERE key = 'schema-version'",
            (),
        )
        .unwrap();
    assert!(kr(&dir, &["list-keys"]).status.success());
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

    let listing = kr(&dir, &["list-keys"]);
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
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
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
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
    assert!(verify_with_keyring(&dir).status.success());
    assert!(kr(&dir, &["untrust-key", &pin]).status.success());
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
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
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
            "keygen",
            "--signing",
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
        &["import-key", "protected.key", "--pass-fd=0"],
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
        &["import-key", "protected.key", "--pass-fd=0"],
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
    assert!(!kr(&dir, &["trust-key", "abcd"]).status.success());
    assert!(!kr(&dir, &["trust-key", "../{pin}"]).status.success());
    assert!(!kr(&dir, &["import-key", "ring"]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("signer.pub", dir.join("linked.pub")).unwrap();
        assert!(!kr(&dir, &["import-key", "linked.pub"]).status.success());
    }
    assert!(import_public(&dir).status.success());
    keyring_db(&dir)
        .execute(
            "UPDATE keys SET public_der = zeroblob(2614) WHERE fingerprint = ?1",
            (&pin,),
        )
        .unwrap();
    assert!(!kr(&dir, &["list-keys"]).status.success());
    assert!(pin.len() == 128);
}

#[test]
fn keyring_permissions_and_atomic_update_cleanup() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let children: Vec<std::process::Child> = (0..4)
        .map(|_| {
            command(&dir, &["import-key", "signer.pub", "--jfcrypt-home=ring"])
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        assert!(child.wait_with_output().unwrap().status.success());
    }
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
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
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let database = dir.join("ring/keyring.sqlite");
        fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!kr(&dir, &["list-keys"]).status.success());
        fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(kr(&dir, &["list-keys"]).status.success());
    }
}

#[test]
fn default_key_and_local_user_require_matching_private_key() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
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
            "sign",
            "--detach",
            "data.bin.jfc",
            "--local-user",
            &pin,
            "--signature-output=local-separated.sig",
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        b"keyring private passphrase\n",
    );
    assert!(
        output.status.success(),
        "separated --local-user failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_input(
        &dir,
        &[
            "sign",
            "--detach",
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

    let configured = kr(&dir, &["default-key", &pin]);
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stderr)
    );
    let output = run_input(
        &dir,
        &[
            "sign",
            "--detach",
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
    assert!(kr(&dir, &["delete-key", "--secret", &pin]).status.success());
    let output = run_input(
        &dir,
        &[
            "sign",
            "--detach",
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
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
        b"export private passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    let listing = kr(&dir, &["list-keys"]);
    assert!(listing.status.success());
    assert!(String::from_utf8_lossy(&listing.stdout).contains(&pin));
    let secret_listing = kr(&dir, &["list-keys", "--secret"]);
    assert!(secret_listing.status.success());
    assert!(String::from_utf8_lossy(&secret_listing.stdout).contains(&pin));
    assert!(kr(&dir, &["list-keys"]).status.success());
    assert!(kr(&dir, &["export-key", &pin, "--output=export.der"])
        .status
        .success());
    assert_eq!(fs::read(dir.join("export.der")).unwrap().len(), 2614);
    assert!(!kr(&dir, &["export-key", "--secret"]).status.success());
    assert!(kr(
        &dir,
        &["export-key", "--secret", &pin, "--output=export.key"]
    )
    .status
    .success());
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
    assert!(!kr(&dir, &["list-keys"]).status.success());
}

#[test]
fn substituted_private_blob_cannot_sign_under_another_identity() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let passphrase = b"shared private substitution passphrase\n";
    for name in ["identity-a", "identity-b"] {
        let generated = run_input(
            &dir,
            &["keygen", "--signing", name, "-m=1M", "-i=1", "--pass-fd=0"],
            passphrase,
        );
        assert!(generated.status.success());
        let imported = kr_input(
            &dir,
            &["import-key", &format!("{name}.key"), "--pass-fd=0"],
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
            "sign",
            "--detach",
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
        &["import-key", "signer.key", "-m=1M", "-i=1", "--pass-fd=0"],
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
        &["list-keys"][..],
        &["list-keys", "--secret"][..],
        &["export-key", &pin, "--output=public-without-passphrase.der"][..],
        &["trust-key", &pin][..],
        &["untrust-key", &pin][..],
        &[
            "export-key",
            "--secret",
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
            "sign",
            "--detach",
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
            "sign",
            "--detach",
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
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
        b"default delete passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    let configured = kr(&dir, &["default-key", &pin]);
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stderr)
    );
    assert!(kr(&dir, &["delete-key", "--secret", &pin]).status.success());
    assert!(private_blob(&dir, &pin).is_none());
    assert!(!kr(&dir, &["delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_some());
    assert!(kr(&dir, &["clear-default-key"]).status.success());
    assert!(kr(&dir, &["delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_none());
}

#[test]
fn delete_secret_key_requires_explicit_secret_operation() {
    let (_tmp, dir) = temp();
    setup_signed(&dir);
    let generated = kr_input(
        &dir,
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
        b"delete private passphrase\n",
    );
    assert!(generated.status.success());
    let pin = String::from_utf8_lossy(&generated.stderr)
        .lines()
        .find_map(|line| line.strip_prefix("Fingerprint: "))
        .unwrap()
        .trim()
        .to_string();
    assert!(!kr(&dir, &["delete-key", &pin]).status.success());
    assert!(kr(&dir, &["delete-key", "--secret", &pin]).status.success());
    assert!(private_blob(&dir, &pin).is_none());
    assert!(public_blob(&dir, &pin).is_some());
    assert!(kr(&dir, &["delete-key", &pin]).status.success());
    assert!(public_blob(&dir, &pin).is_none());
}

#[test]
fn trust_tampering_and_symlinked_database_fail_closed() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["trust-key", &pin]).status.success());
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
                    "verify",
                    "--signature",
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

    assert!(!kr(&dir, &["list-keys"]).status.success());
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
            "keygen",
            "--signing",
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
            "sign",
            "--detach",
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

    let listing = kr(&dir, &["list-keys"]);
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let text = String::from_utf8_lossy(&listing.stdout);
    assert!(text.contains(&pin));
    assert!(text.contains("trusted private=yes"));

    let verified = kr(
        &dir,
        &["verify", "--signature", "legacy.sig", "data.bin.jfc"],
    );
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(kr(
        &dir,
        &[
            "export-key",
            "--secret",
            &pin,
            "--output=migrated-sealed.jfc",
        ],
    )
    .status
    .success());
    assert_eq!(fs::read(dir.join("migrated-sealed.jfc")).unwrap(), sealed);

    let default_signed = run_input(
        &dir,
        &[
            "sign",
            "--detach",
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
    assert!(kr(
        &dir,
        &["verify", "--signature", "legacy.sig", "data.bin.jfc"]
    )
    .status
    .success());

    let database = dir.join("ring/keyring.sqlite");
    fs::remove_file(&database).unwrap();
    let missing = kr(&dir, &["list-keys"]);
    assert!(!missing.status.success());
    assert!(!database.exists());
}

#[test]
fn armored_public_export_works_as_offline_verification_key() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    assert!(import_public(&dir).status.success());
    assert!(kr(&dir, &["export-key", &pin, "-a", "--output=signer.asc"])
        .status
        .success());

    let output = run(
        &dir,
        &[
            "verify",
            "--signature",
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
    assert!(kr(&dir, &["export-key", &pin, "-a", "--output=signer.asc"])
        .status
        .success());

    let imported = run(
        &dir,
        &["import-key", "signer.asc", "--jfcrypt-home=reimported"],
    );
    assert!(
        imported.status.success(),
        "armored public reimport failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let verify_args = ["verify", "--signature", "data.bin.jfc.sig", "data.bin.jfc"];
    let output = run(
        &dir,
        &[verify_args.as_slice(), &["--jfcrypt-home=reimported"]].concat(),
    );
    assert!(!output.status.success(), "reimport must remain untrusted");
    assert!(
        run(&dir, &["trust-key", &pin, "--jfcrypt-home=reimported"],)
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
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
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
        kr(&dir, &["export-key", &pin, "--output=armored-signer.pub"])
            .status
            .success()
    );
    assert!(kr(
        &dir,
        &[
            "export-key",
            "--secret",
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
            "sign",
            "--detach",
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
            "verify",
            "--signature",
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
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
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
        kr(&dir, &["export-key", &pin, "--output=reimport-signer.pub"])
            .status
            .success()
    );
    assert!(kr(
        &dir,
        &[
            "export-key",
            "--secret",
            &pin,
            "--output=original-private.key"
        ],
    )
    .status
    .success());
    assert!(kr(
        &dir,
        &[
            "export-key",
            "--secret",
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
            "import-key",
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
            "sign",
            "--detach",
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
            "verify",
            "--signature",
            "reimported-private.sig",
            "data.bin.jfc",
            "--verify-key=reimport-signer.pub",
            &format!("--verify-key-fingerprint={pin}"),
        ],
    );
    assert!(output.status.success());
}

fn create_legacy_directories(root: &Path) {
    for name in ["", "public", "private", "trust"] {
        let path = if name.is_empty() {
            root.to_path_buf()
        } else {
            root.join(name)
        };
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

fn write_legacy_public(root: &Path, fingerprint: &str, data: &[u8]) {
    let path = root.join("public").join(fingerprint).with_extension("der");
    fs::write(&path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

fn write_legacy_private(root: &Path, fingerprint: &str, data: &[u8]) {
    let path = root.join("private").join(fingerprint).with_extension("jfc");
    fs::write(&path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn write_legacy_trust(root: &Path, fingerprint: &str, data: &[u8]) {
    let path = root.join("trust").join(fingerprint);
    fs::write(&path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn setup_legacy_private(dir: &Path) -> (String, Vec<u8>) {
    setup_signed(dir);
    let passphrase = b"legacy private migration passphrase\n".to_vec();
    let generated = run_input(
        dir,
        &[
            "keygen",
            "--signing",
            "protected",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
        ],
        &passphrase,
    );
    assert!(generated.status.success());
    let public = fs::read(dir.join("protected.pub")).unwrap();
    let sealed = fs::read(dir.join("protected.key")).unwrap();
    let pin = signing_fingerprint(&decode_public_key(&public).unwrap()).unwrap();
    let root = dir.join("ring");
    create_legacy_directories(&root);
    write_legacy_public(&root, &pin, &public);
    write_legacy_private(&root, &pin, &sealed);
    let config = root.join("config");
    fs::write(&config, format!("default-key={pin}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (pin, passphrase)
}

fn default_sign(dir: &Path, output: &str, passphrase: &[u8]) -> std::process::Output {
    run_input(
        dir,
        &[
            "sign",
            "--detach",
            "data.bin.jfc",
            &format!("--signature-output={output}"),
            "--jfcrypt-home=ring",
            "--pass-fd=0",
        ],
        passphrase,
    )
}

fn default_key_state(dir: &Path) -> Option<String> {
    keyring_db(dir)
        .query_row(
            "SELECT value FROM config WHERE key = 'default-key'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn deleting_guards_and_replacing_database_does_not_restore_revoked_trust() {
    for attack in ["missing", "empty", "valid-incomplete"] {
        let (_tmp, dir) = temp();
        let pin = setup_signed(&dir);
        let root = dir.join("ring");
        create_legacy_directories(&root);
        write_legacy_public(&root, &pin, &fs::read(dir.join("signer.pub")).unwrap());
        write_legacy_trust(&root, &pin, b"trusted\n");
        assert!(verify_with_keyring(&dir).status.success());
        assert!(kr(&dir, &["untrust-key", &pin]).status.success());
        assert!(!verify_with_keyring(&dir).status.success());

        let database = root.join("keyring.sqlite");
        let replacement = if attack == "valid-incomplete" {
            let connection = keyring_db(&dir);
            connection
                .execute("DELETE FROM trust WHERE fingerprint = ?1", (&pin,))
                .unwrap();
            connection
                .execute(
                    "UPDATE metadata SET value = '0' WHERE key = 'legacy-migrated'",
                    (),
                )
                .unwrap();
            drop(connection);
            Some(fs::read(&database).unwrap())
        } else {
            None
        };
        fs::remove_file(&database).unwrap();
        fs::remove_file(root.join("migration-complete")).unwrap();
        match attack {
            "missing" => {}
            "empty" => fs::write(&database, b"").unwrap(),
            "valid-incomplete" => fs::write(&database, replacement.unwrap()).unwrap(),
            _ => unreachable!(),
        }
        #[cfg(unix)]
        if attack != "missing" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let output = verify_with_keyring(&dir);
        assert!(
            !output.status.success(),
            "{attack}: revoked trust was restored: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("refusing automatic legacy re-migration"),
            "{attack}: unexpected error: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("sqlite-keyring-migration-v1"),
            "{attack}: recovery guidance is missing: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if attack == "missing" {
            assert!(!database.exists(), "{attack}");
        } else {
            assert_ne!(trust_state(&dir, &pin), Some(1), "{attack}");
        }
    }
}

#[test]
fn completed_migration_never_reimports_revoked_trust_from_replacement_databases() {
    for replacement in ["empty", "valid-incomplete"] {
        let (_tmp, dir) = temp();
        let pin = setup_signed(&dir);
        let root = dir.join("ring");
        create_legacy_directories(&root);
        write_legacy_public(&root, &pin, &fs::read(dir.join("signer.pub")).unwrap());
        write_legacy_trust(&root, &pin, b"trusted\n");
        assert!(verify_with_keyring(&dir).status.success());
        assert!(kr(&dir, &["untrust-key", &pin]).status.success());
        assert!(!verify_with_keyring(&dir).status.success());

        if replacement == "valid-incomplete" {
            let donor = dir.join("donor");
            create_legacy_directories(&donor);
            write_legacy_public(&donor, &pin, &fs::read(dir.join("signer.pub")).unwrap());
            write_legacy_trust(&donor, &pin, b"invalid-state\n");
            let failed = run(&dir, &["list-keys", "--jfcrypt-home=donor"]);
            assert!(!failed.status.success());
            let donor_db = Connection::open(donor.join("keyring.sqlite")).unwrap();
            let migrated: String = donor_db
                .query_row(
                    "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(migrated, "0");
            fs::write(
                root.join("keyring.sqlite"),
                fs::read(donor.join("keyring.sqlite")).unwrap(),
            )
            .unwrap();
        } else {
            fs::write(root.join("keyring.sqlite"), b"").unwrap();
        }

        let output = verify_with_keyring(&dir);
        assert!(
            !output.status.success(),
            "{replacement}: revoked trust was restored: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_ne!(trust_state(&dir, &pin), Some(1), "{replacement}");
    }
}

#[test]
fn deleting_guards_and_replacing_database_does_not_revive_private_or_default_state() {
    for attack in ["missing", "empty", "valid-incomplete"] {
        let (_tmp, dir) = temp();
        let (pin, passphrase) = setup_legacy_private(&dir);
        assert!(kr(&dir, &["list-keys"]).status.success());
        assert!(kr(&dir, &["delete-key", "--secret", &pin]).status.success());
        assert!(kr(&dir, &["clear-default-key"]).status.success());
        let missing_name = format!("missing-{attack}.sig");
        assert!(!default_sign(&dir, &missing_name, &passphrase)
            .status
            .success());
        assert!(!dir.join(missing_name).exists());

        let database = dir.join("ring/keyring.sqlite");
        let replacement = if attack == "valid-incomplete" {
            let connection = keyring_db(&dir);
            connection
                .execute(
                    "UPDATE metadata SET value = '0' WHERE key = 'legacy-migrated'",
                    (),
                )
                .unwrap();
            drop(connection);
            Some(fs::read(&database).unwrap())
        } else {
            None
        };
        fs::remove_file(&database).unwrap();
        fs::remove_file(dir.join("ring/migration-complete")).unwrap();
        match attack {
            "missing" => {}
            "empty" => fs::write(&database, b"").unwrap(),
            "valid-incomplete" => fs::write(&database, replacement.unwrap()).unwrap(),
            _ => unreachable!(),
        }
        #[cfg(unix)]
        if attack != "missing" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let revived_name = format!("revived-{attack}.sig");
        let revived = default_sign(&dir, &revived_name, &passphrase);
        assert!(
            !revived.status.success(),
            "{attack}: deleted private/default state was restored: {}",
            String::from_utf8_lossy(&revived.stderr)
        );
        assert!(
            String::from_utf8_lossy(&revived.stderr)
                .contains("refusing automatic legacy re-migration"),
            "{attack}: unexpected error: {}",
            String::from_utf8_lossy(&revived.stderr)
        );
        assert!(!dir.join(revived_name).exists(), "{attack}");
        if attack == "missing" {
            assert!(!database.exists(), "{attack}");
        } else {
            assert!(private_blob(&dir, &pin).is_none(), "{attack}");
            assert_eq!(default_key_state(&dir), None, "{attack}");
        }
    }
}

#[test]
fn completed_migration_never_revives_deleted_private_or_default_state() {
    for attack in ["empty", "reset", "delete"] {
        let (_tmp, dir) = temp();
        let (pin, passphrase) = setup_legacy_private(&dir);
        assert!(kr(&dir, &["list-keys"]).status.success());
        assert!(kr(&dir, &["delete-key", "--secret", &pin]).status.success());
        assert!(kr(&dir, &["clear-default-key"]).status.success());
        let missing_name = format!("missing-{attack}.sig");
        assert!(!default_sign(&dir, &missing_name, &passphrase)
            .status
            .success());
        assert!(!dir.join(missing_name).exists());

        let database = dir.join("ring/keyring.sqlite");
        match attack {
            "empty" => fs::write(&database, b"").unwrap(),
            "reset" => {
                keyring_db(&dir)
                    .execute(
                        "UPDATE metadata SET value = '0' WHERE key = 'legacy-migrated'",
                        (),
                    )
                    .unwrap();
            }
            "delete" => {
                keyring_db(&dir)
                    .execute("DELETE FROM metadata WHERE key = 'legacy-migrated'", ())
                    .unwrap();
            }
            _ => unreachable!(),
        }

        let revived_name = format!("revived-{attack}.sig");
        let revived = default_sign(&dir, &revived_name, &passphrase);
        assert!(
            !revived.status.success(),
            "{attack}: deleted private/default state was restored: {}",
            String::from_utf8_lossy(&revived.stderr)
        );
        assert!(!dir.join(revived_name).exists(), "{attack}");
        assert!(private_blob(&dir, &pin).is_none(), "{attack}");
        assert_eq!(default_key_state(&dir), None, "{attack}");
    }
}

#[test]
fn incomplete_migration_without_sentinel_can_be_repaired_and_retried() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    let root = dir.join("ring");
    create_legacy_directories(&root);
    write_legacy_public(&root, &pin, &fs::read(dir.join("signer.pub")).unwrap());
    write_legacy_trust(&root, &pin, b"invalid-state\n");
    assert!(!kr(&dir, &["list-keys"]).status.success());
    assert!(!root.join("migration-complete").exists());

    write_legacy_trust(&root, &pin, b"trusted\n");
    let listing = kr(&dir, &["list-keys"]);
    assert!(
        listing.status.success(),
        "repair and retry failed: {}",
        String::from_utf8_lossy(&listing.stderr)
    );
    assert!(root.join("migration-complete").is_file());
    assert!(verify_with_keyring(&dir).status.success());
}

fn migration_state(dir: &Path) -> Option<String> {
    keyring_db(dir)
        .query_row(
            "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap()
}

fn rewrite_sealed_header(data: &[u8], mutate: impl Fn(&mut Header)) -> Vec<u8> {
    let mut cursor = Cursor::new(data);
    let mut header = parse_header(&mut cursor).unwrap();
    let payload_offset = cursor.position() as usize;
    mutate(&mut header);
    let mut rewritten = Vec::new();
    write_header(&mut rewritten, &header).unwrap();
    rewritten.extend_from_slice(&data[payload_offset..]);
    rewritten
}

fn rewrite_stream_header_length(data: &[u8]) -> Vec<u8> {
    let header_end = data.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    let compact: Vec<u8> = data[header_end..]
        .iter()
        .filter(|byte| **byte != b'\r' && **byte != b'\n')
        .copied()
        .collect();
    let mut decoded = B64.decode(&compact).unwrap();
    decoded[0] = HEADER_LEN as u8 - 1;
    let mut rewritten = data[..header_end].to_vec();
    rewritten.extend_from_slice(B64.encode(decoded).as_bytes());
    rewritten.push(b'\n');
    rewritten
}

#[test]
fn malformed_private_containers_abort_migration_without_completion() {
    let mut failures = Vec::new();
    for attack in [
        "truncated-json",
        "header-only",
        "truncated-payload",
        "trailing-garbage",
        "invalid-salt",
        "wrong-kdf",
        "bad-stream-header",
    ] {
        let (_tmp, dir) = temp();
        let (pin, _) = setup_legacy_private(&dir);
        let valid = fs::read(dir.join("protected.key")).unwrap();
        let malformed = match attack {
            "truncated-json" => b"{\"truncated\":".to_vec(),
            "header-only" => {
                let end = valid.iter().position(|byte| *byte == b'\n').unwrap() + 1;
                valid[..end].to_vec()
            }
            "truncated-payload" => valid[..valid.len() - 2].to_vec(),
            "trailing-garbage" => [valid, b"!".to_vec()].concat(),
            "invalid-salt" => rewrite_sealed_header(&valid, |header| {
                header.kdf.salt = "not-base64!".to_string();
            }),
            "wrong-kdf" => rewrite_sealed_header(&valid, |header| {
                header.kdf.algorithm = "none".to_string();
            }),
            "bad-stream-header" => rewrite_stream_header_length(&valid),
            _ => unreachable!(),
        };
        write_legacy_private(&dir.join("ring"), &pin, &malformed);
        let listing = kr(&dir, &["list-keys"]);
        let migrated = migration_state(&dir);
        let private_present = private_blob(&dir, &pin).is_some();
        let default_present = default_key_state(&dir).is_some();
        let sentinel_present = dir.join("ring/migration-complete").exists();
        if listing.status.success()
            || migrated != Some("0".to_string())
            || private_present
            || default_present
            || sentinel_present
        {
            failures.push(format!(
                "{attack}(rc={}, migrated={migrated:?}, private={private_present}, default={default_present}, sentinel={sentinel_present})",
                listing.status.code().unwrap_or(-1)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "malformed migrations accepted: {failures:?}"
    );
}

#[test]
fn import_keypair_accepts_valid_binary_protected_container() {
    let (_tmp, dir) = temp();
    let signing_key = generate_signing_key().unwrap();
    let public = verifying_key(&signing_key);
    let public_der = encode_public_key(&public).unwrap();
    let options = Options {
        format: Format::Binary,
        argon2_memory: 1024,
        argon2_time: 1,
        argon2_threads: 1,
    };
    let sealed =
        protect_private_key(&signing_key, b"binary protected container", Some(&options)).unwrap();
    let ring = Keyring::new(&dir.join("ring"));
    let pin = ring.import_keypair(&public_der, &sealed).unwrap();
    assert_eq!(pin, signing_fingerprint(&public).unwrap());
    assert_eq!(ring.read_private(&pin).unwrap(), sealed);
}

#[test]
fn attached_decrypt_auto_names_binary_and_armored_outputs() {
    let (_tmp, dir) = temp();
    let pin = setup_signed(&dir);
    for armored in [false, true] {
        let mut sign_args = vec![
            "sign",
            "--attached",
            "data.bin.jfc",
            "--signing-key=signer.key",
        ];
        if armored {
            sign_args.push("-a");
        }
        let signed = run(&dir, &sign_args);
        assert!(
            signed.status.success(),
            "attached signing failed: {}",
            String::from_utf8_lossy(&signed.stderr)
        );
        let input_name = if armored {
            "data.bin.jfc.signed.asc"
        } else {
            "data.bin.jfc.signed"
        };
        assert!(dir.join(input_name).is_file());
        if dir.join("data.bin").exists() {
            fs::remove_file(dir.join("data.bin")).unwrap();
        }
        let pin_arg = format!("--verify-key-fingerprint={pin}");
        let output = run(
            &dir,
            &[
                "decrypt",
                input_name,
                "-k=k.key",
                "--verify-key=signer.pub",
                &pin_arg,
            ],
        );
        assert!(
            output.status.success(),
            "auto-named attached decrypt failed for {input_name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(dir.join("data.bin")).unwrap(),
            b"keyring integration plaintext"
        );
    }
}

#[test]
fn keyring_keygen_name_is_available() {
    let (_tmp, dir) = temp();
    let output = run_input(
        &dir,
        &[
            "keygen",
            "--keyring",
            "-m=1M",
            "-i=1",
            "--pass-fd=0",
            "--jfcrypt-home=ring",
        ],
        b"keyring keygen passphrase\n",
    );
    assert!(
        output.status.success(),
        "--keyring-keygen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
