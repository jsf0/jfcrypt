use jfcrypt::identity::{Identity, PublicIdentity};
use jfcrypt::keyring::Keyring;
use jfcrypt::signing::encode_private_key;
use rusqlite::Connection;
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

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_ok(output: &std::process::Output, context: &str) {
    assert!(output.status.success(), "{context}: {}", stderr(output));
}

fn parse_identity_fingerprint(stderr_text: &str) -> String {
    stderr_text
        .lines()
        .find_map(|line| line.strip_prefix("Identity fingerprint: "))
        .expect("missing Identity fingerprint line")
        .trim()
        .to_string()
}

fn parse_encryption_fingerprint(stderr_text: &str) -> String {
    stderr_text
        .lines()
        .find_map(|line| line.strip_prefix("Encryption key fingerprint: "))
        .expect("missing Encryption key fingerprint line")
        .trim()
        .to_string()
}

fn keygen_identity(dir: &Path, name: &str) -> String {
    let output = run(dir, &["keygen", "--no-passphrase", name]);
    assert_ok(&output, "identity keygen");
    parse_identity_fingerprint(&stderr(&output))
}

fn keygen_identity_encrypted(dir: &Path, name: &str, passphrase: &str) -> String {
    let output = run_input(
        dir,
        &["keygen", name, "-m=1M", "-i=1", "--pass-fd=0"],
        format!("{passphrase}\n").as_bytes(),
    );
    assert_ok(&output, "encrypted identity keygen");
    parse_identity_fingerprint(&stderr(&output))
}

fn keygen_keyring_identity(dir: &Path, passphrase: &str) -> (String, String) {
    let output = kr_input(
        dir,
        &["keygen", "--keyring", "-m=1M", "-i=1", "--pass-fd=0"],
        format!("{passphrase}\n").as_bytes(),
    );
    assert_ok(&output, "keyring identity keygen");
    let text = stderr(&output);
    (
        parse_identity_fingerprint(&text),
        parse_encryption_fingerprint(&text),
    )
}

fn keyring_db(dir: &Path) -> Connection {
    Connection::open(dir.join("ring/keyring.sqlite")).unwrap()
}

fn write_data(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"identity keyring integration payload").unwrap();
}

#[test]
fn identity_keygen_creates_structured_files_and_prints_fingerprints() {
    let (_tmp, dir) = temp();
    let output = run(&dir, &["keygen", "--no-passphrase", "ident"]);
    assert_ok(&output, "keygen");
    let text = stderr(&output);
    let identity_id = parse_identity_fingerprint(&text);
    assert_eq!(identity_id.len(), 128);

    let public_bytes = fs::read(dir.join("ident.pub")).unwrap();
    let public = PublicIdentity::parse(&public_bytes).unwrap();
    assert_eq!(public.fingerprint(), identity_id);
    assert_eq!(public.signing_fingerprint().unwrap().len(), 128);
    assert_eq!(public.encryption_fingerprint().len(), 47);
    assert!(String::from_utf8_lossy(&public_bytes).contains("\"format\":\"jfcrypt-identity\""));

    let private_bytes = fs::read(dir.join("ident.key")).unwrap();
    let private = Identity::parse_private_document(&private_bytes).unwrap();
    assert_eq!(private.fingerprint(), identity_id);
    assert!(
        String::from_utf8_lossy(&private_bytes).contains("\"format\":\"jfcrypt-identity-private\"")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("ident.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn identity_keygen_encrypted_file_round_trips_through_encryption_and_signing() {
    let (_tmp, dir) = temp();
    let identity_id = keygen_identity_encrypted(&dir, "ident", "file pass");
    write_data(&dir, "data.bin");

    let sealed = fs::read(dir.join("ident.key")).unwrap();
    assert_eq!(sealed.first(), Some(&b'{'));
    Identity::validate_sealed_private(&sealed).unwrap();
    let opened = Identity::decrypt_private_document(&sealed, b"file pass").unwrap();
    assert_eq!(opened.fingerprint(), identity_id);

    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--pubkey=ident.pub",
                "--pubkey-fingerprint",
                &identity_id,
                "--output=sealed.jfc",
                "data.bin",
            ],
        ),
        "encrypt to identity",
    );
    assert_ok(
        &run_input(
            &dir,
            &[
                "decrypt",
                "--privkey=ident.key",
                "--pass-fd=0",
                "--output=restored.bin",
                "sealed.jfc",
            ],
            b"file pass\n",
        ),
        "decrypt identity",
    );
    assert_eq!(
        fs::read(dir.join("restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );

    assert_ok(
        &run_input(
            &dir,
            &[
                "sign",
                "--detach",
                "sealed.jfc",
                "--signing-key=ident.key",
                "--pass-fd=0",
                "--signature-output=sealed.sig",
            ],
            b"file pass\n",
        ),
        "detached sign with identity",
    );
    assert_ok(
        &run(
            &dir,
            &[
                "verify",
                "sealed.sig",
                "sealed.jfc",
                "--verify-key=ident.pub",
                &format!("--verify-key-fingerprint={identity_id}"),
            ],
        ),
        "verify identity signature",
    );
}

#[test]
fn identity_pin_accepts_identity_fingerprint_and_rejects_swapped_bundle() {
    let (_tmp, dir) = temp();
    let identity_id = keygen_identity(&dir, "ident");
    let other_id = keygen_identity(&dir, "other");
    assert_ne!(identity_id, other_id);
    write_data(&dir, "data.bin");

    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--pubkey=ident.pub",
                &format!("--pubkey-fingerprint={identity_id}"),
                "--output=ok.jfc",
                "data.bin",
            ],
        ),
        "encrypt with exact pin",
    );

    let mut wrong = identity_id.clone();
    wrong.replace_range(0..1, if wrong.starts_with('a') { "b" } else { "a" });
    let output = run(
        &dir,
        &[
            "encrypt",
            "--pubkey=ident.pub",
            &format!("--pubkey-fingerprint={wrong}"),
            "--output=bad.jfc",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("fingerprint mismatch"));
    assert!(!dir.join("bad.jfc").exists());

    for bad in ["zz:00", "abcd", &"0".repeat(127), &"g".repeat(128)] {
        let output = run(
            &dir,
            &[
                "encrypt",
                "--pubkey=ident.pub",
                &format!("--pubkey-fingerprint={bad}"),
                "--output=malformed.jfc",
                "data.bin",
            ],
        );
        assert!(!output.status.success(), "malformed pin accepted: {bad}");
        assert!(stderr(&output).contains("malformed fingerprint"));
    }

    let first =
        Identity::parse_private_document(&fs::read(dir.join("ident.key")).unwrap()).unwrap();
    let second =
        Identity::parse_private_document(&fs::read(dir.join("other.key")).unwrap()).unwrap();
    let mixed = PublicIdentity::from_keys(
        first.public().signing_key().clone(),
        second.public().encryption_public_key().to_vec(),
    )
    .unwrap();
    fs::write(dir.join("mixed.pub"), mixed.to_json_bytes().unwrap()).unwrap();
    let output = run(
        &dir,
        &[
            "encrypt",
            "--pubkey=mixed.pub",
            &format!("--pubkey-fingerprint={identity_id}"),
            "--output=mixed.jfc",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("fingerprint mismatch"));
    assert!(!dir.join("mixed.jfc").exists());
}

#[test]
fn two_identities_supply_signing_and_encryption_components_automatically() {
    let (_tmp, dir) = temp();
    let sender = keygen_identity_encrypted(&dir, "sender", "sender pass");
    let _recipient = keygen_identity_encrypted(&dir, "recipient", "recipient pass");
    write_data(&dir, "data.bin");

    assert_ok(
        &run_input(
            &dir,
            &[
                "encrypt",
                "--pubkey=recipient.pub",
                "--signing-key=sender.key",
                "--signed-output=archive.signed",
                "--pass-fd=0",
                "data.bin",
            ],
            b"sender pass\n",
        ),
        "encrypt and attach signature",
    );

    assert_ok(
        &run_input(
            &dir,
            &[
                "decrypt",
                "archive.signed",
                "--privkey=recipient.key",
                "--verify-key=sender.pub",
                &format!("--verify-key-fingerprint={sender}"),
                "--pass-fd=0",
                "--output=restored.bin",
            ],
            b"recipient pass\n",
        ),
        "decrypt and verify attached",
    );
    assert_eq!(
        fs::read(dir.join("restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );

    assert_ok(
        &run(
            &dir,
            &[
                "verify",
                "archive.signed",
                "--verify-key=sender.pub",
                &format!("--verify-key-fingerprint={sender}"),
            ],
        ),
        "verify attached with sender public identity",
    );

    assert_ok(
        &run_input(
            &dir,
            &[
                "encrypt",
                "--pubkey=recipient.pub",
                "--signing-key=sender.key",
                "--signature-output=detached.sig",
                "--output=detached.jfc",
                "--pass-fd=0",
                "data.bin",
            ],
            b"sender pass\n",
        ),
        "encrypt with detached signature",
    );
    assert_ok(
        &run(
            &dir,
            &[
                "verify",
                "detached.sig",
                "detached.jfc",
                "--verify-key=sender.pub",
                &format!("--verify-key-fingerprint={sender}"),
            ],
        ),
        "verify detached signature",
    );
}

#[test]
fn wrong_identity_component_or_pin_fails_closed() {
    let (_tmp, dir) = temp();
    let _first = keygen_identity(&dir, "first");
    let second = keygen_identity(&dir, "second");
    write_data(&dir, "data.bin");
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--pubkey=first.pub",
                "--output=first.jfc",
                "data.bin",
            ],
        ),
        "encrypt",
    );

    let output = run(
        &dir,
        &[
            "decrypt",
            "--privkey=second.key",
            "--output=wrong.bin",
            "first.jfc",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("wrong.bin").exists());

    assert_ok(
        &run(
            &dir,
            &[
                "sign",
                "--detach",
                "first.jfc",
                "--signing-key=first.key",
                "--signature-output=first.sig",
            ],
        ),
        "sign with first identity",
    );
    let output = run(
        &dir,
        &[
            "verify",
            "first.sig",
            "first.jfc",
            "--verify-key=second.pub",
            &format!("--verify-key-fingerprint={second}"),
        ],
    );
    assert!(!output.status.success());
    let output = run(
        &dir,
        &[
            "verify",
            "first.sig",
            "first.jfc",
            "--verify-key=first.pub",
            &format!("--verify-key-fingerprint={second}"),
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("fingerprint mismatch"));

    // A private identity must not be accepted as a public encryption bundle,
    // and a public identity must not be accepted as a private decryption key.
    let output = run(
        &dir,
        &[
            "encrypt",
            "--pubkey=first.key",
            "--output=private-as-public.jfc",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    let output = run(
        &dir,
        &[
            "decrypt",
            "--privkey=first.pub",
            "--output=public-as-private.bin",
            "first.jfc",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.join("public-as-private.bin").exists());
}

#[test]
fn keyring_public_import_trust_and_keyring_verification_flow() {
    let (_tmp, dir) = temp();
    let identity_id = keygen_identity(&dir, "ident");
    write_data(&dir, "data.bin");
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--pubkey=ident.pub",
                "--signing-key=ident.key",
                "--signature-output=data.sig",
                "--output=data.jfc",
                "data.bin",
            ],
        ),
        "encrypt and sign",
    );
    assert_ok(&kr(&dir, &["import-key", "ident.pub"]), "import public");

    let output = kr(&dir, &["verify", "data.sig", "data.jfc"]);
    assert!(!output.status.success(), "untrusted identity verified");
    assert_ok(&kr(&dir, &["trust-key", &identity_id]), "trust identity");
    assert_ok(
        &kr(&dir, &["verify", "data.sig", "data.jfc"]),
        "verify trusted",
    );
    assert_ok(&kr(&dir, &["trust-key", &identity_id]), "re-trust");

    let listing = kr(&dir, &["list-keys"]);
    assert_ok(&listing, "list keys");
    let text = String::from_utf8_lossy(&listing.stdout).into_owned();
    assert!(text.contains(&identity_id));
    assert!(text.contains("trusted=yes private=no"));

    assert_ok(&kr(&dir, &["untrust-key", &identity_id]), "untrust");
    let output = kr(&dir, &["verify", "data.sig", "data.jfc"]);
    assert!(!output.status.success(), "untrusted verification succeeded");
    assert_ok(&kr(&dir, &["trust-key", &identity_id]), "retrust");
    assert_ok(&kr(&dir, &["import-key", "ident.pub"]), "reimport");
    assert_ok(
        &kr(&dir, &["verify", "data.sig", "data.jfc"]),
        "reimport changed trust state",
    );
}

#[test]
fn keyring_imports_raw_and_sealed_private_identities() {
    let (_tmp, dir) = temp();
    let raw_id = keygen_identity(&dir, "raw");
    let sealed_id = keygen_identity_encrypted(&dir, "sealed", "sealed pass");

    let output = kr_input(
        &dir,
        &["import-key", "raw.key", "--pass-fd=0", "-m=1M", "-i=1"],
        b"ring pass\n",
    );
    assert_ok(&output, "import raw private identity");
    assert!(stderr(&output).contains("Imported private identity"));

    let output = kr_input(
        &dir,
        &["import-key", "sealed.key", "--pass-fd=0", "-m=1M", "-i=1"],
        b"sealed pass\n",
    );
    assert_ok(&output, "import sealed private identity");
    assert!(stderr(&output).contains("Imported private identity"));

    let listing = kr(&dir, &["list-keys", "--secret"]);
    assert_ok(&listing, "list secret keys");
    let text = String::from_utf8_lossy(&listing.stdout).into_owned();
    assert!(text.contains(&raw_id));
    assert!(text.contains(&sealed_id));
    assert!(text.contains("private=yes"));

    let sealed_blob: Vec<u8> = keyring_db(&dir)
        .query_row(
            "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
            (&sealed_id,),
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sealed_blob, fs::read(dir.join("sealed.key")).unwrap());

    let raw_blob: Vec<u8> = keyring_db(&dir)
        .query_row(
            "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
            (&raw_id,),
            |row| row.get(0),
        )
        .unwrap();
    Identity::validate_sealed_private(&raw_blob).unwrap();
    let raw_identity = Identity::decrypt_private_document(&raw_blob, b"ring pass").unwrap();
    assert_eq!(raw_identity.fingerprint(), raw_id);
    let raw_file =
        Identity::parse_private_document(&fs::read(dir.join("raw.key")).unwrap()).unwrap();
    assert_eq!(
        encode_private_key(raw_identity.signing_key())
            .unwrap()
            .as_slice(),
        encode_private_key(raw_file.signing_key())
            .unwrap()
            .as_slice()
    );
}

#[test]
fn keyring_recipient_encryption_and_local_user_decryption_and_signing() {
    let (_tmp, dir) = temp();
    let (identity_id, encryption_fingerprint) = keygen_keyring_identity(&dir, "ring pass");
    write_data(&dir, "data.bin");

    assert_ok(
        &kr(&dir, &["encrypt", "--recipient", &identity_id, "data.bin"]),
        "encrypt to keyring recipient",
    );
    let output = kr_input(
        &dir,
        &[
            "decrypt",
            "--local-user",
            &identity_id,
            "--allow-unsigned",
            "--output=restored.bin",
            "--pass-fd=0",
            "data.bin.jfc",
        ],
        b"ring pass\n",
    );
    assert_ok(&output, "decrypt with keyring identity");
    assert_eq!(
        fs::read(dir.join("restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );

    assert_ok(
        &kr(
            &dir,
            &[
                "encrypt",
                "--recipient",
                &encryption_fingerprint,
                "--output=by-enc.jfc",
                "data.bin",
            ],
        ),
        "encrypt by encryption fingerprint",
    );
    let output = kr(
        &dir,
        &[
            "encrypt",
            "--recipient",
            &identity_id,
            "--pubkey=id.pub",
            "data.bin",
        ],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("cannot be combined"));

    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--keyfile=k.key",
                "--output=plain.jfc",
                "data.bin",
            ],
        ),
        "keyfile encrypt",
    );
    assert_ok(
        &kr_input(
            &dir,
            &[
                "sign",
                "--detach",
                "plain.jfc",
                "--local-user",
                &identity_id,
                "--signature-output=plain.sig",
                "--pass-fd=0",
            ],
            b"ring pass\n",
        ),
        "sign with keyring identity",
    );
    assert_ok(&kr(&dir, &["trust-key", &identity_id]), "trust identity");
    assert_ok(
        &kr(&dir, &["verify", "plain.sig", "plain.jfc"]),
        "verify keyring signature",
    );

    let output = kr_input(
        &dir,
        &[
            "decrypt",
            "--local-user",
            &identity_id,
            "--privkey=raw.key",
            "--pass-fd=0",
            "data.bin.jfc",
        ],
        b"x\n",
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("cannot be combined"));
}

#[test]
fn keyring_default_identity_is_used_for_sign_and_decrypt() {
    let (_tmp, dir) = temp();
    let (identity_id, _) = keygen_keyring_identity(&dir, "ring pass");
    write_data(&dir, "data.bin");
    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--keyfile=k.key",
                "--output=plain.jfc",
                "data.bin",
            ],
        ),
        "keyfile encrypt",
    );
    assert_ok(
        &kr(&dir, &["export-key", &identity_id, "--output=id.pub"]),
        "export public identity",
    );
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--pubkey=id.pub",
                "--output=to-identity.jfc",
                "data.bin",
            ],
        ),
        "encrypt to exported identity",
    );
    assert_ok(&kr(&dir, &["default-key", &identity_id]), "set default");

    assert_ok(
        &kr_input(
            &dir,
            &[
                "sign",
                "--detach",
                "plain.jfc",
                "--signature-output=default.sig",
                "--pass-fd=0",
            ],
            b"ring pass\n",
        ),
        "sign with default identity",
    );
    assert_ok(&kr(&dir, &["trust-key", &identity_id]), "trust");
    assert_ok(
        &kr(&dir, &["verify", "default.sig", "plain.jfc"]),
        "verify default signature",
    );

    assert_ok(
        &kr_input(
            &dir,
            &[
                "decrypt",
                "--allow-unsigned",
                "--output=default-restored.bin",
                "--pass-fd=0",
                "to-identity.jfc",
            ],
            b"ring pass\n",
        ),
        "decrypt with default identity",
    );
    assert_eq!(
        fs::read(dir.join("default-restored.bin")).unwrap(),
        fs::read(dir.join("data.bin")).unwrap()
    );

    assert_ok(&kr(&dir, &["clear-default-key"]), "clear default");
    let output = kr_input(
        &dir,
        &[
            "decrypt",
            "--allow-unsigned",
            "--output=after-clear.bin",
            "--pass-fd=0",
            "to-identity.jfc",
        ],
        b"\n",
    );
    assert!(
        !output.status.success(),
        "decrypt after clear used default identity"
    );
    assert!(!dir.join("after-clear.bin").exists());
}

#[test]
fn keyring_export_delete_and_default_guards() {
    let (_tmp, dir) = temp();
    let identity_id = keygen_identity(&dir, "ident");
    assert_ok(&kr(&dir, &["import-key", "ident.pub"]), "import public");

    assert_ok(
        &kr(&dir, &["export-key", &identity_id, "--output=exported.pub"]),
        "export public",
    );
    let exported = PublicIdentity::parse(&fs::read(dir.join("exported.pub")).unwrap()).unwrap();
    assert_eq!(exported.fingerprint(), identity_id);

    let output = kr(&dir, &["default-key", &identity_id]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("private identity not found"));
    let output = kr(&dir, &["export-key", "--secret", &identity_id]);
    assert!(!output.status.success());
    let output = kr(&dir, &["delete-key", "--secret", &identity_id]);
    assert!(!output.status.success());
    assert_ok(&kr(&dir, &["delete-key", &identity_id]), "delete public");
    let listing = kr(&dir, &["list-keys"]);
    assert_ok(&listing, "list after delete");
    assert!(String::from_utf8_lossy(&listing.stdout).trim().is_empty());

    let sealed_id = keygen_identity_encrypted(&dir, "sealed", "file pass");
    let output = kr_input(
        &dir,
        &["import-key", "sealed.key", "--pass-fd=0"],
        b"file pass\n",
    );
    assert_ok(&output, "import sealed");
    assert_ok(&kr(&dir, &["default-key", &sealed_id]), "set default");
    let output = kr(&dir, &["delete-key", "--secret", &sealed_id]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("clear the default"));
    assert_ok(&kr(&dir, &["clear-default-key"]), "clear default");

    assert_ok(
        &kr(
            &dir,
            &[
                "export-key",
                "--secret",
                &sealed_id,
                "--output=exported.key",
            ],
        ),
        "export private",
    );
    let stored: Vec<u8> = keyring_db(&dir)
        .query_row(
            "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
            (&sealed_id,),
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(fs::read(dir.join("exported.key")).unwrap(), stored);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("exported.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    assert_ok(
        &kr(&dir, &["delete-key", "--secret", &sealed_id]),
        "delete private",
    );
    let listing = kr(&dir, &["list-keys"]);
    assert!(String::from_utf8_lossy(&listing.stdout).contains("private=no"));
    assert_ok(&kr(&dir, &["delete-key", &sealed_id]), "delete identity");
}

#[test]
fn keyring_private_mismatch_and_tampered_public_bundle_fail_closed() {
    let (_tmp, dir) = temp();
    let first = keygen_identity_encrypted(&dir, "first", "same pass");
    let second = keygen_identity_encrypted(&dir, "second", "same pass");
    let output = kr_input(
        &dir,
        &["import-key", "first.key", "--pass-fd=0"],
        b"same pass\n",
    );
    assert_ok(&output, "import first private");
    let output = kr_input(
        &dir,
        &["import-key", "second.key", "--pass-fd=0"],
        b"same pass\n",
    );
    assert_ok(&output, "import second private");

    let second_blob: Vec<u8> = keyring_db(&dir)
        .query_row(
            "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
            (&second,),
            |row| row.get(0),
        )
        .unwrap();
    keyring_db(&dir)
        .execute(
            "UPDATE private_identities SET sealed_private = ?1 WHERE identity_id = ?2",
            (&second_blob, &first),
        )
        .unwrap();

    fs::write(dir.join("k.key"), [0x42u8; 32]).unwrap();
    write_data(&dir, "data.bin");
    assert_ok(
        &run(
            &dir,
            &[
                "encrypt",
                "--keyfile=k.key",
                "--output=plain.jfc",
                "data.bin",
            ],
        ),
        "keyfile encrypt",
    );
    let output = kr_input(
        &dir,
        &[
            "sign",
            "--detach",
            "plain.jfc",
            "--local-user",
            &first,
            "--signature-output=mismatch.sig",
            "--pass-fd=0",
        ],
        b"same pass\n",
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("does not match keyring public identity"));
    assert!(!dir.join("mismatch.sig").exists());

    let first_blob: Vec<u8> = fs::read(dir.join("first.key")).unwrap();
    keyring_db(&dir)
        .execute(
            "UPDATE private_identities SET sealed_private = ?1 WHERE identity_id = ?2",
            (&first_blob, &first),
        )
        .unwrap();
    let second_public: Vec<u8> = keyring_db(&dir)
        .query_row(
            "SELECT public_bundle FROM identities WHERE identity_id = ?1",
            (&second,),
            |row| row.get(0),
        )
        .unwrap();
    keyring_db(&dir)
        .execute(
            "UPDATE identities SET public_bundle = ?1 WHERE identity_id = ?2",
            (&second_public, &first),
        )
        .unwrap();
    let output = kr(&dir, &["list-keys"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("stored identity bundle/fingerprint mismatch"));
}

#[test]
fn keyring_rejects_unsealed_private_identity_and_conflicting_component_reuse() {
    let (_tmp, dir) = temp();
    let ring = Keyring::new(&dir.join("ring"));
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let raw_private = first.private_document_bytes().unwrap();
    let error = ring
        .import_keypair(first.public(), &raw_private)
        .unwrap_err();
    assert!(error.to_string().contains("passphrase-encrypted"));
    assert!(!dir.join("ring/keyring.sqlite").exists());

    let mixed = PublicIdentity::from_keys(
        first.public().signing_key().clone(),
        second.public().encryption_public_key().to_vec(),
    )
    .unwrap();
    ring.import_public(first.public()).unwrap();
    let error = ring.import_public(&mixed).unwrap_err();
    assert!(error
        .to_string()
        .contains("already belongs to another identity"));
    ring.import_public(second.public()).unwrap();
    let error = ring.import_public(&mixed).unwrap_err();
    assert!(error
        .to_string()
        .contains("already belongs to another identity"));
}

#[test]
fn keyring_schema_version_and_old_schema_fail_closed() {
    let (_tmp, dir) = temp();
    keygen_keyring_identity(&dir, "ring pass");
    keyring_db(&dir)
        .execute(
            "UPDATE metadata SET value = '999' WHERE key = 'schema-version'",
            (),
        )
        .unwrap();
    let output = kr(&dir, &["list-keys"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("unsupported SQLite keyring schema version"));
    keyring_db(&dir)
        .execute(
            "UPDATE metadata SET value = '2' WHERE key = 'schema-version'",
            (),
        )
        .unwrap();
    assert_ok(
        &kr(&dir, &["list-keys"]),
        "list with restored schema version",
    );

    let (_old_tmp, old_dir) = temp();
    fs::create_dir_all(old_dir.join("ring")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(old_dir.join("ring"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Connection::open(old_dir.join("ring/keyring.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         INSERT INTO metadata VALUES ('schema-version', '1');",
    )
    .unwrap();
    drop(db);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            old_dir.join("ring/keyring.sqlite"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let output = kr(&old_dir, &["list-keys"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("unsupported SQLite keyring schema version: 1"));
}

#[test]
#[cfg(unix)]
fn keyring_root_permissions_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, dir) = temp();
    fs::create_dir_all(dir.join("ring")).unwrap();
    fs::set_permissions(dir.join("ring"), fs::Permissions::from_mode(0o755)).unwrap();
    let output = kr(&dir, &["list-keys"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("mode 0700"));
}

#[test]
fn identity_keygen_preserves_preexisting_files_and_symlinks() {
    let (_tmp, dir) = temp();
    fs::write(dir.join("ident.key"), b"private sentinel").unwrap();
    let output = run(&dir, &["keygen", "--no-passphrase", "ident"]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(dir.join("ident.key")).unwrap(),
        b"private sentinel"
    );
    assert!(!dir.join("ident.pub").exists());

    fs::remove_file(dir.join("ident.key")).unwrap();
    fs::write(dir.join("ident.pub"), b"public sentinel").unwrap();
    let output = run(&dir, &["keygen", "--no-passphrase", "ident"]);
    assert!(!output.status.success());
    assert_eq!(fs::read(dir.join("ident.pub")).unwrap(), b"public sentinel");
    assert!(!dir.join("ident.key").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(dir.join("ident.pub")).unwrap();
        fs::write(dir.join("target.key"), b"symlink target").unwrap();
        symlink("target.key", dir.join("ident.key")).unwrap();
        let output = run(&dir, &["keygen", "--no-passphrase", "ident"]);
        assert!(!output.status.success());
        assert_eq!(fs::read(dir.join("target.key")).unwrap(), b"symlink target");
        assert!(!dir.join("ident.pub").exists());
    }
}

#[test]
fn keyring_identity_keygen_is_concurrent_safe() {
    let (_tmp, dir) = temp();
    let children: Vec<std::process::Child> = (0..4)
        .map(|_| {
            let mut child = command(
                &dir,
                &[
                    "keygen",
                    "--keyring",
                    "--jfcrypt-home=ring",
                    "-m=1M",
                    "-i=1",
                    "--pass-fd=0",
                ],
            );
            child.stdin(Stdio::piped());
            let mut child = child.spawn().unwrap();
            use std::io::Write;
            let _ = child.stdin.take().unwrap().write_all(b"race pass\n");
            child
        })
        .collect();
    let mut successes = 0;
    let mut failures = Vec::new();
    for child in children {
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            successes += 1;
        } else {
            failures.push(stderr(&output));
        }
    }
    assert_eq!(
        successes, 4,
        "concurrent keyring keygen lost identities: {failures:?}"
    );
    let listing = kr(&dir, &["list-keys"]);
    assert_ok(&listing, "list raced identities");
    assert_eq!(String::from_utf8_lossy(&listing.stdout).lines().count(), 4);
}
