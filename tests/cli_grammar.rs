use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_jfcrypt"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn encrypt_verb_is_recognized() {
    let output = run(&["encrypt", "--help"]);
    assert!(
        output.status.success(),
        "encrypt verb was not recognized: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("encrypt"));
}

#[test]
fn all_approved_verbs_and_modes_have_help() {
    let commands: &[&[&str]] = &[
        &["encrypt"],
        &["decrypt"],
        &["verify"],
        &["verify", "--aead"],
        &["verify", "--signature"],
        &["sign", "--attached"],
        &["sign", "--detach"],
        &["inspect"],
        &["keygen"],
        &["keygen", "--signing"],
        &["keygen", "--encryption"],
        &["keygen", "--keyring"],
        &["import-key"],
        &["export-key"],
        &["export-key", "--secret"],
        &["list-keys"],
        &["list-keys", "--secret"],
        &["trust-key"],
        &["untrust-key"],
        &["default-key"],
        &["clear-default-key"],
        &["delete-key"],
        &["delete-key", "--secret"],
    ];
    for command in commands {
        let mut args = command.to_vec();
        args.push("--help");
        let output = run(&args);
        assert!(
            output.status.success(),
            "{} --help failed: {}",
            command.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn legacy_command_flags_are_rejected() {
    let legacy: &[&[&str]] = &[
        &["-e"],
        &["--encrypt"],
        &["-d"],
        &["--decrypt"],
        &["-V"],
        &["--verify"],
        &["--verify-aead"],
        &["--verify-signature"],
        &["--sign"],
        &["--detach-sign"],
        &["--info"],
        &["--keygen"],
        &["--signing-keygen"],
        &["--keyring-keygen"],
        &["--generate-key"],
        &["--import"],
        &["--export"],
        &["--export-secret-key"],
        &["--list-keys"],
        &["--list-secret-keys"],
        &["--fingerprint"],
        &["--trust-key"],
        &["--untrust-key"],
        &["--default-key"],
        &["--clear-default-key"],
        &["--delete-key"],
        &["--delete-secret-key"],
    ];
    for args in legacy {
        let output = run(args);
        assert!(
            !output.status.success(),
            "legacy command {:?} was accepted",
            args
        );
    }
}

#[test]
fn mode_groups_reject_missing_or_conflicting_modes() {
    for args in [
        &["sign", "input.jfc"][..],
        &["sign", "--attached", "--detach", "input.jfc"][..],
        &["verify", "--aead", "--signature", "input.jfc"][..],
        &["keygen", "--signing", "--keyring"][..],
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{:?} was accepted", args);
    }
}

#[test]
fn encrypt_and_decrypt_verbs_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("input.txt");
    std::fs::write(&input, b"verb grammar roundtrip\n").unwrap();

    let encrypted = Command::new(env!("CARGO_BIN_EXE_jfcrypt"))
        .current_dir(temp.path())
        .args(["encrypt", "--memory=64M", "input.txt"])
        .env("JFCRYPT_PASSPHRASE", "grammar-test-pass")
        .output()
        .unwrap();
    assert!(
        encrypted.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&encrypted.stderr)
    );

    let decrypted = Command::new(env!("CARGO_BIN_EXE_jfcrypt"))
        .current_dir(temp.path())
        .args(["decrypt", "--output=restored.txt", "input.txt.jfc"])
        .env("JFCRYPT_PASSPHRASE", "grammar-test-pass")
        .output()
        .unwrap();
    assert!(
        decrypted.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&decrypted.stderr)
    );
    assert_eq!(
        std::fs::read(temp.path().join("restored.txt")).unwrap(),
        b"verb grammar roundtrip\n"
    );
}
