//! Local keyring CLI operations.

use jfcrypt::armor::{armor_encode, ArmorType};
use jfcrypt::keyring::Keyring;
use jfcrypt::signing::{
    encode_public_key, generate_signing_key, protect_private_key, signing_fingerprint,
    verifying_key, MlDsaSigningKey,
};
use jfcrypt::{Format, Options};
use std::io::Write;
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

use super::{get_passphrase_with_confirm, signing_cli, write_file_mode, CliOpts};

const PRIVATE_CAP: usize = 1024 * 1024;

pub(crate) fn keyring(co: &CliOpts) -> Result<Keyring, Box<dyn std::error::Error>> {
    let root = if let Some(path) = &co.keyring_home {
        PathBuf::from(path)
    } else if let Some(path) = std::env::var_os("JFCRYPT_HOME").filter(|path| !path.is_empty()) {
        PathBuf::from(path)
    } else {
        std::env::home_dir()
            .ok_or("cannot determine home directory; use --jfcrypt-home")?
            .join(".config")
            .join("jfcrypt")
    };
    let ring = Keyring::new(&root);
    ring.ensure()?;
    Ok(ring)
}

fn export_data(
    path: Option<&str>,
    data: &[u8],
    mode: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = path {
        write_file_mode(path, mode, |file| file.write_all(data))?;
    } else {
        let mut stdout = std::io::stdout();
        stdout.write_all(data)?;
        stdout.flush()?;
    }
    Ok(())
}

fn import_key(path: &str, co: &CliOpts, opts: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let ring = keyring(co)?;
    let public_candidate = signing_cli::read_capped_regular_file(path, 8192)?;
    if let Ok(public) = signing_cli::decode_public_key_document(&public_candidate) {
        let fingerprint = ring.import_public_der(&encode_public_key(&public)?)?;
        eprintln!("Imported public key: {fingerprint}");
        eprintln!("Trust: untrusted (use trust-key to enable verification)");
        return Ok(());
    }

    let signing_key = signing_cli::load_signing_private_key(path, co.passphrase_fd)?;
    let public = verifying_key(&signing_key);
    let public_der = encode_public_key(&public)?;
    let sealed = signing_cli::read_signing_private_document(path, PRIVATE_CAP)?;
    if sealed.len() == 54 {
        let mut passphrase = get_passphrase_with_confirm(
            "Enter passphrase for imported private key: ",
            "Confirm passphrase: ",
            co.passphrase_fd,
        )?;
        let encryption_options = Options {
            format: Format::Base64,
            argon2_memory: opts.argon2_memory,
            argon2_time: opts.argon2_time,
            argon2_threads: opts.argon2_threads,
        };
        let result = protect_private_key(&signing_key, &passphrase, Some(&encryption_options));
        passphrase.zeroize();
        let sealed_private = result?;
        let fingerprint = ring.import_keypair(&public_der, &sealed_private)?;
        eprintln!("Imported protected private key: {fingerprint}");
    } else {
        let fingerprint = ring.import_keypair(&public_der, &sealed)?;
        eprintln!("Imported protected private key: {fingerprint}");
    }
    eprintln!("Trust: untrusted (use trust-key to enable verification)");
    Ok(())
}

fn generate_key(co: &CliOpts, opts: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let signing_key = generate_signing_key()?;
    let public = verifying_key(&signing_key);
    let public_der = encode_public_key(&public)?;
    let mut passphrase = get_passphrase_with_confirm(
        "Enter passphrase for keyring private key: ",
        "Confirm passphrase: ",
        co.passphrase_fd,
    )?;
    let encryption_options = Options {
        format: Format::Base64,
        argon2_memory: opts.argon2_memory,
        argon2_time: opts.argon2_time,
        argon2_threads: opts.argon2_threads,
    };
    let result = protect_private_key(&signing_key, &passphrase, Some(&encryption_options));
    passphrase.zeroize();
    let sealed = result?;
    let fingerprint = keyring(co)?.import_keypair(&public_der, &sealed)?;
    eprintln!("Fingerprint: {fingerprint}");
    eprintln!("Trust: untrusted (use trust-key to enable verification)");
    Ok(())
}

fn list_keys(co: &CliOpts, secret_only: bool) -> Result<(), Box<dyn std::error::Error>> {
    for entry in keyring(co)?.list()? {
        if secret_only && !entry.has_private {
            continue;
        }
        println!(
            "{} ML-DSA-87 {} private={}",
            entry.fingerprint,
            if entry.trusted {
                "trusted"
            } else {
                "untrusted"
            },
            if entry.has_private { "yes" } else { "no" }
        );
    }
    Ok(())
}

fn display_command(command: &str) -> &str {
    match command {
        "--keyring-keygen" | "--generate-key" => "keygen --keyring",
        "--import" => "import-key",
        "--trust-key" => "trust-key",
        "--untrust-key" => "untrust-key",
        "--list-keys" | "--fingerprint" => "list-keys",
        "--list-secret-keys" => "list-keys --secret",
        "--export" => "export-key",
        "--export-secret-key" => "export-key --secret",
        "--default-key" => "default-key",
        "--clear-default-key" => "clear-default-key",
        "--delete-key" => "delete-key",
        "--delete-secret-key" => "delete-key --secret",
        other => other,
    }
}

pub(crate) fn run_command(
    command: &str,
    co: &CliOpts,
    opts: &Options,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        "--keyring-keygen" | "--generate-key" => {
            if !co.positional.is_empty() {
                return Err(
                    format!("{} takes no positional arguments", display_command(command)).into(),
                );
            }
            generate_key(co, opts)
        }
        "--import" => {
            if co.positional.len() != 1 {
                return Err("import-key requires one public or private key path".into());
            }
            import_key(&co.positional[0], co, opts)
        }
        "--trust-key" | "--untrust-key" => {
            if co.positional.len() != 1 {
                return Err(
                    format!("{} requires one full fingerprint", display_command(command)).into(),
                );
            }
            keyring(co)?.set_trust(&co.positional[0], command == "--trust-key")?;
            Ok(())
        }
        "--list-keys" | "--fingerprint" | "--list-secret-keys" => {
            if !co.positional.is_empty() {
                return Err(
                    format!("{} takes no positional arguments", display_command(command)).into(),
                );
            }
            list_keys(co, command == "--list-secret-keys")
        }
        "--export" | "--export-secret-key" => {
            if co.positional.len() != 1 {
                return Err(
                    format!("{} requires one full fingerprint", display_command(command)).into(),
                );
            }
            let ring = keyring(co)?;
            if command == "--export" {
                let (_, public) = ring.read_public(&co.positional[0])?;
                let der = encode_public_key(&public)?;
                let data = if co.use_base64 {
                    armor_encode(ArmorType::PublicKey, &der)?
                } else {
                    der
                };
                export_data(co.output_file.as_deref(), &data, 0o644)
            } else {
                let data = ring.read_private(&co.positional[0])?;
                let data = if co.use_base64 {
                    armor_encode(ArmorType::PrivateKey, &data)?
                } else {
                    data
                };
                export_data(co.output_file.as_deref(), &data, 0o600)
            }
        }
        "--default-key" => {
            if co.positional.len() != 1 {
                return Err("default-key requires one full fingerprint".into());
            }
            keyring(co)?.set_default(&co.positional[0])?;
            Ok(())
        }
        "--clear-default-key" => {
            if !co.positional.is_empty() {
                return Err("clear-default-key takes no positional arguments".into());
            }
            keyring(co)?.clear_default()?;
            Ok(())
        }
        "--delete-key" | "--delete-secret-key" => {
            if co.positional.len() != 1 {
                return Err(
                    format!("{} requires one full fingerprint", display_command(command)).into(),
                );
            }
            let ring = keyring(co)?;
            if command == "--delete-key" {
                ring.delete_public(&co.positional[0])?;
            } else {
                ring.delete_private(&co.positional[0])?;
            }
            Ok(())
        }
        _ => Err(format!("not a keyring command: {}", display_command(command)).into()),
    }
}

fn load_private(
    ring: &Keyring,
    fingerprint: &str,
    passphrase_fd: Option<i32>,
) -> Result<MlDsaSigningKey, Box<dyn std::error::Error>> {
    let (fingerprint, expected_public) = ring.read_public(fingerprint)?;
    let signing_key = signing_cli::load_signing_private_bytes(
        Zeroizing::new(ring.read_private(&fingerprint)?),
        passphrase_fd,
    )?;
    let actual_public = verifying_key(&signing_key);
    if signing_fingerprint(&actual_public)? != fingerprint
        || encode_public_key(&actual_public)? != encode_public_key(&expected_public)?
    {
        return Err("private/public keyring fingerprint mismatch".into());
    }
    Ok(signing_key)
}

pub(crate) fn selected_private_key(
    co: &CliOpts,
) -> Result<Option<MlDsaSigningKey>, Box<dyn std::error::Error>> {
    let ring = keyring(co)?;
    let fingerprint = if let Some(fingerprint) = &co.local_user {
        Some(fingerprint.clone())
    } else {
        ring.default_fingerprint()?
    };
    fingerprint
        .map(|fingerprint| load_private(&ring, &fingerprint, co.passphrase_fd))
        .transpose()
}
