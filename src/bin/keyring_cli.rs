//! Local identity keyring CLI operations.

use jfcrypt::identity::{looks_like_private_identity_json, Identity, PublicIdentity};
use jfcrypt::keyring::Keyring;
use jfcrypt::{parse_header, Format, KeySource, Options};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use zeroize::Zeroize;

use super::identity_cli;
use super::{get_passphrase, get_passphrase_with_confirm, CliOpts};

const PRIVATE_CAP: usize = 1024 * 1024;

fn keyring_root(co: &CliOpts) -> Result<PathBuf, Box<dyn std::error::Error>> {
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
    Ok(root)
}

pub(crate) fn keyring(co: &CliOpts) -> Result<Keyring, Box<dyn std::error::Error>> {
    let ring = Keyring::new(&keyring_root(co)?);
    ring.ensure()?;
    Ok(ring)
}

fn keyring_database_present(co: &CliOpts) -> bool {
    keyring_root(co)
        .map(|root| root.join("keyring.sqlite").is_file())
        .unwrap_or(false)
}

fn export_data(
    path: Option<&str>,
    data: &[u8],
    mode: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = path {
        super::write_file_mode(path, mode, |file| file.write_all(data))?;
    } else {
        let mut stdout = std::io::stdout();
        stdout.write_all(data)?;
        stdout.flush()?;
    }
    Ok(())
}

fn is_encrypted_container(data: &[u8]) -> bool {
    data.first() == Some(&b'{') && parse_header(&mut Cursor::new(data)).is_ok()
}

fn import_key(path: &str, co: &CliOpts, opts: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let ring = keyring(co)?;
    #[cfg(unix)]
    super::warn_if_permissive_privkey(path);
    let data = super::signing_cli::read_capped_regular_file(path, PRIVATE_CAP)?;

    if looks_like_private_identity_json(&data) {
        let identity = Identity::parse_private_document(&data)?;
        let mut passphrase = get_passphrase_with_confirm(
            "Enter passphrase for imported identity private key: ",
            "Confirm passphrase: ",
            co.passphrase_fd,
        )?;
        let encryption_options = Options {
            format: Format::Base64,
            argon2_memory: opts.argon2_memory,
            argon2_time: opts.argon2_time,
            argon2_threads: opts.argon2_threads,
        };
        let result = identity.seal_private(&passphrase, Some(&encryption_options));
        passphrase.zeroize();
        let sealed = result?;
        let fingerprint = ring.import_keypair(identity.public(), &sealed)?;
        eprintln!("Imported private identity: {fingerprint}");
        eprintln!("Trust: untrusted (use trust-key to enable verification)");
        return Ok(());
    }

    if is_encrypted_container(&data) {
        let mut passphrase =
            get_passphrase("Enter passphrase for private identity: ", co.passphrase_fd)?;
        let result = Identity::decrypt_private_document(&data, &passphrase);
        passphrase.zeroize();
        let identity = result?;
        let fingerprint = ring.import_keypair(identity.public(), &data)?;
        eprintln!("Imported private identity: {fingerprint}");
        eprintln!("Trust: untrusted (use trust-key to enable verification)");
        return Ok(());
    }

    let public = identity_cli::parse_public_identity_bytes(&data)?;
    let fingerprint = ring.import_public(&public)?;
    eprintln!("Imported public identity: {fingerprint}");
    eprintln!("Trust: untrusted (use trust-key to enable verification)");
    Ok(())
}

fn list_keys(co: &CliOpts, secret_only: bool) -> Result<(), Box<dyn std::error::Error>> {
    for entry in keyring(co)?.list()? {
        if secret_only && !entry.has_private {
            continue;
        }
        println!(
            "{} identity trusted={} private={}",
            entry.identity_id,
            if entry.trusted { "yes" } else { "no" },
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
            identity_cli::run_identity_keyring_keygen(co, opts)
        }
        "--import" => {
            if co.positional.len() != 1 {
                return Err("import-key requires one public or private identity path".into());
            }
            import_key(&co.positional[0], co, opts)
        }
        "--trust-key" | "--untrust-key" => {
            if co.positional.len() != 1 {
                return Err(format!(
                    "{} requires one full identity fingerprint",
                    display_command(command)
                )
                .into());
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
                return Err(format!(
                    "{} requires one full identity fingerprint",
                    display_command(command)
                )
                .into());
            }
            let ring = keyring(co)?;
            if command == "--export" {
                let (_, public) = ring.read_public(&co.positional[0])?;
                let data = public.to_json_bytes()?;
                export_data(co.output_file.as_deref(), &data, 0o644)
            } else {
                let data = ring.read_private(&co.positional[0])?;
                export_data(co.output_file.as_deref(), &data, 0o600)
            }
        }
        "--default-key" => {
            if co.positional.len() != 1 {
                return Err("default-key requires one full identity fingerprint".into());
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
                return Err(format!(
                    "{} requires one full identity fingerprint",
                    display_command(command)
                )
                .into());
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

pub(crate) fn load_private_identity(
    ring: &Keyring,
    identity_id: &str,
    passphrase_fd: Option<i32>,
) -> Result<Identity, Box<dyn std::error::Error>> {
    let (normalized, expected_public) = ring.read_public(identity_id)?;
    let sealed = ring.read_private(&normalized)?;
    let mut passphrase = get_passphrase("Enter passphrase for identity: ", passphrase_fd)?;
    let result = Identity::decrypt_private_document(&sealed, &passphrase);
    passphrase.zeroize();
    let identity = result?;
    if identity.public().fingerprint() != normalized
        || identity.public().to_json_bytes()? != expected_public.to_json_bytes()?
    {
        return Err("private identity does not match keyring public identity".into());
    }
    Ok(identity)
}

pub(crate) fn selected_private_identity(
    co: &CliOpts,
) -> Result<Option<Identity>, Box<dyn std::error::Error>> {
    let ring = keyring(co)?;
    let identity_id = if let Some(identity_id) = &co.local_user {
        Some(identity_id.clone())
    } else {
        ring.default_identity_id()?
    };
    identity_id
        .map(|identity_id| load_private_identity(&ring, &identity_id, co.passphrase_fd))
        .transpose()
}

pub(crate) fn selected_private_key(
    co: &CliOpts,
) -> Result<Option<jfcrypt::signing::MlDsaSigningKey>, Box<dyn std::error::Error>> {
    Ok(selected_private_identity(co)?.map(Identity::into_signing_key))
}

pub(crate) fn selected_decryption_key(
    co: &CliOpts,
) -> Result<Option<KeySource>, Box<dyn std::error::Error>> {
    selected_private_identity(co)?
        .map(|identity| identity.encryption_key_source().map_err(Into::into))
        .transpose()
}

pub(crate) fn default_decryption_key(
    co: &CliOpts,
) -> Result<Option<KeySource>, Box<dyn std::error::Error>> {
    if !keyring_database_present(co) {
        return Ok(None);
    }
    let ring = keyring(co)?;
    let Some(identity_id) = ring.default_identity_id()? else {
        return Ok(None);
    };
    let identity = load_private_identity(&ring, &identity_id, co.passphrase_fd)?;
    Ok(Some(identity.encryption_key_source()?))
}

pub(crate) fn recipient_public_identity(
    co: &CliOpts,
    query: &str,
) -> Result<(String, PublicIdentity), Box<dyn std::error::Error>> {
    let ring = keyring(co)?;
    ring.recipient_public_identity(query)
        .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
}
