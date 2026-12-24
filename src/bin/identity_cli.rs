//! Identity-bundle CLI operations: key generation and private bundle loading.

use jfcrypt::identity::{Identity, PublicIdentity, IDENTITY_PUBLIC_FILE_CAP};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use super::{get_passphrase_with_confirm, keyring_cli, write_keypair_files, CliOpts};

fn encryption_options(opts: &jfcrypt::Options) -> jfcrypt::Options {
    jfcrypt::Options {
        format: jfcrypt::Format::Base64,
        argon2_memory: opts.argon2_memory,
        argon2_time: opts.argon2_time,
        argon2_threads: opts.argon2_threads,
    }
}

pub(crate) fn run_identity_keygen(
    key_name: &str,
    opts: &jfcrypt::Options,
    no_passphrase: bool,
    passphrase_fd: Option<i32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let public_path = format!("{key_name}.pub");
    let private_path = format!("{key_name}.key");
    for path in [&public_path, &private_path] {
        if Path::new(path).exists() || fs::symlink_metadata(path).is_ok() {
            return Err(format!(
                "{path} already exists, remove it first to generate a new identity"
            )
            .into());
        }
    }

    let identity = Identity::generate()?;
    let public_contents = identity.public().to_json_bytes()?;
    let mut private_contents: Zeroizing<Vec<u8>> = if no_passphrase {
        identity.private_document_bytes()?
    } else {
        let mut passphrase = get_passphrase_with_confirm(
            "Enter passphrase for identity private key: ",
            "Confirm passphrase: ",
            passphrase_fd,
        )?;
        let sealed = identity.seal_private(&passphrase, Some(&encryption_options(opts)));
        passphrase.zeroize();
        Zeroizing::new(sealed?)
    };

    if let Err(error) = write_keypair_files(
        &private_path,
        &public_path,
        &private_contents,
        &public_contents,
    ) {
        private_contents.zeroize();
        return Err(format!("failed to write identity keypair: {error}").into());
    }
    private_contents.zeroize();

    eprintln!("Identity public key:  {public_path}");
    if no_passphrase {
        eprintln!("Identity private key: {private_path} (unencrypted)");
    } else {
        eprintln!("Identity private key: {private_path} (passphrase-encrypted)");
    }
    eprintln!("Identity fingerprint: {}", identity.public().fingerprint());
    eprintln!(
        "Signing key ID: {}",
        identity.public().signing_fingerprint()?
    );
    eprintln!(
        "Encryption key fingerprint: {}",
        identity.public().encryption_fingerprint()
    );
    Ok(())
}

pub(crate) fn run_identity_keyring_keygen(
    co: &CliOpts,
    opts: &jfcrypt::Options,
) -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::generate()?;
    let mut passphrase = get_passphrase_with_confirm(
        "Enter passphrase for identity private key: ",
        "Confirm passphrase: ",
        co.passphrase_fd,
    )?;
    let sealed = identity.seal_private(&passphrase, Some(&encryption_options(opts)));
    passphrase.zeroize();
    let sealed = sealed?;
    let ring = keyring_cli::keyring(co)?;
    let identity_id = ring.import_keypair(identity.public(), &sealed)?;
    eprintln!("Identity fingerprint: {identity_id}");
    eprintln!(
        "Signing key ID: {}",
        identity.public().signing_fingerprint()?
    );
    eprintln!(
        "Encryption key fingerprint: {}",
        identity.public().encryption_fingerprint()
    );
    eprintln!("Trust: untrusted (use trust-key to enable verification)");
    Ok(())
}

pub(crate) fn parse_public_identity_bytes(
    data: &[u8],
) -> Result<PublicIdentity, Box<dyn std::error::Error>> {
    if data.len() > IDENTITY_PUBLIC_FILE_CAP {
        return Err(
            format!("public identity exceeds the {IDENTITY_PUBLIC_FILE_CAP}-byte cap").into(),
        );
    }
    PublicIdentity::parse(data).map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
}
