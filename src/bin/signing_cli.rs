//! Signing-key CLI operations.

use jfcrypt::signing::{
    encode_private_key, encode_public_key, generate_signing_key, protect_private_key,
    signing_fingerprint, verifying_key,
};
use jfcrypt::{Format, Options};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use super::{get_passphrase_with_confirm, write_keypair_files};

pub(crate) fn run_signing_keygen(
    key_name: &str,
    opts: &Options,
    no_passphrase: bool,
    passphrase_fd: Option<i32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let public_path = format!("{key_name}.pub");
    let private_path = format!("{key_name}.key");
    for path in [&public_path, &private_path] {
        if Path::new(path).exists() || fs::symlink_metadata(path).is_ok() {
            return Err(format!(
                "{path} already exists, remove it first to generate a new signing keypair"
            )
            .into());
        }
    }

    let signing_key = generate_signing_key()?;
    let public_key = verifying_key(&signing_key);
    let public_der = encode_public_key(&public_key)?;

    let mut private_contents: Zeroizing<Vec<u8>> = if no_passphrase {
        encode_private_key(&signing_key)?
    } else {
        let mut passphrase = get_passphrase_with_confirm(
            "Enter passphrase for signing key: ",
            "Confirm passphrase: ",
            passphrase_fd,
        )?;
        let encryption_options = Options {
            format: Format::Base64,
            argon2_memory: opts.argon2_memory,
            argon2_time: opts.argon2_time,
            argon2_threads: opts.argon2_threads,
        };
        let result = protect_private_key(&signing_key, &passphrase, Some(&encryption_options));
        passphrase.zeroize();
        Zeroizing::new(result?)
    };

    if let Err(error) =
        write_keypair_files(&private_path, &public_path, &private_contents, &public_der)
    {
        private_contents.zeroize();
        return Err(format!("failed to write signing keypair: {error}").into());
    }
    private_contents.zeroize();

    eprintln!("Signing public key:  {public_path}");
    if no_passphrase {
        eprintln!("Signing private key: {private_path} (unencrypted)");
    } else {
        eprintln!("Signing private key: {private_path} (passphrase-encrypted)");
    }
    eprintln!("Fingerprint: {}", signing_fingerprint(&public_key)?);
    Ok(())
}
