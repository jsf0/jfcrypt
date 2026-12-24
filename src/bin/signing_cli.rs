//! Signing-key CLI operations.

use jfcrypt::armor::{
    armor_decode, armor_encode, ArmorType, StreamingArmorWriter, MAX_ARMORED_PACKET,
};
use jfcrypt::identity::{
    looks_like_private_identity_json, normalize_identity_fingerprint, Identity, PublicIdentity,
};
use jfcrypt::keyring::Keyring;
use jfcrypt::signature_format::{decode_detached_signature, DetachedSignature};
use jfcrypt::signed_container::{
    inspect_attached, open_attached_payload, verify_attached_payload, AttachedInspection,
    SignedContainerWriter,
};
use jfcrypt::signing::{
    decode_private_key, decode_private_key_owned, decode_public_key, encode_private_key,
    encode_public_key, generate_signing_key, protect_private_key, sign_reader, sign_with_writer,
    signing_fingerprint, signing_key_id, verify_reader, verify_signing_fingerprint,
    verify_with_reader, verifying_key, MlDsaSigningKey, MlDsaVerifyingKey,
};
use jfcrypt::{decrypt, Format, KeySource, Options};
use std::fs;
use std::io::{Cursor, Read, Seek, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use super::{
    do_encrypt, get_passphrase, get_passphrase_with_confirm, write_file_mode, write_keypair_files,
    CliOpts,
};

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

const PRIVATE_KEY_FILE_CAP: usize = 1024 * 1024;

pub(crate) fn read_capped_regular_file(
    path: &str,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    // Reject links and special files before opening them; in particular, a
    // FIFO must not be able to block path-based key loading.
    let path_metadata =
        fs::symlink_metadata(path).map_err(|error| format!("failed to inspect {path}: {error}"))?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        return Err(format!("{path} must be a regular, non-symlink file").into());
    }

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Close the check/open race for links and special files. These flags
        // have no effect on ordinary regular files.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| format!("failed to open {path}: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect {path}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("{path} must be a regular, non-symlink file").into());
    }
    if metadata.len() > cap as u64 {
        return Err(format!("{path} exceeds the {cap}-byte cap").into());
    }

    // The extra byte makes overflow explicit even if the file grows after
    // the descriptor metadata check.
    let mut limited = Read::take(file, cap as u64 + 1);
    let mut data = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    limited.read_to_end(&mut data)?;
    if data.len() > cap {
        return Err(format!("{path} exceeds the {cap}-byte cap").into());
    }
    Ok(data)
}

pub(crate) fn load_signing_private_bytes(
    data: Zeroizing<Vec<u8>>,
    passphrase_fd: Option<i32>,
) -> Result<MlDsaSigningKey, Box<dyn std::error::Error>> {
    let data = if data.starts_with(b"-----BEGIN JFCRYPT PRIVATE KEY-----") {
        Zeroizing::new(armor_decode(ArmorType::PrivateKey, &data)?)
    } else {
        data
    };
    if looks_like_private_identity_json(&data) {
        return Ok(Identity::parse_private_document(&data)?.into_signing_key());
    }
    if data.len() == 54 {
        return decode_private_key(&data)
            .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) });
    }
    if data.first() != Some(&b'{') {
        return Err(
            "private key is neither an identity bundle, a 54-byte seed-only PKCS#8 signing key, nor a jfcrypt key container"
                .into(),
        );
    }
    let mut passphrase = get_passphrase("Enter passphrase for signing key: ", passphrase_fd)?;
    let mut key_source = KeySource::from_passphrase(&passphrase);
    passphrase.zeroize();
    let mut plaintext = Zeroizing::new(Vec::new());
    decrypt(&mut *plaintext, Cursor::new(&*data), &mut key_source)
        .map_err(|error| format!("failed to decrypt private key: {error}"))?;
    if looks_like_private_identity_json(&plaintext) {
        return Ok(Identity::parse_private_document(&plaintext)?.into_signing_key());
    }
    decode_private_key_owned(plaintext)
        .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
}

pub(crate) fn load_signing_private_key(
    path: &str,
    passphrase_fd: Option<i32>,
) -> Result<MlDsaSigningKey, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    super::warn_if_permissive_privkey(path);
    load_signing_private_bytes(
        read_capped_regular_file(path, PRIVATE_KEY_FILE_CAP)?,
        passphrase_fd,
    )
}

pub(crate) fn preflight_new_output(
    path: &str,
    description: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if Path::new(path).exists() || fs::symlink_metadata(path).is_ok() {
        return Err(format!("{description} {path} already exists").into());
    }
    Ok(())
}

pub(crate) fn write_detached_packet(
    output_path: &str,
    packet: &DetachedSignature,
    armored: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let encoded = if armored {
        armor_encode(ArmorType::Signature, &packet.encode())?
    } else {
        packet.encode()
    };
    write_file_mode(output_path, 0o666, |file| file.write_all(&encoded))?;
    Ok(())
}

pub(crate) fn run_detach_sign_with_key(
    input_path: &str,
    signing_key: &MlDsaSigningKey,
    output_path: Option<&str>,
    armored: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let output_path = output_path
        .map(str::to_string)
        .unwrap_or_else(|| format!("{input_path}.{}", if armored { "asc" } else { "sig" }));
    preflight_new_output(&output_path, "signature output")?;
    let mut input = fs::File::open(input_path)?;
    let packet = sign_reader(signing_key, &mut input)?;
    write_detached_packet(&output_path, &packet, armored)?;
    eprintln!("Detached signature: {output_path}");
    Ok(())
}

pub(crate) fn run_detach_sign(
    input_path: &str,
    signing_key_path: &str,
    output_path: Option<&str>,
    armored: bool,
    passphrase_fd: Option<i32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let signing_key = load_signing_private_key(signing_key_path, passphrase_fd)?;
    run_detach_sign_with_key(input_path, &signing_key, output_path, armored)
}

const PUBLIC_KEY_FILE_CAP: usize = 16 * 1024;

pub(crate) struct LoadedVerifyingKey {
    public_key: MlDsaVerifyingKey,
    pin_fingerprint: String,
    identity: bool,
}

impl LoadedVerifyingKey {
    pub(crate) fn into_public_key(self) -> MlDsaVerifyingKey {
        self.public_key
    }

    pub(crate) fn verify_pin(&self, pinned: &str) -> Result<(), Box<dyn std::error::Error>> {
        if self.identity {
            let expected = normalize_identity_fingerprint(pinned)?;
            if expected != self.pin_fingerprint {
                return Err(Box::new(jfcrypt::Error::IdentityFingerprintMismatch {
                    expected,
                    actual: self.pin_fingerprint.clone(),
                }));
            }
            Ok(())
        } else {
            verify_signing_fingerprint(&self.public_key, pinned)?;
            Ok(())
        }
    }
}

fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    match (
        bytes.iter().position(|byte| !byte.is_ascii_whitespace()),
        bytes.iter().rposition(|byte| !byte.is_ascii_whitespace()),
    ) {
        (Some(start), Some(end)) => &bytes[start..=end],
        _ => &[],
    }
}

pub(crate) fn decode_public_key_document(
    data: &[u8],
) -> Result<LoadedVerifyingKey, Box<dyn std::error::Error>> {
    let trimmed = trim_ascii_bytes(data);
    if trimmed.first() == Some(&b'{') {
        let public = PublicIdentity::parse(trimmed)?;
        return Ok(LoadedVerifyingKey {
            public_key: public.signing_key().clone(),
            pin_fingerprint: public.fingerprint().to_string(),
            identity: true,
        });
    }
    let public_key = if data.starts_with(b"-----BEGIN JFCRYPT PUBLIC KEY-----") {
        let der = armor_decode(ArmorType::PublicKey, data)?;
        decode_public_key(&der)?
    } else {
        decode_public_key(data)?
    };
    let pin_fingerprint = signing_fingerprint(&public_key)?;
    Ok(LoadedVerifyingKey {
        public_key,
        pin_fingerprint,
        identity: false,
    })
}

pub(crate) fn load_public_key(
    path: &str,
) -> Result<LoadedVerifyingKey, Box<dyn std::error::Error>> {
    let data = read_capped_regular_file(path, PUBLIC_KEY_FILE_CAP)?;
    decode_public_key_document(&data)
}

fn load_detached_packet(
    signature_path: &str,
) -> Result<DetachedSignature, Box<dyn std::error::Error>> {
    let armored_or_binary = read_capped_regular_file(signature_path, MAX_ARMORED_PACKET)?;
    let raw_packet = if armored_or_binary.starts_with(b"-----BEGIN JFCRYPT SIGNATURE-----") {
        armor_decode(ArmorType::Signature, &armored_or_binary)?
    } else {
        armored_or_binary.to_vec()
    };
    decode_detached_signature(&raw_packet)
        .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
}

pub(crate) fn load_detached_verification(
    signature_path: &str,
    verifying_key_path: &str,
    pinned_fingerprint: &str,
) -> Result<(DetachedSignature, MlDsaVerifyingKey), Box<dyn std::error::Error>> {
    let packet = load_detached_packet(signature_path)?;

    let loaded = load_public_key(verifying_key_path)?;
    loaded.verify_pin(pinned_fingerprint)?;
    let public_key = loaded.into_public_key();
    if packet.key_id() != &signing_key_id(&public_key)? {
        return Err("signature packet key ID does not match the pinned verification key".into());
    }
    Ok((packet, public_key))
}

pub(crate) fn run_verify_detached(
    signature_path: &str,
    data_path: &str,
    verifying_key_path: &str,
    pinned_fingerprint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (packet, public_key) =
        load_detached_verification(signature_path, verifying_key_path, pinned_fingerprint)?;
    let mut data = fs::File::open(data_path)?;
    if !verify_reader(&public_key, &mut data, &packet)? {
        return Err("ML-DSA-87 signature verification failed".into());
    }
    eprintln!("Key ID: {}", signing_fingerprint(&public_key)?);
    eprintln!("OK: ML-DSA-87 signature verified");
    Ok(())
}

pub(crate) fn run_verify_detached_trusted(
    signature_path: &str,
    data_path: &str,
    ring: &Keyring,
) -> Result<(), Box<dyn std::error::Error>> {
    let packet = load_detached_packet(signature_path)?;
    let public_key = ring.trusted_public_key(packet.key_id())?;
    let mut data = fs::File::open(data_path)?;
    if !verify_reader(&public_key, &mut data, &packet)? {
        return Err("ML-DSA-87 signature verification failed".into());
    }
    eprintln!("Key ID: {}", signing_fingerprint(&public_key)?);
    eprintln!("OK: ML-DSA-87 signature verified");
    Ok(())
}

pub(crate) fn open_verified_ciphertext(
    data_path: &str,
    signature_path: &str,
    verifying_key_path: &str,
    pinned_fingerprint: &str,
) -> Result<(fs::File, DetachedSignature, MlDsaVerifyingKey), Box<dyn std::error::Error>> {
    let (packet, public_key) =
        load_detached_verification(signature_path, verifying_key_path, pinned_fingerprint)?;
    let mut data = fs::File::open(data_path)?;
    if !verify_reader(&public_key, &mut data, &packet)? {
        return Err("ML-DSA-87 signature verification failed before decryption".into());
    }
    data.rewind()?;
    Ok((data, packet, public_key))
}

pub(crate) fn open_verified_ciphertext_trusted(
    data_path: &str,
    signature_path: &str,
    ring: &Keyring,
) -> Result<(fs::File, DetachedSignature, MlDsaVerifyingKey), Box<dyn std::error::Error>> {
    let packet = load_detached_packet(signature_path)?;
    let public_key = ring.trusted_public_key(packet.key_id())?;
    let mut data = fs::File::open(data_path)?;
    if !verify_reader(&public_key, &mut data, &packet)? {
        return Err("ML-DSA-87 signature verification failed before decryption".into());
    }
    data.rewind()?;
    Ok((data, packet, public_key))
}

pub(crate) fn decrypt_verified<W: Write>(
    data: &mut fs::File,
    packet: &DetachedSignature,
    public_key: &MlDsaVerifyingKey,
    destination: &mut W,
    key: &mut KeySource,
) -> Result<(), Box<dyn std::error::Error>> {
    let valid = verify_with_reader(public_key, data, packet, |reader| {
        decrypt(&mut *destination, reader, key)
    })?;
    if !valid {
        return Err(
            "second ML-DSA-87 check failed; consumed ciphertext differs from verified ciphertext"
                .into(),
        );
    }
    destination.flush()?;
    eprintln!("Key ID: {}", signing_fingerprint(public_key)?);
    eprintln!("OK: ML-DSA-87 signature verified through bound decryption");
    Ok(())
}

fn write_attached_stream<R: Read, W: Write>(
    input: &mut R,
    signing_key: &MlDsaSigningKey,
    destination: &mut W,
) -> jfcrypt::errors::Result<()> {
    let mut container = SignedContainerWriter::new(destination)?;
    let mut rng = getrandom::SysRng;
    let packet = sign_with_writer(
        signing_key,
        &mut container,
        |writer| {
            std::io::copy(input, writer).map_err(jfcrypt::Error::from_io)?;
            Ok(())
        },
        &mut rng,
    )?;
    container.finish(&packet)
}

fn write_encrypting_attached_stream<R: Read, W: Write>(
    input: &mut R,
    signing_key: &MlDsaSigningKey,
    destination: &mut W,
    co: &CliOpts,
    opts: &Options,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut container = SignedContainerWriter::new(destination)?;
    let mut rng = getrandom::SysRng;
    let mut encryption_error: Option<Box<dyn std::error::Error>> = None;
    let result = sign_with_writer(
        signing_key,
        &mut container,
        |writer| {
            do_encrypt(input, writer, co, opts).map_err(|error| {
                encryption_error = Some(error);
                jfcrypt::Error::crypto("encryption operation failed")
            })
        },
        &mut rng,
    );
    if let Some(error) = encryption_error {
        return Err(error);
    }
    let packet = result?;
    container.finish(&packet)?;
    Ok(())
}

pub(crate) fn encrypt_attached<R: Read, W: Write>(
    input: &mut R,
    signing_key: &MlDsaSigningKey,
    destination: &mut W,
    armored: bool,
    co: &CliOpts,
    opts: &Options,
) -> Result<(), Box<dyn std::error::Error>> {
    if armored {
        let mut armor = StreamingArmorWriter::new(destination, ArmorType::SignedCiphertext)?;
        write_encrypting_attached_stream(input, signing_key, &mut armor, co, opts)?;
        armor.finish()?;
    } else {
        write_encrypting_attached_stream(input, signing_key, destination, co, opts)?;
    }
    Ok(())
}

pub(crate) fn run_attached_sign_with_key(
    input_path: &str,
    signing_key: &MlDsaSigningKey,
    output_path: Option<&str>,
    armored: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let output_path = output_path
        .map(str::to_string)
        .unwrap_or_else(|| format!("{input_path}.signed{}", if armored { ".asc" } else { "" }));
    preflight_new_output(&output_path, "attached signature output")?;
    write_file_mode(&output_path, 0o666, |destination| {
        let result = (|| {
            let mut input = fs::File::open(input_path)?;
            if armored {
                let mut armor =
                    StreamingArmorWriter::new(destination, ArmorType::SignedCiphertext)?;
                write_attached_stream(&mut input, signing_key, &mut armor)?;
                armor.finish()?;
            } else {
                write_attached_stream(&mut input, signing_key, destination)?;
            }
            Ok::<(), jfcrypt::Error>(())
        })();
        result.map_err(std::io::Error::other)
    })?;
    eprintln!("Attached signature: {output_path}");
    Ok(())
}

pub(crate) fn run_verify_attached(
    data_path: &str,
    verifying_key_path: &str,
    pinned_fingerprint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut data = fs::File::open(data_path)?;
    let inspection = inspect_attached(&mut data)?;
    let loaded = load_public_key(verifying_key_path)?;
    loaded.verify_pin(pinned_fingerprint)?;
    let public_key = loaded.into_public_key();
    if inspection.packet.key_id() != &signing_key_id(&public_key)? {
        return Err("attached packet key ID does not match the pinned verification key".into());
    }
    if !verify_attached_payload(&mut data, &inspection, &public_key)? {
        return Err("attached ML-DSA-87 signature verification failed".into());
    }
    eprintln!("Key ID: {}", signing_fingerprint(&public_key)?);
    eprintln!("OK: ML-DSA-87 attached signature verified");
    Ok(())
}

pub(crate) fn run_verify_attached_trusted(
    data_path: &str,
    ring: &Keyring,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut data = fs::File::open(data_path)?;
    let inspection = inspect_attached(&mut data)?;
    let public_key = ring.trusted_public_key(inspection.packet.key_id())?;
    if !verify_attached_payload(&mut data, &inspection, &public_key)? {
        return Err("attached ML-DSA-87 signature verification failed".into());
    }
    eprintln!("Key ID: {}", signing_fingerprint(&public_key)?);
    eprintln!("OK: ML-DSA-87 attached signature verified");
    Ok(())
}

pub(crate) fn open_attached_verified(
    data_path: &str,
    verifying_key_path: &str,
    pinned_fingerprint: &str,
) -> Result<(fs::File, AttachedInspection, MlDsaVerifyingKey), Box<dyn std::error::Error>> {
    let mut data = fs::File::open(data_path)?;
    let inspection = inspect_attached(&mut data)?;
    let loaded = load_public_key(verifying_key_path)?;
    loaded.verify_pin(pinned_fingerprint)?;
    let public_key = loaded.into_public_key();
    if inspection.packet.key_id() != &signing_key_id(&public_key)? {
        return Err("attached packet key ID does not match the pinned verification key".into());
    }
    if !verify_attached_payload(&mut data, &inspection, &public_key)? {
        return Err("attached ML-DSA-87 signature verification failed before decryption".into());
    }
    Ok((data, inspection, public_key))
}

pub(crate) fn open_attached_verified_trusted(
    data_path: &str,
    ring: &Keyring,
) -> Result<(fs::File, AttachedInspection, MlDsaVerifyingKey), Box<dyn std::error::Error>> {
    let mut data = fs::File::open(data_path)?;
    let inspection = inspect_attached(&mut data)?;
    let public_key = ring.trusted_public_key(inspection.packet.key_id())?;
    if !verify_attached_payload(&mut data, &inspection, &public_key)? {
        return Err("attached ML-DSA-87 signature verification failed before decryption".into());
    }
    Ok((data, inspection, public_key))
}

pub(crate) fn decrypt_attached_verified<W: Write>(
    data: &mut fs::File,
    inspection: &AttachedInspection,
    public_key: &MlDsaVerifyingKey,
    destination: &mut W,
    key: &mut KeySource,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut payload = open_attached_payload(data, inspection)?;
    let valid = verify_with_reader(public_key, &mut payload, &inspection.packet, |reader| {
        decrypt(&mut *destination, reader, key)
    })?;
    if !valid || !payload.is_exhausted() {
        return Err("second attached ML-DSA-87 check failed".into());
    }
    destination.flush()?;
    eprintln!("Key ID: {}", signing_fingerprint(public_key)?);
    eprintln!("OK: ML-DSA-87 attached signature verified through bound decryption");
    Ok(())
}

pub(crate) fn is_detached_signature_path(path: &str) -> bool {
    artifact_prefix(path)
        .map(|prefix| {
            prefix.starts_with(jfcrypt::signature_format::DETACHED_MAGIC)
                || prefix.starts_with(b"-----BEGIN JFCRYPT SIGNATURE-----\n")
        })
        .unwrap_or(false)
}

pub(crate) fn is_attached_container_path(path: &str) -> bool {
    artifact_prefix(path)
        .map(|prefix| {
            prefix.starts_with(jfcrypt::signed_container::ATTACHED_MAGIC)
                || prefix.starts_with(b"-----BEGIN JFCRYPT SIGNED CIPHERTEXT-----\n")
        })
        .unwrap_or(false)
}

fn artifact_prefix(path: &str) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    let mut limited = Read::take(file, 128);
    let mut prefix = Vec::new();
    limited.read_to_end(&mut prefix).ok()?;
    Some(prefix)
}

pub(crate) fn is_attached_path(path: &str) -> bool {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut prefix = [0u8; 8];
    match file.read(&mut prefix) {
        Ok(8) => {
            prefix == *jfcrypt::signed_container::ATTACHED_MAGIC || prefix.starts_with(b"-----BEG")
        }
        Ok(_) | Err(_) => false,
    }
}
