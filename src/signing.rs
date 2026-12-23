//! ML-DSA-87 signing-key generation, standard encodings, and identity.

use crate::crypto::{HEADER_LEN, TAG_SIZE};
use crate::errors::{Error, Result};
use crate::header::{parse_header, Format};
use crate::signature_format::{DetachedSignature, SignatureSuite, SIGNATURE_CONTEXT};
use crate::{decrypt, encrypt, KeySource, Options, KDF_ARGON2ID, SALT_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use getrandom::{rand_core::TryRng, SysRng};
use hybrid_array::{sizes::U64, Array};
use ml_dsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ml_dsa::{
    signature::{digest::Update, rand_core::TryCryptoRng, Keypair},
    EncodedSignature, MlDsa87, Seed, Signature, SigningKey, VerifyingKey,
};
use shake::Shake256;
use std::io::{Cursor, Read, Write};
use zeroize::{Zeroize, Zeroizing};

pub const PKCS8_SEED_DER_LEN: usize = 54;
pub const SPKI_DER_LEN: usize = 2614;
pub const SIGNING_KEY_ID_LEN: usize = 64;
pub const SIGNING_FINGERPRINT_HEX_LEN: usize = 128;
pub const SIGNING_READ_SIZE: usize = 64 * 1024;
pub type Mu = Array<u8, U64>;

pub type MlDsaSigningKey = SigningKey<MlDsa87>;
pub type MlDsaVerifyingKey = VerifyingKey<MlDsa87>;

/// Generate an independent ML-DSA-87 seed. No X-Wing seed is accepted or reused.
pub fn generate_signing_key() -> Result<MlDsaSigningKey> {
    let mut seed = Zeroizing::new(Seed::default());
    SysRng
        .try_fill_bytes(&mut seed[..])
        .map_err(|_| Error::crypto("system randomness failed during signing-key generation"))?;
    Ok(SigningKey::<MlDsa87>::from_seed(&seed))
}

pub fn verifying_key(signing_key: &MlDsaSigningKey) -> MlDsaVerifyingKey {
    signing_key.verifying_key()
}

/// Encode the seed-only PKCS#8 private key in a zeroizing owned buffer.
pub fn encode_private_key(signing_key: &MlDsaSigningKey) -> Result<Zeroizing<Vec<u8>>> {
    signing_key
        .to_pkcs8_der()
        .map(|document| document.to_bytes())
        .map_err(|_| Error::crypto("PKCS#8 encoding failed"))
}

/// Decode exactly the canonical 54-byte ML-DSA-87 seed-only PKCS#8 form.
pub fn decode_private_key(data: &[u8]) -> Result<MlDsaSigningKey> {
    if data.len() != PKCS8_SEED_DER_LEN {
        return Err(Error::invalid_private_key(
            "ML-DSA-87 private key must be 54-byte seed-only PKCS#8 DER",
        ));
    }
    let signing_key = SigningKey::<MlDsa87>::from_pkcs8_der(data)
        .map_err(|_| Error::invalid_private_key("invalid ML-DSA-87 seed-only PKCS#8 DER"))?;
    let canonical = encode_private_key(&signing_key)?;
    if canonical[..] != data[..] {
        return Err(Error::invalid_private_key("non-canonical PKCS#8 DER"));
    }
    Ok(signing_key)
}

/// Consume an owned private buffer and wipe it on every return path.
pub fn decode_private_key_owned(data: Zeroizing<Vec<u8>>) -> Result<MlDsaSigningKey> {
    let mut data = data;
    let result = decode_private_key(&data);
    wipe_private_scratch(&mut data);
    result
}

pub fn encode_public_key(verifying_key: &MlDsaVerifyingKey) -> Result<Vec<u8>> {
    verifying_key
        .to_public_key_der()
        .map(|document| document.to_vec())
        .map_err(|_| Error::crypto("SPKI encoding failed"))
}

/// Decode exactly the canonical ML-DSA-87 SPKI form, including its algorithm OID.
pub fn decode_public_key(data: &[u8]) -> Result<MlDsaVerifyingKey> {
    if data.len() != SPKI_DER_LEN {
        return Err(Error::invalid_public_key(
            "ML-DSA-87 public key must be 2614-byte SPKI DER",
        ));
    }
    let verifying_key = VerifyingKey::<MlDsa87>::from_public_key_der(data)
        .map_err(|_| Error::invalid_public_key("invalid ML-DSA-87 SPKI DER"))?;
    let canonical = encode_public_key(&verifying_key)?;
    if canonical != data {
        return Err(Error::invalid_public_key("non-canonical SPKI DER"));
    }
    Ok(verifying_key)
}

fn sha512_spki(data: &[u8]) -> [u8; SIGNING_KEY_ID_LEN] {
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut key_id = [0u8; SIGNING_KEY_ID_LEN];
    key_id.copy_from_slice(&digest);
    key_id
}

pub fn signing_key_id(verifying_key: &MlDsaVerifyingKey) -> Result<[u8; SIGNING_KEY_ID_LEN]> {
    Ok(sha512_spki(&encode_public_key(verifying_key)?))
}

pub fn signing_key_id_from_spki(data: &[u8]) -> Result<[u8; SIGNING_KEY_ID_LEN]> {
    decode_public_key(data)?;
    Ok(sha512_spki(data))
}

fn lower_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn signing_fingerprint(signing_key: &MlDsaVerifyingKey) -> Result<String> {
    Ok(lower_hex(&signing_key_id(signing_key)?))
}

pub fn normalize_signing_fingerprint(input: &str) -> Result<String> {
    let normalized: String = input
        .chars()
        .filter(|character| *character != ':' && !character.is_ascii_whitespace())
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if normalized.len() != SIGNING_FINGERPRINT_HEX_LEN
        || !normalized
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(Error::MalformedSigningFingerprint(format!("{input:?}")));
    }
    Ok(normalized)
}

pub fn verify_signing_fingerprint(verifying_key: &MlDsaVerifyingKey, pinned: &str) -> Result<()> {
    let expected = normalize_signing_fingerprint(pinned)?;
    let actual = signing_fingerprint(verifying_key)?;
    if expected != actual {
        return Err(Error::SigningFingerprintMismatch { expected, actual });
    }
    Ok(())
}

/// Protect the seed-only PKCS#8 with the existing jfcrypt passphrase container.
pub fn protect_private_key(
    signing_key: &MlDsaSigningKey,
    passphrase: &[u8],
    options: Option<&Options>,
) -> Result<Vec<u8>> {
    let mut private_der = encode_private_key(signing_key)?;
    let result = (|| {
        let mut output = Vec::new();
        let mut key_source = KeySource::from_passphrase(passphrase);
        encrypt(
            &mut output,
            Cursor::new(&private_der[..]),
            &mut key_source,
            options,
        )?;
        Ok(output)
    })();
    wipe_private_scratch(&mut private_der);
    result
}

/// Validate the structural form of a protected seed-only signing key.
///
/// This authenticates nothing: the passphrase is still required to authenticate
/// and decode the private key. It rejects malformed headers, non-Argon2 KDFs,
/// invalid salts, noncanonical base64, truncated/trailing payloads, and streams
/// whose length cannot contain exactly one encrypted 54-byte seed.
pub fn validate_protected_private_key(data: &[u8]) -> Result<()> {
    const STREAM_LEN: usize = HEADER_LEN + PKCS8_SEED_DER_LEN + TAG_SIZE;

    let mut cursor = Cursor::new(data);
    let header = parse_header(&mut cursor)?;
    if header.kdf.algorithm != KDF_ARGON2ID {
        return Err(Error::invalid_private_key(
            "protected private key container must use argon2id",
        ));
    }
    if !header.kdf.ephemeral_key.is_empty() || !header.kdf.kem_ciphertext.is_empty() {
        return Err(Error::invalid_private_key(
            "argon2id private key container contains unexpected KEM fields",
        ));
    }
    let salt = B64
        .decode(&header.kdf.salt)
        .map_err(|error| Error::invalid_salt(error.to_string()))?;
    if salt.len() != SALT_LEN || B64.encode(&salt) != header.kdf.salt {
        return Err(Error::invalid_salt(format!(
            "salt must be {SALT_LEN} bytes encoded as canonical base64"
        )));
    }

    let payload = &data[cursor.position() as usize..];
    let base64_stream_len = 4 * STREAM_LEN.div_ceil(3);
    let wire = match header.effective_format() {
        Format::Binary => {
            if payload.len() != STREAM_LEN {
                return Err(Error::invalid_private_key(format!(
                    "protected private key stream must be {STREAM_LEN} bytes, got {}",
                    payload.len()
                )));
            }
            payload.to_vec()
        }
        Format::Base64 => {
            let compact_len = payload
                .iter()
                .filter(|byte| **byte != b'\r' && **byte != b'\n')
                .count();
            if compact_len != base64_stream_len {
                return Err(Error::invalid_private_key(format!(
                    "protected private key stream must be {STREAM_LEN} bytes; base64 payload has {compact_len} non-newline bytes, expected {base64_stream_len}"
                )));
            }
            let compact: Vec<u8> = payload
                .iter()
                .filter(|byte| **byte != b'\r' && **byte != b'\n')
                .copied()
                .collect();
            let decoded = B64.decode(&compact).map_err(|error| {
                Error::invalid_private_key(format!(
                    "protected private key payload is not valid base64: {error}"
                ))
            })?;
            if B64.encode(&decoded).as_bytes() != &compact[..] {
                return Err(Error::invalid_private_key(
                    "protected private key payload is not canonical base64",
                ));
            }
            decoded
        }
    };
    if wire.len() != STREAM_LEN {
        return Err(Error::invalid_private_key(format!(
            "protected private key stream must be {STREAM_LEN} bytes, got {}",
            wire.len()
        )));
    }
    if wire.first() != Some(&(HEADER_LEN as u8)) {
        return Err(Error::invalid_private_key(
            "protected private key stream has an invalid header length",
        ));
    }
    Ok(())
}

/// Decrypt and decode a protected private key; unauthenticated prefixes stay zeroizing.
pub fn decrypt_private_key(data: &[u8], passphrase: &[u8]) -> Result<MlDsaSigningKey> {
    let mut private_der = Zeroizing::new(Vec::new());
    let mut key_source = KeySource::from_passphrase(passphrase);
    decrypt(&mut *private_der, Cursor::new(data), &mut key_source)?;
    decode_private_key_owned(private_der)
}

/// Compute the FIPS 204 external message representative over explicit parts.
pub fn compute_mu_parts(
    verifying_key: &MlDsaVerifyingKey,
    parts: &[&[u8]],
    context: &[u8],
) -> Result<Mu> {
    verifying_key
        .compute_mu(
            |shake| {
                for part in parts {
                    shake.update(part);
                }
                Ok(())
            },
            context,
        )
        .map_err(|_| Error::crypto("external-mu computation failed"))
}

fn compute_mu_reader_with_context<R: Read>(
    verifying_key: &MlDsaVerifyingKey,
    reader: &mut R,
    context: &[u8],
) -> Result<Mu> {
    let mut io_error: Option<std::io::Error> = None;
    let result = verifying_key.compute_mu(
        |shake| {
            let mut buffer = [0u8; SIGNING_READ_SIZE];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => return Ok(()),
                    Ok(count) => shake.update(&buffer[..count]),
                    Err(error) => {
                        io_error = Some(error);
                        return Err(ml_dsa::Error::new());
                    }
                }
            }
        },
        context,
    );
    if let Some(error) = io_error {
        return Err(Error::Io(error));
    }
    result.map_err(|_| Error::crypto("external-mu computation failed"))
}

fn packet_from_mu<G: TryCryptoRng>(
    signing_key: &MlDsaSigningKey,
    verifying_key: &MlDsaVerifyingKey,
    mu: &Mu,
    rng: &mut G,
) -> Result<DetachedSignature> {
    let signature = signing_key
        .expanded_key()
        .sign_mu_randomized(mu, rng)
        .map_err(|_| Error::crypto("ML-DSA-87 randomized signing failed"))?;
    DetachedSignature::new(
        SignatureSuite::MlDsa87,
        signing_key_id(verifying_key)?,
        signature.encode().to_vec(),
    )
}

/// Sign an exact byte stream with production randomized ML-DSA-87.
pub fn sign_reader<R: Read>(
    signing_key: &MlDsaSigningKey,
    reader: &mut R,
) -> Result<DetachedSignature> {
    sign_reader_with_rng(signing_key, reader, &mut SysRng)
}

/// Sign an exact byte stream with a caller-provided provider-native RNG.
/// Production callers should use [`sign_reader`]; fixed RNGs are for vectors.
pub fn sign_reader_with_rng<R: Read, G: TryCryptoRng>(
    signing_key: &MlDsaSigningKey,
    reader: &mut R,
    rng: &mut G,
) -> Result<DetachedSignature> {
    let public = verifying_key(signing_key);
    let mu = compute_mu_reader_with_context(&public, reader, SIGNATURE_CONTEXT)?;
    packet_from_mu(signing_key, &public, &mu, rng)
}

/// Verify an exact byte stream and key ID under the jfcrypt context.
pub fn verify_reader<R: Read>(
    verifying_key: &MlDsaVerifyingKey,
    reader: &mut R,
    packet: &DetachedSignature,
) -> Result<bool> {
    verify_reader_with_context(verifying_key, reader, packet, SIGNATURE_CONTEXT)
}

fn packet_signature(
    verifying_key: &MlDsaVerifyingKey,
    packet: &DetachedSignature,
) -> Result<Option<Signature<MlDsa87>>> {
    if packet.suite() != SignatureSuite::MlDsa87
        || packet.key_id() != &signing_key_id(verifying_key)?
    {
        return Ok(None);
    }
    let encoded = match EncodedSignature::<MlDsa87>::try_from(packet.signature()) {
        Ok(encoded) => encoded,
        Err(_) => return Ok(None),
    };
    Ok(Signature::<MlDsa87>::decode(&encoded))
}

/// Verify an exact byte stream and key ID under an explicit context.
pub fn verify_reader_with_context<R: Read>(
    verifying_key: &MlDsaVerifyingKey,
    reader: &mut R,
    packet: &DetachedSignature,
    context: &[u8],
) -> Result<bool> {
    let Some(signature) = packet_signature(verifying_key, packet)? else {
        return Ok(false);
    };
    let mu = compute_mu_reader_with_context(verifying_key, reader, context)?;
    Ok(verifying_key.verify_mu(&mu, &signature))
}

/// A source reader that absorbs exactly the bytes returned by the inner reader.
pub struct SignatureTeeReader<'a, 'b, R: Read, D: Update> {
    source: &'a mut R,
    digest: &'b mut D,
}

impl<'a, 'b, R: Read, D: Update> SignatureTeeReader<'a, 'b, R, D> {
    pub fn new(source: &'a mut R, digest: &'b mut D) -> Self {
        Self { source, digest }
    }
}

impl<R: Read, D: Update> Read for SignatureTeeReader<'_, '_, R, D> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        let accepted = self.source.read(data)?;
        self.digest.update(&data[..accepted]);
        Ok(accepted)
    }
}

/// Run a consuming operation through the tee, then verify the exact bytes read.
/// The original operation/I/O error is preserved outside the provider callback.
pub fn verify_with_reader<'a, R: Read + 'a, F>(
    verifying_key: &MlDsaVerifyingKey,
    reader: &'a mut R,
    packet: &DetachedSignature,
    operation: F,
) -> Result<bool>
where
    F: for<'b> FnOnce(&mut SignatureTeeReader<'a, 'b, R, Shake256>) -> Result<()>,
{
    let Some(signature) = packet_signature(verifying_key, packet)? else {
        return Ok(false);
    };
    let mut operation_error: Option<Error> = None;
    let mu_result = verifying_key.compute_mu(
        |shake| {
            let mut tee = SignatureTeeReader::new(reader, shake);
            if let Err(error) = operation(&mut tee) {
                operation_error = Some(error);
                return Err(ml_dsa::Error::new());
            }
            Ok(())
        },
        SIGNATURE_CONTEXT,
    );
    if let Some(error) = operation_error {
        return Err(error);
    }
    let mu = mu_result.map_err(|_| Error::crypto("external-mu computation failed"))?;
    Ok(verifying_key.verify_mu(&mu, &signature))
}

/// A destination writer that absorbs exactly the prefix accepted by the inner writer.
pub struct SignatureTeeWriter<'a, 'b, W: Write, D: Update> {
    destination: &'a mut W,
    digest: &'b mut D,
}

impl<'a, 'b, W: Write, D: Update> SignatureTeeWriter<'a, 'b, W, D> {
    pub fn new(destination: &'a mut W, digest: &'b mut D) -> Self {
        Self {
            destination,
            digest,
        }
    }
}

impl<W: Write, D: Update> Write for SignatureTeeWriter<'_, '_, W, D> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let accepted = self.destination.write(data)?;
        self.digest.update(&data[..accepted]);
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.destination.flush()
    }
}

/// Run an output operation through the tee, then sign the exact emitted bytes.
/// The original operation/I/O error is preserved outside the provider callback.
pub fn sign_with_writer<'a, W: Write + 'a, G: TryCryptoRng, F>(
    signing_key: &MlDsaSigningKey,
    destination: &'a mut W,
    operation: F,
    rng: &mut G,
) -> Result<DetachedSignature>
where
    F: for<'b> FnOnce(&mut SignatureTeeWriter<'a, 'b, W, Shake256>) -> Result<()>,
{
    let public = verifying_key(signing_key);
    let mut operation_error: Option<Error> = None;
    let mu_result = public.compute_mu(
        |shake| {
            let mut tee = SignatureTeeWriter::new(destination, shake);
            if let Err(error) = operation(&mut tee) {
                operation_error = Some(error);
                return Err(ml_dsa::Error::new());
            }
            Ok(())
        },
        SIGNATURE_CONTEXT,
    );
    if let Some(error) = operation_error {
        return Err(error);
    }
    let mu = mu_result.map_err(|_| Error::crypto("external-mu computation failed"))?;
    packet_from_mu(signing_key, &public, &mu, rng)
}

#[cfg(test)]
static PRIVATE_SCRATCH_WIPES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn private_scratch_wipe_count() -> usize {
    PRIVATE_SCRATCH_WIPES.load(std::sync::atomic::Ordering::Relaxed)
}

fn wipe_private_scratch(data: &mut Zeroizing<Vec<u8>>) {
    data.as_mut_slice().zeroize();
    #[cfg(test)]
    PRIVATE_SCRATCH_WIPES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_error_paths_zeroize_scratch() {
        let before = private_scratch_wipe_count();
        assert!(decode_private_key_owned(Zeroizing::new(vec![0u8; 32])).is_err());
        assert_eq!(private_scratch_wipe_count(), before + 1);

        let sk = generate_signing_key().unwrap();
        let der = encode_private_key(&sk).unwrap();
        let before_success = private_scratch_wipe_count();
        assert!(decode_private_key_owned(der).is_ok());
        assert_eq!(private_scratch_wipe_count(), before_success + 1);
    }

    fn protected_key(format: Format) -> Vec<u8> {
        let header = crate::Header {
            version: crate::VERSION.to_string(),
            algorithm: crate::ALGORITHM_AES256_GCM_HKDF.to_string(),
            format: Some(format),
            kdf: crate::KdfParams {
                algorithm: KDF_ARGON2ID.to_string(),
                salt: B64.encode([0u8; SALT_LEN]),
                time: 1,
                memory: 1024,
                threads: 1,
                keylen: 32,
                ..Default::default()
            },
        };
        let mut data = Vec::new();
        crate::write_header(&mut data, &header).unwrap();

        let stream_len = HEADER_LEN + PKCS8_SEED_DER_LEN + TAG_SIZE;
        let mut payload = vec![0u8; stream_len];
        payload[0] = HEADER_LEN as u8;
        match format {
            Format::Binary => data.extend_from_slice(&payload),
            Format::Base64 => data.extend_from_slice(B64.encode(payload).as_bytes()),
        }
        data
    }

    #[test]
    fn protected_private_key_checks_payload_length_before_decoding_or_copying() {
        let stream_len = HEADER_LEN + PKCS8_SEED_DER_LEN + TAG_SIZE;
        let length_error = format!("protected private key stream must be {stream_len} bytes");

        let mut binary = protected_key(Format::Binary);
        binary.extend_from_slice(&vec![0u8; 1024 * 1024]);
        let error = validate_protected_private_key(&binary).unwrap_err();
        assert!(
            error.to_string().contains(&length_error),
            "unexpected binary payload error: {error}"
        );

        let base64 = protected_key(Format::Base64);
        let header_len = base64.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        let mut malformed_base64 = base64[..header_len].to_vec();
        malformed_base64.extend_from_slice(&[b'!'; 152]);
        let error = validate_protected_private_key(&malformed_base64).unwrap_err();
        assert!(
            error.to_string().contains(&length_error),
            "base64 length was not checked before decoding: {error}"
        );
    }
}
