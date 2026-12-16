//! ML-DSA-87 signing-key generation, standard encodings, and identity.

use crate::errors::{Error, Result};
use crate::{decrypt, encrypt, KeySource, Options};
use getrandom::{rand_core::TryRng, SysRng};
use ml_dsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ml_dsa::{signature::Keypair, MlDsa87, Seed, SigningKey, VerifyingKey};
use std::io::Cursor;
use zeroize::{Zeroize, Zeroizing};

pub const PKCS8_SEED_DER_LEN: usize = 54;
pub const SPKI_DER_LEN: usize = 2614;
pub const SIGNING_KEY_ID_LEN: usize = 64;
pub const SIGNING_FINGERPRINT_HEX_LEN: usize = 128;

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

/// Decrypt and decode a protected private key; unauthenticated prefixes stay zeroizing.
pub fn decrypt_private_key(data: &[u8], passphrase: &[u8]) -> Result<MlDsaSigningKey> {
    let mut private_der = Zeroizing::new(Vec::new());
    let mut key_source = KeySource::from_passphrase(passphrase);
    decrypt(&mut *private_der, Cursor::new(data), &mut key_source)?;
    decode_private_key_owned(private_der)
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
}
