//! Identity bundles: one ML-DSA-87 signing keypair and one X-Wing encryption
//! keypair stored and handled as a single unit.
//!
//! Public identities use a strict JSON document with canonical lengths,
//! canonical base64, exact algorithm names, and unknown-field rejection. The
//! identity fingerprint is SHA-512 over a domain-separated canonical
//! concatenation of the decoded public keys, never over JSON formatting.
//!
//! Private identities use the same structured document wrapped in the existing
//! passphrase-encrypted jfcrypt container. Both seeds are independently
//! generated; the bundle binds them without deriving one from the other.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{HEADER_LEN, TAG_SIZE};
use crate::errors::{Error, Result};
use crate::header::{parse_header, Format};
use crate::keysource;
use crate::signing::{
    decode_private_key_owned, decode_public_key, encode_private_key, encode_public_key,
    signing_fingerprint, verifying_key, MlDsaSigningKey, MlDsaVerifyingKey, PKCS8_SEED_DER_LEN,
    SPKI_DER_LEN,
};
use crate::xwing::{self, XWING_PRIVATE_KEY_LEN, XWING_PUBLIC_KEY_LEN};
use crate::{decrypt, encrypt, KeySource, Options, KDF_ARGON2ID, SALT_LEN};

pub const IDENTITY_VERSION: u8 = 1;
pub const IDENTITY_PUBLIC_FORMAT: &str = "jfcrypt-identity";
pub const IDENTITY_PRIVATE_FORMAT: &str = "jfcrypt-identity-private";
pub const IDENTITY_PUBLIC_FILE_CAP: usize = 16 * 1024;
pub const IDENTITY_PRIVATE_FILE_CAP: usize = 1024 * 1024;
pub const IDENTITY_PRIVATE_PLAINTEXT_CAP: usize = 16 * 1024;
pub const IDENTITY_FINGERPRINT_HEX_LEN: usize = 128;

const SIGNING_ALGORITHM: &str = "ML-DSA-87";
const ENCRYPTION_ALGORITHM: &str = "X-Wing";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicIdentityDocument {
    format: String,
    version: u8,
    signing: PublicComponentDocument,
    encryption: PublicComponentDocument,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicComponentDocument {
    algorithm: String,
    public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateIdentityDocument {
    format: String,
    version: u8,
    signing: PrivateComponentDocument,
    encryption: PrivateComponentDocument,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateComponentDocument {
    algorithm: String,
    seed: String,
}

/// Public half of a jfcrypt identity: one ML-DSA-87 verifying key and one
/// X-Wing encapsulation key, bound by a single identity fingerprint.
#[derive(Clone)]
pub struct PublicIdentity {
    signing_key: MlDsaVerifyingKey,
    encryption_key: Vec<u8>,
    fingerprint: String,
}

/// Full identity: both private seeds plus the derived public identity.
pub struct Identity {
    signing_key: MlDsaSigningKey,
    encryption_seed: Zeroizing<[u8; XWING_PRIVATE_KEY_LEN]>,
    public: PublicIdentity,
}

fn check_format_and_version(format: &str, expected_format: &str, version: u8) -> Result<()> {
    if format != expected_format {
        return Err(Error::invalid_identity(format!(
            "unexpected format {format:?}; expected {expected_format:?}"
        )));
    }
    if version != IDENTITY_VERSION {
        return Err(Error::invalid_identity(format!(
            "unsupported identity version {version}; expected {IDENTITY_VERSION}"
        )));
    }
    Ok(())
}

fn decode_canonical_base64(field: &str, value: &str, expected_len: usize) -> Result<Vec<u8>> {
    let decoded = B64.decode(value).map_err(|error| {
        Error::invalid_identity(format!("{field} is not valid base64: {error}"))
    })?;
    if B64.encode(&decoded) != value {
        return Err(Error::invalid_identity(format!(
            "{field} is not canonical padded base64"
        )));
    }
    if decoded.len() != expected_len {
        return Err(Error::invalid_identity(format!(
            "{field} must be {expected_len} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

fn lower_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Identity fingerprint: 128 lowercase hex characters = SHA-512 over a
/// domain-separated canonical encoding of the two decoded public keys.
pub fn compute_identity_fingerprint(
    signing_spki: &[u8],
    encryption_public_key: &[u8],
) -> Result<String> {
    if signing_spki.len() != SPKI_DER_LEN {
        return Err(Error::invalid_identity(format!(
            "signing public key must be {SPKI_DER_LEN} bytes, got {}",
            signing_spki.len()
        )));
    }
    xwing::validate_public_key(encryption_public_key)?;

    let mut hasher = Sha512::new();
    hasher.update(b"jfcrypt.identity.v1\0");
    hasher.update(b"signing\0");
    hasher.update(SIGNING_ALGORITHM.as_bytes());
    hasher.update(b"\0");
    hasher.update((signing_spki.len() as u32).to_be_bytes());
    hasher.update(signing_spki);
    hasher.update(b"encryption\0");
    hasher.update(ENCRYPTION_ALGORITHM.as_bytes());
    hasher.update(b"\0");
    hasher.update((encryption_public_key.len() as u32).to_be_bytes());
    hasher.update(encryption_public_key);
    Ok(lower_hex(&hasher.finalize()))
}

/// Normalize a user-supplied identity fingerprint: strip `:` and ASCII
/// whitespace, lowercase, then require exactly 128 hex digits.
pub fn normalize_identity_fingerprint(input: &str) -> Result<String> {
    let normalized: String = input
        .chars()
        .filter(|character| *character != ':' && !character.is_ascii_whitespace())
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if normalized.len() != IDENTITY_FINGERPRINT_HEX_LEN
        || !normalized
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(Error::malformed_identity_fingerprint(format!("{input:?}")));
    }
    Ok(normalized)
}

impl PublicIdentity {
    pub fn from_keys(signing_key: MlDsaVerifyingKey, encryption_key: Vec<u8>) -> Result<Self> {
        let signing_spki = encode_public_key(&signing_key)?;
        xwing::validate_public_key(&encryption_key)?;
        let fingerprint = compute_identity_fingerprint(&signing_spki, &encryption_key)?;
        Ok(PublicIdentity {
            signing_key,
            encryption_key,
            fingerprint,
        })
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > IDENTITY_PUBLIC_FILE_CAP {
            return Err(Error::invalid_identity(format!(
                "public identity exceeds {IDENTITY_PUBLIC_FILE_CAP}-byte cap"
            )));
        }
        let document: PublicIdentityDocument = serde_json::from_slice(data).map_err(|error| {
            Error::invalid_identity(format!("public identity is not valid JSON: {error}"))
        })?;
        check_format_and_version(&document.format, IDENTITY_PUBLIC_FORMAT, document.version)?;
        if document.signing.algorithm != SIGNING_ALGORITHM {
            return Err(Error::invalid_identity(format!(
                "unexpected signing algorithm {:?}",
                document.signing.algorithm
            )));
        }
        if document.encryption.algorithm != ENCRYPTION_ALGORITHM {
            return Err(Error::invalid_identity(format!(
                "unexpected encryption algorithm {:?}",
                document.encryption.algorithm
            )));
        }
        let signing_spki = decode_canonical_base64(
            "signing.public_key",
            &document.signing.public_key,
            SPKI_DER_LEN,
        )?;
        let signing_key = decode_public_key(&signing_spki)?;
        if encode_public_key(&signing_key)? != signing_spki {
            return Err(Error::invalid_identity(
                "signing public key is not canonical SPKI DER",
            ));
        }
        let encryption_key = decode_canonical_base64(
            "encryption.public_key",
            &document.encryption.public_key,
            XWING_PUBLIC_KEY_LEN,
        )?;
        xwing::validate_public_key(&encryption_key)?;
        Self::from_keys(signing_key, encryption_key)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let document = PublicIdentityDocument {
            format: IDENTITY_PUBLIC_FORMAT.to_string(),
            version: IDENTITY_VERSION,
            signing: PublicComponentDocument {
                algorithm: SIGNING_ALGORITHM.to_string(),
                public_key: B64.encode(encode_public_key(&self.signing_key)?),
            },
            encryption: PublicComponentDocument {
                algorithm: ENCRYPTION_ALGORITHM.to_string(),
                public_key: B64.encode(&self.encryption_key),
            },
        };
        let mut bytes = serde_json::to_vec(&document)
            .map_err(|error| Error::invalid_identity(format!("cannot encode identity: {error}")))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn signing_key(&self) -> &MlDsaVerifyingKey {
        &self.signing_key
    }

    pub fn signing_key_id(&self) -> Result<[u8; 64]> {
        crate::signing::signing_key_id(&self.signing_key)
    }

    pub fn signing_fingerprint(&self) -> Result<String> {
        signing_fingerprint(&self.signing_key)
    }

    pub fn encryption_public_key(&self) -> &[u8] {
        &self.encryption_key
    }

    /// Colon-separated 128-bit X-Wing public-key fingerprint (the value the
    /// standalone --pubkey path prints and accepts for pinning).
    pub fn encryption_fingerprint(&self) -> String {
        keysource::fingerprint(&self.encryption_key)
    }

    /// Compact 32-hex form suitable for the keyring lookup index.
    pub fn encryption_fingerprint_compact(&self) -> String {
        keysource::fingerprint(&self.encryption_key).replace(':', "")
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn verify_fingerprint(&self, pinned: &str) -> Result<()> {
        let expected = normalize_identity_fingerprint(pinned)?;
        if expected != self.fingerprint {
            return Err(Error::IdentityFingerprintMismatch {
                expected,
                actual: self.fingerprint.clone(),
            });
        }
        Ok(())
    }

    pub fn encryption_key_source(&self) -> Result<KeySource> {
        KeySource::from_xwing_public_key(&self.encryption_key)
    }
}

impl Identity {
    /// Generate an identity with independently generated ML-DSA-87 and X-Wing
    /// keypairs. The two seeds are never derived from one another.
    pub fn generate() -> Result<Self> {
        let signing_key = crate::signing::generate_signing_key()?;
        let (mut encryption_seed, encryption_public) = xwing::generate_key_pair()?;
        let seed = Zeroizing::new({
            let mut seed = [0u8; XWING_PRIVATE_KEY_LEN];
            seed.copy_from_slice(&encryption_seed);
            seed
        });
        encryption_seed.zeroize();
        let public = PublicIdentity::from_keys(verifying_key(&signing_key), encryption_public)?;
        Ok(Identity {
            signing_key,
            encryption_seed: seed,
            public,
        })
    }

    pub fn parse_private_document(data: &[u8]) -> Result<Self> {
        if data.len() > IDENTITY_PRIVATE_PLAINTEXT_CAP {
            return Err(Error::invalid_identity(format!(
                "private identity document exceeds {IDENTITY_PRIVATE_PLAINTEXT_CAP}-byte cap"
            )));
        }
        let document: PrivateIdentityDocument = serde_json::from_slice(data).map_err(|error| {
            Error::invalid_identity(format!("private identity is not valid JSON: {error}"))
        })?;
        check_format_and_version(&document.format, IDENTITY_PRIVATE_FORMAT, document.version)?;
        if document.signing.algorithm != SIGNING_ALGORITHM {
            return Err(Error::invalid_identity(format!(
                "unexpected signing algorithm {:?}",
                document.signing.algorithm
            )));
        }
        if document.encryption.algorithm != ENCRYPTION_ALGORITHM {
            return Err(Error::invalid_identity(format!(
                "unexpected encryption algorithm {:?}",
                document.encryption.algorithm
            )));
        }
        let signing_seed_der = Zeroizing::new(decode_canonical_base64(
            "signing.seed",
            &document.signing.seed,
            PKCS8_SEED_DER_LEN,
        )?);
        let signing_key = decode_private_key_owned(signing_seed_der)?;
        let encryption_seed_bytes = Zeroizing::new(decode_canonical_base64(
            "encryption.seed",
            &document.encryption.seed,
            XWING_PRIVATE_KEY_LEN,
        )?);
        let mut encryption_seed = Zeroizing::new([0u8; XWING_PRIVATE_KEY_LEN]);
        encryption_seed.copy_from_slice(&encryption_seed_bytes);
        let encryption_public = xwing::public_key_from_seed(&encryption_seed);
        let public = PublicIdentity::from_keys(verifying_key(&signing_key), encryption_public)?;
        Ok(Identity {
            signing_key,
            encryption_seed,
            public,
        })
    }

    /// Canonical private-identity JSON document. All secret-bearing
    /// intermediates are zeroized.
    pub fn private_document_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let signing_der = encode_private_key(&self.signing_key)?;
        let signing_b64 = Zeroizing::new(B64.encode(&signing_der[..]));
        let encryption_b64 = Zeroizing::new(B64.encode(&self.encryption_seed[..]));
        let mut output = Zeroizing::new(Vec::with_capacity(256));
        output.extend_from_slice(
            b"{\"format\":\"jfcrypt-identity-private\",\"version\":1,\"signing\":{\"algorithm\":\"ML-DSA-87\",\"seed\":\"",
        );
        output.extend_from_slice(signing_b64.as_bytes());
        output.extend_from_slice(b"\"},\"encryption\":{\"algorithm\":\"X-Wing\",\"seed\":\"");
        output.extend_from_slice(encryption_b64.as_bytes());
        output.extend_from_slice(b"\"}}\n");
        Ok(output)
    }

    /// Encrypt the whole private identity document in the existing jfcrypt
    /// passphrase container.
    pub fn seal_private(&self, passphrase: &[u8], options: Option<&Options>) -> Result<Vec<u8>> {
        let plaintext = self.private_document_bytes()?;
        let mut output = Vec::new();
        let mut key_source = KeySource::from_passphrase(passphrase);
        encrypt(
            &mut output,
            std::io::Cursor::new(&plaintext[..]),
            &mut key_source,
            options,
        )?;
        Ok(output)
    }

    pub fn decrypt_private_document(data: &[u8], passphrase: &[u8]) -> Result<Self> {
        if data.len() > IDENTITY_PRIVATE_FILE_CAP {
            return Err(Error::invalid_identity(format!(
                "protected private identity exceeds {IDENTITY_PRIVATE_FILE_CAP}-byte cap"
            )));
        }
        let mut plaintext = Zeroizing::new(Vec::new());
        let mut key_source = KeySource::from_passphrase(passphrase);
        decrypt(&mut *plaintext, std::io::Cursor::new(data), &mut key_source)?;
        Self::parse_private_document(&plaintext)
    }

    /// Structural validation of a sealed private identity container without
    /// requiring the passphrase. Authentication happens only on decryption.
    pub fn validate_sealed_private(data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > IDENTITY_PRIVATE_FILE_CAP || data[0] != b'{' {
            return Err(Error::invalid_identity(
                "protected private identity must be a passphrase-encrypted jfcrypt container",
            ));
        }
        if looks_like_private_identity_json(data) {
            return Err(Error::invalid_identity(
                "protected private identity must be a passphrase-encrypted jfcrypt container, not an unencrypted private identity document",
            ));
        }
        if looks_like_identity_json(data) {
            return Err(Error::invalid_identity(
                "public identity bundle cannot be stored as private identity material",
            ));
        }
        let mut cursor = std::io::Cursor::new(data);
        let header = parse_header(&mut cursor)?;
        if header.kdf.algorithm != KDF_ARGON2ID {
            return Err(Error::invalid_identity(
                "protected private identity container must use argon2id",
            ));
        }
        if !header.kdf.ephemeral_key.is_empty() || !header.kdf.kem_ciphertext.is_empty() {
            return Err(Error::invalid_identity(
                "argon2id private identity container contains unexpected KEM fields",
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
        let wire = match header.effective_format() {
            Format::Binary => payload.to_vec(),
            Format::Base64 => {
                let compact: Vec<u8> = payload
                    .iter()
                    .filter(|byte| **byte != b'\r' && **byte != b'\n')
                    .copied()
                    .collect();
                let decoded = B64.decode(&compact).map_err(|error| {
                    Error::invalid_identity(format!(
                        "protected private identity payload is not valid base64: {error}"
                    ))
                })?;
                if B64.encode(&decoded).as_bytes() != &compact[..] {
                    return Err(Error::invalid_identity(
                        "protected private identity payload is not canonical base64",
                    ));
                }
                decoded
            }
        };
        let minimum = HEADER_LEN + 1 + TAG_SIZE;
        let maximum = HEADER_LEN + IDENTITY_PRIVATE_PLAINTEXT_CAP + TAG_SIZE;
        if wire.len() < minimum || wire.len() > maximum {
            return Err(Error::invalid_identity(format!(
                "protected private identity stream must be between {minimum} and {maximum} bytes, got {}",
                wire.len()
            )));
        }
        if wire.first() != Some(&(HEADER_LEN as u8)) {
            return Err(Error::invalid_identity(
                "protected private identity stream has an invalid header length",
            ));
        }
        Ok(())
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn fingerprint(&self) -> &str {
        self.public.fingerprint()
    }

    pub fn signing_key(&self) -> &MlDsaSigningKey {
        &self.signing_key
    }

    pub fn into_signing_key(self) -> MlDsaSigningKey {
        self.signing_key
    }

    pub fn encryption_key_source(&self) -> Result<KeySource> {
        let seed = *self.encryption_seed;
        let source = KeySource::from_xwing_private_key(&seed);
        // `KeySource` owns a copy; wipe the local copy regardless of result.
        let mut seed = seed;
        seed.zeroize();
        source
    }
}

/// Return true when `data` is a JSON object whose `format` field starts with
/// `jfcrypt-identity` (public or private document, possibly malformed).
pub fn looks_like_identity_json(data: &[u8]) -> bool {
    let mut end = data.len();
    while end > 0 && data[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = 0;
    while start < end && data[start].is_ascii_whitespace() {
        start += 1;
    }
    if data.get(start) != Some(&b'{') {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(&data[start..end])
        .ok()
        .and_then(|value| value.get("format")?.as_str().map(str::to_string))
        .is_some_and(|format| format.starts_with("jfcrypt-identity"))
}

/// Return true specifically for a private identity document marker.
pub fn looks_like_private_identity_json(data: &[u8]) -> bool {
    let mut end = data.len();
    while end > 0 && data[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = 0;
    while start < end && data[start].is_ascii_whitespace() {
        start += 1;
    }
    if data.get(start) != Some(&b'{') {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(&data[start..end])
        .ok()
        .and_then(|value| value.get("format")?.as_str().map(str::to_string))
        .is_some_and(|format| format == IDENTITY_PRIVATE_FORMAT)
}
