//! Key sources — produce the main 32-byte AES-GCM-HKDF key and the KDF
//! parameters to store in the file header (encrypt), or recover the key
//! from header parameters (decrypt).
//!
//! Mirrors the Go `KeySource` interface: passphrase (Argon2id), raw bytes,
//! keyfile, and X-Wing public/private keys.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Result};
use crate::header::{validate_kdf_fields, KdfParams};
use crate::xwing;
use crate::{Options, DEFAULT_KEY_LEN, KDF_ARGON2ID, KDF_NONE, KDF_XWING, SALT_LEN};

/// A source of key material. Variants cover passphrase (Argon2id), raw
/// 32-byte key, keyfile, and X-Wing public/private keys.
/// Some variants support only one direction (e.g. `XWingPublic` can only
/// encrypt).
pub enum KeySource {
    Passphrase(PassphraseKey),
    Raw(RawKey),
    Keyfile(KeyfileKey),
    XWingPublic(Box<XWingPublicKey>),
    XWingPrivate(Box<XWingPrivateKey>),
}

impl KeySource {
    pub fn from_passphrase(passphrase: &[u8]) -> Self {
        KeySource::Passphrase(PassphraseKey {
            passphrase: Zeroizing::new(passphrase.to_vec()),
        })
    }

    pub fn from_raw_bytes(key: [u8; 32]) -> Self {
        KeySource::Raw(RawKey { key })
    }

    pub fn from_keyfile<P: AsRef<Path>>(path: P) -> Result<Self> {
        Ok(KeySource::Keyfile(load_keyfile(path.as_ref())?))
    }

    pub fn from_xwing_public_key(pub_bytes: &[u8]) -> Result<Self> {
        if pub_bytes.len() != xwing::XWING_PUBLIC_KEY_LEN {
            return Err(Error::invalid_public_key(format!(
                "X-Wing public key must be {} bytes, got {}",
                xwing::XWING_PUBLIC_KEY_LEN,
                pub_bytes.len()
            )));
        }

        // FIPS 203 section 7.2 requires a modulus check in addition to the
        // encoded-length check. RustCrypto reduces noncanonical 12-bit
        // coefficients modulo q while decoding, so compare the re-encoding.
        const MLKEM_ENCAP_KEY_LEN: usize = 1184;
        let pk_m = &pub_bytes[..MLKEM_ENCAP_KEY_LEN];
        let encoded: Encoded<<MlKem768 as KemCore>::EncapsulationKey> =
            Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(pk_m).map_err(|e| {
                Error::invalid_public_key(format!("invalid ML-KEM-768 encapsulation key: {e}"))
            })?;
        let key = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&encoded);
        if key.as_bytes().as_slice() != pk_m {
            return Err(Error::invalid_public_key(
                "non-canonical ML-KEM-768 encapsulation key modulus",
            ));
        }

        Ok(KeySource::XWingPublic(Box::new(XWingPublicKey {
            pk: pub_bytes.to_vec(),
        })))
    }

    pub fn from_xwing_private_key(sk: &[u8; 32]) -> Result<Self> {
        Ok(KeySource::XWingPrivate(Box::new(XWingPrivateKey {
            seed: *sk,
        })))
    }

    /// Produce a 32-byte key plus header KDF params for encryption.
    pub fn encrypt_key(&mut self, opts: &Options) -> Result<(Zeroizing<Vec<u8>>, KdfParams)> {
        match self {
            KeySource::Passphrase(k) => k.encrypt_key(opts),
            KeySource::Raw(k) => k.encrypt_key(),
            KeySource::Keyfile(k) => k.encrypt_key(),
            KeySource::XWingPublic(k) => encrypt_xwing(k),
            KeySource::XWingPrivate(_) => {
                Err(Error::invalid_key("use the public key for encryption"))
            }
        }
    }

    /// Recover a 32-byte key from header KDF params for decryption.
    pub fn decrypt_key(&mut self, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            KeySource::Passphrase(k) => k.decrypt_key(params),
            KeySource::Raw(k) => k.decrypt_key(params),
            KeySource::Keyfile(k) => k.decrypt_key(params),
            KeySource::XWingPublic(_) => Err(Error::invalid_key(
                "cannot decrypt with a public key, use the private key",
            )),
            KeySource::XWingPrivate(k) => decrypt_xwing(k, params),
        }
    }
}

// --- Fingerprint pinning ---------------------------------------------------

/// Fingerprint length in bytes: the SHA-256 truncation used for key and
/// parameter display and for `--pubkey-fingerprint` pinning (128 bits).
pub const FINGERPRINT_BYTES: usize = 16;

/// The canonical 128-bit SHA-256 fingerprint of `data`, lowercase hex,
/// colon-separated (e.g. `35:70:c6:e0:...`). This is the value printed by
/// `keygen` and accepted by `--pubkey-fingerprint`.
pub fn fingerprint(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest[..FINGERPRINT_BYTES]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Normalize a user-supplied fingerprint for comparison with
/// [`fingerprint`] output: strip `:` separators and ASCII whitespace,
/// lowercase, then require exactly 32 hex digits. Fail closed on anything
/// else -- a malformed pin must never be silently accepted.
pub fn normalize_fingerprint(s: &str) -> Result<String> {
    let cleaned: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 2 * FINGERPRINT_BYTES || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::malformed_fingerprint(format!("{:?}", s)));
    }
    Ok(cleaned)
}

/// Verify that `data`'s [`fingerprint`] equals the pinned value.
/// Colon/case-insensitive input; hard error (never Ok) on a mismatch or a
/// malformed pin. Callers must run this BEFORE using `data` as key material:
/// a substituted key file then becomes a construction-time failure instead
/// of silent encryption to the attacker's key.
pub fn verify_fingerprint(data: &[u8], pinned: &str) -> Result<()> {
    let expected = normalize_fingerprint(pinned)?;
    let actual = fingerprint(data).replace(':', "");
    if expected != actual {
        return Err(Error::FingerprintMismatch { expected, actual });
    }
    Ok(())
}

impl KeySource {
    /// Build an X-Wing public-key key source with the key's fingerprint
    /// pinned: construction fails (no usable key source is returned) if
    /// the key's fingerprint does not match `pinned_fingerprint`. The
    /// library equivalent of the CLI's `--pubkey-fingerprint`.
    pub fn from_xwing_public_key_pinned(
        pub_bytes: &[u8],
        pinned_fingerprint: &str,
    ) -> Result<Self> {
        verify_fingerprint(pub_bytes, pinned_fingerprint)?;
        KeySource::from_xwing_public_key(pub_bytes)
    }
}

// --- Backward-compatible free function wrappers ---------------------------

pub fn key_from_passphrase(passphrase: &[u8]) -> KeySource {
    KeySource::from_passphrase(passphrase)
}

pub fn key_from_raw_bytes(key: [u8; 32]) -> KeySource {
    KeySource::from_raw_bytes(key)
}

pub fn key_from_keyfile<P: AsRef<Path>>(path: P) -> Result<KeySource> {
    KeySource::from_keyfile(path)
}

pub fn key_from_xwing_public_key(pub_bytes: &[u8]) -> Result<KeySource> {
    KeySource::from_xwing_public_key(pub_bytes)
}

pub fn key_from_xwing_private_key(sk: &[u8; 32]) -> Result<KeySource> {
    KeySource::from_xwing_private_key(sk)
}

// --- Passphrase ------------------------------------------------------------

pub struct PassphraseKey {
    passphrase: Zeroizing<Vec<u8>>,
}

// NOTE: `rust-argon2` does not zeroize its internal working memory (scratch
// blocks, lane state, etc.) on drop. This is a known limitation pending
// upstream support. We don't switch to the RustCrypto `argon2` crate because
// it does not run lanes in parallel, which we need for performance with
// 1 GiB memory cost. The derived key we return is wrapped in `Zeroizing`.
fn derive_argon2id(
    pass: &[u8],
    salt: &[u8],
    time: u32,
    mem_kib: u32,
    threads: u8,
    out_len: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let config = argon2::Config {
        variant: argon2::Variant::Argon2id,
        version: argon2::Version::Version13,
        mem_cost: mem_kib,
        time_cost: time,
        lanes: threads as u32,
        secret: &[],
        ad: &[],
        hash_length: out_len,
    };
    let raw = argon2::hash_raw(pass, salt, &config)
        .map_err(|e| Error::crypto(format!("argon2: {}", e)))?;
    Ok(Zeroizing::new(raw))
}

impl PassphraseKey {
    fn encrypt_key(&mut self, opts: &Options) -> Result<(Zeroizing<Vec<u8>>, KdfParams)> {
        if self.passphrase.is_empty() {
            return Err(Error::EmptyPassphrase);
        }
        // Same bounds the decryptor enforces on the header — never produce
        // a file that jfcrypt itself would refuse to read back.
        crate::check_argon2_params(opts.argon2_time, opts.argon2_memory, opts.argon2_threads)
            .map_err(Error::crypto)?;
        let mut salt = vec![0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_argon2id(
            &self.passphrase,
            &salt,
            opts.argon2_time,
            opts.argon2_memory,
            opts.argon2_threads,
            DEFAULT_KEY_LEN,
        )?;
        let params = KdfParams {
            algorithm: KDF_ARGON2ID.to_string(),
            salt: B64.encode(&salt),
            time: opts.argon2_time,
            memory: opts.argon2_memory,
            threads: opts.argon2_threads,
            keylen: DEFAULT_KEY_LEN,
            ..Default::default()
        };
        Ok((key, params))
    }

    fn decrypt_key(&mut self, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        if self.passphrase.is_empty() {
            return Err(Error::EmptyPassphrase);
        }
        if params.algorithm != KDF_ARGON2ID {
            return Err(Error::unsupported_kdf(format!(
                "expected argon2id, got {}",
                params.algorithm
            )));
        }
        let salt = B64
            .decode(&params.salt)
            .map_err(|e| Error::invalid_salt(e.to_string()))?;
        if salt.len() != SALT_LEN {
            return Err(Error::invalid_salt(format!(
                "salt must be {} bytes, got {}",
                SALT_LEN,
                salt.len()
            )));
        }
        // Headers parsed via `parse_header` are already validated; this
        // guards direct API callers passing arbitrary `KdfParams`.
        crate::check_argon2_params(params.time, params.memory, params.threads)
            .map_err(Error::crypto)?;
        if params.keylen != 32 {
            return Err(Error::crypto("key length must be 32"));
        }
        derive_argon2id(
            &self.passphrase,
            &salt,
            params.time,
            params.memory,
            params.threads,
            params.keylen,
        )
    }
}

// --- Raw key ---------------------------------------------------------------

pub struct RawKey {
    key: [u8; 32],
}

impl RawKey {
    fn encrypt_key(&self) -> Result<(Zeroizing<Vec<u8>>, KdfParams)> {
        Ok((
            Zeroizing::new(self.key.to_vec()),
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                ..Default::default()
            },
        ))
    }

    fn decrypt_key(&self, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        if params.algorithm != KDF_NONE {
            return Err(Error::invalid_key(format!(
                "file was encrypted with {}, cannot decrypt with raw key",
                params.algorithm
            )));
        }
        validate_kdf_fields(params).map_err(Error::invalid_key)?;
        Ok(Zeroizing::new(self.key.to_vec()))
    }
}

impl Drop for RawKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

// --- Keyfile ---------------------------------------------------------------

pub struct KeyfileKey {
    key: [u8; 32],
}

const KEYFILE_MAX_SIZE: usize = 4096;

/// Warn (stderr) when secret key material on disk is group- or
/// other-accessible. Warning-only by design: keyfiles created by other
/// tools under a permissive umask must keep loading (interop), following
/// the warn-not-error convention of ssh(1) for private keys.
#[cfg(unix)]
fn warn_if_permissive_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "jfcrypt: warning: keyfile {} is group/world-accessible ({:04o}); consider chmod 600",
                path.display(),
                mode
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_permissive_perms(_path: &Path) {}

fn load_keyfile(path: &Path) -> Result<KeyfileKey> {
    // Reject links and special files before opening them; in particular, a
    // FIFO must not be able to block path-based key loading.
    let path_metadata = std::fs::symlink_metadata(path)
        .map_err(|e| Error::invalid_key(format!("failed to inspect keyfile: {}", e)))?;
    if path_metadata.file_type().is_symlink() {
        return Err(Error::invalid_key("keyfile must not be a symlink"));
    }
    if !path_metadata.is_file() {
        return Err(Error::invalid_key("keyfile is not a regular file"));
    }

    warn_if_permissive_perms(path);
    let mut options = OpenOptions::new();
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
        .map_err(|e| Error::invalid_key(format!("failed to open keyfile: {}", e)))?;
    let metadata = file
        .metadata()
        .map_err(|e| Error::invalid_key(format!("failed to inspect keyfile: {}", e)))?;
    if !metadata.is_file() {
        return Err(Error::invalid_key("keyfile is not a regular file"));
    }
    if metadata.len() > KEYFILE_MAX_SIZE as u64 {
        return Err(Error::invalid_key(format!(
            "keyfile exceeds maximum keyfile size of {} bytes",
            KEYFILE_MAX_SIZE
        )));
    }

    // Wrap in Zeroizing immediately so any panic/early-return on the parse
    // path still wipes the on-disk key material. The extra byte makes
    // overflow explicit even if the file grows after `fstat`.
    let mut data = Zeroizing::new(Vec::new());
    file.take(KEYFILE_MAX_SIZE as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| Error::invalid_key(format!("failed to read keyfile: {}", e)))?;
    if data.len() > KEYFILE_MAX_SIZE {
        return Err(Error::invalid_key(format!(
            "keyfile exceeds maximum keyfile size of {} bytes",
            KEYFILE_MAX_SIZE
        )));
    }

    // A file of exactly 32 bytes is a raw key: use it as-is. Raw keys are
    // arbitrary binary, so they may legitimately begin or end with a byte
    // that happens to be ASCII whitespace — trimming here would silently
    // reject ~5% of urandom-generated keyfiles with a misleading error.
    let mut raw_key = [0u8; 32];
    if data.len() == 32 {
        raw_key.copy_from_slice(&data);
        return Ok(KeyfileKey { key: raw_key });
    }

    // Otherwise trim ASCII whitespace (space, \t, \n, \r, \v, \f) like
    // Go's bytes.TrimSpace, accepting 44-char base64 keys written with a
    // trailing newline, and raw keys stored with surrounding newlines.
    let trimmed: &[u8] = match (
        data.iter().position(|b| !b.is_ascii_whitespace()),
        data.iter().rposition(|b| !b.is_ascii_whitespace()),
    ) {
        (Some(s), Some(e)) => &data[s..=e],
        _ => &[],
    };

    if trimmed.len() == 44 {
        match B64.decode(trimmed) {
            Ok(decoded) if decoded.len() == 32 => {
                raw_key.copy_from_slice(&decoded);
                let mut d = decoded;
                d.zeroize();
            }
            _ => {
                return Err(Error::invalid_key(
                    "keyfile must contain 32 raw bytes or base64-encoded 32 bytes",
                ));
            }
        }
    } else if trimmed.len() == 32 {
        raw_key.copy_from_slice(trimmed);
    } else {
        return Err(Error::invalid_key(
            "keyfile must contain 32 raw bytes or base64-encoded 32 bytes",
        ));
    }
    Ok(KeyfileKey { key: raw_key })
}

impl KeyfileKey {
    fn encrypt_key(&self) -> Result<(Zeroizing<Vec<u8>>, KdfParams)> {
        Ok((
            Zeroizing::new(self.key.to_vec()),
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                ..Default::default()
            },
        ))
    }

    fn decrypt_key(&self, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        if params.algorithm != KDF_NONE {
            return Err(Error::invalid_key(format!(
                "file was encrypted with {}, cannot decrypt with keyfile",
                params.algorithm
            )));
        }
        Ok(Zeroizing::new(self.key.to_vec()))
    }
}

impl Drop for KeyfileKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

// --- X-Wing key types and helpers ------------------------------------------

pub struct XWingPublicKey {
    pk: Vec<u8>,
}

pub struct XWingPrivateKey {
    seed: [u8; 32],
}

impl Drop for XWingPrivateKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

fn encrypt_xwing(pubk: &XWingPublicKey) -> Result<(Zeroizing<Vec<u8>>, KdfParams)> {
    let (key, ct) = xwing::encapsulate(&pubk.pk)?;
    let params = KdfParams {
        algorithm: KDF_XWING.to_string(),
        kem_ciphertext: B64.encode(&ct),
        ..Default::default()
    };
    Ok((key, params))
}

fn decrypt_xwing(privk: &XWingPrivateKey, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
    if params.algorithm != KDF_XWING {
        return Err(Error::invalid_key(format!(
            "file was encrypted with {}, cannot decrypt with X-Wing private key",
            params.algorithm
        )));
    }
    let ct = B64
        .decode(&params.kem_ciphertext)
        .map_err(|e| Error::kem_failed(format!("invalid KEM ciphertext: {}", e)))?;
    xwing::decapsulate(&ct, &privk.seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_known_vector() {
        // SHA-256("") = e3b0c442...7852b855; fingerprint is the first
        // 16 bytes, colon-separated lowercase hex.
        assert_eq!(
            fingerprint(&[]),
            "e3:b0:c4:42:98:fc:1c:14:9a:fb:f4:c8:99:6f:b9:24"
        );
    }

    #[test]
    fn fingerprint_is_16_bytes_lowercase_colon_hex() {
        let fp = fingerprint(&[0u8; 1216]);
        let parts: Vec<&str> = fp.split(':').collect();
        assert_eq!(parts.len(), FINGERPRINT_BYTES);
        assert!(parts.iter().all(|p| p.len() == 2
            && p.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));
    }

    #[test]
    fn normalize_accepts_flexible_forms() {
        let canonical = "e3b0c44298fc1c149afbf4c8996fb924";
        assert_eq!(normalize_fingerprint(canonical).unwrap(), canonical);
        assert_eq!(
            normalize_fingerprint("E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24").unwrap(),
            canonical
        );
        assert_eq!(
            normalize_fingerprint(" E3 b0 c4 42 98 fc 1c 14 9a fb f4 c8 99 6f b9 24 ").unwrap(),
            canonical
        );
    }

    #[test]
    fn normalize_fails_closed() {
        for bad in [
            "",
            "zz:00",
            "abcd",
            "e3b0c44298fc1c149afbf4c8996fb92400",
            "e3b0c44298fc1c149afbf4c8996fb92g",
        ] {
            assert!(
                normalize_fingerprint(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn verify_fingerprint_roundtrip_and_mismatch() {
        let data = b"some key material";
        let fp = fingerprint(data);
        assert!(verify_fingerprint(data, &fp).is_ok());
        assert!(verify_fingerprint(data, &fp.replace(':', "")).is_ok());
        // Flip the first hex digit.
        let mut wrong = fp.replace(':', "");
        wrong.replace_range(0..1, if wrong.starts_with('a') { "b" } else { "a" });
        assert!(verify_fingerprint(data, &wrong).is_err());
        // Malformed pin never verifies, even against the right key.
        assert!(verify_fingerprint(data, "not-a-fingerprint").is_err());
    }

    #[test]
    fn pinned_constructor_gates_key_source_construction() {
        let (sk, pk) = crate::xwing::generate_key_pair().unwrap();
        let fp = fingerprint(&pk);

        // Correct pin -> usable key source that can actually encrypt.
        let mut ks = KeySource::from_xwing_public_key_pinned(&pk, &fp).unwrap();
        let opts = crate::Options::default();
        assert!(ks.encrypt_key(&opts).is_ok());

        // Wrong pin -> construction fails, no key source escapes.
        let mut wrong = fp.replace(':', "");
        wrong.replace_range(0..1, if wrong.starts_with('a') { "b" } else { "a" });
        assert!(KeySource::from_xwing_public_key_pinned(&pk, &wrong).is_err());
        // Malformed pin -> fails closed.
        assert!(KeySource::from_xwing_public_key_pinned(&pk, "abc").is_err());
        let _ = sk; // silence unused var in non-encrypt assertions
    }

    #[test]
    fn raw_key_rejects_kdf_inappropriate_params() {
        let mut raw = KeySource::from_raw_bytes([7u8; 32]);
        let valid = KdfParams {
            algorithm: KDF_NONE.to_string(),
            ..Default::default()
        };
        assert_eq!(raw.decrypt_key(&valid).unwrap().len(), 32);

        let invalid = [
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                salt: "AA==".to_string(),
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                time: 1,
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                memory: 1024,
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                threads: 1,
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                keylen: 32,
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                ephemeral_key: "AA==".to_string(),
                ..Default::default()
            },
            KdfParams {
                algorithm: KDF_NONE.to_string(),
                kem_ciphertext: "AA==".to_string(),
                ..Default::default()
            },
        ];
        for params in &invalid {
            assert!(
                raw.decrypt_key(params).is_err(),
                "raw key accepted inappropriate parameters: {params:?}"
            );
        }
    }

    #[test]
    fn xwing_public_key_rejects_noncanonical_mlkem_coefficients() {
        let (_, public_key) = crate::xwing::generate_key_pair().unwrap();
        assert!(KeySource::from_xwing_public_key(&public_key).is_ok());

        let mlkem_len = xwing::XWING_PUBLIC_KEY_LEN - 32;
        for coefficient in [3329u16, 3330, 4095] {
            // Start from an otherwise canonical all-zero ML-KEM key and set
            // its first 12-bit coefficient to a value outside [0, q).
            let mut invalid = vec![0u8; xwing::XWING_PUBLIC_KEY_LEN];
            invalid[mlkem_len..].copy_from_slice(&public_key[mlkem_len..]);
            invalid[0] = coefficient as u8;
            invalid[1] = (coefficient >> 8) as u8;
            assert!(
                KeySource::from_xwing_public_key(&invalid).is_err(),
                "noncanonical coefficient {coefficient} was accepted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn keyfile_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.key");
        std::fs::write(&target, [9u8; 32]).unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let error = KeySource::from_keyfile(&link)
            .err()
            .expect("a symlink must not be loaded as a keyfile");
        assert!(
            error.to_string().contains("symlink"),
            "symlink was not rejected explicitly: {error}"
        );
    }

    #[test]
    fn keyfile_rejects_non_regular_file_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let error = KeySource::from_keyfile(dir.path())
            .err()
            .expect("a directory must not be loaded as a keyfile");
        assert!(
            error.to_string().contains("not a regular file"),
            "non-regular file was not rejected explicitly: {error}"
        );
    }

    #[test]
    fn keyfile_rejects_sparse_file_overflow_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let valid_path = dir.path().join("valid.key");
        std::fs::write(&valid_path, [7u8; 32]).unwrap();
        assert!(KeySource::from_keyfile(&valid_path).is_ok());

        let sparse_path = dir.path().join("sparse.key");
        let file = std::fs::File::create(&sparse_path).unwrap();
        file.set_len(64 * 1024 * 1024).unwrap();

        let error = KeySource::from_keyfile(&sparse_path)
            .err()
            .expect("sparse oversized keyfile must be rejected");
        assert!(
            error.to_string().contains("exceeds maximum keyfile size"),
            "overflow was not rejected explicitly: {error}"
        );
    }
}
