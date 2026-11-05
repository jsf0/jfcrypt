//! Key sources — produce the main 32-byte AES-GCM-HKDF key and the KDF
//! parameters to store in the file header (encrypt), or recover the key
//! from header parameters (decrypt).
//!
//! Mirrors the Go `KeySource` interface: passphrase (Argon2id), raw bytes,
//! keyfile, and X-Wing public/private keys.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Result};
use crate::header::KdfParams;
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
    warn_if_permissive_perms(path);
    // Wrap in Zeroizing immediately so any panic/early-return on the parse
    // path still wipes the on-disk key material.
    let data = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| Error::invalid_key(format!("failed to read keyfile: {}", e)))?,
    );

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
