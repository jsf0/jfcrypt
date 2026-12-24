//! Error types for jfcrypt.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("jfcrypt: invalid header{}", fmt_msg(.0))]
    InvalidHeader(String),
    #[error("jfcrypt: unsupported algorithm{}", fmt_msg(.0))]
    UnsupportedAlgo(String),
    #[error("jfcrypt: unsupported KDF{}", fmt_msg(.0))]
    UnsupportedKdf(String),
    #[error("jfcrypt: unsupported format{}", fmt_msg(.0))]
    UnsupportedFmt(String),
    #[error("jfcrypt: invalid key{}", fmt_msg(.0))]
    InvalidKey(String),
    #[error("jfcrypt: key must be exactly 32 bytes")]
    KeyLength,
    #[error("jfcrypt: passphrase cannot be empty")]
    EmptyPassphrase,
    #[error("jfcrypt: decryption failed{}", fmt_msg(.0))]
    DecryptFailed(String),
    #[error("jfcrypt: invalid salt encoding{}", fmt_msg(.0))]
    InvalidSalt(String),
    #[error("jfcrypt: invalid public key{}", fmt_msg(.0))]
    InvalidPublicKey(String),
    #[error("jfcrypt: invalid private key{}", fmt_msg(.0))]
    InvalidPrivateKey(String),
    #[error("jfcrypt: invalid keyring{}", fmt_msg(.0))]
    InvalidKeyring(String),
    #[error("jfcrypt: invalid identity{}", fmt_msg(.0))]
    InvalidIdentity(String),
    #[error("jfcrypt: malformed fingerprint: identity fingerprint requires 128 hex digits (64 bytes), optional ':' separators: {0}")]
    MalformedIdentityFingerprint(String),
    #[error("jfcrypt: identity fingerprint mismatch: expected {expected}, got {actual} -- refusing to use identity")]
    IdentityFingerprintMismatch { expected: String, actual: String },
    #[error("jfcrypt: invalid armor{}", fmt_msg(.0))]
    InvalidArmor(String),
    #[error("jfcrypt: invalid signature packet{}", fmt_msg(.0))]
    InvalidSignaturePacket(String),
    #[error("jfcrypt: unsupported signature suite: 0x{0:04X}")]
    UnsupportedSignatureSuite(u16),
    #[error("jfcrypt: malformed signing fingerprint{}: expected 128 hex digits (64 bytes), optional ':' separators", fmt_msg(.0))]
    MalformedSigningFingerprint(String),
    #[error("jfcrypt: signing fingerprint mismatch: expected {expected}, got {actual}")]
    SigningFingerprintMismatch { expected: String, actual: String },
    #[error("jfcrypt: key encapsulation failed{}", fmt_msg(.0))]
    KemFailed(String),
    /// A user-supplied fingerprint pin could not be parsed (fail closed).
    #[error("jfcrypt: malformed fingerprint{}: expected 32 hex digits (16 bytes), optional ':' separators; e.g. the 'Fingerprint:' value printed by keygen", fmt_msg(.0))]
    MalformedFingerprint(String),
    /// The loaded key's fingerprint does not match the pinned expectation;
    /// no ciphertext may be produced for it.
    #[error("jfcrypt: fingerprint mismatch: expected {}, got {} -- refusing to encrypt", .expected, .actual)]
    FingerprintMismatch { expected: String, actual: String },
    /// Cryptographic operation failed (e.g. Argon2 hashing). For genuinely
    /// fallible crypto errors that don't fit another variant.
    #[error("jfcrypt: crypto error{}", fmt_msg(.0))]
    Crypto(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

fn fmt_msg(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(": {}", s)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Helpers to build errors with context, mirroring Go's `fmt.Errorf("%w: ...")`.
impl Error {
    pub fn invalid_header<S: Into<String>>(msg: S) -> Self {
        Error::InvalidHeader(msg.into())
    }
    pub fn unsupported_algo<S: Into<String>>(msg: S) -> Self {
        Error::UnsupportedAlgo(msg.into())
    }
    pub fn unsupported_kdf<S: Into<String>>(msg: S) -> Self {
        Error::UnsupportedKdf(msg.into())
    }
    pub fn unsupported_fmt<S: Into<String>>(msg: S) -> Self {
        Error::UnsupportedFmt(msg.into())
    }
    pub fn invalid_key<S: Into<String>>(msg: S) -> Self {
        Error::InvalidKey(msg.into())
    }
    pub fn decrypt_failed<S: Into<String>>(msg: S) -> Self {
        Error::DecryptFailed(msg.into())
    }
    pub fn invalid_salt<S: Into<String>>(msg: S) -> Self {
        Error::InvalidSalt(msg.into())
    }
    pub fn invalid_public_key<S: Into<String>>(msg: S) -> Self {
        Error::InvalidPublicKey(msg.into())
    }
    pub fn invalid_private_key<S: Into<String>>(msg: S) -> Self {
        Error::InvalidPrivateKey(msg.into())
    }
    pub fn invalid_keyring<S: Into<String>>(msg: S) -> Self {
        Error::InvalidKeyring(msg.into())
    }
    pub fn invalid_identity<S: Into<String>>(msg: S) -> Self {
        Error::InvalidIdentity(msg.into())
    }
    pub fn malformed_identity_fingerprint<S: Into<String>>(msg: S) -> Self {
        Error::MalformedIdentityFingerprint(msg.into())
    }
    pub fn invalid_armor<S: Into<String>>(msg: S) -> Self {
        Error::InvalidArmor(msg.into())
    }
    pub fn invalid_signature_packet<S: Into<String>>(msg: S) -> Self {
        Error::InvalidSignaturePacket(msg.into())
    }
    pub fn kem_failed<S: Into<String>>(msg: S) -> Self {
        Error::KemFailed(msg.into())
    }
    pub fn malformed_fingerprint<S: Into<String>>(msg: S) -> Self {
        Error::MalformedFingerprint(msg.into())
    }
    pub fn crypto<S: Into<String>>(msg: S) -> Self {
        Error::Crypto(msg.into())
    }

    /// Convert an `std::io::Error` into a jfcrypt error, recovering a
    /// jfcrypt [`Error`] that was tunneled through the io layer (as happens
    /// when our `Read`/`Write` adapters run inside `std::io::copy`). This
    /// avoids double-wrapping like "decryption failed: jfcrypt: decryption
    /// failed: ..." and keeps plain io errors (e.g. disk full on the
    /// destination) reported as io errors rather than crypto failures.
    pub fn from_io(e: std::io::Error) -> Self {
        if e.get_ref().is_some_and(|inner| inner.is::<Error>()) {
            *e.into_inner()
                .expect("get_ref returned Some")
                .downcast::<Error>()
                .expect("checked with is::<Error>")
        } else {
            Error::Io(e)
        }
    }
}
