//! # jfcrypt — streaming authenticated encryption (Rust port)
//!
//! Byte-for-byte compatible with the Go `jfcrypt` library and CLI at
//! <https://github.com/jsf0/jfcrypt>. The file-format specification is
//! documented in the README ("Header Format" section).
//!
//! ## Quick example
//!
//! ```no_run
//! use jfcrypt::{encrypt, decrypt, KeySource};
//! use std::io::Cursor;
//!
//! let pass = b"hunter2";
//! let pt = b"hello, world";
//!
//! let mut ks = KeySource::from_passphrase(pass);
//! let mut ct = Vec::new();
//! encrypt(&mut ct, Cursor::new(pt), &mut ks, None).unwrap();
//!
//! let mut ks2 = KeySource::from_passphrase(pass);
//! let mut out = Vec::new();
//! decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
//! assert_eq!(out, pt);
//! ```

pub mod armor;
pub mod crypto;
pub mod decrypt;
pub mod encrypt;
pub mod errors;
pub mod header;
pub mod identity;
pub mod keyring;
pub mod keysource;
pub mod signature_format;
pub mod signed_container;
pub mod signing;
pub mod verify;
pub mod xwing;

pub use decrypt::{decrypt, DecryptingReader};
pub use encrypt::{encrypt, EncryptingWriter};
pub use errors::{Error, Result};
pub use header::{parse_header, write_header, Format, Header, KdfParams};
pub use identity::{
    compute_identity_fingerprint, normalize_identity_fingerprint, Identity, PublicIdentity,
};
pub use keysource::{
    fingerprint, key_from_keyfile, key_from_passphrase, key_from_raw_bytes,
    key_from_xwing_private_key, key_from_xwing_public_key, normalize_fingerprint,
    verify_fingerprint, KeySource, FINGERPRINT_BYTES,
};
pub use verify::{verify_file, verify_serial, VerifyReport};
pub use xwing::{
    generate_key_pair, XWING_CIPHERTEXT_LEN, XWING_PRIVATE_KEY_LEN, XWING_PUBLIC_KEY_LEN,
};

/// Library version string (matches Go's `jfcrypt.Version`).
pub const VERSION: &str = "1.0.0";

pub const DEFAULT_ARGON2_MEMORY: u32 = 1024 * 1024; // 1 GiB in KiB
pub const DEFAULT_ARGON2_TIME: u32 = 3;
pub const DEFAULT_ARGON2_THREADS: u8 = 4;
pub const DEFAULT_KEY_LEN: u32 = 32;

/// Bounds on Argon2 parameters, enforced symmetrically at encrypt time (so
/// we never produce a file we'd refuse to read back) and at header-parse
/// time (so a crafted header can't demand unbounded CPU or memory).
pub const MAX_ARGON2_TIME: u32 = 4096;
pub const MIN_ARGON2_MEMORY_KIB: u32 = 1024; // 1 MiB
pub const MAX_ARGON2_MEMORY_KIB: u32 = 16 * 1024 * 1024; // 16 GiB
pub const MAX_ARGON2_THREADS: u8 = 64;

/// Validate Argon2 parameters against the shared bounds. Returns a
/// human-readable message; callers wrap it in the error variant appropriate
/// to their context (header parsing vs. key derivation).
pub(crate) fn check_argon2_params(
    time: u32,
    memory_kib: u32,
    threads: u8,
) -> std::result::Result<(), String> {
    if time < 1 {
        return Err("argon2 time must be at least 1".into());
    }
    if time > MAX_ARGON2_TIME {
        return Err(format!("argon2 time exceeds {} limit", MAX_ARGON2_TIME));
    }
    if memory_kib < MIN_ARGON2_MEMORY_KIB {
        return Err("argon2 memory must be at least 1 MB (1024 KB)".into());
    }
    if memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err("argon2 memory exceeds 16 GB limit".into());
    }
    if threads < 1 {
        return Err("argon2 threads must be at least 1".into());
    }
    if threads > MAX_ARGON2_THREADS {
        return Err(format!(
            "argon2 threads exceeds {} limit",
            MAX_ARGON2_THREADS
        ));
    }
    Ok(())
}

pub(crate) const SALT_LEN: usize = 16;
pub(crate) const ALGORITHM_AES256_GCM_HKDF: &str = "AES256-GCM-HKDF-1MB";
pub(crate) const KDF_ARGON2ID: &str = "argon2id";
pub(crate) const KDF_NONE: &str = "none";
pub(crate) const KDF_XWING: &str = "x-wing";

/// Encryption options.
///
/// **Zero-means-default convention:** any `0` field in `argon2_memory`,
/// `argon2_time`, or `argon2_threads` is replaced at encrypt time with the
/// corresponding `DEFAULT_ARGON2_*` constant. This lets callers override one
/// field without re-specifying the others, and mirrors the Go API. A `0` in
/// any of these fields is never a valid Argon2 parameter, so the convention
/// is unambiguous.
#[derive(Debug, Clone)]
pub struct Options {
    pub format: Format,
    pub argon2_memory: u32, // in KiB
    pub argon2_time: u32,   // iterations
    pub argon2_threads: u8,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            format: Format::Binary,
            argon2_memory: DEFAULT_ARGON2_MEMORY,
            argon2_time: DEFAULT_ARGON2_TIME,
            argon2_threads: DEFAULT_ARGON2_THREADS,
        }
    }
}

pub(crate) fn apply_defaults(opts: Option<&Options>) -> Options {
    let mut o = opts.cloned().unwrap_or_default();
    if o.argon2_memory == 0 {
        o.argon2_memory = DEFAULT_ARGON2_MEMORY;
    }
    if o.argon2_time == 0 {
        o.argon2_time = DEFAULT_ARGON2_TIME;
    }
    if o.argon2_threads == 0 {
        o.argon2_threads = DEFAULT_ARGON2_THREADS;
    }
    o
}
