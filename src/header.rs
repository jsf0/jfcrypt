//! jfcrypt file header: a single JSON line terminated by `\n`.
//!
//! Field ordering in the serialized JSON must match the Go version exactly:
//! Go's `encoding/json` emits fields in declaration order. We replicate that
//! with `serde_json` by listing fields in the same order in our structs.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};

use crate::errors::{Error, Result};
use crate::{ALGORITHM_AES256_GCM_HKDF, KDF_ARGON2ID, KDF_NONE, KDF_XWING};

pub const MAX_HEADER_SIZE: usize = 64 * 1024;

/// File-format versions this implementation can read. The header `version`
/// field is pinned to this set: a header claiming any other version is
/// rejected outright rather than risk being mis-parsed under today's rules.
/// `"1.0.0"` is what both the Go `jfcrypt` tool and this port emit, so
/// pinning it preserves byte-for-byte interop (see `testfile.enc`).
pub const SUPPORTED_VERSIONS: &[&str] = &["1.0.0"];

/// Output encoding format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Binary,
    Base64,
}

impl Format {
    pub fn as_str(&self) -> &'static str {
        match self {
            Format::Binary => "binary",
            Format::Base64 => "base64",
        }
    }
}

/// Header metadata serialized as the first line of a jfcrypt file.
///
/// Field order (version, algorithm, format, kdf) MUST match Go's struct
/// declaration order for byte-identical header output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub version: String,
    pub algorithm: String,
    #[serde(default)]
    pub format: Option<Format>,
    pub kdf: KdfParams,
}

/// Key derivation parameters. All binary fields are base64 (std, with padding).
///
/// Field order matches Go:
/// algorithm, salt, time, memory, threads, keylen, ephemeral_key, kem_ciphertext.
///
/// Go's `omitempty` semantics: strings omit when "", uint when 0. We mirror
/// that with `skip_serializing_if`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub salt: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub time: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub memory: u32,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub threads: u8,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub keylen: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ephemeral_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kem_ciphertext: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

impl Header {
    /// Validate internal consistency (called by [`parse_header`]).
    pub fn validate(&self) -> Result<()> {
        if self.version.is_empty() {
            return Err(Error::invalid_header("missing version"));
        }
        if !SUPPORTED_VERSIONS.contains(&self.version.as_str()) {
            return Err(Error::invalid_header(format!(
                "unsupported file format version {:?} (supported: {})",
                self.version,
                SUPPORTED_VERSIONS.join(", ")
            )));
        }
        if self.algorithm != ALGORITHM_AES256_GCM_HKDF {
            return Err(Error::unsupported_algo(self.algorithm.clone()));
        }
        // Backward-compat: empty format defaults to base64. Just validating
        // that the value is accepted; no action needed.
        match self.kdf.algorithm.as_str() {
            KDF_ARGON2ID => {
                crate::check_argon2_params(self.kdf.time, self.kdf.memory, self.kdf.threads)
                    .map_err(Error::invalid_header)?;
                if self.kdf.keylen != 32 {
                    return Err(Error::invalid_header("key length must be 32"));
                }
            }
            KDF_NONE => {}
            KDF_XWING => {
                if self.kdf.kem_ciphertext.is_empty() {
                    return Err(Error::invalid_header(
                        "X-Wing header missing kem_ciphertext",
                    ));
                }
            }
            other => return Err(Error::unsupported_kdf(other.to_string())),
        }
        Ok(())
    }

    /// Resolve format with backward-compat default (empty -> base64).
    pub fn effective_format(&self) -> Format {
        self.format.unwrap_or(Format::Base64)
    }
}

/// Read one line (up to `\n`) and parse it as the header.
///
/// Consumes exactly through the newline. Headers larger than
/// [`MAX_HEADER_SIZE`] are rejected.
pub fn parse_header<R: BufRead>(r: &mut R) -> Result<Header> {
    let mut line = Vec::with_capacity(256);
    // read_until yields the delimiter; cap total bytes.
    let mut total = 0usize;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Err(Error::invalid_header("EOF before newline"));
        }
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            line.extend_from_slice(&buf[..=pos]);
            total += pos + 1;
            r.consume(pos + 1);
            if total > MAX_HEADER_SIZE {
                return Err(Error::invalid_header(format!(
                    "header exceeds maximum size of {} bytes",
                    MAX_HEADER_SIZE
                )));
            }
            break;
        } else {
            line.extend_from_slice(buf);
            total += buf.len();
            let n = buf.len();
            r.consume(n);
            if total > MAX_HEADER_SIZE {
                return Err(Error::invalid_header(format!(
                    "header exceeds maximum size of {} bytes",
                    MAX_HEADER_SIZE
                )));
            }
        }
    }
    if line.len() > MAX_HEADER_SIZE {
        return Err(Error::invalid_header(format!(
            "header exceeds maximum size of {} bytes",
            MAX_HEADER_SIZE
        )));
    }
    let h: Header =
        serde_json::from_slice(&line).map_err(|e| Error::invalid_header(e.to_string()))?;
    h.validate()?;
    Ok(h)
}

/// Serialize the header as a single JSON line + `\n`.
pub fn write_header<W: Write>(w: &mut W, h: &Header) -> Result<()> {
    // `Header` only contains Strings and small ints — serialization to JSON
    // is infallible for well-formed values.
    let data = serde_json::to_vec(h).expect("Header JSON marshal is infallible for our types");
    w.write_all(&data)?;
    w.write_all(b"\n")?;
    Ok(())
}
