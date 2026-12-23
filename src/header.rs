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

fn validate_kdf_field_names<'a>(
    algorithm: &str,
    fields: impl IntoIterator<Item = &'a str>,
) -> std::result::Result<(), String> {
    let allowed: &[&str] = match algorithm {
        KDF_ARGON2ID => &["salt", "time", "memory", "threads", "keylen"],
        KDF_NONE => &[],
        KDF_XWING => &["kem_ciphertext"],
        _ => return Ok(()),
    };
    for field in fields {
        if !allowed.contains(&field) {
            return Err(format!("KDF field {field:?} is not valid for {algorithm}"));
        }
    }
    Ok(())
}

/// Validate fields populated on programmatically constructed `KdfParams`.
/// JSON presence is checked separately because explicit zero/empty values are
/// otherwise indistinguishable from omitted fields after deserialization.
pub(crate) fn validate_kdf_fields(params: &KdfParams) -> std::result::Result<(), String> {
    let fields = [
        ("salt", !params.salt.is_empty()),
        ("time", params.time != 0),
        ("memory", params.memory != 0),
        ("threads", params.threads != 0),
        ("keylen", params.keylen != 0),
        ("ephemeral_key", !params.ephemeral_key.is_empty()),
        ("kem_ciphertext", !params.kem_ciphertext.is_empty()),
    ];
    validate_kdf_field_names(
        &params.algorithm,
        fields
            .into_iter()
            .filter_map(|(name, present)| present.then_some(name)),
    )
}

fn validate_json_kdf_fields(value: &serde_json::Value) -> std::result::Result<(), String> {
    let Some(kdf) = value.get("kdf").and_then(serde_json::Value::as_object) else {
        return Ok(());
    };
    let Some(algorithm) = kdf.get("algorithm").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    validate_kdf_field_names(
        algorithm,
        kdf.keys()
            .map(String::as_str)
            .filter(|field| *field != "algorithm"),
    )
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
        validate_kdf_fields(&self.kdf).map_err(Error::invalid_header)?;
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
/// On success, consumes exactly through the newline. Headers larger than
/// [`MAX_HEADER_SIZE`] are rejected without buffering the remaining input.
pub fn parse_header<R: BufRead>(r: &mut R) -> Result<Header> {
    let mut line = Vec::with_capacity(256);
    // read_until yields the delimiter; cap total bytes.
    let mut total = 0usize;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Err(Error::invalid_header("EOF before newline"));
        }

        // Only inspect and copy bytes that can still fit in the header. One
        // additional consumed byte is enough to detect overflow without
        // copying or buffering an arbitrarily large `fill_buf()` result.
        let room = MAX_HEADER_SIZE - total;
        let allowed = room.min(buf.len());
        if let Some(pos) = buf[..allowed].iter().position(|b| *b == b'\n') {
            let n = pos + 1;
            line.extend_from_slice(&buf[..n]);
            r.consume(n);
            break;
        }
        if buf.len() > room {
            r.consume(room + 1);
            return Err(Error::invalid_header(format!(
                "header exceeds maximum size of {} bytes",
                MAX_HEADER_SIZE
            )));
        }

        line.extend_from_slice(buf);
        total += buf.len();
        let n = buf.len();
        r.consume(n);
    }
    if line.len() > MAX_HEADER_SIZE {
        return Err(Error::invalid_header(format!(
            "header exceeds maximum size of {} bytes",
            MAX_HEADER_SIZE
        )));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&line).map_err(|e| Error::invalid_header(e.to_string()))?;
    validate_json_kdf_fields(&value).map_err(Error::invalid_header)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parse_header_stops_at_cap_for_large_newline_less_cursor() {
        let input = vec![b'x'; 32 * 1024 * 1024];
        let mut cursor = Cursor::new(input);

        let error = parse_header(&mut cursor).unwrap_err();

        assert!(matches!(error, Error::InvalidHeader(_)));
        assert_eq!(cursor.position() as usize, MAX_HEADER_SIZE + 1);
    }

    fn json_header(kdf: serde_json::Value) -> String {
        let mut header = serde_json::json!({
            "version": crate::VERSION,
            "algorithm": ALGORITHM_AES256_GCM_HKDF,
            "kdf": kdf,
        })
        .to_string();
        header.push('\n');
        header
    }

    #[test]
    fn parse_header_rejects_kdf_inappropriate_fields() {
        let valid = [
            json_header(serde_json::json!({"algorithm": KDF_NONE})),
            json_header(serde_json::json!({
                "algorithm": KDF_ARGON2ID,
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
                "time": 1,
                "memory": 1024,
                "threads": 1,
                "keylen": 32
            })),
            json_header(serde_json::json!({
                "algorithm": KDF_XWING,
                "kem_ciphertext": "AA=="
            })),
        ];
        for header in valid {
            assert!(
                parse_header(&mut Cursor::new(header.as_bytes())).is_ok(),
                "valid KDF fields were rejected"
            );
        }

        let invalid = [
            json_header(serde_json::json!({"algorithm": KDF_NONE, "keylen": 32})),
            json_header(serde_json::json!({"algorithm": KDF_NONE, "time": 0})),
            json_header(serde_json::json!({
                "algorithm": KDF_ARGON2ID,
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
                "time": 1,
                "memory": 1024,
                "threads": 1,
                "keylen": 32,
                "kem_ciphertext": "AA=="
            })),
            json_header(serde_json::json!({
                "algorithm": KDF_XWING,
                "kem_ciphertext": "AA==",
                "salt": "AA=="
            })),
            json_header(serde_json::json!({
                "algorithm": KDF_XWING,
                "kem_ciphertext": "AA==",
                "ephemeral_key": "AA=="
            })),
        ];
        let mut accepted = Vec::new();
        for (index, header) in invalid.iter().enumerate() {
            if parse_header(&mut Cursor::new(header.as_bytes())).is_ok() {
                accepted.push(index);
            }
        }
        assert!(
            accepted.is_empty(),
            "inappropriate KDF fields accepted in cases {accepted:?}"
        );
    }
}
