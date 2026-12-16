//! Strict native armor for small jfcrypt signature and key packets.
//!
//! This is jfcrypt armor, not OpenPGP armor. Large attached containers use a
//! separate streaming decoder and must not be routed through this whole-input
//! helper.

use crate::errors::{Error, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

pub const ARMOR_LINE_WIDTH: usize = 64;
pub const MAX_ARMORED_PACKET: usize = 128 * 1024;
pub const MAX_ARMORED_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorType {
    Signature,
    SignedCiphertext,
    PublicKey,
    PrivateKey,
}

impl ArmorType {
    fn label(self) -> &'static str {
        match self {
            Self::Signature => "JFCRYPT SIGNATURE",
            Self::SignedCiphertext => "JFCRYPT SIGNED CIPHERTEXT",
            Self::PublicKey => "JFCRYPT PUBLIC KEY",
            Self::PrivateKey => "JFCRYPT PRIVATE KEY",
        }
    }

    fn begin_line(self) -> String {
        format!("-----BEGIN {}-----\n", self.label())
    }

    fn end_line(self) -> String {
        format!("-----END {}-----\n", self.label())
    }
}

/// Encode one small packet using canonical padded base64 and 64-byte lines.
pub fn armor_encode(kind: ArmorType, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.is_empty() {
        return Err(Error::invalid_armor("empty armored payload"));
    }
    if payload.len() > MAX_ARMORED_PAYLOAD {
        return Err(Error::invalid_armor("armored payload exceeds 64 KiB cap"));
    }
    let encoded = B64.encode(payload);
    let begin = kind.begin_line();
    let end = kind.end_line();
    let line_count = encoded.len().div_ceil(ARMOR_LINE_WIDTH);
    let mut output = Vec::with_capacity(begin.len() + encoded.len() + line_count + end.len());
    output.extend_from_slice(begin.as_bytes());
    for offset in (0..encoded.len()).step_by(ARMOR_LINE_WIDTH) {
        let end_offset = (offset + ARMOR_LINE_WIDTH).min(encoded.len());
        output.extend_from_slice(&encoded.as_bytes()[offset..end_offset]);
        output.push(b'\n');
    }
    output.extend_from_slice(end.as_bytes());
    if output.len() > MAX_ARMORED_PACKET {
        return Err(Error::invalid_armor("armored packet exceeds 128 KiB cap"));
    }
    Ok(output)
}

/// Decode exactly one canonical small armored packet, requiring exact EOF.
pub fn armor_decode(kind: ArmorType, armored: &[u8]) -> Result<Vec<u8>> {
    if armored.len() > MAX_ARMORED_PACKET {
        return Err(Error::invalid_armor("armored packet exceeds 128 KiB cap"));
    }
    if !armored.is_ascii() {
        return Err(Error::invalid_armor("armor must contain ASCII only"));
    }
    let begin = kind.begin_line();
    let end = kind.end_line();
    if !armored.starts_with(begin.as_bytes()) || !armored.ends_with(end.as_bytes()) {
        return Err(Error::invalid_armor("missing or mismatched armor label"));
    }
    let body = &armored[begin.len()..armored.len() - end.len()];
    if body.is_empty() || !body.ends_with(b"\n") {
        return Err(Error::invalid_armor("missing base64 body"));
    }
    let lines = &body[..body.len() - 1];
    let mut encoded = Vec::with_capacity(lines.len());
    let mut offset = 0;
    while offset < lines.len() {
        let remaining = &lines[offset..];
        let line_len = remaining
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(remaining.len());
        let line = &remaining[..line_len];
        if line.is_empty() || line.len() > ARMOR_LINE_WIDTH {
            return Err(Error::invalid_armor("invalid base64 line length"));
        }
        if offset + line_len < lines.len() && line.len() != ARMOR_LINE_WIDTH {
            return Err(Error::invalid_armor(
                "non-final base64 line is not 64 columns",
            ));
        }
        encoded.extend_from_slice(line);
        offset += line_len;
        if offset < lines.len() {
            if lines[offset] != b'\n' {
                return Err(Error::invalid_armor("invalid base64 line ending"));
            }
            offset += 1;
        }
    }
    let payload = B64
        .decode(encoded)
        .map_err(|error| Error::invalid_armor(format!("invalid base64: {error}")))?;
    if armor_encode(kind, &payload)? != armored {
        return Err(Error::invalid_armor("noncanonical armor encoding"));
    }
    Ok(payload)
}
