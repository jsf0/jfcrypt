//! Strict native armor for small jfcrypt signature and key packets.
//!
//! This is jfcrypt armor, not OpenPGP armor. Large attached containers use a
//! separate streaming decoder and must not be routed through this whole-input
//! helper.

use crate::errors::{Error, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::io::Read;

pub const ARMOR_LINE_WIDTH: usize = 64;
pub const MAX_ARMORED_PACKET: usize = 128 * 1024;
pub const MAX_ARMORED_PAYLOAD: usize = 64 * 1024;
pub const TRAILING_WINDOW_CAP: usize = 64 * 1024 + 20;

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

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Streaming canonical armor writer. It retains at most two payload bytes.
pub struct StreamingArmorWriter<'a, W: std::io::Write> {
    destination: &'a mut W,
    kind: ArmorType,
    carry: [u8; 2],
    carry_len: usize,
    column: usize,
    finished: bool,
}

impl<'a, W: std::io::Write> StreamingArmorWriter<'a, W> {
    pub fn new(destination: &'a mut W, kind: ArmorType) -> Result<Self> {
        std::io::Write::write_all(destination, kind.begin_line().as_bytes())?;
        Ok(Self {
            destination,
            kind,
            carry: [0; 2],
            carry_len: 0,
            column: 0,
            finished: false,
        })
    }

    fn emit(&mut self, encoded: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < encoded.len() {
            let count = (ARMOR_LINE_WIDTH - self.column).min(encoded.len() - offset);
            std::io::Write::write_all(self.destination, &encoded[offset..offset + count])?;
            self.column += count;
            offset += count;
            if self.column == ARMOR_LINE_WIDTH {
                std::io::Write::write_all(self.destination, b"\n")?;
                self.column = 0;
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Err(Error::invalid_armor("armor writer already finished"));
        }
        let final_group: Option<[u8; 4]> = if self.carry_len == 1 {
            let value = self.carry[0];
            Some([
                BASE64_ALPHABET[(value >> 2) as usize],
                BASE64_ALPHABET[((value & 0x03) << 4) as usize],
                b'=',
                b'=',
            ])
        } else if self.carry_len == 2 {
            let value = u16::from_be_bytes(self.carry);
            Some([
                BASE64_ALPHABET[((value >> 10) & 0x3f) as usize],
                BASE64_ALPHABET[((value >> 4) & 0x3f) as usize],
                BASE64_ALPHABET[((value << 2) & 0x3f) as usize],
                b'=',
            ])
        } else {
            None
        };
        if let Some(final_group) = final_group {
            self.emit(&final_group)?;
        }
        if self.column != 0 {
            std::io::Write::write_all(self.destination, b"\n")?;
            self.column = 0;
        }
        std::io::Write::write_all(self.destination, self.kind.end_line().as_bytes())?;
        std::io::Write::flush(self.destination)?;
        self.finished = true;
        Ok(())
    }
}

impl<W: std::io::Write> std::io::Write for StreamingArmorWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.finished {
            return Err(std::io::Error::other("write after armor finish"));
        }
        let mut offset = 0;
        let mut encoded = Vec::with_capacity(8192);
        while offset < data.len() {
            let group: [u8; 3] = if self.carry_len == 1 {
                if offset + 1 >= data.len() {
                    self.carry[1] = data[offset];
                    self.carry_len = 2;
                    offset += 1;
                    continue;
                }
                let group = [self.carry[0], data[offset], data[offset + 1]];
                self.carry_len = 0;
                offset += 2;
                group
            } else if self.carry_len == 2 {
                let group = [self.carry[0], self.carry[1], data[offset]];
                self.carry_len = 0;
                offset += 1;
                group
            } else if data.len() - offset >= 3 {
                let group = [data[offset], data[offset + 1], data[offset + 2]];
                offset += 3;
                group
            } else {
                self.carry_len = data.len() - offset;
                self.carry[..self.carry_len].copy_from_slice(&data[offset..]);
                offset = data.len();
                continue;
            };
            let value = ((group[0] as u32) << 16) | ((group[1] as u32) << 8) | group[2] as u32;
            encoded.extend_from_slice(&[
                BASE64_ALPHABET[((value >> 18) & 0x3f) as usize],
                BASE64_ALPHABET[((value >> 12) & 0x3f) as usize],
                BASE64_ALPHABET[((value >> 6) & 0x3f) as usize],
                BASE64_ALPHABET[(value & 0x3f) as usize],
            ]);
            if encoded.len() >= 8192 {
                self.emit(&encoded).map_err(std::io::Error::other)?;
                encoded.clear();
            }
        }
        if !encoded.is_empty() {
            self.emit(&encoded).map_err(std::io::Error::other)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(self.destination)
    }
}

/// Streaming strict armor decoder. Each internal block is at most 48 bytes.
pub struct StreamingArmorDecoder<R: std::io::Read> {
    reader: std::io::BufReader<R>,
    kind: ArmorType,
    block: Vec<u8>,
    offset: usize,
    ended: bool,
    final_block_seen: bool,
}

impl<R: std::io::Read> StreamingArmorDecoder<R> {
    pub fn new(reader: R, kind: ArmorType) -> Result<Self> {
        let mut reader = std::io::BufReader::with_capacity(8192, reader);
        let begin = read_capped_line(&mut reader)?;
        if begin != kind.begin_line().as_bytes() {
            return Err(Error::invalid_armor(
                "missing or mismatched streaming armor label",
            ));
        }
        Ok(Self {
            reader,
            kind,
            block: Vec::new(),
            offset: 0,
            ended: false,
            final_block_seen: false,
        })
    }

    fn read_block(&mut self) -> std::io::Result<usize> {
        if self.ended {
            return Ok(0);
        }
        let line = read_capped_line(&mut self.reader).map_err(std::io::Error::other)?;
        if line.is_empty() {
            return Err(std::io::Error::other("EOF before armor end label"));
        }
        if line == self.kind.end_line().as_bytes() {
            let mut trailing = [0u8; 1];
            if self.reader.read(&mut trailing)? != 0 {
                return Err(std::io::Error::other(
                    "trailing content after armor end label",
                ));
            }
            self.ended = true;
            return Ok(0);
        }
        if self.final_block_seen {
            return Err(std::io::Error::other(
                "non-final padded or short armor line",
            ));
        }
        if !line.ends_with(b"\n") || line.len() < 2 || line.len() > ARMOR_LINE_WIDTH + 1 {
            return Err(std::io::Error::other("invalid streaming armor line"));
        }
        let encoded = &line[..line.len() - 1];
        if encoded.len() < ARMOR_LINE_WIDTH || encoded.contains(&b'=') {
            self.final_block_seen = true;
        }
        self.block = B64.decode(encoded).map_err(std::io::Error::other)?;
        if B64.encode(&self.block).as_bytes() != encoded {
            return Err(std::io::Error::other("noncanonical streaming base64"));
        }
        self.offset = 0;
        Ok(self.block.len())
    }
}

impl<R: std::io::Read> std::io::Read for StreamingArmorDecoder<R> {
    fn read(&mut self, destination: &mut [u8]) -> std::io::Result<usize> {
        if destination.is_empty() {
            return Ok(0);
        }
        while self.offset == self.block.len() {
            if self.read_block()? == 0 {
                return Ok(0);
            }
        }
        let count = destination.len().min(self.block.len() - self.offset);
        destination[..count].copy_from_slice(&self.block[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

fn read_capped_line<R: std::io::Read>(reader: &mut std::io::BufReader<R>) -> Result<Vec<u8>> {
    let mut line = Vec::with_capacity(ARMOR_LINE_WIDTH + 1);
    loop {
        let mut byte = [0u8; 1];
        let count = reader.read(&mut byte)?;
        if count == 0 {
            return Ok(line);
        }
        line.push(byte[0]);
        if line.len() > ARMOR_LINE_WIDTH + 1 {
            return Err(Error::invalid_armor("armor line exceeds 64 columns"));
        }
        if byte[0] == b'\n' {
            return Ok(line);
        }
    }
}
