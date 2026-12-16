//! Attached signed-ciphertext envelope v1.

use crate::armor::{ArmorType, StreamingArmorDecoder, TRAILING_WINDOW_CAP};
use crate::errors::{Error, Result};
use crate::signature_format::{decode_detached_signature, DetachedSignature, DETACHED_PACKET_CAP};
use crate::signing::{verify_reader, MlDsaVerifyingKey};
use std::fs;
use std::io::{Read, Seek, Write};

pub const ATTACHED_MAGIC: &[u8; 8] = b"JFCSIGE1";
pub const ATTACHED_END: &[u8; 8] = b"JFCEND01";
pub const ATTACHED_TRAILER_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedLayout {
    pub ciphertext_len: u64,
    pub packet_len: u32,
    pub total_len: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachedKind {
    Binary,
    Armored,
}

#[derive(Debug)]
pub struct AttachedInspection {
    pub kind: AttachedKind,
    pub layout: AttachedLayout,
    pub packet: DetachedSignature,
}

pub struct SignedContainerWriter<'a, W: Write> {
    destination: &'a mut W,
    ciphertext_len: u64,
    finished: bool,
}

impl<'a, W: Write> SignedContainerWriter<'a, W> {
    pub fn new(destination: &'a mut W) -> Result<Self> {
        destination.write_all(ATTACHED_MAGIC)?;
        Ok(Self {
            destination,
            ciphertext_len: 0,
            finished: false,
        })
    }

    pub fn finish(&mut self, packet: &DetachedSignature) -> Result<()> {
        if self.finished {
            return Err(Error::invalid_signature_packet(
                "attached writer already finished",
            ));
        }
        let packet = packet.encode();
        let packet_len = u32::try_from(packet.len())
            .map_err(|_| Error::invalid_signature_packet("attached packet length overflow"))?;
        self.destination.write_all(&packet)?;
        self.destination
            .write_all(&self.ciphertext_len.to_be_bytes())?;
        self.destination.write_all(&packet_len.to_be_bytes())?;
        self.destination.write_all(ATTACHED_END)?;
        self.destination.flush()?;
        self.finished = true;
        Ok(())
    }
}

impl<W: Write> Write for SignedContainerWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.finished {
            return Err(std::io::Error::other(
                "write after attached container finish",
            ));
        }
        let accepted = self.destination.write(data)?;
        self.ciphertext_len = self
            .ciphertext_len
            .checked_add(accepted as u64)
            .ok_or_else(|| std::io::Error::other("attached ciphertext length overflow"))?;
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.destination.flush()
    }
}

pub struct BoundedReader<R: Read> {
    source: R,
    remaining: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(source: R, remaining: u64) -> Self {
        Self { source, remaining }
    }

    pub fn is_exhausted(&self) -> bool {
        self.remaining == 0
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, destination: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || destination.is_empty() {
            return Ok(0);
        }
        let count = destination
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let accepted = self.source.read(&mut destination[..count])?;
        self.remaining -= accepted as u64;
        Ok(accepted)
    }
}

pub type AttachedPayloadReader<'a> = BoundedReader<Box<dyn Read + 'a>>;

pub fn open_attached_payload<'a>(
    file: &'a mut fs::File,
    inspection: &AttachedInspection,
) -> Result<AttachedPayloadReader<'a>> {
    file.rewind()?;
    let mut decoder: Box<dyn Read + 'a> = match inspection.kind {
        AttachedKind::Binary => Box::new(file),
        AttachedKind::Armored => Box::new(StreamingArmorDecoder::new(
            file,
            ArmorType::SignedCiphertext,
        )?),
    };
    let mut magic = [0u8; 8];
    decoder.read_exact(&mut magic)?;
    if &magic != ATTACHED_MAGIC {
        return Err(Error::invalid_signature_packet("bad attached magic"));
    }
    Ok(BoundedReader::new(
        decoder,
        inspection.layout.ciphertext_len,
    ))
}

pub fn verify_attached_payload(
    file: &mut fs::File,
    inspection: &AttachedInspection,
    public_key: &MlDsaVerifyingKey,
) -> Result<bool> {
    let mut payload = open_attached_payload(file, inspection)?;
    let valid = verify_reader(public_key, &mut payload, &inspection.packet)?;
    Ok(valid && payload.is_exhausted())
}

pub fn inspect_attached(file: &mut fs::File) -> Result<AttachedInspection> {
    file.rewind()?;
    let mut prefix = [0u8; 8];
    file.read_exact(&mut prefix)?;
    if &prefix == ATTACHED_MAGIC {
        inspect_binary(file)
    } else if prefix.starts_with(b"-----BEG") {
        inspect_armored(file)
    } else {
        Err(Error::invalid_signature_packet(
            "input is not an attached signed container",
        ))
    }
}

fn inspect_binary(file: &mut fs::File) -> Result<AttachedInspection> {
    let total_len = file.seek(std::io::SeekFrom::End(0))?;
    if total_len < (8 + ATTACHED_TRAILER_LEN) as u64 {
        return Err(Error::invalid_signature_packet(
            "attached container too short",
        ));
    }
    file.seek(std::io::SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if &magic != ATTACHED_MAGIC {
        return Err(Error::invalid_signature_packet("bad attached magic"));
    }
    file.seek(std::io::SeekFrom::Start(
        total_len - ATTACHED_TRAILER_LEN as u64,
    ))?;
    let mut trailer = [0u8; ATTACHED_TRAILER_LEN];
    file.read_exact(&mut trailer)?;
    let layout = parse_layout(total_len, &trailer)?;
    let packet_offset = 8u64
        .checked_add(layout.ciphertext_len)
        .ok_or_else(|| Error::invalid_signature_packet("packet offset overflow"))?;
    file.seek(std::io::SeekFrom::Start(packet_offset))?;
    let mut packet_bytes = vec![0u8; layout.packet_len as usize];
    file.read_exact(&mut packet_bytes)?;
    let packet = decode_detached_signature(&packet_bytes)?;
    Ok(AttachedInspection {
        kind: AttachedKind::Binary,
        layout,
        packet,
    })
}

fn inspect_armored(file: &mut fs::File) -> Result<AttachedInspection> {
    file.rewind()?;
    let mut decoder = StreamingArmorDecoder::new(file, ArmorType::SignedCiphertext)?;
    let mut window = TrailingWindow::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = decoder.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        window.absorb(&buffer[..count])?;
    }
    let ordered = window.ordered();
    if window.prefix != ATTACHED_MAGIC || ordered.len() < ATTACHED_TRAILER_LEN {
        return Err(Error::invalid_signature_packet(
            "invalid armored attached container",
        ));
    }
    let trailer = &ordered[ordered.len() - ATTACHED_TRAILER_LEN..];
    let layout = parse_layout(window.total_len, trailer)?;
    let packet_len = layout.packet_len as usize;
    let packet_end = ordered.len() - ATTACHED_TRAILER_LEN;
    let packet_start = packet_end
        .checked_sub(packet_len)
        .ok_or_else(|| Error::invalid_signature_packet("packet outside trailing window"))?;
    let packet = decode_detached_signature(&ordered[packet_start..packet_end])?;
    Ok(AttachedInspection {
        kind: AttachedKind::Armored,
        layout,
        packet,
    })
}

fn parse_layout(total_len: u64, trailer: &[u8]) -> Result<AttachedLayout> {
    if trailer.len() != ATTACHED_TRAILER_LEN || &trailer[12..] != ATTACHED_END {
        return Err(Error::invalid_signature_packet("bad attached trailer"));
    }
    let ciphertext_len = u64::from_be_bytes(trailer[..8].try_into().expect("eight bytes"));
    let packet_len = u32::from_be_bytes(trailer[8..12].try_into().expect("four bytes"));
    if packet_len as usize > DETACHED_PACKET_CAP {
        return Err(Error::invalid_signature_packet(
            "attached packet exceeds cap",
        ));
    }
    let expected = (ATTACHED_TRAILER_LEN as u64 + 8)
        .checked_add(ciphertext_len)
        .and_then(|value| value.checked_add(packet_len as u64))
        .ok_or_else(|| Error::invalid_signature_packet("attached length overflow"))?;
    if expected != total_len {
        return Err(Error::invalid_signature_packet("attached length mismatch"));
    }
    Ok(AttachedLayout {
        ciphertext_len,
        packet_len,
        total_len,
    })
}

struct TrailingWindow {
    data: Vec<u8>,
    start: usize,
    len: usize,
    total_len: u64,
    prefix: Vec<u8>,
}

impl TrailingWindow {
    fn new() -> Self {
        Self {
            data: vec![0; TRAILING_WINDOW_CAP],
            start: 0,
            len: 0,
            total_len: 0,
            prefix: Vec::with_capacity(8),
        }
    }

    fn absorb(&mut self, bytes: &[u8]) -> Result<()> {
        self.total_len = self
            .total_len
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::invalid_signature_packet("decoded length overflow"))?;
        if self.prefix.len() < 8 {
            let count = (8 - self.prefix.len()).min(bytes.len());
            self.prefix.extend_from_slice(&bytes[..count]);
        }
        for byte in bytes {
            if self.len < TRAILING_WINDOW_CAP {
                let index = (self.start + self.len) % TRAILING_WINDOW_CAP;
                self.data[index] = *byte;
                self.len += 1;
            } else {
                self.data[self.start] = *byte;
                self.start = (self.start + 1) % TRAILING_WINDOW_CAP;
            }
        }
        Ok(())
    }

    fn ordered(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.len);
        output.extend_from_slice(
            &self.data[self.start..self.start + self.len.min(TRAILING_WINDOW_CAP - self.start)],
        );
        if output.len() < self.len {
            output.extend_from_slice(&self.data[..self.len - output.len()]);
        }
        output
    }
}
