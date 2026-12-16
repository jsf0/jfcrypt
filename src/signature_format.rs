//! Strict, allocation-bounded detached ML-DSA signature packets.

use crate::errors::{Error, Result};
use std::io::Read;

pub const DETACHED_MAGIC: &[u8; 8] = b"JFCSIG01";
pub const DETACHED_PACKET_CAP: usize = 64 * 1024;
pub const DETACHED_PREFIX_LEN: usize = 78;
pub const ML_DSA_87_SIGNATURE_LEN: u32 = 4627;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SPKI_OID: &str = "2.16.840.1.101.3.4.3.19";
pub const SIGNATURE_CONTEXT: &[u8] = b"jfcrypt.ciphertext-signature.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureSuite {
    MlDsa87,
}

impl SignatureSuite {
    pub fn from_id(id: u16) -> Result<Self> {
        match id {
            1 => Ok(Self::MlDsa87),
            other => Err(Error::UnsupportedSignatureSuite(other)),
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Self::MlDsa87 => 1,
        }
    }

    pub fn signature_len(self) -> u32 {
        match self {
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_LEN,
        }
    }

    pub fn spki_oid(self) -> &'static str {
        match self {
            Self::MlDsa87 => ML_DSA_87_SPKI_OID,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    suite: SignatureSuite,
    key_id: [u8; 64],
    signature: Vec<u8>,
}

impl DetachedSignature {
    pub fn new(suite: SignatureSuite, key_id: [u8; 64], signature: Vec<u8>) -> Result<Self> {
        if signature.len() != suite.signature_len() as usize {
            return Err(Error::invalid_signature_packet(
                "signature length does not match suite",
            ));
        }
        Ok(Self {
            suite,
            key_id,
            signature,
        })
    }

    pub fn suite(&self) -> SignatureSuite {
        self.suite
    }

    pub fn key_id(&self) -> &[u8; 64] {
        &self.key_id
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(DETACHED_PREFIX_LEN + self.signature.len());
        output.extend_from_slice(DETACHED_MAGIC);
        output.extend_from_slice(&self.suite.id().to_be_bytes());
        output.extend_from_slice(&self.key_id);
        output.extend_from_slice(&self.suite.signature_len().to_be_bytes());
        output.extend_from_slice(&self.signature);
        output
    }
}

/// Decode one packet from an in-memory byte slice, requiring exact EOF.
pub fn decode_detached_signature(data: &[u8]) -> Result<DetachedSignature> {
    if data.len() > DETACHED_PACKET_CAP {
        return Err(Error::invalid_signature_packet("packet exceeds 64 KiB cap"));
    }
    if data.len() < DETACHED_PREFIX_LEN {
        return Err(Error::invalid_signature_packet("truncated packet prefix"));
    }
    if data[..8] != DETACHED_MAGIC[..] {
        return Err(Error::invalid_signature_packet("bad packet magic"));
    }
    let suite = SignatureSuite::from_id(u16::from_be_bytes([data[8], data[9]]))?;
    let declared_len = u32::from_be_bytes([data[74], data[75], data[76], data[77]]);
    if declared_len != suite.signature_len() {
        return Err(Error::invalid_signature_packet(
            "declared signature length does not match suite",
        ));
    }
    let expected_len = DETACHED_PREFIX_LEN + declared_len as usize;
    if data.len() != expected_len {
        return Err(Error::invalid_signature_packet(
            "packet is truncated or has trailing bytes",
        ));
    }
    let mut key_id = [0u8; 64];
    key_id.copy_from_slice(&data[10..74]);
    DetachedSignature::new(suite, key_id, data[DETACHED_PREFIX_LEN..].to_vec())
}

/// Read at most cap+1 bytes and decode exactly one detached packet.
pub fn read_detached_signature<R: Read>(reader: &mut R) -> Result<DetachedSignature> {
    let mut limited = Read::take(reader, (DETACHED_PACKET_CAP + 1) as u64);
    let mut data = Vec::with_capacity(DETACHED_PREFIX_LEN + ML_DSA_87_SIGNATURE_LEN as usize);
    limited.read_to_end(&mut data)?;
    decode_detached_signature(&data)
}
