use jfcrypt::errors::Error;
use jfcrypt::signature_format::{
    DetachedSignature, SignatureSuite, DETACHED_PREFIX_LEN, SIGNATURE_CONTEXT,
};
use jfcrypt::signing::{
    generate_signing_key, sign_reader, sign_reader_with_rng, sign_with_writer, signing_key_id,
    verify_reader, verify_reader_with_context, verifying_key, SignatureTeeWriter,
};
use ml_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::io::{self, Cursor, Read, Write};

struct ZeroRng;

impl TryRng for ZeroRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        destination.fill(0);
        Ok(())
    }
}

impl TryCryptoRng for ZeroRng {}

struct ChunkReader<'a> {
    data: &'a [u8],
    offset: usize,
    chunk: usize,
}

impl<'a> ChunkReader<'a> {
    fn new(data: &'a [u8], chunk: usize) -> Self {
        Self {
            data,
            offset: 0,
            chunk,
        }
    }
}

impl<'a> Read for ChunkReader<'a> {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.data.len() || destination.is_empty() {
            return Ok(0);
        }
        let count = self
            .chunk
            .min(destination.len())
            .min(self.data.len() - self.offset);
        destination[..count].copy_from_slice(&self.data[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

struct PartialWriter<'a> {
    inner: &'a mut Vec<u8>,
    max_write: usize,
}

impl<'a> Write for PartialWriter<'a> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = data.len().min(self.max_write);
        self.inner.extend_from_slice(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("deliberate writer failure"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct GeneratedReader {
    remaining: u64,
}

impl Read for GeneratedReader {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let count = destination.len().min(self.remaining as usize);
        destination[..count].fill(0x5a);
        self.remaining -= count as u64;
        Ok(count)
    }
}

fn payload(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

#[test]
fn sign_and_verify_empty_and_multisegment_inputs() {
    for length in [0, 1, 3 * 1024 * 1024 + 17] {
        let data = payload(length);
        let sk = generate_signing_key().unwrap();
        let vk = verifying_key(&sk);
        let packet = sign_reader(&sk, &mut Cursor::new(&data)).unwrap();
        assert_eq!(packet.suite(), SignatureSuite::MlDsa87);
        assert_eq!(packet.key_id(), &signing_key_id(&vk).unwrap());
        assert_eq!(
            packet.encode().len(),
            DETACHED_PREFIX_LEN + packet.signature().len()
        );
        assert!(verify_reader(&vk, &mut Cursor::new(&data), &packet).unwrap());
    }
}

#[test]
fn deterministic_one_shot_matches_random_chunk_boundaries() {
    let sk = generate_signing_key().unwrap();
    for length in [0, 1, 31, 32, 63, 64, 65, 8191, 8192, 8193] {
        let data = payload(length);
        let direct = sk
            .expanded_key()
            .sign_deterministic(&data, SIGNATURE_CONTEXT)
            .unwrap();
        for chunk in [1, 7, 31, 64, 4096, 8192] {
            let packet =
                sign_reader_with_rng(&sk, &mut ChunkReader::new(&data, chunk), &mut ZeroRng)
                    .unwrap();
            assert_eq!(
                packet.signature(),
                direct.encode().to_vec(),
                "length {length}, chunk {chunk}"
            );
        }
    }
}

#[test]
fn verify_rejects_bitflip_truncate_append_and_reorder() {
    let data = payload(2 * 1024 * 1024 + 99);
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let packet = sign_reader(&sk, &mut Cursor::new(&data)).unwrap();

    let mut flipped = data.clone();
    flipped[12345] ^= 1;
    assert!(!verify_reader(&vk, &mut Cursor::new(&flipped), &packet).unwrap());
    assert!(!verify_reader(&vk, &mut Cursor::new(&data[..data.len() - 1]), &packet).unwrap());

    let mut appended = data.clone();
    appended.push(0);
    assert!(!verify_reader(&vk, &mut Cursor::new(&appended), &packet).unwrap());

    let mut reordered = data.clone();
    let midpoint = reordered.len() / 2;
    reordered[..midpoint].reverse();
    assert!(!verify_reader(&vk, &mut Cursor::new(&reordered), &packet).unwrap());

    let mut bad_signature = packet.signature().to_vec();
    bad_signature[100] ^= 1;
    let bad_packet =
        DetachedSignature::new(SignatureSuite::MlDsa87, *packet.key_id(), bad_signature).unwrap();
    assert!(!verify_reader(&vk, &mut Cursor::new(&data), &bad_packet).unwrap());
}

#[test]
fn wrong_context_and_wrong_key_fail() {
    let data = b"context binding".to_vec();
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let packet = sign_reader(&sk, &mut Cursor::new(&data)).unwrap();
    assert!(
        !verify_reader_with_context(&vk, &mut Cursor::new(&data), &packet, b"wrong context")
            .unwrap()
    );

    let other = generate_signing_key().unwrap();
    assert!(!verify_reader(&verifying_key(&other), &mut Cursor::new(&data), &packet).unwrap());
}

#[test]
fn partial_writer_hashes_only_bytes_actually_written() {
    let data = payload(8193);
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let mut output = Vec::new();
    let mut partial = PartialWriter {
        inner: &mut output,
        max_write: 3,
    };
    let mu = vk
        .compute_mu(
            |shake| {
                let mut tee = SignatureTeeWriter::new(&mut partial, shake);
                std::io::copy(&mut &data[..], &mut tee).map_err(|_| ml_dsa::Error::new())?;
                Ok(())
            },
            SIGNATURE_CONTEXT,
        )
        .unwrap();
    let streamed = sk
        .expanded_key()
        .sign_mu_randomized(&mu, &mut ZeroRng)
        .unwrap();
    let direct = sk
        .expanded_key()
        .sign_deterministic(&data, SIGNATURE_CONTEXT)
        .unwrap();
    assert_eq!(streamed.encode(), direct.encode());
    assert_eq!(output, data);
}

#[test]
fn sign_with_writer_matches_sign_existing_verification() {
    let data = payload(100_000);
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let mut output = Vec::new();
    let packet = sign_with_writer(
        &sk,
        &mut output,
        |tee| {
            std::io::copy(&mut &data[..], tee).map_err(Error::from_io)?;
            Ok(())
        },
        &mut ZeroRng,
    )
    .unwrap();
    assert!(verify_reader(&vk, &mut Cursor::new(&output), &packet).unwrap());
}

#[test]
fn sign_with_writer_preserves_original_io_error() {
    let data = b"writer error preservation".to_vec();
    let sk = generate_signing_key().unwrap();
    let result = sign_with_writer(
        &sk,
        &mut FailingWriter,
        |tee| {
            std::io::copy(&mut &data[..], tee).map_err(Error::from_io)?;
            Ok(())
        },
        &mut ZeroRng,
    );
    match result {
        Err(Error::Io(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::Other);
            assert!(error.to_string().contains("deliberate writer failure"));
        }
        other => panic!("expected original writer error, got {other:?}"),
    }
}

#[test]
fn large_stream_does_not_retain_chunks() {
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let mut generated = GeneratedReader {
        remaining: 64 * 1024 * 1024,
    };
    let packet = sign_reader(&sk, &mut generated).unwrap();
    assert_eq!(generated.remaining, 0);
    let mut replay = GeneratedReader {
        remaining: 64 * 1024 * 1024,
    };
    assert!(verify_reader(&vk, &mut replay, &packet).unwrap());
    assert_eq!(replay.remaining, 0);
}

#[test]
#[ignore = "explicit 1 GiB RSS probe; run with --ignored"]
fn one_gib_stream_probe() {
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let packet = sign_reader(
        &sk,
        &mut GeneratedReader {
            remaining: 1024 * 1024 * 1024,
        },
    )
    .unwrap();
    assert!(verify_reader(
        &vk,
        &mut GeneratedReader {
            remaining: 1024 * 1024 * 1024
        },
        &packet
    )
    .unwrap());
}
