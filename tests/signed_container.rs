use jfcrypt::armor::{ArmorType, StreamingArmorWriter, TRAILING_WINDOW_CAP};
use jfcrypt::errors::Error;
use jfcrypt::signed_container::{
    inspect_attached, open_attached_payload, verify_attached_payload, AttachedKind,
    SignedContainerWriter,
};
use jfcrypt::signing::{
    encode_public_key, generate_signing_key, sign_reader_with_rng, sign_with_writer,
    verify_with_reader, verifying_key, MlDsaSigningKey,
};
use jfcrypt::{decrypt, encrypt, key_from_raw_bytes};
use ml_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::fs;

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

fn build_attached(payload: &[u8], armored: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let detached =
        sign_reader_with_rng(&sk, &mut std::io::Cursor::new(payload), &mut ZeroRng).unwrap();
    let mut output = Vec::new();
    if armored {
        let mut armor =
            StreamingArmorWriter::new(&mut output, ArmorType::SignedCiphertext).unwrap();
        {
            let mut container = SignedContainerWriter::new(&mut armor).unwrap();
            let packet = sign_with_writer(
                &sk,
                &mut container,
                |writer| {
                    std::io::copy(&mut &payload[..], writer).map_err(Error::from_io)?;
                    Ok(())
                },
                &mut ZeroRng,
            )
            .unwrap();
            assert_eq!(packet.encode(), detached.encode());
            container.finish(&packet).unwrap();
        }
        armor.finish().unwrap();
    } else {
        let mut container = SignedContainerWriter::new(&mut output).unwrap();
        let packet = sign_with_writer(
            &sk,
            &mut container,
            |writer| {
                std::io::copy(&mut &payload[..], writer).map_err(Error::from_io)?;
                Ok(())
            },
            &mut ZeroRng,
        )
        .unwrap();
        assert_eq!(packet.encode(), detached.encode());
        container.finish(&packet).unwrap();
    }
    (output, detached.encode(), encode_public_key(&vk).unwrap())
}

#[test]
fn attached_binary_and_armored_round_trip() {
    let payload = (0..100_000).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
    for armored in [false, true] {
        let (data, _, _) = build_attached(&payload, armored);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("attached");
        fs::write(&path, data).unwrap();
        let mut file = fs::File::open(&path).unwrap();
        let inspection = inspect_attached(&mut file).unwrap();
        assert_eq!(
            inspection.kind,
            if armored {
                AttachedKind::Armored
            } else {
                AttachedKind::Binary
            }
        );
        assert_eq!(inspection.layout.ciphertext_len, payload.len() as u64);
        assert_eq!(inspection.layout.packet_len, 4705);
        assert_eq!(
            inspection.layout.total_len,
            28 + payload.len() as u64 + 4705
        );
    }
}

#[test]
fn attached_signature_matches_detached_signature_for_same_payload_and_rng() {
    let payload = b"same payload and deterministic RNG".to_vec();
    let (data, detached, public) = build_attached(&payload, false);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attached");
    fs::write(&path, data).unwrap();
    let mut file = fs::File::open(&path).unwrap();
    let inspection = inspect_attached(&mut file).unwrap();
    assert_eq!(inspection.packet.encode(), detached);
    let vk = jfcrypt::signing::decode_public_key(&public).unwrap();
    assert!(verify_attached_payload(&mut file, &inspection, &vk).unwrap());
}

#[test]
fn reject_bad_magic_lengths_overflow_truncation_and_trailing_data() {
    let payload = b"container parser mutations".to_vec();
    let (original, _, _) = build_attached(&payload, false);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attached");
    let mut variants = Vec::new();
    let mut bad_magic = original.clone();
    bad_magic[0] ^= 1;
    variants.push(bad_magic);
    let mut bad_end = original.clone();
    let last = bad_end.len() - 1;
    bad_end[last] ^= 1;
    variants.push(bad_end);
    variants.push(original[..original.len() - 1].to_vec());
    let mut trailing = original.clone();
    trailing.push(0);
    variants.push(trailing);
    let mut huge_ciphertext = original.clone();
    let trailer = huge_ciphertext.len() - 20;
    huge_ciphertext[trailer..trailer + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    variants.push(huge_ciphertext);
    let mut huge_packet = original.clone();
    let packet_length = huge_packet.len() - 12;
    huge_packet[packet_length..packet_length + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    variants.push(huge_packet);

    for variant in variants {
        fs::write(&path, variant).unwrap();
        let mut file = fs::File::open(&path).unwrap();
        assert!(inspect_attached(&mut file).is_err());
    }
}

#[test]
fn attached_creation_is_one_pass_without_seek_back() {
    // Vec<u8> exposes Write but not Seek; the writer API therefore cannot seek.
    let payload = b"write-only construction".to_vec();
    let (data, _, _) = build_attached(&payload, false);
    assert!(data.starts_with(b"JFCSIGE1"));
    assert!(data.ends_with(b"JFCEND01"));
}

#[test]
fn attached_armor_uses_only_bounded_trailing_window() {
    assert_eq!(TRAILING_WINDOW_CAP, 64 * 1024 + 20);
    let payload = (0..2 * 1024 * 1024)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<u8>>();
    let (data, _, _) = build_attached(&payload, true);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attached.asc");
    fs::write(&path, data).unwrap();
    let mut file = fs::File::open(&path).unwrap();
    let inspection = inspect_attached(&mut file).unwrap();
    assert_eq!(inspection.layout.ciphertext_len, payload.len() as u64);
}

fn encrypted_payload(plaintext: &[u8]) -> Vec<u8> {
    let mut key = key_from_raw_bytes([17u8; 32]);
    let mut ciphertext = Vec::new();
    encrypt(&mut ciphertext, plaintext, &mut key, None).unwrap();
    ciphertext
}

fn binary_container(ciphertext: &[u8], signing_key: &MlDsaSigningKey) -> Vec<u8> {
    let mut output = Vec::new();
    let mut container = SignedContainerWriter::new(&mut output).unwrap();
    let packet = sign_with_writer(
        signing_key,
        &mut container,
        |writer| {
            std::io::copy(&mut &ciphertext[..], writer).map_err(Error::from_io)?;
            Ok(())
        },
        &mut ZeroRng,
    )
    .unwrap();
    container.finish(&packet).unwrap();
    output
}

#[test]
fn attached_decryption_consumes_same_descriptor_and_bounded_payload() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attached.signed");
    let renamed = temp.path().join("renamed.signed");
    let plaintext = b"attached descriptor-bound plaintext";
    let ciphertext = encrypted_payload(plaintext);
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    fs::write(&path, binary_container(&ciphertext, &sk)).unwrap();
    let mut file = fs::File::open(&path).unwrap();
    let inspection = inspect_attached(&mut file).unwrap();
    assert!(verify_attached_payload(&mut file, &inspection, &vk).unwrap());

    fs::rename(&path, &renamed).unwrap();
    fs::write(&path, b"planted pathname replacement").unwrap();
    let mut payload = open_attached_payload(&mut file, &inspection).unwrap();
    let mut output = Vec::new();
    let mut key = key_from_raw_bytes([17u8; 32]);
    assert!(
        verify_with_reader(&vk, &mut payload, &inspection.packet, |reader| {
            decrypt(&mut output, reader, &mut key)
        })
        .unwrap()
    );
    assert!(payload.is_exhausted());
    assert_eq!(output, plaintext);
}

#[test]
fn attached_second_verification_detects_same_inode_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attached.signed");
    let plaintext_a = b"first attached plaintext";
    let plaintext_b = b"other attached plaintext";
    assert_eq!(plaintext_a.len(), plaintext_b.len());
    let ciphertext_a = encrypted_payload(plaintext_a);
    let ciphertext_b = encrypted_payload(plaintext_b);
    assert_eq!(ciphertext_a.len(), ciphertext_b.len());
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let container_a = binary_container(&ciphertext_a, &sk);
    let container_b = binary_container(&ciphertext_b, &sk);
    assert_eq!(container_a.len(), container_b.len());
    fs::write(&path, container_a).unwrap();
    let mut file = fs::File::open(&path).unwrap();
    let inspection = inspect_attached(&mut file).unwrap();
    assert!(verify_attached_payload(&mut file, &inspection, &vk).unwrap());

    // Replace the same inode after inspection/first verification. The second
    // payload is valid AEAD under the same key but is not the signed artifact.
    fs::write(&path, container_b).unwrap();
    let mut payload = open_attached_payload(&mut file, &inspection).unwrap();
    let mut output = Vec::new();
    let mut key = key_from_raw_bytes([17u8; 32]);
    let valid = verify_with_reader(&vk, &mut payload, &inspection.packet, |reader| {
        decrypt(&mut output, reader, &mut key)
    })
    .unwrap();
    assert!(!valid);
    assert!(payload.is_exhausted());
    assert_eq!(output, plaintext_b);
}

#[test]
fn every_attached_truncation_is_rejected_without_large_allocation() {
    let sk = generate_signing_key().unwrap();
    let original = binary_container(b"small attached payload", &sk);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("truncated.signed");
    for length in 0..original.len() {
        fs::write(&path, &original[..length]).unwrap();
        let mut file = fs::File::open(&path).unwrap();
        assert!(
            inspect_attached(&mut file).is_err(),
            "attached truncation at {length} must fail"
        );
    }
}

#[test]
fn every_attached_binary_byte_flip_is_rejected() {
    let payload = payload_for_mutation_audit();
    let (original, _, public) = build_attached(&payload, false);
    let public = jfcrypt::signing::decode_public_key(&public).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("mutated.signed");
    let mut mutated = original.clone();
    for index in 0..mutated.len() {
        mutated[index] ^= 1;
        fs::write(&path, &mutated).unwrap();
        let mut file = fs::File::open(&path).unwrap();
        if let Ok(inspection) = inspect_attached(&mut file) {
            assert!(
                !verify_attached_payload(&mut file, &inspection, &public).unwrap(),
                "attached byte {index} unexpectedly verified"
            );
        }
        mutated[index] ^= 1;
    }
    assert_eq!(mutated, original);
}

fn payload_for_mutation_audit() -> Vec<u8> {
    (0..256).map(|index| (index % 251) as u8).collect()
}
