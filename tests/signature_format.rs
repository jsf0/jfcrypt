use jfcrypt::errors::Error;
use jfcrypt::signature_format::{
    read_detached_signature, DetachedSignature, SignatureSuite, DETACHED_PACKET_CAP,
    DETACHED_PREFIX_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_SPKI_OID,
};
use std::io::Cursor;

fn key_id() -> [u8; 64] {
    let mut bytes = [0u8; 64];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    bytes
}

fn signature() -> Vec<u8> {
    (0..ML_DSA_87_SIGNATURE_LEN)
        .map(|index| (index % 251) as u8)
        .collect()
}

fn valid_packet() -> DetachedSignature {
    DetachedSignature::new(SignatureSuite::MlDsa87, key_id(), signature()).unwrap()
}

#[test]
fn suite_metadata_is_exact() {
    let suite = SignatureSuite::MlDsa87;
    assert_eq!(suite.id(), 1);
    assert_eq!(suite.signature_len(), 4627);
    assert_eq!(suite.public_key_len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(suite.spki_oid(), ML_DSA_87_SPKI_OID);
    assert_eq!(ML_DSA_87_SPKI_OID, "2.16.840.1.101.3.4.3.19");
    assert_eq!(DETACHED_PREFIX_LEN, 78);
}

#[test]
fn round_trip_ml_dsa_87_packet() {
    let packet = valid_packet();
    let encoded = packet.encode();
    assert_eq!(
        encoded.len(),
        DETACHED_PREFIX_LEN + ML_DSA_87_SIGNATURE_LEN as usize
    );
    assert_eq!(&encoded[..8], b"JFCSIG01");
    assert_eq!(&encoded[8..10], &[0, 1]);
    assert_eq!(&encoded[10..74], &key_id());
    assert_eq!(&encoded[74..78], &ML_DSA_87_SIGNATURE_LEN.to_be_bytes());

    let decoded = read_detached_signature(&mut Cursor::new(&encoded)).unwrap();
    assert_eq!(decoded.suite(), SignatureSuite::MlDsa87);
    assert_eq!(decoded.key_id(), &key_id());
    assert_eq!(decoded.signature(), signature());
}

#[test]
fn reject_bad_magic_and_unknown_suite() {
    let mut bad_magic = valid_packet().encode();
    bad_magic[0] ^= 1;
    assert!(matches!(
        read_detached_signature(&mut Cursor::new(&bad_magic)),
        Err(Error::InvalidSignaturePacket(_))
    ));

    let mut unknown_suite = valid_packet().encode();
    unknown_suite[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        read_detached_signature(&mut Cursor::new(&unknown_suite)),
        Err(Error::UnsupportedSignatureSuite(2))
    ));
}

#[test]
fn reject_wrong_signature_length_for_suite() {
    let mut encoded = valid_packet().encode();
    encoded[74..78].copy_from_slice(&(ML_DSA_87_SIGNATURE_LEN - 1).to_be_bytes());
    assert!(matches!(
        read_detached_signature(&mut Cursor::new(&encoded)),
        Err(Error::InvalidSignaturePacket(_))
    ));
}

#[test]
fn reject_truncated_and_trailing_packet_bytes() {
    let encoded = valid_packet().encode();
    for length in [0, 1, 7, 8, 9, 77, 78, encoded.len() - 1] {
        assert!(
            read_detached_signature(&mut Cursor::new(&encoded[..length])).is_err(),
            "truncation at {length} must fail"
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(matches!(
        read_detached_signature(&mut Cursor::new(&trailing)),
        Err(Error::InvalidSignaturePacket(_))
    ));
}

#[test]
fn reject_over_cap_packet_before_allocation() {
    let oversized = vec![0u8; DETACHED_PACKET_CAP + 1];
    assert!(matches!(
        read_detached_signature(&mut Cursor::new(&oversized)),
        Err(Error::InvalidSignaturePacket(_))
    ));
}

#[test]
fn constructor_rejects_wrong_lengths() {
    assert!(DetachedSignature::new(SignatureSuite::MlDsa87, key_id(), vec![0; 12]).is_err());
    assert!(SignatureSuite::from_id(0).is_err());
    assert_eq!(SignatureSuite::from_id(1).unwrap(), SignatureSuite::MlDsa87);
}

#[test]
fn every_truncation_and_deterministic_random_packet_is_rejected() {
    let encoded = valid_packet().encode();
    for length in 0..encoded.len() {
        assert!(
            read_detached_signature(&mut Cursor::new(&encoded[..length])).is_err(),
            "truncation at {length} must fail"
        );
    }

    let mut state = 0x6a09e667f3bcc909u64;
    for length in [
        0,
        1,
        77,
        78,
        100,
        4705,
        DETACHED_PACKET_CAP,
        DETACHED_PACKET_CAP + 1,
    ] {
        let mut random = vec![0u8; length];
        for byte in &mut random {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        assert!(read_detached_signature(&mut Cursor::new(&random)).is_err());
    }
}
