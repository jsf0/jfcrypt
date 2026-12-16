use jfcrypt::armor::{
    armor_decode, armor_encode, ArmorType, StreamingArmorDecoder, StreamingArmorWriter,
};
use std::io::Read;

#[test]
fn armor_round_trip_signature() {
    let data: Vec<u8> = (0..4627).map(|index| (index % 251) as u8).collect();
    let encoded = armor_encode(ArmorType::Signature, &data).unwrap();
    assert!(encoded.starts_with(b"-----BEGIN JFCRYPT SIGNATURE-----\n"));
    assert!(encoded.ends_with(b"-----END JFCRYPT SIGNATURE-----\n"));
    let decoded = armor_decode(ArmorType::Signature, &encoded).unwrap();
    assert_eq!(decoded, data);
}

#[test]
fn armor_rejects_noncanonical_and_malformed_input() {
    let data = b"signature bytes";
    let encoded = armor_encode(ArmorType::Signature, data).unwrap();

    let mut wrong_label = encoded.clone();
    wrong_label[10] = b'X';
    assert!(armor_decode(ArmorType::Signature, &wrong_label).is_err());
    assert!(armor_decode(ArmorType::PublicKey, &encoded).is_err());

    let mut trailing = encoded.clone();
    trailing.push(b'\n');
    assert!(armor_decode(ArmorType::Signature, &trailing).is_err());

    let mut non_ascii = encoded.clone();
    non_ascii[30] = 0xff;
    assert!(armor_decode(ArmorType::Signature, &non_ascii).is_err());

    let body = b"-----BEGIN JFCRYPT SIGNATURE-----\n!!!!\n-----END JFCRYPT SIGNATURE-----\n";
    assert!(armor_decode(ArmorType::Signature, body).is_err());

    let rewrapped =
        b"-----BEGIN JFCRYPT SIGNATURE-----\nsg\n nature:\n-----END JFCRYPT SIGNATURE-----\n";
    assert!(armor_decode(ArmorType::Signature, rewrapped).is_err());

    let over_cap = vec![b'A'; 128 * 1024 + 1];
    assert!(armor_decode(ArmorType::Signature, &over_cap).is_err());
}

#[test]
fn streaming_armor_rejects_every_truncation_and_noncanonical_forms() {
    let payload = (0..200)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<u8>>();
    let mut encoded = Vec::new();
    {
        let mut writer =
            StreamingArmorWriter::new(&mut encoded, ArmorType::SignedCiphertext).unwrap();
        std::io::Write::write_all(&mut writer, &payload).unwrap();
        writer.finish().unwrap();
    }
    let mut decoded = Vec::new();
    StreamingArmorDecoder::new(std::io::Cursor::new(&encoded), ArmorType::SignedCiphertext)
        .unwrap()
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, payload);

    for length in 0..encoded.len() {
        let mut output = Vec::new();
        let result = StreamingArmorDecoder::new(
            std::io::Cursor::new(&encoded[..length]),
            ArmorType::SignedCiphertext,
        )
        .and_then(|mut decoder| {
            decoder
                .read_to_end(&mut output)
                .map_err(jfcrypt::Error::from_io)
        });
        assert!(result.is_err(), "armor truncation at {length} must fail");
    }

    let mut trailing = encoded.clone();
    trailing.push(b'\n');
    let mut output = Vec::new();
    assert!(StreamingArmorDecoder::new(
        std::io::Cursor::new(&trailing),
        ArmorType::SignedCiphertext,
    )
    .unwrap()
    .read_to_end(&mut output)
    .is_err());

    let short_nonfinal = b"-----BEGIN JFCRYPT SIGNED CIPHERTEXT-----\nAA\nAAAA\n-----END JFCRYPT SIGNED CIPHERTEXT-----\n";
    let mut output = Vec::new();
    assert!(StreamingArmorDecoder::new(
        std::io::Cursor::new(short_nonfinal),
        ArmorType::SignedCiphertext,
    )
    .unwrap()
    .read_to_end(&mut output)
    .is_err());
}
