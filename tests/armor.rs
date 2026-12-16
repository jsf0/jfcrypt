use jfcrypt::armor::{armor_decode, armor_encode, ArmorType};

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
