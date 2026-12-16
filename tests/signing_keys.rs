use jfcrypt::signing::{
    decode_private_key, decode_private_key_owned, decode_public_key, decrypt_private_key,
    encode_private_key, encode_public_key, generate_signing_key, normalize_signing_fingerprint,
    protect_private_key, signing_fingerprint, signing_key_id, signing_key_id_from_spki,
    verify_signing_fingerprint, verifying_key, PKCS8_SEED_DER_LEN, SIGNING_KEY_ID_LEN,
    SPKI_DER_LEN,
};
use jfcrypt::{generate_key_pair, Format, Options};
use zeroize::Zeroizing;

fn fast_options() -> Options {
    Options {
        format: Format::Binary,
        argon2_memory: 1024,
        argon2_time: 1,
        argon2_threads: 1,
    }
}

#[test]
fn seed_only_pkcs8_round_trip() {
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let der = encode_private_key(&sk).unwrap();
    assert_eq!(der.len(), PKCS8_SEED_DER_LEN);
    let decoded = decode_private_key(&der).unwrap();
    assert_eq!(verifying_key(&decoded).encode(), vk.encode());

    let owned = decode_private_key_owned(Zeroizing::new(der.to_vec())).unwrap();
    assert_eq!(verifying_key(&owned).encode(), vk.encode());

    let spki = encode_public_key(&vk).unwrap();
    assert_eq!(spki.len(), SPKI_DER_LEN);
    let decoded_public = decode_public_key(&spki).unwrap();
    assert_eq!(decoded_public.encode(), vk.encode());
}

#[test]
fn spki_key_id_is_full_sha512_and_stable() {
    let sk = generate_signing_key().unwrap();
    let vk = verifying_key(&sk);
    let spki = encode_public_key(&vk).unwrap();
    let key_id = signing_key_id(&vk).unwrap();
    assert_eq!(key_id.len(), SIGNING_KEY_ID_LEN);
    assert_eq!(key_id, signing_key_id_from_spki(&spki).unwrap());

    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(&spki);
    assert_eq!(key_id[..], hasher.finalize()[..]);

    let fingerprint = signing_fingerprint(&vk).unwrap();
    assert_eq!(fingerprint.len(), 128);
    assert_eq!(fingerprint, hex::encode(key_id));
    let grouped = fingerprint
        .chars()
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|pair| pair.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        normalize_signing_fingerprint(&grouped.to_uppercase()).unwrap(),
        fingerprint
    );
    verify_signing_fingerprint(&vk, &grouped).unwrap();
    assert!(verify_signing_fingerprint(&vk, &"00".repeat(64)).is_err());
    assert!(normalize_signing_fingerprint("abcd").is_err());
}

#[test]
fn reject_expanded_or_trailing_private_key_data() {
    let sk = generate_signing_key().unwrap();
    let der = encode_private_key(&sk).unwrap();
    let mut trailing = der.to_vec();
    trailing.push(0);
    assert!(decode_private_key(&trailing).is_err());
    assert!(decode_private_key(&[0u8; PKCS8_SEED_DER_LEN + 1]).is_err());
    assert!(decode_private_key(&[0u8; 4896]).is_err());

    let spki = encode_public_key(&verifying_key(&sk)).unwrap();
    let mut public_trailing = spki.clone();
    public_trailing.push(0);
    assert!(decode_public_key(&public_trailing).is_err());
}

#[test]
fn reject_wrong_oid_and_algorithm_mismatch() {
    let sk = generate_signing_key().unwrap();
    let mut spki = encode_public_key(&verifying_key(&sk)).unwrap();
    assert_eq!(spki[16], 0x13);
    spki[16] = 0x12;
    assert!(decode_public_key(&spki).is_err());
}

#[test]
fn signing_keygen_rejects_xwing_key_material_instead_of_reusing_it() {
    let (xwing_seed, _xwing_public) = generate_key_pair().unwrap();
    assert!(decode_private_key(&xwing_seed).is_err());
    let signing = generate_signing_key().unwrap();
    assert_eq!(
        encode_private_key(&signing).unwrap().len(),
        PKCS8_SEED_DER_LEN
    );
}

#[test]
fn private_key_error_paths_fail_closed() {
    let sk = generate_signing_key().unwrap();
    let protected = protect_private_key(&sk, b"correct passphrase", Some(&fast_options())).unwrap();
    let decoded = decrypt_private_key(&protected, b"correct passphrase").unwrap();
    assert_eq!(
        verifying_key(&decoded).encode(),
        verifying_key(&sk).encode()
    );
    assert!(decrypt_private_key(&protected, b"wrong passphrase").is_err());
    assert!(decode_private_key_owned(Zeroizing::new(vec![0u8; 32])).is_err());
}
