use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use jfcrypt::identity::{
    compute_identity_fingerprint, normalize_identity_fingerprint, Identity, PublicIdentity,
    IDENTITY_PRIVATE_FILE_CAP, IDENTITY_PUBLIC_FILE_CAP,
};
use jfcrypt::signing::encode_private_key;
use jfcrypt::{Format, Options};
use std::io::Cursor;
use std::str;

fn options() -> Options {
    Options {
        format: Format::Base64,
        argon2_memory: 1024,
        argon2_time: 1,
        argon2_threads: 1,
    }
}

fn public_json(identity: &Identity) -> serde_json::Value {
    serde_json::from_slice(&identity.public().to_json_bytes().unwrap()).unwrap()
}

#[test]
fn generated_identity_public_and_private_documents_round_trip() {
    let identity = Identity::generate().unwrap();
    let public_bytes = identity.public().to_json_bytes().unwrap();
    assert!(public_bytes.len() <= IDENTITY_PUBLIC_FILE_CAP);
    assert_eq!(public_bytes.last(), Some(&b'\n'));

    let public = PublicIdentity::parse(&public_bytes).unwrap();
    assert_eq!(public.fingerprint(), identity.public().fingerprint());
    assert_eq!(public.signing_fingerprint().unwrap().len(), 128);
    assert_eq!(public.encryption_fingerprint().len(), 47); // 16 colon-separated bytes
    assert_eq!(public.encryption_fingerprint_compact().len(), 32);
    assert_eq!(
        public.encryption_public_key(),
        identity.public().encryption_public_key()
    );

    let private_bytes = identity.private_document_bytes().unwrap();
    let parsed = Identity::parse_private_document(&private_bytes).unwrap();
    assert_eq!(parsed.fingerprint(), identity.fingerprint());
    assert_eq!(parsed.public().to_json_bytes().unwrap(), public_bytes);
    assert_eq!(
        encode_private_key(parsed.signing_key()).unwrap().as_slice(),
        encode_private_key(identity.signing_key())
            .unwrap()
            .as_slice()
    );
}

#[test]
fn sealed_private_identity_round_trips_and_rejects_wrong_passphrase() {
    let identity = Identity::generate().unwrap();
    let sealed = identity
        .seal_private(b"correct horse", Some(&options()))
        .unwrap();
    assert_ne!(&sealed, &identity.private_document_bytes().unwrap()[..]);
    assert!(sealed.len() <= IDENTITY_PRIVATE_FILE_CAP);
    Identity::validate_sealed_private(&sealed).unwrap();

    let opened = Identity::decrypt_private_document(&sealed, b"correct horse").unwrap();
    assert_eq!(opened.fingerprint(), identity.fingerprint());
    assert_eq!(
        encode_private_key(opened.signing_key()).unwrap().as_slice(),
        encode_private_key(identity.signing_key())
            .unwrap()
            .as_slice()
    );
    assert!(Identity::decrypt_private_document(&sealed, b"wrong").is_err());

    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(Identity::decrypt_private_document(&tampered, b"correct horse").is_err());
}

#[test]
fn validate_sealed_private_rejects_raw_and_malformed_containers() {
    let identity = Identity::generate().unwrap();
    let raw = identity.private_document_bytes().unwrap();
    assert!(Identity::validate_sealed_private(&raw).is_err());
    assert!(Identity::validate_sealed_private(b"").is_err());
    assert!(Identity::validate_sealed_private(b"not-json").is_err());

    let sealed = identity.seal_private(b"pass", Some(&options())).unwrap();
    let mut bad_header = sealed.clone();
    let index = bad_header
        .windows(b"\"argon2id\"".len())
        .position(|window| window == b"\"argon2id\"")
        .unwrap();
    bad_header[index] = b'x';
    assert!(Identity::validate_sealed_private(&bad_header).is_err());

    let binary = identity
        .seal_private(
            b"pass",
            Some(&Options {
                format: Format::Binary,
                argon2_memory: 1024,
                argon2_time: 1,
                argon2_threads: 1,
            }),
        )
        .unwrap();
    Identity::validate_sealed_private(&binary).unwrap();
    let opened = Identity::decrypt_private_document(&binary, b"pass").unwrap();
    assert_eq!(opened.fingerprint(), identity.fingerprint());
}

#[test]
fn public_identity_rejects_unknown_fields_and_wrong_types() {
    let identity = Identity::generate().unwrap();
    let base = public_json(&identity);

    let mut value = base.clone();
    value["extra"] = serde_json::json!(true);
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    value["version"] = serde_json::json!(2);
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    value["format"] = serde_json::json!("not-an-identity");
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    value["signing"]["algorithm"] = serde_json::json!("ML-DSA-65");
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    value["encryption"]["algorithm"] = serde_json::json!("X25519");
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let text = String::from_utf8(identity.public().to_json_bytes().unwrap()).unwrap();
    let duplicate = text.replacen(
        "\"format\":\"jfcrypt-identity\"",
        "\"format\":\"jfcrypt-identity\",\"format\":\"jfcrypt-identity\"",
        1,
    );
    assert_ne!(duplicate, text);
    assert!(PublicIdentity::parse(duplicate.as_bytes()).is_err());
}

#[test]
fn public_identity_rejects_noncanonical_base64_and_wrong_key_lengths() {
    let identity = Identity::generate().unwrap();
    let base = public_json(&identity);

    let mut value = base.clone();
    value["signing"]["public_key"] = serde_json::json!("AAAA");
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    let raw = B64
        .decode(value["signing"]["public_key"].as_str().unwrap())
        .unwrap();
    let mut wrong = raw.clone();
    wrong[0] ^= 1;
    value["signing"]["public_key"] = serde_json::json!(B64.encode(&wrong));
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    value["signing"]["public_key"] = serde_json::json!(format!(
        "{}=",
        value["signing"]["public_key"]
            .as_str()
            .unwrap()
            .trim_end_matches('=')
    ));
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());

    let mut value = base.clone();
    let enc = B64
        .decode(value["encryption"]["public_key"].as_str().unwrap())
        .unwrap();
    value["encryption"]["public_key"] = serde_json::json!(B64.encode(&enc[..100]));
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn public_identity_rejects_noncanonical_mlkem_modulus() {
    let identity = Identity::generate().unwrap();
    let mut value = public_json(&identity);
    let mut enc = B64
        .decode(value["encryption"]["public_key"].as_str().unwrap())
        .unwrap();
    // First 12-bit ML-KEM coefficient = 3329 (q), outside the canonical range.
    enc[0] = 0x01;
    enc[1] = 0x0d;
    value["encryption"]["public_key"] = serde_json::json!(B64.encode(&enc));
    assert!(PublicIdentity::parse(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn private_document_rejects_unknown_fields_and_seed_corruption() {
    let identity = Identity::generate().unwrap();
    let raw = identity.private_document_bytes().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();

    let mut extra = value.clone();
    extra["extra"] = serde_json::json!(1);
    assert!(Identity::parse_private_document(&serde_json::to_vec(&extra).unwrap()).is_err());

    let mut bad_version = value.clone();
    bad_version["version"] = serde_json::json!(9);
    assert!(Identity::parse_private_document(&serde_json::to_vec(&bad_version).unwrap()).is_err());

    let mut bad_algo = value.clone();
    bad_algo["signing"]["algorithm"] = serde_json::json!("ML-DSA-87 ");
    assert!(Identity::parse_private_document(&serde_json::to_vec(&bad_algo).unwrap()).is_err());

    let mut bad_seed = value.clone();
    bad_seed["encryption"]["seed"] = serde_json::json!(B64.encode([0u8; 31]));
    assert!(Identity::parse_private_document(&serde_json::to_vec(&bad_seed).unwrap()).is_err());

    value["signing"]["seed"] = serde_json::json!("!!!!");
    assert!(Identity::parse_private_document(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn identity_fingerprint_is_domain_separated_and_pin_normalization_works() {
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    assert_ne!(first.fingerprint(), second.fingerprint());
    assert_eq!(first.fingerprint().len(), 128);
    assert!(first
        .fingerprint()
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    let pinned_upper = first
        .fingerprint()
        .as_bytes()
        .chunks(2)
        .map(|chunk| str::from_utf8(chunk).unwrap().to_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        normalize_identity_fingerprint(&pinned_upper).unwrap(),
        first.fingerprint()
    );
    first.public().verify_fingerprint(&pinned_upper).unwrap();
    assert!(first
        .public()
        .verify_fingerprint(second.fingerprint())
        .is_err());

    for bad in ["", "abcd", &"0".repeat(127), &"g".repeat(128)] {
        assert!(normalize_identity_fingerprint(bad).is_err(), "{bad:?}");
    }

    // Recompute from the raw public keys and compare with the cached value.
    let signing_spki = jfcrypt::signing::encode_public_key(first.public().signing_key()).unwrap();
    let recomputed =
        compute_identity_fingerprint(&signing_spki, first.public().encryption_public_key())
            .unwrap();
    assert_eq!(recomputed, first.fingerprint());
}

#[test]
fn swapping_one_public_component_changes_identity_fingerprint_and_fails_pin() {
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let swapped = PublicIdentity::from_keys(
        first.public().signing_key().clone(),
        second.public().encryption_public_key().to_vec(),
    )
    .unwrap();
    assert_ne!(swapped.fingerprint(), first.fingerprint());
    assert!(first
        .public()
        .verify_fingerprint(swapped.fingerprint())
        .is_err());
}

#[test]
fn public_and_private_document_parse_reject_trailing_json() {
    let identity = Identity::generate().unwrap();
    let public = identity.public().to_json_bytes().unwrap();
    let mut with_tail = public.clone();
    with_tail.extend_from_slice(b"{}");
    assert!(PublicIdentity::parse(&with_tail).is_err());

    let private = identity.private_document_bytes().unwrap();
    let mut with_tail = private.clone();
    with_tail.extend_from_slice(b"trailing");
    assert!(Identity::parse_private_document(&with_tail).is_err());
}

#[test]
fn encryption_key_sources_select_the_expected_identity_component() {
    let identity = Identity::generate().unwrap();
    let public_source = identity.public().encryption_key_source().unwrap();
    let private_source = identity.encryption_key_source().unwrap();

    let plaintext = b"identity key selection payload";
    let mut encrypted = Vec::new();
    let mut public_source = public_source;
    jfcrypt::encrypt(
        &mut encrypted,
        Cursor::new(plaintext),
        &mut public_source,
        None,
    )
    .unwrap();
    let mut private_source = private_source;
    let mut decrypted = Vec::new();
    jfcrypt::decrypt(&mut decrypted, Cursor::new(&encrypted), &mut private_source).unwrap();
    assert_eq!(decrypted, plaintext);
}
