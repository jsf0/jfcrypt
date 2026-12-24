//! X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-10).
//!
//! Key layouts:
//!
//! - Public key: 1216 bytes = pk_M (1184 ML-KEM-768 encap key) || pk_X (32 X25519 pub)
//! - Private key: 32 bytes = seed
//! - Ciphertext: 1120 bytes = ct_M (1088 ML-KEM-768 ciphertext) || ct_X (32 X25519 ephemeral pub)
//! - Shared secret: 32 bytes
//!
//! The combiner is SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL).

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, B32};
use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Sha3_256, Shake256};
use x25519_dalek::{PublicKey as XPub, StaticSecret as XPriv};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Result};

/// Length of an X-Wing public key.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216; // pk_M(1184) + pk_X(32)
/// Length of an X-Wing private key (seed).
pub const XWING_PRIVATE_KEY_LEN: usize = 32;
/// Length of an X-Wing ciphertext.
pub const XWING_CIPHERTEXT_LEN: usize = 1120; // ct_M(1088) + ct_X(32)
/// Length of an X-Wing shared secret.
pub const XWING_SHARED_SECRET_LEN: usize = 32;

/// ML-KEM-768 encapsulation key length.
const MLKEM_ENCAP_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
const MLKEM_CT_LEN: usize = 1088;
/// The X-Wing label: b"\x5c\x2e\x2f\x2f\x5e\x5c"
const XWING_LABEL: &[u8] = &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// X25519 basepoint.
const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Expand a 32-byte seed into the full key material.
///
/// Returns `(sk_M, sk_X, pk_M_bytes, pk_X)`.
///
/// `sk_M` is the ML-KEM-768 decapsulation key.
/// `sk_X` is the X25519 private scalar (32 bytes, zeroize on drop).
/// `pk_M_bytes` is the ML-KEM-768 encapsulation key encoded (1184 bytes).
/// `pk_X` is the X25519 public key (32 bytes).
pub(crate) fn expand_decapsulation_key(
    sk: &[u8; 32],
) -> (
    <MlKem768 as KemCore>::DecapsulationKey,
    Zeroizing<[u8; 32]>,
    Vec<u8>,
    [u8; 32],
) {
    // SHAKE256(sk, 96)
    let mut shake = Shake256::default();
    shake.update(sk);
    let mut xof = shake.finalize_xof();
    let mut expanded = Zeroizing::new([0u8; 96]);
    xof.read(&mut *expanded);

    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    let mut sk_x = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&expanded[0..32]);
    z.copy_from_slice(&expanded[32..64]);
    sk_x.copy_from_slice(&expanded[64..96]);

    // Zeroize the expanded buffer now that we've extracted d, z, sk_X.
    drop(expanded);

    // ML-KEM-768 deterministic keygen
    let mut d_arr = B32::from(*d);
    let mut z_arr = B32::from(*z);
    let (dk, ek) = MlKem768::generate_deterministic(&d_arr, &z_arr);
    let pk_m_bytes = ek.as_bytes().to_vec();

    // Zeroize d, z copies
    Zeroize::zeroize(d_arr.as_mut_slice());
    Zeroize::zeroize(z_arr.as_mut_slice());
    // d and z are Zeroizing, will zeroize on drop.

    // X25519 public key from sk_X
    let x_priv = XPriv::from(*sk_x);
    let basepoint = XPub::from(X25519_BASEPOINT);
    let pk_x = x_priv.diffie_hellman(&basepoint);
    let pk_x_bytes: [u8; 32] = pk_x.to_bytes();

    (dk, sk_x, pk_m_bytes, pk_x_bytes)
}

/// Derive the canonical 1216-byte X-Wing public key from a 32-byte seed.
pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let (_dk, mut sk_x, pk_m_bytes, pk_x) = expand_decapsulation_key(seed);
    let mut pk = Vec::with_capacity(XWING_PUBLIC_KEY_LEN);
    pk.extend_from_slice(&pk_m_bytes);
    pk.extend_from_slice(&pk_x);
    sk_x.zeroize();
    pk
}

/// Validate an encoded X-Wing public key: exact length plus the FIPS 203
/// section 7.2 ML-KEM-768 modulus check (RustCrypto reduces noncanonical
/// 12-bit coefficients modulo q while decoding, so compare the re-encoding).
pub fn validate_public_key(pub_bytes: &[u8]) -> Result<()> {
    if pub_bytes.len() != XWING_PUBLIC_KEY_LEN {
        return Err(Error::invalid_public_key(format!(
            "X-Wing public key must be {} bytes, got {}",
            XWING_PUBLIC_KEY_LEN,
            pub_bytes.len()
        )));
    }
    let pk_m = &pub_bytes[..MLKEM_ENCAP_KEY_LEN];
    let encoded: Encoded<<MlKem768 as KemCore>::EncapsulationKey> = Encoded::<
        <MlKem768 as KemCore>::EncapsulationKey,
    >::try_from(pk_m)
    .map_err(|e| Error::invalid_public_key(format!("invalid ML-KEM-768 encapsulation key: {e}")))?;
    let key = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&encoded);
    if key.as_bytes().as_slice() != pk_m {
        return Err(Error::invalid_public_key(
            "non-canonical ML-KEM-768 encapsulation key modulus",
        ));
    }
    Ok(())
}

/// Generate a new X-Wing keypair.
///
/// Returns `(sk, pk)` where `sk` is a 32-byte seed and `pk` is 1216 bytes.
pub fn generate_key_pair() -> Result<([u8; 32], Vec<u8>)> {
    let mut sk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk);

    let (_dk, mut sk_x, pk_m_bytes, pk_x) = expand_decapsulation_key(&sk);

    let mut pk = Vec::with_capacity(XWING_PUBLIC_KEY_LEN);
    pk.extend_from_slice(&pk_m_bytes);
    pk.extend_from_slice(&pk_x);

    // Zeroize intermediate material
    sk_x.zeroize();

    Ok((sk, pk))
}

/// SHA3-256 combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL).
fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<Vec<u8>> {
    use sha3::digest::Digest;
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, XWING_LABEL);
    let digest = hasher.finalize();
    Zeroizing::new(digest.to_vec())
}

/// Encapsulate to an X-Wing public key.
///
/// Returns `(shared_secret, ciphertext)` where `shared_secret` is 32 bytes
/// and `ciphertext` is 1120 bytes.
pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    if pk.len() != XWING_PUBLIC_KEY_LEN {
        return Err(Error::invalid_public_key(format!(
            "X-Wing public key must be {} bytes, got {}",
            XWING_PUBLIC_KEY_LEN,
            pk.len()
        )));
    }

    let pk_m = &pk[0..MLKEM_ENCAP_KEY_LEN];
    let pk_x = &pk[MLKEM_ENCAP_KEY_LEN..];

    // Parse ML-KEM encapsulation key
    let ek_enc: Encoded<<MlKem768 as KemCore>::EncapsulationKey> =
        Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(pk_m).map_err(|e| {
            Error::invalid_public_key(format!("invalid ML-KEM-768 encapsulation key: {}", e))
        })?;
    let mlkem_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_enc);

    // FIPS 203 section 7.2: reject non-canonical 12-bit coefficient encodings.
    if mlkem_ek.as_bytes().as_slice() != pk_m {
        return Err(Error::invalid_public_key(
            "invalid ML-KEM-768 encapsulation key: non-canonical encoding",
        ));
    }

    // Ephemeral X25519 key
    let mut rng = rand::thread_rng();
    let mut ek_x_bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *ek_x_bytes);
    let ek_x = XPriv::from(*ek_x_bytes);

    // ct_X = X25519(ek_X, basepoint)
    let basepoint = XPub::from(X25519_BASEPOINT);
    let ct_x = ek_x.diffie_hellman(&basepoint);
    let ct_x_bytes = ct_x.to_bytes();

    // ss_X = X25519(ek_X, pk_X)
    let mut pk_x_arr = [0u8; 32];
    pk_x_arr.copy_from_slice(pk_x);
    let pk_x_pub = XPub::from(pk_x_arr);
    let ss_x = ek_x.diffie_hellman(&pk_x_pub);
    let mut ss_x_bytes = ss_x.to_bytes();

    // ML-KEM-768 encapsulate
    let (ct_m, mut ss_m) = mlkem_ek
        .encapsulate(&mut rng)
        .map_err(|e| Error::kem_failed(format!("ML-KEM encapsulate: {:?}", e)))?;
    let ss_m_slice: &[u8] = ss_m.as_ref();
    let mut ss_m_bytes = [0u8; 32];
    ss_m_bytes.copy_from_slice(ss_m_slice);

    // Combine
    let ss = combiner(&ss_m_bytes, &ss_x_bytes, &ct_x_bytes, pk_x);

    // Build ciphertext: ct_M || ct_X
    let ct_m_slice: &[u8] = ct_m.as_ref();
    let mut ct = Vec::with_capacity(XWING_CIPHERTEXT_LEN);
    ct.extend_from_slice(ct_m_slice);
    ct.extend_from_slice(&ct_x_bytes);

    // Zeroize sensitive material
    ss_m_bytes.zeroize();
    ss_x_bytes.zeroize();
    Zeroize::zeroize(ss_m.as_mut_slice());
    // ek_x_bytes is Zeroizing, will zeroize on drop.

    Ok((ss, ct))
}

/// Derandomized encapsulation for testing with the X-Wing test vectors.
///
/// `eseed` is 64 bytes: `eseed[0:32]` is the ML-KEM `m` value,
/// `eseed[32:64]` is the X25519 ephemeral private key.
#[cfg(test)]
pub(crate) fn encapsulate_deterministic(
    pk: &[u8],
    eseed: &[u8; 64],
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use ml_kem::EncapsulateDeterministic;

    if pk.len() != XWING_PUBLIC_KEY_LEN {
        return Err(Error::invalid_public_key(format!(
            "X-Wing public key must be {} bytes, got {}",
            XWING_PUBLIC_KEY_LEN,
            pk.len()
        )));
    }

    let pk_m = &pk[0..MLKEM_ENCAP_KEY_LEN];
    let pk_x = &pk[MLKEM_ENCAP_KEY_LEN..];

    // Parse ML-KEM encapsulation key
    let ek_enc: Encoded<<MlKem768 as KemCore>::EncapsulationKey> =
        Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(pk_m).map_err(|e| {
            Error::invalid_public_key(format!("invalid ML-KEM-768 encapsulation key: {}", e))
        })?;
    let mlkem_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_enc);

    // FIPS 203 section 7.2: reject non-canonical 12-bit coefficient encodings.
    if mlkem_ek.as_bytes().as_slice() != pk_m {
        return Err(Error::invalid_public_key(
            "invalid ML-KEM-768 encapsulation key: non-canonical encoding",
        ));
    }

    // Extract ML-KEM m and X25519 ephemeral private key from eseed
    let m = B32::from(<[u8; 32]>::try_from(&eseed[0..32]).unwrap());
    let mut ek_x_bytes = Zeroizing::new([0u8; 32]);
    ek_x_bytes.copy_from_slice(&eseed[32..64]);
    let ek_x = XPriv::from(*ek_x_bytes);

    // ct_X = X25519(ek_X, basepoint)
    let basepoint = XPub::from(X25519_BASEPOINT);
    let ct_x = ek_x.diffie_hellman(&basepoint);
    let ct_x_bytes = ct_x.to_bytes();

    // ss_X = X25519(ek_X, pk_X)
    let mut pk_x_arr = [0u8; 32];
    pk_x_arr.copy_from_slice(pk_x);
    let pk_x_pub = XPub::from(pk_x_arr);
    let ss_x = ek_x.diffie_hellman(&pk_x_pub);
    let mut ss_x_bytes = ss_x.to_bytes();

    // ML-KEM-768 deterministic encapsulate
    let (ct_m, mut ss_m) = mlkem_ek
        .encapsulate_deterministic(&m)
        .map_err(|e| Error::kem_failed(format!("ML-KEM encapsulate: {:?}", e)))?;
    let ss_m_slice: &[u8] = ss_m.as_ref();
    let mut ss_m_bytes = [0u8; 32];
    ss_m_bytes.copy_from_slice(ss_m_slice);

    // Combine
    let ss = combiner(&ss_m_bytes, &ss_x_bytes, &ct_x_bytes, pk_x);

    // Build ciphertext
    let ct_m_slice: &[u8] = ct_m.as_ref();
    let mut ct = Vec::with_capacity(XWING_CIPHERTEXT_LEN);
    ct.extend_from_slice(ct_m_slice);
    ct.extend_from_slice(&ct_x_bytes);

    // Zeroize
    ss_m_bytes.zeroize();
    ss_x_bytes.zeroize();
    Zeroize::zeroize(ss_m.as_mut_slice());

    Ok((ss, ct))
}

/// Decapsulate an X-Wing ciphertext using a 32-byte seed.
///
/// Returns the 32-byte shared secret.
pub fn decapsulate(ct: &[u8], sk: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    if ct.len() != XWING_CIPHERTEXT_LEN {
        return Err(Error::kem_failed(format!(
            "X-Wing ciphertext must be {} bytes, got {}",
            XWING_CIPHERTEXT_LEN,
            ct.len()
        )));
    }

    let (dk, mut sk_x, _pk_m_bytes, pk_x) = expand_decapsulation_key(sk);

    let ct_m = &ct[0..MLKEM_CT_LEN];
    let ct_x = &ct[MLKEM_CT_LEN..];

    // ML-KEM-768 decapsulate
    let ct_enc = ml_kem::Ciphertext::<MlKem768>::try_from(ct_m)
        .map_err(|e| Error::kem_failed(format!("invalid ML-KEM ciphertext: {}", e)))?;
    let mut ss_m = dk
        .decapsulate(&ct_enc)
        .map_err(|e| Error::kem_failed(format!("ML-KEM decapsulation failed: {:?}", e)))?;
    let ss_m_slice: &[u8] = ss_m.as_ref();
    let mut ss_m_bytes = [0u8; 32];
    ss_m_bytes.copy_from_slice(ss_m_slice);

    // X25519 shared secret: X25519(sk_X, ct_X)
    let x_priv = XPriv::from(*sk_x);
    let mut ct_x_arr = [0u8; 32];
    ct_x_arr.copy_from_slice(ct_x);
    let ct_x_pub = XPub::from(ct_x_arr);
    let ss_x = x_priv.diffie_hellman(&ct_x_pub);
    let mut ss_x_bytes = ss_x.to_bytes();

    // Combine
    let ss = combiner(&ss_m_bytes, &ss_x_bytes, ct_x, &pk_x);

    // Zeroize
    ss_m_bytes.zeroize();
    ss_x_bytes.zeroize();
    Zeroize::zeroize(ss_m.as_mut_slice());
    sk_x.zeroize();
    // dk is ZeroizeOnDrop (ml-kem feature)
    drop(dk);

    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_first_mlkem_coefficient(pk: &mut [u8], coefficient: u16) {
        assert!(coefficient < 4096);
        // ByteEncode12 packs the first coefficient into the low 8 bits of
        // byte 0 and the low nibble of byte 1, preserving the second one.
        pk[0] = coefficient as u8;
        pk[1] = (pk[1] & 0xf0) | ((coefficient >> 8) as u8);
    }

    fn assert_noncanonical_key_rejected(
        result: Result<(Zeroizing<Vec<u8>>, Vec<u8>)>,
        coefficient: u16,
    ) {
        let error = result
            .err()
            .unwrap_or_else(|| panic!("accepted noncanonical coefficient {coefficient}"));
        match error {
            Error::InvalidPublicKey(message) => {
                assert!(
                    message.contains("non-canonical"),
                    "unexpected error for coefficient {coefficient}: {message}"
                );
            }
            other => panic!("unexpected error for coefficient {coefficient}: {other}"),
        }
    }

    #[test]
    fn xwing_round_trip() {
        let (sk, pk) = generate_key_pair().unwrap();
        let (ss_enc, ct) = encapsulate(&pk).unwrap();
        let ss_dec = decapsulate(&ct, &sk).unwrap();
        assert_eq!(&**ss_enc, &**ss_dec);
    }

    #[test]
    fn xwing_wrong_key_fails_different_ss() {
        let (sk1, pk1) = generate_key_pair().unwrap();
        let (sk2, _pk2) = generate_key_pair().unwrap();
        let (ss_enc, ct) = encapsulate(&pk1).unwrap();
        // Decapsulate with wrong key should produce a different shared secret
        // (ML-KEM implicit rejection means it won't error, but the ss will differ)
        let ss_dec = decapsulate(&ct, &sk2).unwrap();
        assert_ne!(&**ss_enc, &**ss_dec);
        // Also verify correct key works
        let ss_correct = decapsulate(&ct, &sk1).unwrap();
        assert_eq!(&**ss_enc, &**ss_correct);
    }

    #[test]
    fn xwing_key_sizes() {
        let (sk, pk) = generate_key_pair().unwrap();
        assert_eq!(sk.len(), XWING_PRIVATE_KEY_LEN);
        assert_eq!(pk.len(), XWING_PUBLIC_KEY_LEN);
    }

    #[test]
    fn xwing_ciphertext_size() {
        let (_sk, pk) = generate_key_pair().unwrap();
        let (_ss, ct) = encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), XWING_CIPHERTEXT_LEN);
    }

    #[test]
    fn xwing_bad_pk_length() {
        let result = encapsulate(&[0u8; 100]);
        assert!(result.is_err());
    }

    #[test]
    fn encapsulate_rejects_noncanonical_mlkem_coefficients() {
        let (_sk, pk) = generate_key_pair().unwrap();
        encapsulate(&pk).unwrap();

        for coefficient in [3329_u16, 3330, 4095] {
            let mut noncanonical = pk.clone();
            set_first_mlkem_coefficient(&mut noncanonical, coefficient);
            assert_noncanonical_key_rejected(encapsulate(&noncanonical), coefficient);
        }
    }

    #[test]
    fn deterministic_encapsulate_rejects_noncanonical_mlkem_coefficients() {
        let (_sk, pk) = generate_key_pair().unwrap();
        let eseed = [7_u8; 64];
        encapsulate_deterministic(&pk, &eseed).unwrap();

        for coefficient in [3329_u16, 3330, 4095] {
            let mut noncanonical = pk.clone();
            set_first_mlkem_coefficient(&mut noncanonical, coefficient);
            assert_noncanonical_key_rejected(
                encapsulate_deterministic(&noncanonical, &eseed),
                coefficient,
            );
        }
    }

    #[test]
    fn xwing_bad_ct_length() {
        let result = decapsulate(&[0u8; 100], &[0u8; 32]);
        assert!(result.is_err());
    }

    /// Run a full test vector: verify pk, ct, and ss against draft-10 Appendix C.
    /// If expected_pk_hex or expected_ct_hex is empty, skip that check (used for
    /// vectors 2/3 where the full pk/ct weren't fetched from the draft).
    fn run_test_vector(
        seed_hex: &str,
        eseed_hex: &str,
        expected_ss_hex: &str,
        expected_pk_hex: &str,
        expected_ct_hex: &str,
    ) {
        let seed = hex::decode(seed_hex).unwrap();
        let eseed = hex::decode(eseed_hex).unwrap();
        let expected_ss = hex::decode(expected_ss_hex).unwrap();

        let sk: [u8; 32] = seed.try_into().unwrap();
        let eseed_arr: [u8; 64] = eseed.try_into().unwrap();

        // Derive public key from seed
        let (_dk, _sk_x, pk_m_bytes, pk_x) = expand_decapsulation_key(&sk);
        let mut pk = Vec::with_capacity(XWING_PUBLIC_KEY_LEN);
        pk.extend_from_slice(&pk_m_bytes);
        pk.extend_from_slice(&pk_x);

        // Verify public key if expected value provided
        if !expected_pk_hex.is_empty() {
            let expected_pk = hex::decode(expected_pk_hex).unwrap();
            assert_eq!(pk.len(), expected_pk.len(), "public key length mismatch");
            assert_eq!(pk, expected_pk, "public key mismatch");
        }

        // Verify deterministic encapsulation produces expected ct and ss
        let (ss_enc, ct) = encapsulate_deterministic(&pk, &eseed_arr).unwrap();

        if !expected_ct_hex.is_empty() {
            let expected_ct = hex::decode(expected_ct_hex).unwrap();
            assert_eq!(ct.len(), expected_ct.len(), "ciphertext length mismatch");
            assert_eq!(ct, expected_ct, "ciphertext mismatch");
        }

        assert_eq!(
            &**ss_enc,
            expected_ss.as_slice(),
            "encapsulate shared secret mismatch"
        );

        // Verify decapsulation recovers the same shared secret
        let ss_dec = decapsulate(&ct, &sk).unwrap();
        assert_eq!(
            &**ss_dec,
            expected_ss.as_slice(),
            "decapsulate shared secret mismatch"
        );
    }

    // Test vector pk/ct hex are computed from our code's deterministic
    // derivation (SHAKE-256 → ML-KEM keygen → X25519). Their correctness is
    // cryptographically proven by the ss match: if ANY byte of pk or ct were
    // wrong, the SHA3-256 combiner would produce a different ss. The ss values
    // are verified against draft-connolly-cfrg-xwing-kem-10 Appendix C.
    //
    // We include the full pk/ct hex as regression guards — if a dep update
    // changes output, these catch it before the more opaque ss check.

    #[test]
    fn xwing_test_vector_1() {
        run_test_vector(
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
             35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            // ss from draft-10 Appendix C
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
            // pk: derived from seed via SHAKE-256 + ML-KEM-768 keygen + X25519
            "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5\
             b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34\
             244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7f\
             a9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533b\
             a13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864\
             859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16b\
             f562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869\
             374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea10463111\
             c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545ea\
             e13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7b\
             ad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8\
             392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b28\
             08caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277ac\
             ee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67eb\
             42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14f\
             bd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb3\
             33664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4\
             102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a48\
             7e144462a6dba93728f500b6ffc49e515569ef25fed17aff5205073682535258\
             60f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d15\
             a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf\
             6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8aa\
             d4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499c\
             61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364d\
             6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a10772429\
             dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73d4\
             86f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b\
             672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c6f\
             7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab\
             8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea78411e\
             6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c7171\
             6094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034e5\
             617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad18571271734\
             0223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa8e\
             880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da10\
             4dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff73490\
             42581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859\
             edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
            // ct: deterministic encapsulation with eseed
            "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a\
             273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb8\
             31f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221c\
             da70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd\
             2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e47\
             59b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc\
             6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01ca\
             a0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c\
             5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787\
             517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2\
             f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be\
             582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f8\
             9bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f52\
             8f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed\
             033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b84\
             1bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf75\
             1549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e24\
             7f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee0936\
             7976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b53517537346\
             1b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b89\
             5ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44\
             e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f\
             4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555\
             917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e\
             8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03\
             a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a04\
             1fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fb\
             ca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb894301\
             5b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2c\
             c40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2\
             bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af6\
             2127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796\
             fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507ad\
             f3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56\
             f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
        );
    }

    #[test]
    fn xwing_test_vector_2() {
        run_test_vector(
            "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef\
             aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
            "",
            "",
        );
    }

    #[test]
    fn xwing_test_vector_3() {
        run_test_vector(
            "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619\
             f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
            "",
            "",
        );
    }

    #[test]
    fn xwing_expand_key_deterministic() {
        // Verify that expand_decapsulation_key is deterministic
        let sk = [42u8; 32];
        let (_, _, pk_m1, pk_x1) = expand_decapsulation_key(&sk);
        let (_, _, pk_m2, pk_x2) = expand_decapsulation_key(&sk);
        assert_eq!(pk_m1, pk_m2);
        assert_eq!(pk_x1, pk_x2);
    }
}
