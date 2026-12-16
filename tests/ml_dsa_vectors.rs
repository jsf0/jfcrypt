use jfcrypt::signing::{compute_mu_parts, Mu};

type ErrBox = Box<dyn std::error::Error>;
use ml_dsa::{
    signature::{
        rand_core::{Infallible, TryCryptoRng, TryRng},
        Keypair,
    },
    EncodedSignature, EncodedVerifyingKey, MlDsa87, Seed, Signature, SigningKey, VerifyingKey, B32,
};
use serde_json::Value;
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};

fn boxed(message: &str) -> ErrBox {
    message.into()
}

fn require(condition: bool, message: &str) -> Result<(), ErrBox> {
    if condition {
        Ok(())
    } else {
        Err(boxed(message))
    }
}

fn bytes(value: &Value, field: &str) -> Result<Vec<u8>, ErrBox> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| boxed("missing hex field"))?;
    hex::decode(text).map_err(|_| boxed("invalid hex field"))
}

fn seed(value: &Value) -> Result<Seed, ErrBox> {
    let decoded = bytes(value, "seed")?;
    let array: [u8; 32] = decoded.try_into().map_err(|_| boxed("wrong seed length"))?;
    Ok(Seed::from(array))
}

fn verifying_key(value: &Value) -> Result<VerifyingKey<MlDsa87>, ErrBox> {
    let decoded = bytes(value, "pk")?;
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(decoded.as_slice())
        .map_err(|_| boxed("wrong public key length"))?;
    Ok(VerifyingKey::<MlDsa87>::decode(&encoded))
}

fn signature(value: &Value) -> Result<Signature<MlDsa87>, ErrBox> {
    let decoded = bytes(value, "signature")?;
    let encoded = EncodedSignature::<MlDsa87>::try_from(decoded.as_slice())
        .map_err(|_| boxed("wrong signature length"))?;
    Signature::<MlDsa87>::decode(&encoded).ok_or_else(|| boxed("non-canonical signature"))
}

fn sha256_upper(parts: &[&[u8]]) -> String {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hex::encode_upper(hasher.finalize())
}

struct AcvpRng([u8; 32]);

impl TryRng for AcvpRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.0[..4].try_into().unwrap()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.0[..8].try_into().unwrap()))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        debug_assert_eq!(destination.len(), 32);
        destination.copy_from_slice(&self.0);
        Ok(())
    }
}

impl TryCryptoRng for AcvpRng {}

fn acvp_rng(value: &Value) -> Result<AcvpRng, ErrBox> {
    let decoded = bytes(value, "rnd")?;
    let array: [u8; 32] = decoded.try_into().map_err(|_| boxed("wrong rnd length"))?;
    Ok(AcvpRng(array))
}

fn load(path: PathBuf) -> Result<Value, ErrBox> {
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|_| boxed("invalid ACVP JSON"))
}

fn load_vector(root: &Path, upstream: &str, subset: &str) -> Result<Value, ErrBox> {
    let subset_path = root.join(subset);
    if subset_path.exists() {
        load(subset_path)
    } else {
        load(root.join(upstream))
    }
}

fn group(root: &Value, tg_id: u64) -> Result<&Value, ErrBox> {
    root["testGroups"]
        .as_array()
        .and_then(|groups| {
            groups.iter().find(|group| {
                group["tgId"].as_u64() == Some(tg_id)
                    && group["parameterSet"].as_str() == Some("ML-DSA-87")
            })
        })
        .ok_or_else(|| boxed("requested ML-DSA-87 group not found"))
}

fn compare_bytes(actual: &[u8], expected: &[u8], label: &str) -> Result<(), ErrBox> {
    require(actual == expected, label)
}

#[allow(
    deprecated,
    reason = "ACVP oracle compares expanded encodings; production uses seed-only keys"
)]
fn run_keygen(root: &Path) -> Result<usize, ErrBox> {
    let vectors = load_vector(
        root,
        "ML-DSA-keyGen-FIPS204/internalProjection.json",
        "keygen.json",
    )?;
    let mut count = 0;
    for test in group(&vectors, 3)?["tests"]
        .as_array()
        .ok_or_else(|| boxed("missing keygen tests"))?
    {
        let sk = SigningKey::<MlDsa87>::from_seed(&seed(test)?);
        let pk = sk.verifying_key();
        compare_bytes(&pk.encode(), &bytes(test, "pk")?, "keygen pk mismatch")?;
        compare_bytes(
            &sk.expanded_key().to_expanded(),
            &bytes(test, "sk")?,
            "keygen expanded sk mismatch",
        )?;
        count += 1;
    }
    Ok(count)
}

#[allow(
    deprecated,
    reason = "ACVP oracle compares expanded encodings; production uses seed-only keys"
)]
fn run_siggen(root: &Path) -> Result<usize, ErrBox> {
    let vectors = load_vector(
        root,
        "ML-DSA-sigGen-FIPS204-tr1/internalProjection.json",
        "siggen.json",
    )?;
    let mut count = 0;
    for (tg_id, external_mu, hedged) in [
        (9, false, false),
        (21, true, false),
        (33, false, true),
        (45, true, true),
    ] {
        for test in group(&vectors, tg_id)?["tests"]
            .as_array()
            .ok_or_else(|| boxed("missing siggen tests"))?
        {
            let sk = SigningKey::<MlDsa87>::from_seed(&seed(test)?);
            let expected_pk = verifying_key(test)?;
            require(
                sk.verifying_key().encode() == expected_pk.encode(),
                "siggen public key mismatch",
            )?;
            compare_bytes(
                &sk.expanded_key().to_expanded(),
                &bytes(test, "sk")?,
                "siggen expanded sk mismatch",
            )?;

            let generated = if external_mu {
                let mu = Mu::try_from(bytes(test, "mu")?.as_slice())
                    .map_err(|_| boxed("wrong external-mu length"))?;
                if hedged {
                    sk.expanded_key()
                        .sign_mu_randomized(&mu, &mut acvp_rng(test)?)
                        .map_err(|_| boxed("hedged external-mu signing failed"))?
                } else {
                    sk.expanded_key().sign_mu_deterministic(&mu)
                }
            } else {
                let message = bytes(test, "message")?;
                let context = bytes(test, "context")?;
                if hedged {
                    sk.expanded_key()
                        .sign_randomized(&message, &context, &mut acvp_rng(test)?)
                        .map_err(|_| boxed("hedged context signing failed"))?
                } else {
                    sk.expanded_key()
                        .sign_deterministic(&message, &context)
                        .map_err(|_| boxed("deterministic context signing failed"))?
                }
            };
            compare_bytes(
                &generated.encode(),
                &bytes(test, "signature")?,
                "siggen signature mismatch",
            )?;
            count += 1;
        }
    }
    Ok(count)
}

fn run_sigver(root: &Path) -> Result<usize, ErrBox> {
    let vectors = load_vector(
        root,
        "ML-DSA-sigVer-FIPS204/internalProjection.json",
        "sigver.json",
    )?;
    let mut count = 0;
    for (tg_id, external_mu) in [(5, false), (11, true)] {
        for test in group(&vectors, tg_id)?["tests"]
            .as_array()
            .ok_or_else(|| boxed("missing sigver tests"))?
        {
            let vk = verifying_key(test)?;
            let accepted = match signature(test) {
                Ok(sig) => {
                    if external_mu {
                        let mu = Mu::try_from(bytes(test, "mu")?.as_slice())
                            .map_err(|_| boxed("wrong external-mu length"))?;
                        vk.verify_mu(&mu, &sig)
                    } else {
                        let message = bytes(test, "message")?;
                        let context = bytes(test, "context")?;
                        let mu = compute_mu_parts(&vk, &[message.as_slice()], &context)?;
                        vk.verify_mu(&mu, &sig)
                    }
                }
                Err(_) if test["testPassed"].as_bool() == Some(false) => false,
                Err(_) => return Err(boxed("non-canonical signature expected to be valid")),
            };
            require(
                accepted == test["testPassed"].as_bool().unwrap_or(false),
                "sigver verdict mismatch",
            )?;
            count += 1;
        }
    }
    Ok(count)
}

#[allow(
    deprecated,
    reason = "ACVP oracle compares expanded encodings; production uses seed-only keys"
)]
fn check_rejection(test: &Value, expected_count: Option<u64>) -> Result<(), ErrBox> {
    let sk = SigningKey::<MlDsa87>::from_seed(&seed(test)?);
    let pk = sk.verifying_key();
    let expanded = sk.expanded_key().to_expanded();
    let expected_key_hash = test["keyHash"].as_str().unwrap_or_default();
    require(
        sha256_upper(&[&pk.encode(), &expanded]) == expected_key_hash,
        "rejection KAT key hash mismatch",
    )?;
    let message = bytes(test, "message")?;
    let sig = sk
        .expanded_key()
        .sign_internal(&[message.as_slice()], &B32::default());
    require(
        sha256_upper(&[&sig.encode()]) == test["signatureHash"].as_str().unwrap_or_default(),
        "rejection KAT signature hash mismatch",
    )?;
    require(
        pk.verify_internal(&message, &sig),
        "rejection KAT signature did not verify",
    )?;
    if let Some(count) = expected_count {
        println!(
            "REJECTION_COUNT_KAT expected={count} seed_prefix={}",
            &test["seed"].as_str().unwrap_or_default()[..8]
        );
    }
    Ok(())
}

fn run_rejections(root: &Path) -> Result<usize, ErrBox> {
    let vectors = load_vector(root, "nist-rejection-tables.json", "rejection.json")?;
    let mut count = 0;
    for test in vectors["rejectionPath"]
        .as_array()
        .ok_or_else(|| boxed("missing rejectionPath"))?
    {
        check_rejection(test, None)?;
        count += 1;
    }
    for test in vectors["rejectionCount"]
        .as_array()
        .ok_or_else(|| boxed("missing rejectionCount"))?
    {
        let expected = test["count"]
            .as_u64()
            .ok_or_else(|| boxed("missing rejection count"))?;
        check_rejection(test, Some(expected))?;
        count += 1;
    }
    Ok(count)
}

fn root() -> PathBuf {
    PathBuf::from("tests/vectors/ml-dsa")
}

#[test]
fn acvp_keygen_25() {
    assert_eq!(run_keygen(&root()).unwrap(), 25);
}

#[test]
fn acvp_siggen_60() {
    assert_eq!(run_siggen(&root()).unwrap(), 60);
}

#[test]
fn acvp_sigver_30() {
    assert_eq!(run_sigver(&root()).unwrap(), 30);
}

#[test]
fn acvp_rejection_kats_10() {
    assert_eq!(run_rejections(&root()).unwrap(), 10);
}
