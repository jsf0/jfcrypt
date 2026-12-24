# Library API

The Rust crate exposes streaming encryption, decryption, verification, key
sources, identity bundles, and X-Wing key generation. The CLI uses the same
library.

## Encrypt and decrypt

```rust
use jfcrypt::{decrypt, encrypt, KeySource};
use std::io::Cursor;

fn main() -> Result<(), jfcrypt::Error> {
    let passphrase = b"strong-passphrase";
    let plaintext = b"hello";

    let mut encrypt_key = KeySource::from_passphrase(passphrase);
    let mut ciphertext = Vec::new();
    encrypt(
        &mut ciphertext,
        Cursor::new(plaintext),
        &mut encrypt_key,
        None,
    )?;

    let mut decrypt_key = KeySource::from_passphrase(passphrase);
    let mut recovered = Vec::new();
    decrypt(
        &mut recovered,
        Cursor::new(&ciphertext),
        &mut decrypt_key,
    )?;
    assert_eq!(recovered, plaintext);
    Ok(())
}
```

Pass `Some(&Options)` to customize the output format or Argon2 parameters; `None`
uses the defaults.

## Key sources

| Constructor | Purpose |
|---|---|
| `KeySource::from_passphrase(&bytes)` | Passphrase with Argon2id derivation |
| `KeySource::from_raw_bytes([u8; 32])` | Use a raw 32-byte key directly |
| `KeySource::from_keyfile(path)?` | Load 32 raw bytes or a base64-encoded 32-byte key |
| `KeySource::from_xwing_public_key(&bytes)?` | Encrypt with an X-Wing public key |
| `KeySource::from_xwing_private_key(&seed)?` | Decrypt with a 32-byte X-Wing private seed |

Public keys can only encrypt; private keys can only decrypt. Keyfiles and
private keys should remain owner-only on disk.

## Identity bundles

`Identity` holds one ML-DSA-87 signing keypair and one X-Wing encryption
keypair; `PublicIdentity` is the shareable half. `Identity::generate()`
generates both keypairs independently. The public bundle is strict JSON; the
private document is the same shape and is sealed whole in the passphrase
container.

```rust
use jfcrypt::identity::{Identity, PublicIdentity};
use jfcrypt::{encrypt, Format, Options};
use std::io::Cursor;

fn identity_round_trip(passphrase: &[u8]) -> Result<(), jfcrypt::Error> {
    let identity = Identity::generate()?;
    let public_bytes = identity.public().to_json_bytes()?;
    let public = PublicIdentity::parse(&public_bytes)?;
    assert_eq!(public.fingerprint(), identity.fingerprint());

    let options = Options {
        format: Format::Base64,
        ..Options::default()
    };
    let sealed = identity.seal_private(passphrase, Some(&options))?;
    let opened = Identity::decrypt_private_document(&sealed, passphrase)?;

    let mut encrypt_key = public.encryption_key_source()?;
    let mut ciphertext = Vec::new();
    encrypt(&mut ciphertext, Cursor::new(b"payload"), &mut encrypt_key, None)?;
    let mut decrypt_key = opened.encryption_key_source()?;
    let mut plaintext = Vec::new();
    jfcrypt::decrypt(&mut plaintext, Cursor::new(&ciphertext), &mut decrypt_key)?;
    assert_eq!(plaintext, b"payload");
    Ok(())
}
```

`PublicIdentity` exposes the signing verifying key, encryption public key,
per-component fingerprints, and `verify_fingerprint(pin)` for the 128-hex
identity fingerprint. `Identity` exposes the signing key and encryption key
source. Sealed private documents are validated structurally by
`Identity::validate_sealed_private` before storage.

## Fingerprint pinning

X-Wing public key files contain bare key material. Pin the expected
128-bit SHA-256 fingerprint so a substituted key fails during construction
instead of silently encrypting to another key. For identity bundles, pin the
full 128-hex identity fingerprint instead; it commits to both public keys.
Colons and case are optional for either format.

```rust
use jfcrypt::KeySource;

fn pinned_public_key(
    pub_bytes: &[u8],
    pin: &str,
) -> Result<KeySource, jfcrypt::Error> {
    KeySource::from_xwing_public_key_pinned(pub_bytes, pin)
}
```

The lower-level helpers `fingerprint`, `normalize_fingerprint`, and
`verify_fingerprint` are also public for bare X-Wing keys. Signing-key and
identity fingerprints are separate full 128-hex SHA-512 values; see
[SIGNING.md](SIGNING.md).

## Streaming

`EncryptingWriter` accepts plaintext through `std::io::Write` and must be
finalized with `finish()` to emit the final segment. Dropping it without
`finish()` deliberately leaves an incomplete stream that will not decrypt.
`DecryptingReader` exposes the parsed header and implements `std::io::Read`.

```rust
use jfcrypt::{DecryptingReader, EncryptingWriter, KeySource};
use std::io::{Read, Write};

// Given `dst`, `src`, `ks`, and `plaintext` in scope:
let mut writer = EncryptingWriter::new(dst, ks, None)?;
writer.write_all(plaintext)?;
writer.finish()?;

let mut reader = DecryptingReader::new(src, ks)?;
println!("Algorithm: {}", reader.header.kdf.algorithm);
let mut recovered = Vec::new();
reader.read_to_end(&mut recovered)?;
```

## Verification

`verify_file` authenticates every segment without writing plaintext. Binary
files are verified in parallel with a bounded worker count; base64 files use
the streaming decryptor. `verify_serial` supports non-seekable input.

```rust
use jfcrypt::{verify_file, KeySource};
use std::path::Path;

fn verify(path: &Path) -> Result<(), jfcrypt::Error> {
    let mut key = KeySource::from_keyfile("k.key")?;
    let report = verify_file(path, &mut key)?;
    println!(
        "{} segments, {} bytes authenticated",
        report.segments, report.ciphertext_bytes
    );
    Ok(())
}
```

## Key generation

`Identity::generate()` is the high-level key generation API. The lower-level
X-Wing keypair API remains available for callers that need raw key material.

```rust
use jfcrypt::generate_key_pair;

fn generate() -> Result<(), jfcrypt::Error> {
    let (seed, pub_key) = generate_key_pair()?;
    // seed: [u8; 32], the private X-Wing seed; keep it secret.
    // pub_key: Vec<u8>, the 1216-byte public key; distribute freely.
    assert_eq!(seed.len(), 32);
    assert_eq!(pub_key.len(), 1216);
    Ok(())
}
```
