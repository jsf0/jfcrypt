# jfcrypt

Streaming authenticated encryption for large files.

jfcrypt encrypts data using AES-256-GCM-HKDF in 1 MiB segments (Tink Streaming AEAD wire format), supporting three key modes:

- **Passphrase** -- derives a 256-bit key via Argon2id (1 GiB / t=3 / p=4 defaults)
- **Raw key / keyfile** -- uses a 32-byte key directly
- **X-Wing hybrid post-quantum** -- X25519 + ML-KEM-768 key encapsulation (draft-connolly-cfrg-xwing-kem-10)

Memory usage is constant regardless of input size.

## Features

- AES-256-GCM-HKDF streaming AEAD with 1 MiB segments
- Argon2id passphrase key derivation with tunable memory/time/parallelism
- X-Wing hybrid post-quantum KEM (X25519 + ML-KEM-768, FIPS 203)
- Independent ML-DSA-87 (FIPS 204) detached and attached creator signatures
- Explicit signing-key trust, offline SPKI pins, and bound verified restores
- Binary or base64 output format
- Auto-detected Argon2 memory with `--memory=auto`
- Shell completions (bash/zsh/fish) and man page generation
- Passphrase input via interactive prompt, environment variable, or file descriptor
- Core dump prevention at startup

## Installation

### From source

```bash
cargo build --release
```

### Install system-wide

```bash
make install                           # installs to /usr/local
make install PREFIX=/usr               # installs to /usr
make install DESTDIR=/tmp/pkg PREFIX=/usr  # staged install for packaging
```

This installs the binary, man page, shell completions, LICENSE, and README.

### Uninstall

```bash
make uninstall
```

## CLI Usage

```
jfcrypt <command> [options] [file]
```

### Commands

| Command | Description |
|---------|-------------|
| `-e` / `--encrypt` | Encrypt a file or stdin |
| `-d` / `--decrypt` | Decrypt a file or stdin |
| `--verify` / `-V` | Verify integrity: authenticate every segment without writing any plaintext |
| `--info` | Show encryption metadata from a file header |
| `--keygen [name]` | Generate an X-Wing hybrid post-quantum keypair |
| `--completions SHELL` | Print shell completions (bash, zsh, fish) |
| `--man` | Print man page (troff) |
| `-h` / `--help` | Show help |
| `-v` / `--version` | Show version |

### Options

| Flag | Effect | Default |
|------|--------|---------|
| `-b` / `--base64` / `--armor` / `-a` | Base64-encode the ciphertext (~33% larger, text-safe) | binary |
| `-m=SIZE` / `--memory=SIZE` | Argon2 memory cost (`64M`, `256M`, `1G`, `auto`) | `1G` |
| `-i=N` / `--iterations=N` | Argon2 iteration count | `3` |
| `-k=PATH` / `--keyfile=PATH` | Use a 32-byte keyfile instead of a passphrase | -- |
| `--pubkey=PATH` | Encrypt with an X-Wing public key | -- |
| `--pubkey-fingerprint=FP` | Require the `--pubkey` key to have fingerprint `FP` (as printed by `--keygen`); a mismatch aborts before any output is written | -- |
| `--privkey=PATH` | Decrypt with an X-Wing private key | -- |
| `-o=PATH` / `--output=PATH` | Explicit output file | -- |
| `--passphrase-fd=N` / `--pass-fd=N` | Read passphrase from file descriptor N | -- |
| `--no-passphrase` | Skip passphrase encryption of private key (keygen only) | -- |

When a file argument is given, output is auto-named: encrypt adds `.jfc`, decrypt strips it. Without a file, reads stdin and writes stdout for piping.

### Passphrase input

Passphrases are read in this order of priority:

1. `--passphrase-fd=N` -- read from file descriptor N (best for scripts)
2. `JFCRYPT_PASSPHRASE` environment variable
3. Interactive terminal prompt (with echo disabled)

For scripted use, prefer `--pass-fd` over the environment variable -- it avoids leaking the passphrase to shell history or `/proc/PID/environ`.

### Examples

```bash
# Encrypt a file (output: backup.tar.jfc)
jfcrypt -e backup.tar

# Decrypt a file (output: backup.tar)
jfcrypt -d backup.tar.jfc

# Verify a file's integrity without writing any plaintext
jfcrypt --verify backup.tar.jfc

# Pipe mode (stdin/stdout)
tar cf - /data | jfcrypt -e > backup.jfc

# Passphrase from a pipe (avoids shell history)
pass show backup-key | jfcrypt -e --pass-fd=0 backup.tar

# Passphrase from a password manager via fd
exec 3< <(pass show backup-key)
jfcrypt -e --pass-fd=3 backup.tar
exec 3<&-

# Auto-tune Argon2 memory to available RAM
jfcrypt -e --memory=auto backup.tar

# Base64 output (text-safe)
jfcrypt -e --armor backup.tar

# Generate a hybrid post-quantum keypair
jfcrypt --keygen

# Generate a named keypair with unencrypted private key
jfcrypt --keygen backup --no-passphrase

# Encrypt with public key (no passphrase needed)
jfcrypt -e --pubkey=backup.pub backup.tar

# Decrypt with private key
jfcrypt -d --privkey=backup.key backup.tar.jfc

# Inspect a file's encryption metadata
jfcrypt --info backup.tar.jfc

# Pipeline: encrypt and upload to S3
tar cf - . | jfcrypt -e --pubkey=backup.pub | aws s3 cp - s3://bucket/backup.jfc

# Install shell completions
jfcrypt --completions bash > /etc/bash_completion.d/jfcrypt
jfcrypt --completions zsh > /usr/local/share/zsh/site-functions/_jfcrypt

# View the man page
jfcrypt --man | man -l -
```

## ML-DSA-87 creator signatures

ML-DSA signing keys are independent of X-Wing encryption keys. Encryption still
uses the existing X25519 + ML-KEM-768 X-Wing construction and `.jfc` wire format.
A v1 signature uses pure ML-DSA-87 with external `mu` and context
`jfcrypt.ciphertext-signature.v1` over the exact emitted ciphertext bytes.

Private signing keys are seed-only PKCS#8 DER or jfcrypt passphrase containers;
public keys are canonical SPKI DER. Exports and imports also accept the
corresponding strict native `JFCRYPT PUBLIC KEY` and `JFCRYPT PRIVATE KEY`
armor; armored private imports store the decoded protected container, never a
second armored wrapper. A signing fingerprint is the full 128-hex SHA-512
digest of the canonical SPKI DER. Native JFCRYPT armor is not OpenPGP armor and
is not accepted by `gpg --verify`.

### Standalone and detached signing

```bash
# Generate signer.key (private) and signer.pub (SPKI public key).
jfcrypt --signing-keygen signer

# Sign an existing ciphertext: backup.tar.jfc.sig.
jfcrypt --detach-sign backup.tar.jfc --signing-key=signer.key

# Armored detached form: backup.tar.jfc.asc.
jfcrypt --detach-sign backup.tar.jfc --signing-key=signer.key -a

# Offline verification requires both the SPKI and its full fingerprint.
jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc \
  --verify-key=signer.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
```

### Attached signed ciphertext

```bash
# Wrap existing ciphertext: backup.tar.jfc.signed.
jfcrypt --sign backup.tar.jfc --signing-key=signer.key

# Or encrypt and emit an attached container in one pass.
jfcrypt -e backup.tar --signing-key=signer.key \
  --signed-output=backup.tar.jfc.signed

# Attached verification and restore always authenticate the embedded signature.
jfcrypt --verify backup.tar.jfc.signed \
  --verify-key=signer.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
jfcrypt -d backup.tar.jfc.signed --output=backup.tar \
  --verify-key=signer.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
```

`--sign` means attached output; `--detach-sign` means detached output. During
encryption, `-a` continues to armor only the inner `.jfc` payload.
`--signature-armor` independently controls the detached packet or attached
envelope. Signing is production-randomized through `getrandom::SysRng`.

### Keyring and explicit trust

The keyring root is `--jfcrypt-home`, then `JFCRYPT_HOME`, then
`~/.config/jfcrypt`. Its `keyring.sqlite` database stores canonical public SPKI,
independently protected private-key containers, trust records, and default-key
metadata. Public listing, verification, public export, and sealed private export
need no private-key passphrase. Only the selected private key is decrypted when
an operation actually needs it. Importing a key never grants trust, and there is
no network key retrieval or trust-on-first-use.

On first use, a legacy `public`/`private`/`trust`/`config` keyring is validated
and imported in one SQLite transaction. Protected private containers receive
structural header, KDF/salt, encoding, and exact seed-stream validation before
commit; cryptographic authentication and private/public identity checks still
occur when the key is used. Legacy files are left unchanged, and after successful
migration `keyring.sqlite` is authoritative. Once `migration-complete` exists,
automatic legacy re-import is prohibited. A missing database, an empty or
migration-incomplete replacement, or missing/incomplete migration metadata fails
closed; restore a valid completed SQLite backup deliberately instead. Normal key
deletion commands operate on SQLite, not on the retained legacy recovery copies.

```bash
jfcrypt --import signer.pub
jfcrypt --trust-key FULL_128_HEX_SPKI_SHA512
jfcrypt --list-keys
jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc

# Revocation fails closed.
jfcrypt --untrust-key FULL_128_HEX_SPKI_SHA512
```

For a keyring private key, set or clear the default selection explicitly:

```bash
jfcrypt --default-key FULL_FINGERPRINT
jfcrypt --clear-default-key
```

Setting a default requires the corresponding protected private blob but does not
decrypt it. `--local-user=FULL_FINGERPRINT` selects a keyring private key for one
operation; `--signing-key=PATH` remains the standalone/offline alternative.
Public export, listings, trust updates, and default-key updates never expose or
rewrite private key material.

### Bound restore

Detached restore can require a signature with `--require-signature` and an
explicit `--signature=PATH`. Attached restore is always bound. These file-output
modes verify before creating plaintext or loading the private decryption key,
rewind the same opened artifact, decrypt only the exact ciphertext payload while
recomputing `mu`, and verify again after AEAD authentication. Any failure deletes
only the partial output created by that invocation.

```bash
jfcrypt -d backup.tar.jfc --require-signature \
  --signature=backup.tar.jfc.sig --output=backup.tar
```

Bound restore deliberately rejects stdin/stdout: stdout cannot be recalled after
an irretrievable plaintext prefix. Standalone `--verify` is a public precheck, not
a substitute for bound restore. Legacy unsigned decryption and single-file AEAD
verification remain available; use `--verify-aead` to make the latter explicit.
Legacy paths reject `--require-signature`, `--signature`, and offline signer-key
options rather than silently dropping them; detached public verification uses
`--verify SIGNATURE DATA`, while authenticated restore uses the bound form above.

## Key Management

### Keypair generation

`jfcrypt --keygen` generates an X-Wing hybrid post-quantum keypair:

- **Public key** (`.pub`): 1216 bytes -- ML-KEM-768 encapsulation key + X25519 public key
- **Private key** (`.key`): 32-byte seed, passphrase-encrypted by default

The private key seed deterministically derives the full key material via SHAKE-256 expansion per the X-Wing specification.

### Fingerprints

Keygen and encrypt operations display a 128-bit SHA-256 fingerprint of the public key:

```
Fingerprint: 35:70:c6:e0:ba:b2:23:dd:20:6c:0c:87:ff:91:8d:22
```

Always verify the fingerprint out-of-band before encrypting to a public key. Public key files are bare key material with no signature or authentication -- an attacker with filesystem access can substitute their own key.

To make that check automatic instead of manual, pin the expected fingerprint when encrypting:

```bash
jfcrypt -e --pubkey=backup.pub --pubkey-fingerprint=35:70:c6:e0:ba:b2:23:dd:20:6c:0c:87:ff:91:8d:22 data.tar
```

If the loaded key's fingerprint does not match, jfcrypt aborts before writing any output. Colons and case are optional when supplying the pin. Scripts should always pin: it turns a substituted key file into a hard failure instead of silent encryption to the attacker's key.

## Header Format

The first line of a `.jfc` file is a single-line JSON header:

**Passphrase (Argon2id):**
```json
{"version":"1.0.0","algorithm":"AES256-GCM-HKDF-1MB","format":"binary","kdf":{"algorithm":"argon2id","salt":"...","time":3,"memory":1048576,"threads":4,"keylen":32}}
```

**X-Wing hybrid KEM:**
```json
{"version":"1.0.0","algorithm":"AES256-GCM-HKDF-1MB","format":"binary","kdf":{"algorithm":"x-wing","kem_ciphertext":"..."}}
```

**Raw key / keyfile:**
```json
{"version":"1.0.0","algorithm":"AES256-GCM-HKDF-1MB","format":"binary","kdf":{"algorithm":"none"}}
```

## Library API

```rust
use jfcrypt::{encrypt, decrypt, KeySource};
use std::io::Cursor;

// Passphrase
let mut ks = KeySource::from_passphrase(b"strong-passphrase");
let mut ct = Vec::new();
encrypt(&mut ct, Cursor::new(b"hello"), &mut ks, None)?;

let mut ks2 = KeySource::from_passphrase(b"strong-passphrase");
let mut pt = Vec::new();
decrypt(&mut pt, Cursor::new(&ct), &mut ks2)?;
assert_eq!(pt, b"hello");
# Ok::<_, jfcrypt::Error>(())
```

### Key sources

```rust
// Passphrase (Argon2id)
let ks = KeySource::from_passphrase(b"...");

// Raw 32-byte key
let ks = KeySource::from_raw_bytes([0u8; 32]);

// Keyfile (32 raw bytes or 44-char base64)
let ks = KeySource::from_keyfile("/path/to/key")?;

// X-Wing public key (encrypt only)
let ks = KeySource::from_xwing_public_key(&pub_bytes)?;

// X-Wing private key (decrypt only)
let ks = KeySource::from_xwing_private_key(&seed)?;
```

#### Fingerprint pinning (key substitution defense)

Public key files are bare key material. Pin the expected fingerprint so a
substituted key file becomes a construction-time failure instead of silent
encryption to the attacker's key:

```rust
use jfcrypt::{KeySource, fingerprint};

let pub_bytes = std::fs::read("backup.pub")?;
// The fingerprint is the 'Fingerprint:' value --keygen prints.
let pinned = "55:2a:b4:b0:11:1b:29:08:f0:dd:3b:2f:a5:2c:02:2e";

// Fails (FingerprintMismatch) if backup.pub was swapped for another key.
let mut ks = KeySource::from_xwing_public_key_pinned(&pub_bytes, pinned)?;

// Lower-level pieces, if you need them:
//   fingerprint(&data)          -> canonical colon-hex String
//   normalize_fingerprint(&s)  -> parsed pin or MalformedFingerprint (fail closed)
//   verify_fingerprint(&data, &pin) -> () or FingerprintMismatch
```

### Streaming

```rust
use jfcrypt::{EncryptingWriter, DecryptingReader};

// Encrypt
let mut w = EncryptingWriter::new(&mut dst, &mut ks, None)?;
w.write_all(plaintext)?;
w.finish()?;

// Decrypt
let mut r = DecryptingReader::new(src, &mut ks)?;
println!("Algorithm: {}", r.header.kdf.algorithm);
r.read_to_end(&mut plaintext)?;
```

### Verification

```rust
use jfcrypt::{verify_file, KeySource};

// Authenticate every segment of a file without writing any plaintext.
// Binary-format files are verified in parallel (one worker per core,
// capped at 32); base64 files fall back to the streaming decryptor.
let mut ks = KeySource::from_keyfile("k.key")?;
let report = verify_file("backup.tar.jfc".as_ref(), &mut ks)?;
println!("{} segments, {} bytes authenticated", report.segments, report.ciphertext_bytes);
```

### Key generation

```rust
use jfcrypt::generate_key_pair;

let (seed, pub_key) = generate_key_pair()?;
// seed: [u8; 32] -- X-Wing private key (keep secret, zeroize when done)
// pub_key: Vec<u8> -- 1216-byte X-Wing public key (distribute freely)
```

## Security

### Cryptographic primitives

| Component | Primitive | Source |
|-----------|-----------|--------|
| Symmetric encryption | AES-256-GCM (1 MiB segments) | `aes-gcm` crate (RustCrypto) |
| Key derivation (stream) | HKDF-SHA256 | `hkdf` crate (RustCrypto) |
| Passphrase KDF | Argon2id | `rust-argon2` crate |
| Post-quantum KEM | X-Wing (X25519 + ML-KEM-768) | `x25519-dalek` + `ml-kem` + `sha3` |
| Post-quantum signatures | ML-DSA-87 with external `mu` | `ml-dsa` + `shake` (FIPS 204) |
| Seed expansion | SHAKE-256 | `sha3` crate (RustCrypto) |
| KEM combiner | SHA3-256 | `sha3` crate (RustCrypto) |

### Security properties

- Each segment is independently authenticated (GCM tag)
- Per-file random HKDF salt prevents nonce reuse across files
- Anti-truncation marker (final segment with last-flag) prevents silent truncation
- X-Wing provides post-quantum security if either X25519 or ML-KEM-768 remains unbroken
- ML-DSA-87 signatures authenticate backup creators independently of encryption-key possession
- Signing-key import never grants trust; explicit full-fingerprint trust and revocation fail closed
- Bound restores verify exact consumed ciphertext before accepting plaintext output
- ML-KEM implicit rejection prevents decapsulation oracles
- Key material is zeroized on drop (AES round keys, KEM secrets, passphrases, derived keys)
- Core dumps are disabled at startup via `setrlimit(RLIMIT_CORE, 0)`
- Argon2 header parameters are bounded (time ≤ 4096, 1 MiB ≤ memory ≤ 16 GiB, threads ≤ 64), enforced identically when encrypting and when parsing headers, limiting resource-exhaustion attacks from crafted headers
- The header `version` is pinned to the supported set (`1.0.0`, the version emitted by both the Go tool and this port); unknown versions are rejected rather than mis-parsed
- `--verify` authenticates the whole file with the same segment keys and nonces as decrypt, answers the same pass/fail bit decrypt already exposes, and preserves truncation detection: parallel and serial verdicts are checked equal by a differential test suite

### Operational security notes

- Always verify the public key fingerprint before encrypting
- Public key files are not signed -- an attacker with filesystem access can substitute their own
- Use `--pass-fd=N` instead of `JFCRYPT_PASSPHRASE` to avoid passphrase leakage to shell history
- Passphrases read from a file descriptor are capped at 64 KiB; longer input is rejected
- Decrypted output files are created with mode `600` (owner-only) on Unix; ciphertext outputs follow the process umask
- Ordinary file outputs are checked before passphrase entry but created lazily on the first output write; cancelling credential acquisition leaves no placeholder file. Ordinary error returns delete only partial outputs created by that invocation
- An external signal after output writing has begun can bypass normal error cleanup and leave a partial file; remove that file before retrying
- jfcrypt warns on stderr when a keyfile or private key file is group/world-accessible; keep secret key material at mode `600`
- Consider disabling swap or using encrypted swap when handling sensitive data
- File size is not hidden -- ciphertext length reveals plaintext length to within 16 bytes
- The Argon2 working memory (~1 GiB) is not zeroized after use (upstream `rust-argon2` limitation)

### Known limitations

- Streaming decryption releases each segment after that segment's tag verifies, before the final segment is known. On stdout, a truncated/corrupted file can therefore yield a plaintext prefix even though jfcrypt later exits nonzero. Failed file outputs are deleted, but stdout cannot be recalled; when whole-file completeness is required before processing, run `--verify` successfully first (and do not replace the file between passes)
- AES-256-GCM is not key-committing (a theoretical concern in raw-key mode with adversarial ciphertexts)
- No automatic X-Wing encryption-key rotation mechanism -- generate new encryption keys and re-encrypt if a KEM key is compromised; ML-DSA trust can be revoked explicitly with `--untrust-key`
- The `rust-argon2` crate does not zeroize its internal scratch memory; pending upstream fix or migration to RustCrypto `argon2` when its `parallel` feature reaches stable

## License

BSD 2-Clause. See [LICENSE](LICENSE).
