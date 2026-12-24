# jfcrypt

Streaming authenticated encryption for large files.

jfcrypt uses AES-256-GCM in 1 MiB segments (Tink Streaming AEAD) and streams
data with constant memory. It supports passphrase, raw-key/keyfile, and X-Wing
hybrid post-quantum encryption, with optional ML-DSA-87 creator signatures.

Keys are managed as **identities**: one ML-DSA-87 signing keypair and one
X-Wing encryption keypair stored together in a structured public bundle and a
passphrase-encrypted private bundle. jfcrypt selects the right key for each
operation from the identity bundle.

## Install

```bash
cargo build --release --locked
make install                 # installs to /usr/local
make install PREFIX=/usr     # installs to /usr
```

The install target also installs the man page, shell completions, LICENSE, and
README. Use `make uninstall` to remove them. See the [Makefile](Makefile) for
staged and packager installs.

## Basic usage

```bash
# Create backup.tar.jfc
jfcrypt encrypt backup.tar

# Restore backup.tar
jfcrypt decrypt backup.tar.jfc

# Authenticate every segment without writing plaintext
jfcrypt verify backup.tar.jfc

# Inspect encryption metadata
jfcrypt inspect backup.tar.jfc
```

With a file argument, output is auto-named: encryption appends `.jfc`, and
decryption strips it. Attached restores also strip `.jfc.signed` or
`.jfc.signed.asc` when using those conventional names. Without a file argument,
jfcrypt reads stdin and writes stdout for piping.

Value options accept both `--option=VALUE` and `--option VALUE`, including the
short forms (`-o=PATH` and `-o PATH`). The verb must be the first argument.

`verify` can verify a signature or an attached container, and can authenticate
legacy AEAD input. Use `verify --aead` to explicitly request AEAD-only
verification without signature verification, or `verify --signature` to
require signature verification.

## Choose a key mode

| Mode | Use it for | Example |
|---|---|---|
| Passphrase | Interactive use or scripted backups | `jfcrypt encrypt backup.tar` |
| Raw key / keyfile | A pre-shared 32-byte key | `jfcrypt encrypt --keyfile=raw.key backup.tar` |
| Identity (X-Wing + ML-DSA-87) | Public-key encryption and authenticated identity operations | `jfcrypt encrypt --pubkey=backup.pub backup.tar` |

A keyfile contains either 32 raw bytes or a base64-encoded 32-byte key.
Identity private bundles are passphrase-encrypted by default;
`--no-passphrase` disables that protection for identity generation when
automation requires it. Standalone raw key generation is still available with
`keygen --encryption` (X-Wing only) and `keygen --signing` (ML-DSA-87 only).

Passphrases are read from `--pass-fd=N`, then `JFCRYPT_PASSPHRASE`, then an
interactive prompt. For scripts, prefer `--pass-fd` to avoid shell history and
environment-variable exposure.

## Identities

```bash
# Generate NAME.pub (public identity JSON) and NAME.key.
# NAME.key is a passphrase-encrypted private identity container.
jfcrypt keygen backup

# Public identity file: use it for encryption and signature verification.
jfcrypt encrypt --pubkey=backup.pub \
  --pubkey-fingerprint=IDENTITY_FINGERPRINT backup.tar
jfcrypt verify backup.tar.jfc.sig backup.tar.jfc \
  --verify-key=backup.pub \
  --verify-key-fingerprint=IDENTITY_FINGERPRINT

# Private identity file: use it for decryption and signing.
jfcrypt decrypt --privkey=backup.key backup.tar.jfc
jfcrypt sign --detach backup.tar.jfc --signing-key=backup.key
```

An identity public bundle is a strict JSON document:

```json
{
  "format": "jfcrypt-identity",
  "version": 1,
  "signing": {"algorithm": "ML-DSA-87", "public_key": "..."},
  "encryption": {"algorithm": "X-Wing", "public_key": "..."}
}
```

The private identity document has the same structure with `seed` fields and is
encrypted as a whole in the existing jfcrypt passphrase container when written
by `keygen`. The identity fingerprint is 128-hex SHA-512 over a domain-separated
encoding of both decoded public keys.

- `--pubkey` / `--privkey` select the encryption component from an identity
  bundle (and still accept standalone X-Wing key files).
- `--signing-key` / `--verify-key` select the ML-DSA-87 component from an
  identity bundle (and still accept standalone signing key files).
- `--pubkey-fingerprint` and `--verify-key-fingerprint` pin the full identity
  fingerprint when the supplied file is an identity bundle.

`encrypt` can combine a recipient public identity with a sender private
identity in one pass:

```bash
jfcrypt encrypt backup.tar \
  --pubkey=recipient.pub --signing-key=sender.key \
  --signed-output=backup.tar.jfc.signed
```

### Keyring

The local keyring stores whole identities: canonical public bundle, optional
sealed private bundle, verification trust, and default identity metadata.
Public operations do not require a passphrase; a private identity is decrypted
only when signing or decrypting.

```bash
# Generate and store an identity directly in the keyring.
jfcrypt keygen --keyring

# Import an identity public or private bundle.
jfcrypt import-key backup.pub
jfcrypt import-key backup.key          # prompts for the identity passphrase

jfcrypt trust-key IDENTITY_FINGERPRINT
jfcrypt list-keys
jfcrypt verify backup.tar.jfc.sig backup.tar.jfc

# Encrypt to a keyring identity by identity or encryption fingerprint.
jfcrypt encrypt --recipient=IDENTITY_FINGERPRINT backup.tar

# Select an own identity from the keyring for signing or decryption.
jfcrypt sign --detach backup.tar.jfc --local-user=IDENTITY_FINGERPRINT
jfcrypt decrypt --local-user=IDENTITY_FINGERPRINT backup.tar.jfc
```

`default-key` sets the default private identity; it is used by signing and, when
no explicit key source is given, by decryption. `--local-user` overrides it for
one operation. Importing a key never grants trust, and revoked trust fails
closed.

Attached and keyring-based restores require creator signatures by default.
Stripped envelopes and unsigned files named `.signed` or `.signed.asc` fail
before plaintext output. For an intentional legacy AEAD-only restore or
verification, pass `--allow-unsigned`; successful output is labelled
`AEAD only; no creator signature checked`. The flag does not bypass attached
or explicitly requested detached signature verification. See the
[signing and keyring guide](docs/SIGNING.md) for attached signatures, bound
restore, trust management, and keyring commands.

### Other useful options

```bash
# Text-safe base64 output (about 33% larger)
jfcrypt encrypt --armor backup.tar

# Choose Argon2 memory based on available RAM
jfcrypt encrypt --memory=auto backup.tar

# Read a passphrase from a password manager without putting it in the command line
pass show backup-key | jfcrypt encrypt --pass-fd=0 backup.tar
```

For the complete command and option reference, run `jfcrypt --help` or
`jfcrypt --man | man -l -`.

| Option | Purpose |
|---|---|
| `-o=PATH`, `--output=PATH` | Override the auto-named output file |
| `-b`, `--base64`, `--armor`, `-a` | Base64-encode ciphertext |
| `-m=SIZE`, `--memory=SIZE` | Argon2 memory cost, such as `64M`, `256M`, `1G`, or `auto` |
| `-i=N`, `--iterations=N` | Argon2 iteration count (default: `3`) |
| `-k=PATH`, `--keyfile=PATH` | Use a raw key or keyfile instead of a passphrase |
| `--pass-fd=N`, `--passphrase-fd=N` | Read a passphrase from file descriptor `N` |
| `--pubkey-fingerprint=FP` | Require the supplied identity (or X-Wing key) to match `FP` |
| `--recipient=ID` | Encrypt to an identity stored in the local keyring |
| `--require-signature`, `--signature=PATH` | Require a detached signature during file decryption |
| `--allow-unsigned` | Explicitly permit legacy AEAD-only decrypt/verify; output is labelled that no creator signature was checked |

## Library and security

- [Library API guide](docs/LIBRARY.md) — encryption, key sources, identity
  bundles, streaming, verification, and key generation examples.
- [Security guide](docs/SECURITY.md) — primitives, security properties,
  operational notes, and known limitations.
- [Security audit](SECURITY_AUDIT.md) — detailed findings and validation results.
- [Signature validation](docs/SIGNATURES.md) — protocol, test evidence, and
  keyring storage details.

Keep secret keys at mode `600`. When decrypting to stdout, a damaged or
truncated file can produce a plaintext prefix before the final authentication
check fails; run `verify` first when whole-file completeness is required
before processing.

## File format

The first line of a `.jfc` file is a single-line JSON header. It contains the
format version, algorithm, output format, and key-derivation parameters.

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

## Development

```bash
make test
make check
```

## License

BSD 2-Clause. See [LICENSE](LICENSE).
