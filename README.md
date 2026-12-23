# jfcrypt

Streaming authenticated encryption for large files.

jfcrypt uses AES-256-GCM in 1 MiB segments (Tink Streaming AEAD) and streams
data with constant memory. It supports passphrase, raw-key/keyfile, and X-Wing
hybrid post-quantum encryption, with optional ML-DSA-87 creator signatures.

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
| X-Wing hybrid post-quantum | Public-key encryption with X25519 + ML-KEM-768 | `jfcrypt encrypt --pubkey=backup.pub backup.tar` |

A keyfile contains either 32 raw bytes or a base64-encoded 32-byte key. X-Wing
private keys are passphrase-encrypted by default; `--no-passphrase` disables
that protection for key generation when automation requires it.

Passphrases are read from `--pass-fd=N`, then `JFCRYPT_PASSPHRASE`, then an
interactive prompt. For scripts, prefer `--pass-fd` to avoid shell history and
environment-variable exposure.

## Common workflows

### Stream data through pipes

```bash
# Encrypt a tar stream
tar cf - . | jfcrypt encrypt > backup.jfc

# Decrypt to stdout and extract it
jfcrypt decrypt < backup.jfc | tar xf - -C /restore
```

### Encrypt to a pinned X-Wing public key

```bash
jfcrypt keygen backup

# Replace FINGERPRINT with the value printed by keygen, verified out-of-band.
jfcrypt encrypt --pubkey=backup.pub \
  --pubkey-fingerprint=FINGERPRINT backup.tar

jfcrypt decrypt --privkey=backup.key backup.tar.jfc
```

Public key files are unsigned. Always verify the fingerprint independently;
`--pubkey-fingerprint` makes a substituted key file fail before output is
written. Colons and letter case are optional in the pin.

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
| `--pubkey-fingerprint=FP` | Require the X-Wing public key to match `FP` |
| `--require-signature`, `--signature=PATH` | Require a detached signature during file decryption |
| `--allow-unsigned` | Explicitly permit legacy AEAD-only decrypt/verify; output is labelled that no creator signature was checked |

## Signatures and keyring

ML-DSA-87 signing keys are independent of X-Wing encryption keys. Detached
signatures cover the exact ciphertext bytes; attached containers carry the
signature with the ciphertext. Use `jfcrypt keygen --keyring` to generate a
protected keyring signing key.

```bash
jfcrypt keygen --signing signer
jfcrypt sign --detach backup.tar.jfc --signing-key=signer.key

jfcrypt verify backup.tar.jfc.sig backup.tar.jfc \
  --verify-key=signer.pub \
  --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
```

Offline verification requires both the public key and its full fingerprint.
Importing a key into the local keyring does not grant trust.

Attached and keyring-based restores require creator signatures by default.
Stripped envelopes and unsigned files named `.signed` or `.signed.asc` fail
before plaintext output. For an intentional legacy AEAD-only restore or
verification, pass `--allow-unsigned`; successful output is labelled
`AEAD only; no creator signature checked`. The flag does not bypass attached
or explicitly requested detached signature verification. See the
[signing and keyring guide](docs/SIGNING.md) for attached signatures, bound
restore, trust management, and keyring commands.

## Library and security

- [Library API guide](docs/LIBRARY.md) — encryption, key sources, streaming,
  verification, and key generation examples.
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
