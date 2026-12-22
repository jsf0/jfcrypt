# Signing and keyring guide

jfcrypt supports optional ML-DSA-87 creator signatures. Signing keys are
independent of X-Wing encryption keys; encryption still uses the existing
X25519 + ML-KEM-768 construction and `.jfc` wire format.

A v1 signature uses pure ML-DSA-87 with external `mu` and context
`jfcrypt.ciphertext-signature.v1` over the exact emitted ciphertext bytes.
Private signing keys are seed-only PKCS#8 DER or jfcrypt passphrase containers;
public keys are canonical SPKI DER. A signing fingerprint is the full
128-hex SHA-512 digest of the canonical SPKI DER. Native `JFCRYPT` armor is not
OpenPGP armor and is not accepted by `gpg --verify`.

## Detached signatures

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

`--detach-sign` writes a detached packet. Detached signatures are never
inferred from sibling filenames; pass both paths explicitly.

## Attached signed ciphertext

```bash
# Wrap existing ciphertext: backup.tar.jfc.signed.
jfcrypt --sign backup.tar.jfc --signing-key=signer.key

# Or encrypt and emit an attached container in one pass.
jfcrypt -e backup.tar --signing-key=signer.key \
  --signed-output=backup.tar.jfc.signed

# Attached verification and restore authenticate the embedded signature.
jfcrypt --verify backup.tar.jfc.signed \
  --verify-key=signer.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
jfcrypt -d backup.tar.jfc.signed \
  --verify-key=signer.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
```

Conventional `.jfc.signed` and `.jfc.signed.asc` names derive the plaintext
output name automatically; use `--output=PATH` for other names. `--sign` means
attached output; `--detach-sign` means detached output. During
encryption, `-a` continues to armor only the inner `.jfc` payload.
`--signature-armor` independently controls the detached packet or attached
envelope.

## Keyring and explicit trust

The keyring root is selected by `--jfcrypt-home`, then `JFCRYPT_HOME`, then
`~/.config/jfcrypt`. Its `keyring.sqlite` database stores canonical public SPKI,
independently protected private-key containers, trust records, and default-key
metadata. Public listing, verification, public export, and sealed private
export need no private-key passphrase. Only the selected private key is
decrypted when an operation needs it. Generate a protected keyring key with
`jfcrypt --keyring-keygen`; `--generate-key` remains an alias.

Importing a key never grants trust, and there is no network key retrieval or
trust-on-first-use.

```bash
jfcrypt --import signer.pub
jfcrypt --trust-key FULL_128_HEX_SPKI_SHA512
jfcrypt --list-keys
jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc

# Revocation fails closed.
jfcrypt --untrust-key FULL_128_HEX_SPKI_SHA512
```

Set or clear the default private signing key explicitly:

```bash
jfcrypt --default-key FULL_FINGERPRINT
jfcrypt --clear-default-key
```

Setting a default requires the corresponding protected private blob but does
not decrypt it. `--local-user=FULL_FINGERPRINT` selects a keyring private key
for one operation; `--signing-key=PATH` remains the standalone/offline
alternative.

Legacy `public`/`private`/`trust`/`config` keyrings are validated and imported
in one SQLite transaction on first use. Legacy files are left unchanged, and
after successful migration `keyring.sqlite` is authoritative. See
[SIGNATURES.md](SIGNATURES.md) for migration failure, recovery, and storage
details.

## Bound restore

Detached restore can require a signature with `--require-signature` and an
explicit `--signature=PATH`. Attached restore is always bound. These file-output
modes verify before creating plaintext or loading the private decryption key,
rewind the same opened artifact, decrypt only the exact ciphertext payload while
recomputing `mu`, and verify again after AEAD authentication. Any failure
deletes only the partial output created by that invocation.

```bash
jfcrypt -d backup.tar.jfc --require-signature \
  --signature=backup.tar.jfc.sig --output=backup.tar
```

Bound restore deliberately rejects stdin/stdout: stdout cannot be recalled after
an irretrievable plaintext prefix. Standalone `--verify` is a public precheck,
not a substitute for bound restore. Legacy unsigned decryption and single-file
AEAD verification remain available; use `--verify-aead` to make the latter
explicit. Legacy paths reject `--require-signature`, `--signature`, and offline
signer-key options rather than silently dropping them.

For protocol details, validation evidence, and operational rollout notes, see
[SIGNATURES.md](SIGNATURES.md). For cryptographic and operational security
notes, see [SECURITY.md](SECURITY.md).
