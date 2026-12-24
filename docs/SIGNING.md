# Signing, identities, and keyring guide

jfcrypt manages keys as **identities**. An identity contains one ML-DSA-87
signing keypair and one X-Wing encryption keypair, generated independently and
bound by a single identity fingerprint. The public identity is a strict JSON
bundle; the private identity document has the same shape and is encrypted as a
whole with the existing jfcrypt passphrase container.

Operation selection is explicit by operation and identity component:

| Operation | Identity input | Selected key |
|---|---|---|
| `sign` | private identity | ML-DSA-87 signing key |
| `verify` | public identity | ML-DSA-87 verifying key |
| `encrypt` | recipient public identity | X-Wing encapsulation key |
| `decrypt` | own private identity | X-Wing private seed |

Verification and encryption only need the public identity and never prompt for
a passphrase. Only signing and decryption decrypt the private identity.

A v1 signature uses pure ML-DSA-87 with external `mu` and context
`jfcrypt.ciphertext-signature.v1` over the exact emitted ciphertext bytes.
Private signing material is seed-only PKCS#8 DER; public signing material is
canonical SPKI DER. Native `JFCRYPT` armor is not OpenPGP armor and is not
accepted by `gpg --verify`.

## Identity bundles

```bash
# Generate identity.pub (public bundle) and identity.key (encrypted private
# identity bundle). Both contain a signing and an encryption component.
jfcrypt keygen identity
```

The public bundle uses a strict JSON object with `format`
`"jfcrypt-identity"`, `version: 1`, and exact component algorithm names
(`ML-DSA-87` and `X-Wing`). Unknown fields, noncanonical base64, wrong key
lengths, and noncanonical ML-KEM coefficients are rejected. The identity
fingerprint is SHA-512 over a domain-separated canonical encoding of both
decoded public keys; it is not a hash of JSON formatting.

The private bundle uses `"format": "jfcrypt-identity-private"` with `seed`
fields. `keygen` encrypts the whole private document (Argon2id + AES-256-GCM
stream) unless `--no-passphrase` is explicitly given.

- `--pubkey=identity.pub` encrypts with the identity's X-Wing key.
- `--privkey=identity.key` decrypts with the identity's X-Wing seed.
- `--signing-key=identity.key` signs with the identity's ML-DSA-87 key.
- `--verify-key=identity.pub` verifies with the identity's ML-DSA-87 key.
- `--pubkey-fingerprint` and `--verify-key-fingerprint` pin the full 128-hex
  identity fingerprint when an identity bundle is supplied.

The existing standalone raw key formats remain accepted: bare X-Wing public
keys and 32-byte seeds for `--pubkey`/`--privkey`, and SPKI/DER or seed-only
PKCS#8 signing keys for `--verify-key`/`--signing-key`. `keygen --signing` and
`keygen --encryption` generate those standalone key files.

## Detached signatures

```bash
jfcrypt sign --detach backup.tar.jfc --signing-key=identity.key

# Armored detached form: backup.tar.jfc.asc.
jfcrypt sign --detach backup.tar.jfc --signing-key=identity.key -a

# Offline verification requires both the public identity and its full
# 128-hex identity fingerprint.
jfcrypt verify backup.tar.jfc.sig backup.tar.jfc \
  --verify-key=identity.pub \
  --verify-key-fingerprint=FULL_128_HEX_IDENTITY_FINGERPRINT
```

`sign --detach` writes a detached packet. Detached signatures are never
inferred from sibling filenames; pass both paths explicitly.

## Attached signed ciphertext

```bash
# Wrap existing ciphertext: backup.tar.jfc.signed.
jfcrypt sign --attached backup.tar.jfc --signing-key=identity.key

# Or encrypt and emit an attached container in one pass.
jfcrypt encrypt backup.tar --pubkey=recipient.pub \
  --signing-key=sender.key --signed-output=backup.tar.jfc.signed

# Attached verification and restore authenticate the embedded signature.
jfcrypt verify backup.tar.jfc.signed \
  --verify-key=identity.pub \
  --verify-key-fingerprint=FULL_128_HEX_IDENTITY_FINGERPRINT
jfcrypt decrypt backup.tar.jfc.signed \
  --privkey=recipient.key \
  --verify-key=identity.pub \
  --verify-key-fingerprint=FULL_128_HEX_IDENTITY_FINGERPRINT
```

Conventional `.jfc.signed` and `.jfc.signed.asc` names derive the plaintext
output name automatically; use `--output=PATH` for other names. `sign --attached`
means attached output; `sign --detach` means detached output. During encryption,
`-a` continues to armor only the inner `.jfc` payload. `--signature-armor`
independently controls the detached packet or attached envelope.

Attached restore and keyring-based restore require creator signatures by
default. If an attacker strips the attached envelope, or an unsigned ciphertext
is named `.signed` or `.signed.asc`, jfcrypt fails before creating plaintext
instead of silently accepting AEAD-only ciphertext. An explicitly pinned
offline identity and the existing bound-signature paths continue to verify as
before.

## Keyring and explicit trust

The keyring root is selected by `--jfcrypt-home`, then `JFCRYPT_HOME`, then
`~/.config/jfcrypt`. Its `keyring.sqlite` database stores whole identities:
canonical public identity bundle, optional sealed private identity container,
explicit verification trust, and default identity metadata. Public listing,
verification, public export, and sealed private export need no private-key
passphrase. Only the selected private identity is decrypted when an operation
needs signing or decryption. Generate and store an identity with
`jfcrypt keygen --keyring` or import existing bundles.

Importing a key never grants trust, and there is no network key retrieval or
trust-on-first-use. Encryption recipient selection is explicit
(`--recipient`), or supplied as a public identity file.

```bash
jfcrypt keygen --keyring
jfcrypt import-key identity.pub
jfcrypt import-key identity.key
jfcrypt trust-key FULL_128_HEX_IDENTITY_FINGERPRINT
jfcrypt list-keys
jfcrypt verify backup.tar.jfc.sig backup.tar.jfc

# Revocation fails closed.
jfcrypt untrust-key FULL_128_HEX_IDENTITY_FINGERPRINT
```

`trust-key` trusts an identity for creator-signature verification. It does not
grant any additional encryption capability; recipient use is explicit.

Set or clear the default private identity explicitly:

```bash
jfcrypt default-key FULL_IDENTITY_FINGERPRINT
jfcrypt clear-default-key
```

Setting a default requires the corresponding sealed private identity but does
not decrypt it. `--local-user=FULL_IDENTITY_FINGERPRINT` selects a keyring
identity private bundle for one signing or decryption operation; `--signing-key`
and `--privkey` remain the standalone file alternatives. A configured default
identity is used by signing and, when no explicit key source is supplied, by
decryption.

Encrypt to a keyring identity by identity fingerprint or by its 128-bit X-Wing
encryption fingerprint:

```bash
jfcrypt encrypt --recipient=FULL_IDENTITY_FINGERPRINT backup.tar
jfcrypt encrypt --recipient=XX:XX:...:XX backup.tar
```

## Bound restore

Detached restore can require a signature with `--require-signature` and an
explicit `--signature=PATH`. Attached restore is always bound. Keyring-based
restore also requires a signature by default, including when the keyring was
selected by `--jfcrypt-home` or when the default `~/.config/jfcrypt` location
contains database state. Empty default directories do not change ordinary
legacy use. These file-output modes verify before creating plaintext or loading
the private decryption key, rewind the same opened artifact, decrypt only the
exact ciphertext payload while recomputing `mu`, and verify again after AEAD
authentication. Any failure deletes only the partial output created by that
invocation.

```bash
jfcrypt decrypt backup.tar.jfc --require-signature \
  --signature=backup.tar.jfc.sig --verify-key=identity.pub \
  --verify-key-fingerprint=FULL_128_HEX_IDENTITY_FINGERPRINT \
  --output=backup.tar
```

Bound restore deliberately rejects stdin/stdout: stdout cannot be recalled after
an irretrievable plaintext prefix. Standalone `verify` is a public precheck,
not a substitute for bound restore. Legacy unsigned decryption and single-file
AEAD verification remain available, but every successful AEAD-only result is
labelled `AEAD only; no creator signature checked`.

For a keyring/attached workflow, or for an unsigned file named `.signed`, use
the explicit legacy escape only when creator authenticity is intentionally not
required:

```bash
jfcrypt decrypt --allow-unsigned --output=backup.tar backup.tar.jfc
jfcrypt verify --allow-unsigned backup.tar.jfc
```

`--allow-unsigned` does not disable verification of an attached container or
an explicitly requested detached signature; those paths remain bound. Use
`verify --aead` to request AEAD-only verification explicitly. Legacy paths
reject contradictory signature requirements and offline signer options rather
than silently dropping them.

For protocol details, validation evidence, and operational rollout notes, see
[SIGNATURES.md](SIGNATURES.md). For cryptographic and operational security
notes, see [SECURITY.md](SECURITY.md).
