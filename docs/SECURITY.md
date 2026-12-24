# Security

## Cryptographic primitives

| Component | Primitive | Source |
|---|---|---|
| Symmetric encryption | AES-256-GCM (1 MiB segments) | `aes-gcm` crate (RustCrypto) |
| Key derivation (stream) | HKDF-SHA256 | `hkdf` crate (RustCrypto) |
| Passphrase KDF | Argon2id | `rust-argon2` crate |
| Post-quantum KEM | X-Wing (X25519 + ML-KEM-768) | `x25519-dalek` + `ml-kem` + `sha3` |
| Post-quantum signatures | ML-DSA-87 with external `mu` | `ml-dsa` + `shake` (FIPS 204) |
| Seed expansion | SHAKE-256 | `sha3` crate (RustCrypto) |
| KEM combiner | SHA3-256 | `sha3` crate (RustCrypto) |

## Security properties

- Each segment is independently authenticated (GCM tag).
- Per-file random HKDF salt prevents nonce reuse across files.
- Anti-truncation marker (final segment with last-flag) prevents silent
  truncation.
- X-Wing provides post-quantum security if either X25519 or ML-KEM-768 remains
  unbroken.
- ML-DSA-87 signatures authenticate backup creators independently of
  encryption-key possession.
- Signing-key import never grants trust; explicit full-fingerprint trust and
  revocation fail closed.
- Identity bundles bind one independently generated ML-DSA-87 signing key and
  one X-Wing encryption key under a domain-separated 128-hex identity
  fingerprint; changing either component changes the identity.
- Sealed private identity containers are authenticated as a whole, so the
  signing/encryption key association cannot be modified without detection.
- Bound restores verify exact consumed ciphertext before accepting plaintext
  output.
- ML-KEM implicit rejection prevents decapsulation oracles.
- Key material is zeroized on drop (AES round keys, KEM secrets, passphrases,
  derived keys).
- Core dumps are disabled at startup via `setrlimit(RLIMIT_CORE, 0)`.
- Argon2 header parameters are bounded (time ≤ 4096, 1 MiB ≤ memory ≤ 16 GiB,
  threads ≤ 64), enforced identically when encrypting and parsing headers.
- The header `version` is pinned to the supported set (`1.0.0`); unknown
  versions are rejected rather than mis-parsed.
- `verify` authenticates the whole file with the same segment keys and nonces
  as decrypt and preserves truncation detection.

## Operational security notes

- Always verify the public key fingerprint out-of-band before encrypting.
- Public key files are not signed; an attacker with filesystem access can
  substitute their own key. Use `--pubkey-fingerprint` in scripts.
- Use `--pass-fd=N` instead of `JFCRYPT_PASSPHRASE` to avoid passphrase leakage
  to shell history and the process environment.
- Passphrases read from a file descriptor are capped at 64 KiB; longer input is
  rejected.
- Decrypted output files are created with mode `600` (owner-only) on Unix;
  ciphertext outputs follow the process umask.
- Ordinary file outputs are checked before passphrase entry but created lazily
  on the first output write; cancelling credential acquisition leaves no
  placeholder file. Ordinary error returns delete only partial outputs created
  by that invocation.
- An external signal after output writing has begun can bypass normal error
  cleanup and leave a partial file; remove that file before retrying.
- jfcrypt warns on stderr when a keyfile or private key file is
  group/world-accessible; keep secret key material at mode `600`.
- Consider disabling swap or using encrypted swap when handling sensitive data.
- File size is not hidden; ciphertext length reveals plaintext length to within
  16 bytes.
- The Argon2 working memory (~1 GiB) is not zeroized after use (an upstream
  `rust-argon2` limitation).

## Known limitations

- Streaming decryption releases each segment after that segment's tag verifies,
  before the final segment is known. On stdout, a truncated or corrupted file
  can therefore yield a plaintext prefix even though jfcrypt later exits
  nonzero. Failed file outputs are deleted, but stdout cannot be recalled; when
  whole-file completeness is required before processing, run `verify`
  successfully first (and do not replace the file between passes).
- AES-256-GCM is not key-committing (a theoretical concern in raw-key mode with
  adversarial ciphertexts).
- For AEAD-only artifacts, the JSON header and binary/base64 representation are
  not covered by GCM associated data. KDF-inappropriate fields are rejected, but
  representation changes such as re-encoding the same payload remain possible;
  use bound signatures when exact artifact bytes or creator authenticity are
  required.
- There is no automatic identity rotation mechanism; generate a new identity
  and re-encrypt if an identity key is compromised. Verification trust can be
  revoked explicitly with `untrust-key`.
- The `rust-argon2` crate does not zeroize its internal scratch memory; pending
  an upstream fix or migration to RustCrypto `argon2` when its `parallel`
  feature reaches stable.

For signature-specific assurance and validation evidence, see
[SIGNATURES.md](SIGNATURES.md). Detailed findings and reproductions are in the
[security audit](../SECURITY_AUDIT.md).
