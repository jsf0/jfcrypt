# Post-quantum signatures in jfcrypt

## Status

**Implementation and release gates: PASS — validated jfcrypt ML-DSA-87 integration.**

Evaluated on 2026-12-16 against RustCrypto `ml-dsa` **0.1.3** with the
`zeroize` and `pkcs8` features, `getrandom` **0.4** with `sys_rng`, and
OpenSSL **3.5.5**.

> **Assurance warning:** RustCrypto explicitly states that `ml-dsa` has not
> been independently audited. Passing vectors, interoperability checks, and
> instrumentation do not convert this integration into an independently
> audited cryptographic implementation. That limitation must remain in
> release notes and operational documentation.

The protocol uses only **ML-DSA-87** in v1 (suite `0x0001`) with pure message
mode and context `jfcrypt.ciphertext-signature.v1`. Production signing is
hedged/randomized through `getrandom::SysRng`; deterministic signing is for
known-answer tests only. Private keys are seed-only PKCS#8 DER and public
keys are SPKI DER. No unvalidated expanded private-key deserialization is
used.

## Provider evidence

| Gate | Observed result |
|---|---|
| Deterministic streaming equivalence | **70/70 passed** at input lengths 0, 1, 31, 32, 63, 64, 65, 8191, 8192, 8193, with fixed and pseudorandom chunk boundaries; byte-identical to one-shot signatures. |
| Production randomness | Two independent `SysRng` signatures verified and differed. |
| Fixed RNG adapter | Identical fixed randomness reproduced the same hedged signature and it verified. |
| RNG failure | A deliberately failing `TryCryptoRng` returned an error; no panic or insecure fallback occurred. |
| `rand 0.8` compatibility | Negative compile check failed as expected: `rand::thread_rng()` does not satisfy the provider's `rand_core 0.10` `TryCryptoRng` bound. `SysRng` is used directly. |
| Key encodings | Seed-only PKCS#8 and SPKI round trips preserved the public key. |
| NIST keyGen | **25/25 ML-DSA-87 cases passed**, including exact public and expanded-key encodings. |
| NIST sigGen | **60/60 seed-based ML-DSA-87 cases passed**: deterministic, hedged, external-pure, and external-`mu`; exact signatures and keys matched. |
| NIST sigVer | **30/30 ML-DSA-87 cases passed**, including modified message, commitment, response, and hint rejection paths and external-`mu`. |
| NIST rejection KATs | **10/10 passed** key/signature hashes and verification. Instrumented large-rejection counts were exactly **64, 65, 64, 64, 69**, matching NIST Table 2. |
| OpenSSL interoperability | OpenSSL verified RustCrypto signatures; RustCrypto verified OpenSSL signatures. Both PEM and DER were exercised, including OpenSSL signing with the **54-byte seed-only PKCS#8 DER** private key. Wrong-context verification was rejected. |
| Large-file streaming | A generated 1 GiB input signed and verified with a 4,627-byte signature. Peak RSS was **3,068 KiB signing** and **2,548 KiB verification**, not file-sized or linearly growing. |
| Zeroization paths | Scratch instrumentation confirmed seed and expanded-key `Drop` handlers execute on both successful signing and RNG-error paths. Source review confirms the secret fields are zeroized in those handlers. |
| Dependency advisories | `cargo audit` scanned **51 crate dependencies** with no reported vulnerability. |

Total stock-provider ACVP result: **125/125 passed**. The exact fixture
subsets under `tests/vectors/ml-dsa/` were rerun independently and also
passed **125/125**.

The ACVP rejection tables were extracted from the NIST specification rather
than inferred from JSON `cornerCase` metadata. A scratch-only instrumented
provider was used to measure actual loop counts and drop handlers; production
uses the stock provider. For ML-DSA-87, the `ct0` rejection condition is not
applicable. The other applicable rejection branches were exercised.

## Reproducibility and provenance

- ACVP-Server commit:
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- `tests/vectors/ml-dsa/keygen.json`: 25 cases from
  `ML-DSA-keyGen-FIPS204/internalProjection.json`, group 3.
- `tests/vectors/ml-dsa/siggen.json`: 60 cases from
  `ML-DSA-sigGen-FIPS204-tr1/internalProjection.json`, groups 9, 21, 33, 45.
  These groups provide seeds directly and avoid expanded private-key
  deserialization.
- `tests/vectors/ml-dsa/sigver.json`: 30 cases from
  `ML-DSA-sigVer-FIPS204/internalProjection.json`, groups 5 and 11.
- `tests/vectors/ml-dsa/rejection.json`: 10 ML-DSA-87 cases extracted from
  Tables 1 and 2 of `draft-celi-acvp-ml-dsa-01` dated 2026-12-14.
- Exact upstream and subset SHA-256 hashes are recorded in
  `tests/vectors/ml-dsa/PROVENANCE.json`.
- The NIST redistribution notice is retained in
  `tests/vectors/ml-dsa/NIST-LICENSE.txt`. Only the named ML-DSA-87 groups
  were selected; vector values were not modified.

## FIPS 204 potential-errata review

The 2026-07-31 potential-updates spreadsheet contains 12 entries. All were
reviewed:

| Location | Applicability to this provider/integration |
|---|---|
| Sec. 2.5 and 7.5, NTT explanation | Editorial correction of a double-evaluation explanation. No protocol change. The provider's NTT implementation and exact ACVP outputs passed. |
| Sec. 6.2 and 6.3, `M` versus `M'` | Editorial clarification of the message input. No implementation change needed. |
| Various broken intra-document links | Documentation-only; not applicable to code. |
| Sec. 2, AES acronym and typography | Editorial only; no cryptographic effect. |
| Sec. 3, commitment order | The provider absorbs `mu` before encoded `w1`, matching the corrected `mu || w1` order; ACVP signatures matched exactly. |
| Sec. 5, RNG failure notation | Editorial notation change. jfcrypt's integration retains fallible RNG errors and does not use an infallible/panic wrapper. |
| Sec. 6, polynomial-vector wording and `Power2Round` | The provider calls `power2round`; exact key and signature encodings passed. |
| Sec. 7, `w1Encode` usage text | Provider signing and verification use the corresponding internal paths and passed the vectors. |
| Appendix A, Montgomery reduction | The provider uses `module_lattice` Montgomery/NTT operations rather than a new jfcrypt implementation. Exact NIST key/signature outputs and OpenSSL interoperability passed; no custom rewrite is warranted. |
| Sec. 5.3, verification failure return | The provider exposes boolean verification failure, matching the correction; malformed and negative cases were rejected. |
| Sec. 7.4, `UseHint` upper bound | Source uses modular hint arithmetic and strict hint decoding; NIST modified-hint and rejection cases passed. |
| Sec. 4 and Appendix C, repetitions and loop limit | Corrected expected repetitions are 4.36/5.14/3.91 and the minimum internal-signing limit is 821, not 814. The provider iterates legal nonce batches (9,362 attempts for ML-DSA-87), not a fixed 814 cap. NIST large-rejection cases passed with exact expected counts. |

These are potential corrections, not a claim of independent provider review.
The implementation evidence above covers the affected behavior without adding
custom cryptographic workarounds.

## OpenSSL oracle commands

The interoperability spike used `pkeyutl` with raw input and the exact context:

```bash
openssl pkeyutl -verify -rawin \
  -in message.bin -pubin -inkey public.pem -sigfile signature.bin \
  -pkeyopt context-string:jfcrypt.ciphertext-signature.v1

openssl pkeyutl -sign -rawin \
  -in message.bin -keyform DER -inkey private.der \
  -pkeyopt context-string:jfcrypt.ciphertext-signature.v1 \
  -out openssl-signature.bin
```

`openssl dgst` was not used as the large-file oracle because its one-shot
ML-DSA interface buffers the message. The jfcrypt design uses FIPS 204
external `mu` and fixed-size reads instead.

## Integrated release validation (Tasks 2–13)

The complete detached, attached, keyring, trust, and legacy workflows are now
implemented and validated. Final results on 2026-12-16:

- **168 unit/integration tests plus 1 doctest passed**, including every
  detached-packet and attached-container truncation, deterministic random
  packets, malformed streaming armor, wrong contexts/keys, mutation matrices,
  trust substitution, output cleanup, and same-inode second-verification tests.
- The unchanged historical CLI probe passed **35/35** checks. The new versioned
  `tests/signature_cli_probes_v1.sh` passed **13/13** signature/keyring checks.
- Two-way CLI/OpenSSL interoperability passed: OpenSSL signed data accepted by
  jfcrypt and a jfcrypt detached signature accepted by OpenSSL using the exact
  application context.
- Eight Valgrind workloads covering detached encrypt/sign/verify/restore,
  attached sign/restore, and keyring import/trust/list reported **0 definite,
  0 indirect, and 0 possible losses; 0 errors** in every log.
- `cargo audit` scanned **133 dependencies** with no vulnerabilities. Semgrep
  ran **51 rules on 17 source targets with 0 findings**. Gitleaks Git-history
  and filesystem scans both reported **0 leaks** after narrowly allowlisting
  public NIST `keyHash` values and Cargo `target/` metadata; the allowlist is
  documented in `.gitleaks.toml`.

### 1 GiB resource matrix

All rows performed real signing/verification and, where applicable, bound
restoration with exact plaintext comparison. Values are peak RSS in KiB.

| Operation | Binary | Armored |
|---|---:|---:|
| Detached sign | 3,604 | 3,616 |
| Detached public verify | 3,368 | 3,420 |
| Detached bound decrypt | 6,300 | — |
| Attached sign | 3,808 | 3,412 |
| Attached public verify | 3,340 | 3,068 |
| Attached bound decrypt | 6,348 | 6,216 |

Attached armored inspection retained only the fixed **64 KiB + 20** trailing
window. Payload readers prevented the AEAD parser from consuming the packet or
trailer. Separate tests proved that pathname replacement cannot change an
already-open artifact and that same-inode substitution with different valid
AEAD ciphertext fails the second signature check.

## Decision and remaining limitations

The planned implementation and release gates are complete. This is a validated
integration, **not certification or an independent cryptographic audit**.
RustCrypto's audit warning remains material. ACVP expanded-key encodings were
compared only as test output; production remains seed-only. Deterministic and
fixed-RNG paths are test-only. X-Wing encryption remains X25519 + ML-KEM-768;
no ML-KEM-1024 migration is implied by this signature release.

Operationally, a hot signing writer can still produce valid-looking backups if
it is compromised. Keep signing private keys protected with high-entropy
passphrases delivered by file descriptor, distribute verification SPKI and full
fingerprints separately from uploaded artifacts, and use bound restore for
recovery automation. Offline/hardware-backed signing offers a stronger boundary
when available.
