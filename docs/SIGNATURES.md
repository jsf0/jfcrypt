# Post-quantum signatures in jfcrypt

## Status

**Provider gate: GO — proceed with the planned jfcrypt integration.**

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

## Decision and remaining limitations

All Task 1 gates passed, so integration may proceed. This is a **go decision
for implementation**, not certification or an independent security audit.
RustCrypto's audit warning remains material. ACVP expanded-key encodings were
compared only as test output; production remains seed-only. Deterministic and
fixed-RNG paths are test-only. Attached/detached protocol behavior, keyring
trust, output cleanup, and legacy CLI compatibility still require their own
planned tests and release gates.
