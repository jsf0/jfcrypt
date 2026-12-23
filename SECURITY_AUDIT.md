# jfcrypt security audit

**Audit date:** 2026-12-16 UTC
**Baseline:** `ec52e31` on local `main` (`origin/main` was `8376a7b`)
**Scope:** all Rust library/CLI source, tests, key and file handling, streaming AEAD layout, X-Wing integration, parallel verification, dependencies, generated man/completions, and build/install behavior.

## Verdict

Two reproducible **Medium** defects were found and fixed: a concurrent-keygen race that could delete the successful invocation's private key, and linear metadata allocation in parallel `verify` that enabled sparse-file memory exhaustion. Lower-severity private-key zeroization and stale-build weaknesses were also fixed. Dependency floors were raised, security documentation was clarified, and regression/probe coverage was added.

After the fixes, there are **no known open Critical, High, or Medium findings in the audited tree**. Residual design limitations are listed below; they are not claimed to be eliminated.

## Threat model and review coverage

The audit treated ciphertext, JSON headers, key files, sparse files, and concurrent same-name CLI invocations as potentially hostile or malformed. It reviewed:

- Argon2id parameter validation and passphrase acquisition (environment, prompt, fd)
- raw keys, keyfiles, X-Wing public/private keys, fingerprints, and zeroization
- JSON header bounds and typed deserialization
- Tink-compatible per-file HKDF salts, nonce construction, segment indices, final-segment truncation detection, and GCM authentication
- binary/base64 streaming encryption and decryption
- output creation modes, existing-file/symlink refusal, and failed-output cleanup
- parallel whole-file verification versus serial decrypt-to-null behavior
- keypair generation and multi-process create/cleanup interleavings
- Cargo dependency advisories, source scanners, secret scanners, and release build/install paths

Third-party cryptographic primitive internals, formal side-channel analysis, and platform swap/forensics were not re-audited. X-Wing behavior was checked with the existing draft-10 known-answer vectors and end-to-end tests.

## Findings and dispositions

### F1 — Medium — concurrent keygen could delete the winner's private key

**Baseline location:** `src/bin/jfcrypt.rs`, `run_keygen()` private/public write error handlers (baseline lines 605–627).

Both key paths were pre-checked with `Path.exists()`, then created with `create_new`. On a private-create error or later public-create error, cleanup unconditionally removed paths. A losing concurrent invocation could therefore unlink a file successfully created by the winner. In particular, a losing process that failed to create the private path could delete the winner's private key; the winner could then exit successfully with only a public key. Subsequent encryption to that public key would be unrecoverable.

**Reproduction:** 40 trials, six concurrent `jfcrypt keygen --no-passphrase pair` processes per trial. Every trial had one success and five expected collisions; one trial produced a successful invocation with `pair.pub` present but `pair.key` missing.

**Fix:** added `write_keypair_files()` with ownership-aware rollback. `write_file_mode()` removes a partial file only after its own `create_new` succeeded. An open collision leaves the existing file untouched. A public-write failure removes only the private half created by the current invocation.

**Verification:** two deterministic collision regression tests pass. The unchanged 40×6 concurrency probe completed with zero incomplete/corrupted keypairs. Normal keygen, file modes, and encrypt/decrypt roundtrips remain green.

### F2 — Medium — parallel verify allocated O(segments) metadata before authentication

**Baseline location:** `src/verify.rs`, `segment_table()` and `verify_binary_at()` (baseline lines 80–123 and 215).

Binary `verify` materialized one `SegmentSpan` per MiB for the entire logical file before authenticating the first segment. Sparse files made this an inexpensive memory-exhaustion input: disk allocation was tiny, while verifier metadata grew linearly with logical size.

**Reproduction:** a 4,398,046,511,243-byte logical input occupied only sixteen 512-byte filesystem blocks. Before the fix, parallel verify peaked at **131,332 KiB RSS**, versus **4,552 KiB** for serial rejection of the same unauthentic input.

**Fix:** added arithmetic `segment_count()` and `segment_at()` layout functions. Workers receive constant-size index ranges and calculate each span on demand. `segment_table()` remains as the materialized test/fuzz oracle, but production verification no longer builds it. Worker count remains capped at 32, with one at-most-1-MiB buffer per worker.

**Verification:** arithmetic boundary/overflow tests and all nine parallel/serial differential tests pass. Repeating the original sparse probe peaked at **29,484 KiB**, reflecting the bounded worker pool rather than millions of metadata entries. The input still failed authentication normally and produced no plaintext output.

### F3 — Low — private-key scratch buffers were not wiped on every early return

**Baseline location:** `src/bin/jfcrypt.rs`, `keysource_from_priv_bytes()` and `acquire_decrypt_key()`.

Malformed unencrypted private keys could return through UTF-8/base64/length errors before manual `zeroize()` calls. The private-key decryption buffer had similar early-return exposure, and a temporary 32-byte scalar copy was not explicitly wiped.

**Fix:** private-key file, decoded, and decrypted buffers now use `Zeroizing`; the temporary scalar is wiped immediately after constructing the key source. Cleanup therefore occurs on both success and error unwinding.

**Verification:** all private-key CLI/integration paths and the 35-check release CLI suite pass. This is a source-level hardening fix; no claim of comprehensive heap-forensics coverage is made.

### F4 — Low — make could silently build/install a stale binary

**Baseline location:** `Makefile`, `$(BIN)` rule and `.PHONY` declaration.

An existing `target/release/jfcrypt` was treated as up to date because the binary target had no source prerequisites. `make build` could do nothing after source edits, allowing `make install` to package a stale executable.

**Reproduction:** after editing the man-page source, `make build` printed `Nothing to be done for 'build'`, and regeneration reproduced the old man page.

**Fix:** `$(BIN)` is phony, so make always invokes Cargo. Cargo still performs its normal incremental source-freshness checks. Generated man/completions consequently derive from the current binary.

**Verification:** the next `make build` invoked Cargo and rebuilt the binary. A staged install succeeded, the staged stripped binary ran, and generated man output passed `mandoc -T lint` and ASCII rendering.

### Dependency advisories — upgraded; baseline reports were not demonstrated exploits

The initial `cargo audit` reported four vulnerabilities and three allowed unsoundness warnings. Exact advisory review found no demonstrated exploit in jfcrypt's call paths:

- `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`): the advisory explicitly states that x-only multiplication used by `x25519-dalek` is unaffected; the arithmetic issue concerns attacker-chosen Edwards/Ristretto points on AVX-512. Upgraded transitively to `curve25519-dalek 5.1.0` via `x25519-dalek 3.0.0`.
- `RUSTSEC-2026-0650`: requires the special `RawValue` path into `serde_json::Value`; jfcrypt deserializes a typed `Header`, not `Value`/`RawValue`.
- `RUSTSEC-2026-0649`: requires deserializing `RawValue` from `Map<String, Value>`; not used.
- `RUSTSEC-2026-0659`: requires a strongly typed map with boolean keys; not used.

`serde_json` was nevertheless upgraded from `1.0.149` to `1.0.157`, removing all four vulnerable locked versions. Final `cargo audit`: **0 vulnerabilities**, with three allowed warnings retained and triaged:

- `anyhow` `downcast_mut()` is not called by project source and is absent from the displayed dependency tree.
- `rand::rng()` with a custom logger is not used; jfcrypt uses `rand::thread_rng()`.
- `rustix` xattr APIs are not called; `rustix` enters through the dev-only `tempfile` dependency.

## Residual design limitations and operational cautions

These are accepted/documented limitations, not silently ignored findings:

1. **Streaming stdout prefix:** decryption releases each segment after that segment authenticates, before the final segment is known. A later truncation/tag failure exits nonzero but cannot recall stdout. Failed file outputs are deleted. When complete-file verification is required before processing, run `verify` first and do not replace the file between passes. README and man documentation now state this explicitly.
2. **Verify pathname TOCTOU:** binary verification workers reopen the path. Mixed/replaced content is expected to fail authentication, but a successful result is not an immutable attestation about a pathname after the operation. Verify and consume stable files, or otherwise control replacement.
3. **Argon2 scratch memory:** upstream `rust-argon2` does not zeroize all working memory. Swap/encrypted-swap guidance remains relevant.
4. **AES-GCM commitment:** raw-key mode does not provide key commitment; this is a theoretical concern with adversarial ciphertexts and is already documented.
5. **Unpinned public keys:** bare public-key files can be substituted. Scripts should use `--pubkey-fingerprint`; pinning and mismatch-before-output behavior are tested.
6. **Resource-heavy valid headers:** Argon2 parameters are bounded, but allowed values can still be expensive. The bounds prevent unbounded allocation/iteration, not all resource exhaustion on a constrained host.

## Final verification evidence

- `make check`: formatting and Clippy with `-D warnings` — **pass**
- `make test`: **79 unit/integration tests + 1 doctest — pass**, including X-Wing known-answer vectors
- Release CLI probe suite: **35/35 — pass**
- Deterministic corruption differential: **80/80** flip/truncate/append/delete cases rejected by both parallel verify and serial decrypt; **0 crashes**
- Keygen concurrency: **0/40** incomplete trials after the fix, six contenders per trial
- Sparse verify: original probe reduced from **131,332 KiB** to **29,484 KiB** peak RSS
- Semgrep: **51 rules, 10 Rust targets, 0 findings**
- Gitleaks: Git history and current filesystem (including untracked files) — **0 leaks**
- `cargo audit`: **0 vulnerabilities**; three non-blocking warnings triaged above
- Valgrind encrypt/decrypt/verify: **0 definite or indirect leaks**. The verify run's 48-byte possible-loss record in `std::thread::Thread::new` was reproduced exactly by a minimal thread-only Rust control and is not attributed to jfcrypt
- `mandoc -T lint` and ASCII render — **pass**
- Staged `make install` and stripped-binary version/man smoke tests — **pass**
- `git diff --check` — **pass**

## Follow-up ML-DSA signing/verification audit

**Baseline:** `4744c57` (the signed-backup rollout commit), reviewed again on
2026-12-16. This pass covered the versioned signature packet, external-`mu`
signing and verification, detached and attached containers, strict native armor,
keyring trust and private-key handling, CLI routing, and signature-bound restore.
The earlier AEAD findings above remain part of the audit history; the findings
below are new to this follow-up.

### F5 — Medium — legacy CLI paths silently discarded signature requirements

`verify` and `verify --aead` accepted `--require-signature` and
`--signature=PATH` but never read them. Ordinary decryption likewise accepted
`--verify-key` and `--verify-key-fingerprint` without `--require-signature`, then
performed unsigned decryption. A caller could therefore receive exit status zero
and an `OK: ... ciphertext authenticated` message while mistakenly believing
creator authenticity had been required or checked.

**Reproduction:** legacy `verify` and `verify --aead` both returned zero with
`--require-signature --signature=definitely-missing.sig`; the signature file did
not exist. Ordinary decrypt with an offline signer key and pin, but without
`--require-signature`, also returned zero and created plaintext.

**Scope:** proper `--verify SIGNATURE DATA`, attached verification, and bound
`--require-signature` decryption were not bypassed. The defect was misleading
option routing and downgrade behavior in the legacy paths.

**Fix:** contradictory signature requirements now fail before verification or
output creation. Legacy AEAD verification rejects detached-signature options and
offline signer options with an instruction to use `--verify SIGNATURE DATA`.
Ordinary decryption rejects offline signer options unless bound verification was
explicitly requested. Three real-CLI regression tests cover the rejected forms;
unchanged legacy invocations remain covered and green.

### F6 — Low — native key-armor exports could not be consumed

`--export -a` and `--export-secret-key -a` emitted strict `JFCRYPT PUBLIC KEY`
and `JFCRYPT PRIVATE KEY` armor, but import and offline verification accepted only
raw DER, and standalone signing accepted only raw seed DER or an unarmored
jfcrypt private-key container. Thus jfcrypt could not re-import or directly use
its own armored exports.

**Reproduction:** armored public import and armored private import both failed
with `signing private key is neither 54-byte seed-only PKCS#8 DER nor a jfcrypt
key container`; offline verification with armored public SPKI failed the
2614-byte raw-DER length check.

**Fix:** shared document loaders now decode the corresponding canonical armor
before applying the existing exact SPKI/PKCS#8/container checks. Private documents
remain in `Zeroizing` buffers. Armored private reimport stores the decoded
jfcrypt container, not the outer armor. Four integration tests prove offline
armored-public verification, untrusted armored-public reimport followed by
explicit trust, standalone armored-private signing, and byte-identical protected
container reimport with matching signing identity.

### F7 — Low — concurrent keyring initialization could fail spuriously

`secure_directory()` checked that a keyring directory was absent and then called
`create()` directly. A concurrent import could create the directory first, causing
the loser to abort with `AlreadyExists` instead of validating and using the now
existing directory.

**Reproduction:** the optimized release test suite failed in the existing four-way
import test. An independent 12-round/48-child probe captured one failure:
`Error: io error: File exists (os error 17)`.

**Fix:** `AlreadyExists` during that narrow create race is now tolerated, followed
unconditionally by the existing metadata checks for non-symlink directory type,
caller ownership, and required permissions. Other creation errors still fail.

**Verification:** the focused release regression passes; 40 rounds/160 concurrent
imports completed with zero failures. A symlinked root and a pre-existing mode-0755
root still failed closed with explicit keyring errors.

### Cryptographic and protocol assurance in this pass

- Detached packets retain exact suite/signature lengths, full-SPKI SHA-512 key IDs,
  strict allocation caps, and mandatory EOF. Attached framing retains checked
  arithmetic, bounded packet/trailer windows, and canonical streaming armor.
- Signing uses FIPS 204 external `mu` with context
  `jfcrypt.ciphertext-signature.v1` and production `SysRng`; verification checks
  the packet key ID against the independently pinned or explicitly trusted key.
- Bound detached and attached restores reuse the opened artifact and recompute the
  signature over consumed ciphertext after AEAD authentication. Existing pathname
  replacement and same-inode valid-ciphertext substitution tests still pass.
- New exhaustive differentials flipped every byte in a 4,705-byte detached packet
  and each of 256 message bytes (4,961 cases), plus every byte in a 4,989-byte
  binary attached envelope (4,989 cases): **9,950/9,950** mutations either failed
  strict parsing or failed signature verification.
- Fresh advisory review covered the ML-DSA decomposition timing issue (patched in
  `0.1.0-rc.3`), repeated hint indices (patched in `0.1.0-rc.4`), and `UseHint`
  at `r0 = 0` (patched in `0.1.0-rc.5` and retained in `0.1.0`). The locked
  `ml-dsa 0.1.3` is beyond all three affected ranges. The upstream warning that
  the provider has not received an independent cryptographic audit still applies.

### Follow-up final verification evidence

- `make check`: rustfmt and Clippy `--all-targets --locked -- -D warnings` — **pass**
- `make test` (`cargo test --release --locked`): **177 unit/integration tests plus
  1 doctest passed; 0 failed**. The explicit 1 GiB RSS probe remains the only
  ignored test. The 40-test signing-CLI suite was rerun after covering automatic
  and explicit `verify --aead` paths in both downgrade matrices.
- Versioned signature probes against the staged, stripped binary: **16/16 pass**,
  including armored public/private round trips and all legacy downgrade guards.
- Historical CLI probes against the release build: **35/35 pass**.
- Concurrent keyring imports after the race fix: **0 failures in 160 children**;
  symlinked and insecure pre-existing roots still reject.
- Exhaustive signature mutation differentials: **9,950/9,950 rejected** by strict
  parsing or signature verification.
- Valgrind on armored private signing, armored public verification, and armored
  public/private imports: **0 definite, 0 indirect, 0 possible losses; 0 errors**
  in each of the four logs.
- Semgrep: **51 rules on 17 Rust source targets, 0 findings**.
- Gitleaks Git-history and current-filesystem scans: **0 leaks**.
- `cargo audit`: **133 locked dependencies, 0 reported vulnerabilities**.
- Regenerated man page: `mandoc -T lint` and ASCII rendering — **pass**.
- Staged `make DESTDIR=... PREFIX=/usr install`, stripped-binary version smoke,
  and full staged signature probes — **pass**.
- `git diff --check` — **pass**.

## 2026-12-23 cryptographic security analysis remediation

**Baseline:** `851c38e188a1b2be4b029bb25ae2259b5d08dad0`; review report:
`jfcrypt-crypto-security-analysis-2026-12-23.md`.

All five medium issue groups and five lower-severity findings were addressed:

- **M1:** normal and deterministic X-Wing encapsulation now perform the FIPS 203
  ML-KEM modulus/re-encoding check; `KeySource` also validates public keys.
- **M2:** streaming encryption poisons itself after write/flush failures, so
  retries cannot reuse a GCM nonce for different plaintext.
- **M3:** attached and active-keyring restores require creator signatures by
  default. Stripped envelopes and unsigned `.signed` inputs fail before plaintext
  output; `--allow-unsigned` explicitly selects labelled legacy AEAD-only behavior.
- **M4:** keyring migration has an independent durable sentinel,
  `sqlite-keyring-migration-v1`. Deleting the database and old sentinel cannot
  revive revoked trust, private keys, or defaults; intentional reset requires
  removing the database, both sentinels, and retained legacy state together.
- **M5:** header copying and protected-key payload validation are bounded, and
  keyfile/direct CLI key loading uses regular-file, non-symlink, capped reads.
- **L1:** base64 verification reports measured segment and ciphertext counters.
- **L2:** KDF-inappropriate JSON fields are rejected. The remaining AEAD-only
  header/representation malleability is documented in `docs/SECURITY.md`.
- **L3:** streaming armor rejects padding on nonfinal blocks.
- **L4:** standalone ML-DSA private-key loading/import emits permissive-mode warnings.
- **L5:** boundary tests use the exported plaintext/wire constants and cover exact limits.

**Final verification:** debug and release `cargo test --locked` each passed **246
unit/integration tests plus 1 doctest (247 total), with 1 intentional 1 GiB probe
ignored and 0 failures**;
`cargo clippy --all-targets --locked -- -D warnings`, rustfmt, `git diff --check`,
`cargo audit` (159 dependencies, 0 vulnerabilities), gitleaks history/filesystem
scans, and Semgrep (51 rules, 0 findings) passed. Historical CLI probes passed
**35/35**, signature probes **17/17**, man-page lint and a staged install with a
stripped-binary version smoke test also passed.
