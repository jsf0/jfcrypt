# jfcrypt security audit

**Audit date:** 2026-12-16 UTC
**Baseline:** `ec52e31` on local `main` (`origin/main` was `8376a7b`)
**Scope:** all Rust library/CLI source, tests, key and file handling, streaming AEAD layout, X-Wing integration, parallel verification, dependencies, generated man/completions, and build/install behavior.

## Verdict

Two reproducible **Medium** defects were found and fixed: a concurrent-keygen race that could delete the successful invocation's private key, and linear metadata allocation in parallel `--verify` that enabled sparse-file memory exhaustion. Lower-severity private-key zeroization and stale-build weaknesses were also fixed. Dependency floors were raised, security documentation was clarified, and regression/probe coverage was added.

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

**Reproduction:** 40 trials, six concurrent `jfcrypt --keygen --no-passphrase pair` processes per trial. Every trial had one success and five expected collisions; one trial produced a successful invocation with `pair.pub` present but `pair.key` missing.

**Fix:** added `write_keypair_files()` with ownership-aware rollback. `write_file_mode()` removes a partial file only after its own `create_new` succeeded. An open collision leaves the existing file untouched. A public-write failure removes only the private half created by the current invocation.

**Verification:** two deterministic collision regression tests pass. The unchanged 40×6 concurrency probe completed with zero incomplete/corrupted keypairs. Normal keygen, file modes, and encrypt/decrypt roundtrips remain green.

### F2 — Medium — parallel verify allocated O(segments) metadata before authentication

**Baseline location:** `src/verify.rs`, `segment_table()` and `verify_binary_at()` (baseline lines 80–123 and 215).

Binary `--verify` materialized one `SegmentSpan` per MiB for the entire logical file before authenticating the first segment. Sparse files made this an inexpensive memory-exhaustion input: disk allocation was tiny, while verifier metadata grew linearly with logical size.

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

1. **Streaming stdout prefix:** decryption releases each segment after that segment authenticates, before the final segment is known. A later truncation/tag failure exits nonzero but cannot recall stdout. Failed file outputs are deleted. When complete-file verification is required before processing, run `--verify` first and do not replace the file between passes. README and man documentation now state this explicitly.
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
