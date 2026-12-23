#!/usr/bin/env bash
# Versioned ML-DSA release probes for jfcrypt v1 signature workflows.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
JFC=${JFC:-"$ROOT/target/release/jfcrypt"}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/jfcrypt-signature-v1.XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM
COUNT=0

pass() {
    COUNT=$((COUNT + 1))
    printf 'PASS: %s\n' "$1"
}

expect_fail() {
    if "$@" >/dev/null 2>"$WORK/expected-failure.log"; then
        printf 'FAIL: command unexpectedly succeeded: %s\n' "$*" >&2
        exit 1
    fi
}

cd "$WORK"
printf 'signature probe plaintext\n' > data.bin
dd if=/dev/zero of=k.key bs=32 count=1 status=none
chmod 600 k.key
"$JFC" keygen --signing signer --no-passphrase >/dev/null 2>keygen.log
FP=$(sha512sum signer.pub | cut -d' ' -f1)
test "${#FP}" -eq 128
pass 'standalone ML-DSA-87 key generation and full fingerprint'

"$JFC" encrypt -k=k.key --signing-key=signer.key --output=data.jfc \
    --signature-output=data.sig data.bin >/dev/null 2>encrypt-sign.log
test -s data.jfc && test -s data.sig
pass 'one-pass raw-key encryption and detached signing'

"$JFC" verify data.sig data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-detached.log
pass 'offline-pin detached verification'

"$JFC" decrypt -k=k.key data.jfc --require-signature --signature=data.sig \
    --verify-key=signer.pub --verify-key-fingerprint="$FP" \
    --output=restored.bin >/dev/null 2>restore-detached.log
cmp data.bin restored.bin
pass 'bound detached restore and plaintext comparison'

"$JFC" encrypt -k=k.key --signing-key=signer.key \
    --signed-output=attached.signed data.bin >/dev/null 2>encrypt-attached.log
"$JFC" verify attached.signed --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-attached.log
"$JFC" decrypt -k=k.key attached.signed --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" --output=restored-attached.bin \
    >/dev/null 2>restore-attached.log
cmp data.bin restored-attached.bin
pass 'attached encrypt/verify/bound-restore'

"$JFC" sign --detach data.jfc --signing-key=signer.key \
    --signature-output=detached.asc -a >/dev/null 2>armor-detached.log
"$JFC" verify detached.asc data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-detached-armor.log
pass 'armored detached verification'

"$JFC" sign --attached data.jfc --signing-key=signer.key \
    --signed-output=attached.asc -a >/dev/null 2>armor-attached.log
"$JFC" verify attached.asc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-attached-armor.log
"$JFC" decrypt -k=k.key attached.asc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" --output=restored-armor.bin \
    >/dev/null 2>restore-armor.log
cmp data.bin restored-armor.bin
pass 'armored attached verification and restore'

"$JFC" import-key signer.pub --jfcrypt-home=ring >/dev/null 2>import.log
expect_fail "$JFC" verify data.sig data.jfc --jfcrypt-home=ring
pass 'import alone remains untrusted'

"$JFC" trust-key "$FP" --jfcrypt-home=ring >/dev/null 2>trust.log
"$JFC" verify data.sig data.jfc --jfcrypt-home=ring \
    >/dev/null 2>verify-keyring.log
pass 'explicit trust enables keyring verification'

"$JFC" untrust-key "$FP" --jfcrypt-home=ring >/dev/null 2>untrust.log
expect_fail "$JFC" verify data.sig data.jfc --jfcrypt-home=ring
pass 'untrust revokes verification'

cp data.sig tampered.sig
printf '\001' | dd of=tampered.sig bs=1 seek=100 conv=notrunc status=none
expect_fail "$JFC" verify tampered.sig data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP"
pass 'signature mutation fails closed'

cp data.jfc tampered.jfc
printf '\001' | dd of=tampered.jfc bs=1 seek=200 conv=notrunc status=none
expect_fail "$JFC" verify data.sig tampered.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP"
pass 'ciphertext mutation fails closed'

"$JFC" encrypt -k=k.key --output=legacy.jfc data.bin >/dev/null 2>legacy-encrypt.log
"$JFC" verify --aead legacy.jfc -k=k.key >/dev/null 2>legacy-verify.log
"$JFC" decrypt -k=k.key --output=legacy-restored.bin legacy.jfc \
    >/dev/null 2>legacy-decrypt.log
cmp data.bin legacy-restored.bin
pass 'legacy unsigned AEAD behavior is unchanged'

"$JFC" export-key "$FP" -a --jfcrypt-home=ring --output=signer-public.asc \
    >/dev/null 2>export-public-armor.log
"$JFC" import-key signer-public.asc --jfcrypt-home=armor-public-ring \
    >/dev/null 2>import-public-armor.log
expect_fail "$JFC" verify data.sig data.jfc --jfcrypt-home=armor-public-ring
"$JFC" trust-key "$FP" --jfcrypt-home=armor-public-ring \
    >/dev/null 2>trust-public-armor.log
"$JFC" verify data.sig data.jfc --jfcrypt-home=armor-public-ring \
    >/dev/null 2>verify-public-armor-ring.log
"$JFC" verify data.sig data.jfc --verify-key=signer-public.asc \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-public-armor-offline.log
pass 'armored public export, explicit-trust reimport, and offline verification'

printf 'signature private armor probe passphrase\n' | "$JFC" keygen --keyring \
    -m=1M -i=1 --pass-fd=0 --jfcrypt-home=private-ring \
    >/dev/null 2>private-keygen.log
PRIVATE_FP=$(sed -n 's/^Fingerprint: //p' private-keygen.log)
test "${#PRIVATE_FP}" -eq 128
"$JFC" export-key "$PRIVATE_FP" -a --jfcrypt-home=private-ring \
    --output=private-public.asc >/dev/null 2>private-public-export.log
"$JFC" export-key --secret "$PRIVATE_FP" --jfcrypt-home=private-ring \
    --output=private-source.jfc >/dev/null 2>private-source-export.log
"$JFC" export-key --secret "$PRIVATE_FP" -a --jfcrypt-home=private-ring \
    --output=private-signing.asc >/dev/null 2>private-armor-export.log
printf 'signature private armor probe passphrase\n' | "$JFC" sign --detach data.jfc \
    --signing-key=private-signing.asc --signature-output=private-standalone.sig \
    --pass-fd=0 >/dev/null 2>private-standalone-sign.log
"$JFC" verify private-standalone.sig data.jfc --verify-key=private-public.asc \
    --verify-key-fingerprint="$PRIVATE_FP" >/dev/null 2>private-standalone-verify.log
printf 'signature private armor probe passphrase\n' | "$JFC" import-key private-signing.asc \
    --jfcrypt-home=private-reimport --pass-fd=0 >/dev/null 2>private-reimport.log
"$JFC" export-key --secret "$PRIVATE_FP" --jfcrypt-home=private-reimport \
    --output=private-reimport.jfc >/dev/null 2>private-reimport-export.log
cmp private-source.jfc private-reimport.jfc
printf 'signature private armor probe passphrase\n' | "$JFC" sign --detach data.jfc \
    --local-user="$PRIVATE_FP" --jfcrypt-home=private-reimport \
    --signature-output=private-reimport.sig --pass-fd=0 \
    >/dev/null 2>private-reimport-sign.log
"$JFC" verify private-reimport.sig data.jfc --verify-key=private-public.asc \
    --verify-key-fingerprint="$PRIVATE_FP" >/dev/null 2>private-reimport-verify.log
pass 'armored private export, standalone signing, and canonical reimport'

test -f private-ring/keyring.sqlite
test ! -e private-ring/private
"$JFC" default-key "$PRIVATE_FP" --jfcrypt-home=private-ring \
    >/dev/null 2>default-key-set.log
printf 'signature private armor probe passphrase\n' | "$JFC" sign --detach data.jfc \
    --jfcrypt-home=private-ring --signature-output=default-key.sig --pass-fd=0 \
    >/dev/null 2>default-key-sign.log
"$JFC" verify default-key.sig data.jfc --verify-key=private-public.asc \
    --verify-key-fingerprint="$PRIVATE_FP" >/dev/null 2>default-key-verify.log
"$JFC" clear-default-key --jfcrypt-home=private-ring \
    >/dev/null 2>default-key-clear.log
expect_fail "$JFC" sign --detach data.jfc --jfcrypt-home=private-ring \
    --signature-output=missing-default.sig
pass 'SQLite sealed storage and explicit default-key set/sign/clear workflow'

expect_fail "$JFC" verify legacy.jfc -k=k.key --require-signature \
    --signature=definitely-missing.sig
expect_fail "$JFC" verify --signature legacy.jfc -k=k.key --require-signature \
    --signature=definitely-missing.sig
expect_fail "$JFC" verify --aead legacy.jfc -k=k.key --require-signature \
    --signature=definitely-missing.sig
expect_fail "$JFC" verify legacy.jfc -k=k.key --verify-key=signer.pub \
    --verify-key-fingerprint="$FP"
expect_fail "$JFC" decrypt legacy.jfc -k=k.key --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" --output=forbidden-downgrade.bin
test ! -e forbidden-downgrade.bin
pass 'legacy paths reject ignored signature requirements and signer options'

printf 'SUMMARY: %s signature v1 probes passed, 0 failed\n' "$COUNT"
