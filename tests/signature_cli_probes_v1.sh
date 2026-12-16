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
"$JFC" --signing-keygen signer --no-passphrase >/dev/null 2>keygen.log
FP=$(sha512sum signer.pub | cut -d' ' -f1)
test "${#FP}" -eq 128
pass 'standalone ML-DSA-87 key generation and full fingerprint'

"$JFC" -e -k=k.key --signing-key=signer.key --output=data.jfc \
    --signature-output=data.sig data.bin >/dev/null 2>encrypt-sign.log
test -s data.jfc && test -s data.sig
pass 'one-pass raw-key encryption and detached signing'

"$JFC" --verify data.sig data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-detached.log
pass 'offline-pin detached verification'

"$JFC" -d -k=k.key data.jfc --require-signature --signature=data.sig \
    --verify-key=signer.pub --verify-key-fingerprint="$FP" \
    --output=restored.bin >/dev/null 2>restore-detached.log
cmp data.bin restored.bin
pass 'bound detached restore and plaintext comparison'

"$JFC" -e -k=k.key --signing-key=signer.key \
    --signed-output=attached.signed data.bin >/dev/null 2>encrypt-attached.log
"$JFC" --verify attached.signed --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-attached.log
"$JFC" -d -k=k.key attached.signed --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" --output=restored-attached.bin \
    >/dev/null 2>restore-attached.log
cmp data.bin restored-attached.bin
pass 'attached encrypt/verify/bound-restore'

"$JFC" --detach-sign data.jfc --signing-key=signer.key \
    --signature-output=detached.asc -a >/dev/null 2>armor-detached.log
"$JFC" --verify detached.asc data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-detached-armor.log
pass 'armored detached verification'

"$JFC" --sign data.jfc --signing-key=signer.key \
    --signed-output=attached.asc -a >/dev/null 2>armor-attached.log
"$JFC" --verify attached.asc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" >/dev/null 2>verify-attached-armor.log
"$JFC" -d -k=k.key attached.asc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP" --output=restored-armor.bin \
    >/dev/null 2>restore-armor.log
cmp data.bin restored-armor.bin
pass 'armored attached verification and restore'

"$JFC" --import signer.pub --jfcrypt-home=ring >/dev/null 2>import.log
expect_fail "$JFC" --verify data.sig data.jfc --jfcrypt-home=ring
pass 'import alone remains untrusted'

"$JFC" --trust-key "$FP" --jfcrypt-home=ring >/dev/null 2>trust.log
"$JFC" --verify data.sig data.jfc --jfcrypt-home=ring \
    >/dev/null 2>verify-keyring.log
pass 'explicit trust enables keyring verification'

"$JFC" --untrust-key "$FP" --jfcrypt-home=ring >/dev/null 2>untrust.log
expect_fail "$JFC" --verify data.sig data.jfc --jfcrypt-home=ring
pass 'untrust revokes verification'

cp data.sig tampered.sig
printf '\001' | dd of=tampered.sig bs=1 seek=100 conv=notrunc status=none
expect_fail "$JFC" --verify tampered.sig data.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP"
pass 'signature mutation fails closed'

cp data.jfc tampered.jfc
printf '\001' | dd of=tampered.jfc bs=1 seek=200 conv=notrunc status=none
expect_fail "$JFC" --verify data.sig tampered.jfc --verify-key=signer.pub \
    --verify-key-fingerprint="$FP"
pass 'ciphertext mutation fails closed'

"$JFC" -e -k=k.key --output=legacy.jfc data.bin >/dev/null 2>legacy-encrypt.log
"$JFC" --verify-aead legacy.jfc -k=k.key >/dev/null 2>legacy-verify.log
"$JFC" -d -k=k.key --output=legacy-restored.bin legacy.jfc \
    >/dev/null 2>legacy-decrypt.log
cmp data.bin legacy-restored.bin
pass 'legacy unsigned AEAD behavior is unchanged'

printf 'SUMMARY: %s signature v1 probes passed, 0 failed\n' "$COUNT"
