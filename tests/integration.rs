//! Integration tests mirroring the Go test suite.

use std::io::{Cursor, Read, Write};

use jfcrypt::{
    decrypt, encrypt, generate_key_pair, key_from_keyfile, key_from_passphrase, key_from_raw_bytes,
    key_from_xwing_private_key, key_from_xwing_public_key, parse_header, write_header,
    DecryptingReader, EncryptingWriter, Format, Header, KdfParams, Options, VERSION,
};

fn rand_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut k);
    k
}

#[test]
fn round_trip_raw_key() {
    let k = rand_key();
    let pt = b"hello, jfcrypt library!";
    let mut ks1 = key_from_raw_bytes(k);
    let mut ks2 = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks1, None).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn round_trip_passphrase() {
    let pass = b"test-passphrase-for-unit-test";
    let opts = Options {
        format: Format::Binary,
        argon2_memory: 64 * 1024,
        argon2_time: 1,
        argon2_threads: 1,
    };
    let pt = b"passphrase round-trip test data";
    let mut ks1 = key_from_passphrase(pass);
    let mut ks2 = key_from_passphrase(pass);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks1, Some(&opts)).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn round_trip_base64() {
    let k = rand_key();
    let pt = b"base64 format round-trip test";
    let opts = Options {
        format: Format::Base64,
        ..Default::default()
    };
    let mut ks1 = key_from_raw_bytes(k);
    let mut ks2 = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks1, Some(&opts)).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn wrong_key_fails() {
    let k1 = rand_key();
    let k2 = rand_key();
    let pt = b"this should not decrypt with wrong key";
    let mut ks = key_from_raw_bytes(k1);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_raw_bytes(k2);
    let mut out = Vec::new();
    assert!(decrypt(&mut out, Cursor::new(&ct), &mut ks2).is_err());
}

#[test]
fn keyfile_raw() {
    use std::io::Write;
    let k = rand_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.key");
    std::fs::File::create(&path).unwrap().write_all(&k).unwrap();
    let mut ks = key_from_keyfile(&path).unwrap();
    let pt = b"keyfile test data";
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_keyfile(&path).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn keyfile_base64() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let k = rand_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.key");
    let encoded = format!("{}\n", B64.encode(k));
    std::fs::write(&path, encoded).unwrap();
    let mut ks = key_from_keyfile(&path).unwrap();
    let pt = b"base64 keyfile test";
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn large_file() {
    let k = rand_key();
    let mut pt = vec![0u8; 5 * 1024 * 1024];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut pt);
    let mut ks = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(&pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn exact_segment_multiple_round_trip() {
    // Exercise plaintext sizes that land exactly on segment boundaries —
    // the anti-truncation marker (final empty last-segment) must work.
    // FIRST_PT_MAX = SEGMENT_SIZE - HEADER_LEN = 1048576 - 40 = 1048536
    // MIDDLE_PT_MAX = SEGMENT_SIZE - TAG_SIZE = 1048576 - 16 = 1048560
    let k = rand_key();
    for &sz in &[
        1048536usize,          // exactly first segment
        1048536 + 1048560,     // first + one middle
        1048536 + 2 * 1048560, // first + two middles
    ] {
        let mut pt = vec![0u8; sz];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut pt);
        let mut ks = key_from_raw_bytes(k);
        let mut ct = Vec::new();
        encrypt(&mut ct, Cursor::new(&pt), &mut ks, None).unwrap();
        let mut ks2 = key_from_raw_bytes(k);
        let mut out = Vec::new();
        decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
        assert_eq!(out.len(), pt.len(), "size {} round-trip length", sz);
        assert_eq!(out, pt, "size {} round-trip content", sz);
        // Truncating the final (empty) last-segment must cause decryption to fail.
        let truncated = &ct[..ct.len() - 16];
        let mut ks3 = key_from_raw_bytes(k);
        let mut bad = Vec::new();
        let res = decrypt(&mut bad, Cursor::new(truncated), &mut ks3);
        assert!(res.is_err(), "size {} truncation must be rejected", sz);
    }
}

#[test]
fn header_parsing() {
    let k = rand_key();
    let pt = b"header parsing test";
    let mut ks = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_raw_bytes(k);
    let mut r = DecryptingReader::new(Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(r.header.version, VERSION);
    assert_eq!(r.header.algorithm, "AES256-GCM-HKDF-1MB");
    assert_eq!(r.header.kdf.algorithm, "none");
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn empty_passphrase_err() {
    let mut ks = key_from_passphrase(b"");
    let mut ct = Vec::new();
    assert!(encrypt(&mut ct, Cursor::new(b"test" as &[u8]), &mut ks, None).is_err());
}

#[test]
fn invalid_keyfile_err() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.key");
    std::fs::write(&path, b"too short").unwrap();
    assert!(key_from_keyfile(&path).is_err());
}

#[test]
fn raw_key_cannot_decrypt_passphrase_file() {
    let pass = b"test-passphrase";
    let opts = Options {
        format: Format::Binary,
        argon2_memory: 64 * 1024,
        argon2_time: 1,
        argon2_threads: 1,
    };
    let pt = b"encrypted with passphrase";
    let mut ks = key_from_passphrase(pass);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, Some(&opts)).unwrap();

    let k = rand_key();
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    let err = decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap_err();
    assert!(matches!(err, jfcrypt::Error::InvalidKey(_)));
}

#[test]
fn write_and_parse_header_roundtrip() {
    let h = Header {
        version: VERSION.to_string(),
        algorithm: "AES256-GCM-HKDF-1MB".to_string(),
        format: Some(Format::Binary),
        kdf: KdfParams {
            algorithm: "none".to_string(),
            ..Default::default()
        },
    };
    let mut buf = Vec::new();
    write_header(&mut buf, &h).unwrap();
    // Must be a single line ending with \n, no extra whitespace.
    assert_eq!(*buf.last().unwrap(), b'\n');
    assert!(!buf[..buf.len() - 1].contains(&b'\n'));
    let parsed = parse_header(&mut Cursor::new(&buf)).unwrap();
    assert_eq!(parsed.kdf.algorithm, "none");
}

#[test]
fn header_size_limit() {
    let mut huge = vec![b'A'; 70 * 1024];
    huge.push(b'\n');
    assert!(parse_header(&mut Cursor::new(&huge)).is_err());
}

#[test]
fn encrypting_writer_dropped_without_finish_warns_or_finalizes() {
    // Drop path: the Drop impl best-effort calls finish_inner when not
    // panicking, emitting the anti-truncation final segment. Result is a
    // valid, decryptable ciphertext.
    let k = rand_key();
    let pt = b"dropped without finish";
    let mut ct = Vec::new();
    {
        let mut ks = key_from_raw_bytes(k);
        let mut w = EncryptingWriter::new(&mut ct, &mut ks, None).unwrap();
        w.write_all(pt).unwrap();
        // Intentionally drop without finish().
    }
    // Output should be decryptable (Drop finalized it).
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).expect("drop finalizes stream");
    assert_eq!(out, pt);
}

#[test]
fn base64_decryption_with_crlf_line_endings() {
    // Encrypt to base64, then inject CRLF line breaks mid-ciphertext to
    // simulate tooling that wraps long lines. Decryption must still succeed.
    let k = rand_key();
    let pt = b"the quick brown fox jumps over the lazy dog, several times over";
    let opts = Options {
        format: Format::Base64,
        ..Default::default()
    };
    let mut ks = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks, Some(&opts)).unwrap();

    // Split into header line + body (base64), then line-wrap the body at 40 cols
    // with CRLF.
    let nl_pos = ct.iter().position(|&b| b == b'\n').unwrap();
    let (hdr, body) = ct.split_at(nl_pos + 1);
    // body ends with its own trailing \n we keep off.
    let body_trimmed = body.strip_suffix(b"\n").unwrap_or(body);
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(hdr);
    for chunk in body_trimmed.chunks(40) {
        wrapped.extend_from_slice(chunk);
        wrapped.extend_from_slice(b"\r\n");
    }

    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&wrapped), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn mid_segment_bit_flip_rejected() {
    // Build a 3-segment ciphertext, flip a bit in segment 1 (the middle),
    // and confirm decryption fails.
    // FIRST_PT_MAX = 1048536, MIDDLE_PT_MAX = 1048560. Three full segments =
    // FIRST_PT_MAX + 2 * MIDDLE_PT_MAX plaintext -> exactly three segments +
    // an empty last-segment marker. Add a bit to force 3 full + 1 partial.
    let k = rand_key();
    let sz = 1048536 + 2 * 1048560 + 128;
    let mut pt = vec![0u8; sz];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut pt);
    let mut ks = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(&pt), &mut ks, None).unwrap();

    // Flip a bit somewhere inside segment 1 (not the last). Segment boundaries
    // on the wire (after JSON header line): segment 0 ends at
    // 1 (hdr_len byte) + 32 (salt) + 7 (nonce_prefix) + FIRST_PT_MAX + TAG.
    // Easier: find the JSON header newline, then pick a byte deep inside.
    let nl = ct.iter().position(|&b| b == b'\n').unwrap();
    // Offset well into segment 1: header(40) + first_seg(1048536 + 16) + 1000.
    let flip_at = nl + 1 + 40 + 1048536 + 16 + 1000;
    assert!(flip_at < ct.len(), "flip offset must be inside ciphertext");
    ct[flip_at] ^= 0x01;

    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    assert!(decrypt(&mut out, Cursor::new(&ct), &mut ks2).is_err());
}

// --- X-Wing tests -----------------------------------------------------------

#[test]
fn xwing_round_trip() {
    let (sk, pk) = generate_key_pair().unwrap();
    let mut ks_enc = key_from_xwing_public_key(&pk).unwrap();
    let pt = b"X-Wing round-trip test";
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(pt), &mut ks_enc, None).unwrap();
    let mut ks_dec = key_from_xwing_private_key(&sk).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks_dec).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn xwing_wrong_key_fails() {
    let (_, pk) = generate_key_pair().unwrap();
    let (sk2, _) = generate_key_pair().unwrap();
    let mut ks_enc = key_from_xwing_public_key(&pk).unwrap();
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(b"test" as &[u8]), &mut ks_enc, None).unwrap();
    let mut ks_dec = key_from_xwing_private_key(&sk2).unwrap();
    assert!(decrypt(&mut Vec::new(), Cursor::new(&ct), &mut ks_dec).is_err());
}

#[test]
fn xwing_public_cannot_decrypt() {
    let (_, pk) = generate_key_pair().unwrap();
    let mut ks = key_from_xwing_public_key(&pk).unwrap();
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(b"test" as &[u8]), &mut ks, None).unwrap();
    let mut ks2 = key_from_xwing_public_key(&pk).unwrap();
    let mut out = Vec::new();
    let err = decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap_err();
    assert!(matches!(err, jfcrypt::Error::InvalidKey(_)));
}

#[test]
fn xwing_private_cannot_encrypt() {
    let (sk, _) = generate_key_pair().unwrap();
    let mut ks = key_from_xwing_private_key(&sk).unwrap();
    let mut ct = Vec::new();
    let err = encrypt(&mut ct, Cursor::new(b"test" as &[u8]), &mut ks, None).unwrap_err();
    assert!(matches!(err, jfcrypt::Error::InvalidKey(_)));
}

#[test]
fn xwing_large_file() {
    let (sk, pk) = generate_key_pair().unwrap();
    let mut ks = key_from_xwing_public_key(&pk).unwrap();
    let mut pt = vec![0u8; 3 * 1024 * 1024];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut pt);
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(&pt), &mut ks, None).unwrap();
    let mut ks2 = key_from_xwing_private_key(&sk).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, pt);
}

#[test]
fn xwing_streaming_writer_reader() {
    let (sk, pk) = generate_key_pair().unwrap();
    let mut ks = key_from_xwing_public_key(&pk).unwrap();
    let mut ct = Vec::new();
    {
        let mut w = EncryptingWriter::new(&mut ct, &mut ks, None).unwrap();
        w.write_all(b"streaming API X-Wing test").unwrap();
        w.finish().unwrap();
    }
    let mut ks2 = key_from_xwing_private_key(&sk).unwrap();
    let mut r = DecryptingReader::new(Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(r.header.kdf.algorithm, "x-wing");
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"streaming API X-Wing test");
}
