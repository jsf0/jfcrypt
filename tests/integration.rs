//! Integration tests mirroring the Go test suite.

use std::io::{Cursor, Read, Write};

use jfcrypt::crypto::{FIRST_PT_MAX, HEADER_LEN, MIDDLE_PT_MAX, TAG_SIZE, WIRE_FIRST_MAX};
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
    let err = decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap_err();
    // The tunneled error must be unwrapped, not re-wrapped ("decryption
    // failed: jfcrypt: decryption failed: ...").
    assert_eq!(
        err.to_string().matches("decryption failed").count(),
        1,
        "doubled error prefix: {}",
        err
    );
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
fn keyfile_raw_whitespace_boundary_bytes_load() {
    // Regression: a raw 32-byte key whose first or last byte is an ASCII
    // whitespace byte used to be trimmed away, making ~5% of urandom-
    // generated keyfiles unloadable with a misleading length error.
    for &boundary in &[b'\n', b' ', b'\t', b'\r', 0x0b, 0x0c] {
        for position in [0usize, 31] {
            let mut k = [0x42u8; 32];
            k[position] = boundary;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("boundary.key");
            std::fs::write(&path, k).unwrap();
            let mut ks = key_from_keyfile(&path).unwrap();
            let mut ct = Vec::new();
            encrypt(
                &mut ct,
                Cursor::new(b"boundary keyfile" as &[u8]),
                &mut ks,
                None,
            )
            .unwrap();
            // The same file must also decrypt (same bytes, same key).
            let mut ks2 = key_from_keyfile(&path).unwrap();
            let mut out = Vec::new();
            decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
            assert_eq!(out, b"boundary keyfile");
        }
    }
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
    // FIRST_PT_MAX excludes the stream header and authentication tag;
    // WIRE_FIRST_MAX is the corresponding first segment size on the wire.
    let k = rand_key();
    for &sz in &[
        FIRST_PT_MAX,                     // exactly first plaintext segment
        FIRST_PT_MAX + MIDDLE_PT_MAX,     // first + one middle
        FIRST_PT_MAX + 2 * MIDDLE_PT_MAX, // first + two middles
    ] {
        let mut pt = vec![0u8; sz];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut pt);
        let mut ks = key_from_raw_bytes(k);
        let mut ct = Vec::new();
        encrypt(&mut ct, Cursor::new(&pt), &mut ks, None).unwrap();
        if sz == FIRST_PT_MAX {
            let header_end = ct.iter().position(|&b| b == b'\n').unwrap() + 1;
            assert_eq!(
                ct.len() - header_end,
                HEADER_LEN + WIRE_FIRST_MAX + TAG_SIZE,
                "exact first plaintext maximum must emit one full wire segment and a final tag"
            );
        }
        let mut ks2 = key_from_raw_bytes(k);
        let mut out = Vec::new();
        decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
        assert_eq!(out.len(), pt.len(), "size {} round-trip length", sz);
        assert_eq!(out, pt, "size {} round-trip content", sz);
        // Truncating the final (empty) last-segment must cause decryption to fail.
        let truncated = &ct[..ct.len() - TAG_SIZE];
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
fn encrypting_writer_dropped_without_finish_does_not_authenticate() {
    // Drop must NOT finalize the stream: emitting the last-segment marker
    // would authenticate output that may have been cut short by an error,
    // defeating truncation detection. An abandoned writer's output must
    // fail decryption.
    let k = rand_key();
    let mut ct = Vec::new();
    {
        let mut ks = key_from_raw_bytes(k);
        let mut w = EncryptingWriter::new(&mut ct, &mut ks, None).unwrap();
        w.write_all(b"dropped without finish").unwrap();
        // Intentionally drop without finish().
    }
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    assert!(
        decrypt(&mut out, Cursor::new(&ct), &mut ks2).is_err(),
        "unterminated stream must not decrypt"
    );
}

#[test]
fn stream_encryptor_dropped_mid_buffer_does_not_authenticate() {
    // Direct users of the pub `crypto::StreamEncryptor` must get the same
    // guarantee as `EncryptingWriter`: dropping mid-buffer leaves the
    // stream unterminated (and the Zeroizing staging buffer wipes the
    // buffered plaintext).
    use jfcrypt::crypto::StreamEncryptor;
    let k = rand_key();
    let mut ct = Vec::new();
    {
        let mut se = StreamEncryptor::new(&mut ct, &k).unwrap();
        se.write_all(b"dropped mid-buffer").unwrap();
    }
    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    assert!(
        decrypt(&mut out, Cursor::new(&ct), &mut ks2).is_err(),
        "abandoned raw stream must not decrypt"
    );
}

/// Captures each full encrypted segment and fails the first capture. Later
/// writes are allowed to succeed so a retry can expose nonce reuse.
struct CaptureThenFailWriter {
    captured: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>,
}

impl Write for CaptureThenFailWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() == WIRE_FIRST_MAX {
            let mut captured = self.captured.borrow_mut();
            captured.push(buf.to_vec());
            if captured.len() == 1 {
                return Err(std::io::Error::other("simulated capture-then-fail writer"));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn failed_stream_write_is_sticky_and_retry_cannot_reuse_nonce() {
    let k = rand_key();
    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let writer = CaptureThenFailWriter {
        captured: captured.clone(),
    };
    let mut stream = jfcrypt::crypto::StreamEncryptor::new(writer, &k).unwrap();
    let first = vec![0x11; FIRST_PT_MAX + 1];
    let retry = vec![0x22; FIRST_PT_MAX + 1];

    let first_error = stream.write_all(&first).unwrap_err();
    assert!(first_error
        .to_string()
        .contains("simulated capture-then-fail writer"));

    // The first write captured a full segment before failing. Retrying with
    // different plaintext must not emit another segment with that nonce.
    let write_result = stream.write_all(&retry);
    let flush_result = stream.flush();
    let finish_result = stream.finish();
    assert!(
        write_result.is_err() && flush_result.is_err() && finish_result.is_err(),
        "later operations must return the sticky error: write_ok={}, flush_ok={}, finish_ok={}",
        write_result.is_ok(),
        flush_result.is_ok(),
        finish_result.is_ok()
    );
    for error in [
        write_result.err().unwrap().to_string(),
        flush_result.err().unwrap().to_string(),
        finish_result.err().unwrap().to_string(),
    ] {
        assert!(
            error.contains("simulated capture-then-fail writer"),
            "{error}"
        );
    }
    assert_eq!(
        captured.borrow().len(),
        1,
        "a retry after failure must not capture another full segment"
    );
}

/// Yields some bytes, then fails — simulates a source I/O error mid-encrypt.
struct FailingReader {
    good: Vec<u8>,
    pos: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.good.len() {
            let n = (self.good.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.good[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        } else {
            Err(std::io::Error::other("simulated disk read failure"))
        }
    }
}

#[test]
fn source_error_does_not_authenticate_partial_stream() {
    // If the plaintext source fails mid-encryption, the (partial) output
    // must not decrypt cleanly — otherwise a stream cut short by an error
    // is indistinguishable from a complete one.
    let k = rand_key();
    let mut ks = key_from_raw_bytes(k);
    let mut ct = Vec::new();
    let src = FailingReader {
        good: b"partial data before the I/O error".to_vec(),
        pos: 0,
    };
    assert!(
        encrypt(&mut ct, src, &mut ks, None).is_err(),
        "encrypt must report the source error"
    );

    let mut ks2 = key_from_raw_bytes(k);
    let mut out = Vec::new();
    assert!(
        decrypt(&mut out, Cursor::new(&ct), &mut ks2).is_err(),
        "partial stream must not decrypt"
    );
}

#[test]
fn out_of_bounds_argon2_params_rejected_at_encrypt_time() {
    // Encrypt-time bounds must mirror the decrypt-side header validation;
    // otherwise we produce files jfcrypt itself refuses to read back.
    // (These are checked before key derivation, so the huge values are
    // never actually allocated/iterated.)
    let cases = [
        Options {
            format: Format::Binary,
            argon2_memory: 17 * 1024 * 1024, // > 16 GiB limit
            argon2_time: 1,
            argon2_threads: 1,
        },
        Options {
            format: Format::Binary,
            argon2_memory: 64 * 1024,
            argon2_time: 5000, // > 4096 limit
            argon2_threads: 1,
        },
        Options {
            format: Format::Binary,
            argon2_memory: 64 * 1024,
            argon2_time: 1,
            argon2_threads: 65, // > 64 limit
        },
    ];
    for opts in &cases {
        let mut ks = key_from_passphrase(b"pw");
        let mut ct = Vec::new();
        assert!(
            encrypt(&mut ct, Cursor::new(b"x" as &[u8]), &mut ks, Some(opts)).is_err(),
            "params {:?} must be rejected at encrypt time",
            opts
        );
    }
}

#[test]
fn excessive_argon2_time_header_rejected() {
    // A crafted header demanding unbounded Argon2 time must be rejected at
    // parse time, before any key derivation work happens.
    let hdr = concat!(
        r#"{"version":"1.0.0","algorithm":"AES256-GCM-HKDF-1MB","format":"binary","#,
        r#""kdf":{"algorithm":"argon2id","salt":"AAAAAAAAAAAAAAAAAAAAAA==","#,
        r#""time":4294967295,"memory":1048576,"threads":4,"keylen":32}}"#,
        "\n"
    );
    let err = parse_header(&mut Cursor::new(hdr.as_bytes())).unwrap_err();
    assert!(
        err.to_string().contains("argon2 time exceeds"),
        "unexpected error: {}",
        err
    );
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
    // and confirm decryption fails. Three full segments plus a partial tail
    // exercise the first-plaintext and middle-plaintext boundaries.
    let k = rand_key();
    let sz = FIRST_PT_MAX + 2 * MIDDLE_PT_MAX + 128;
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
    // Offset well into segment 1: stream header + first wire segment + 1000.
    let flip_at = nl + 1 + HEADER_LEN + WIRE_FIRST_MAX + 1000;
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

#[test]
fn unknown_version_header_rejected() {
    // Interop guard: "1.0.0" is what the Go tool and this port emit, and it
    // must parse. Any other version must be refused outright rather than
    // silently parsed under today's format rules.
    let ok = br#"{"version":"1.0.0","algorithm":"AES256-GCM-HKDF-1MB","kdf":{"algorithm":"none"}}
"#;
    assert!(parse_header(&mut Cursor::new(ok)).is_ok());

    let future =
        br#"{"version":"2.0.0","algorithm":"AES256-GCM-HKDF-1MB","kdf":{"algorithm":"none"}}
"#;
    let err = parse_header(&mut Cursor::new(future)).unwrap_err();
    assert!(
        matches!(err, jfcrypt::Error::InvalidHeader(_)),
        "expected InvalidHeader, got {:?}",
        err
    );

    let other = br#"{"version":"0.1","algorithm":"AES256-GCM-HKDF-1MB","kdf":{"algorithm":"none"}}
"#;
    assert!(parse_header(&mut Cursor::new(other)).is_err());
}

#[test]
fn permissive_keyfile_perms_warn_but_load() {
    // The permissions check is a stderr warning only: a keyfile created by
    // another tool under a permissive umask must still load (interop).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.key");
    let k = rand_key();
    std::fs::write(&path, &k[..]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut ks = key_from_keyfile(&path).unwrap();
    let mut ct = Vec::new();
    encrypt(&mut ct, Cursor::new(b"perms probe" as &[u8]), &mut ks, None).unwrap();
    let mut ks2 = key_from_keyfile(&path).unwrap();
    let mut out = Vec::new();
    decrypt(&mut out, Cursor::new(&ct), &mut ks2).unwrap();
    assert_eq!(out, b"perms probe");
}
