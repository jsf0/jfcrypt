//! Whole-file verification without plaintext output (parallel on files).
//!
//! Authenticates every AES-256-GCM segment of a jfcrypt file and discards
//! the plaintext, writing nothing anywhere. Two entry points:
//!
//! - [`verify_file`]: takes a path and a [`KeySource`], reads the JSON
//!   header, recovers the main key, and authenticates the segment stream.
//!   Binary-format files use worker threads, each opening its OWN file
//!   handle (independent cursor: Rust's `File::try_clone` shares the file
//!   offset on Unix, which would make concurrent seek+read race) and
//!   authenticating a contiguous index range. Base64-format files fall
//!   back to the serial streaming path. Cryptographically identical to a
//!   serial decrypt-to-sink: every byte is covered by exactly one segment
//!   tag, computed with the same derived key and nonce construction as
//!   the streaming decryptor. Files too small to benefit run inline
//!   without spawning threads.
//!
//! - [`verify_serial`]: the baseline path for non-seekable input (stdin):
//!   literally decrypts into `io::sink()` via the streaming decryptor.
//!
//! Security properties preserved from the serial path:
//!
//! - Fail closed: success requires every segment through the final one
//!   to authenticate; the final segment is identified positionally from
//!   the file size, matching the streaming decryptor's EOF-based
//!   determination. Truncation at a segment boundary therefore fails
//!   (the new final segment is checked with `last=1` against a tag
//!   created with `last=0`).
//! - No new oracle: the pass/fail bit is already observable via decrypt.
//! - No encryption happens here, hence no nonce-misuse risk.
//! - Bounded memory: each worker holds at most one segment buffer
//!   (<= SEGMENT_SIZE); worker count is capped at MAX_WORKERS.
//! - TOCTOU note: workers re-open the file, so an adversarial local
//!   process could swap content mid-verify. This is fail-closed: all
//!   segments are authenticated under the key derived from the FIRST
//!   open's Tink header, so mixed content cannot pass without knowing
//!   the main key.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    build_nonce, derive_segment_key, DERIVED_KEY_SIZE, HEADER_LEN, NONCE_PREFIX_LEN, SEGMENT_SIZE,
    TAG_SIZE, WIRE_FIRST_MAX, WIRE_MIDDLE_MAX,
};
use crate::errors::{Error, Result};
use crate::header::{parse_header, Format};
use crate::keysource::KeySource;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

/// Cap on worker threads regardless of core count.
pub const MAX_WORKERS: usize = 32;

/// One contiguous range of wire offsets to authenticate. Public fields so
/// the pure [`segment_table`] layout function can be fuzzed and its
/// outputs inspected directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentSpan {
    /// Byte offset of this segment's ciphertext relative to the start of
    /// segment data (i.e. relative to just after the Tink stream header).
    pub off: u64,
    /// Ciphertext length on the wire (including the 16-byte tag).
    pub len: u64,
    /// Segment index (feeds the nonce).
    pub index: u32,
    /// True only for the positionally final segment.
    pub last: bool,
}

/// The pure, fuzzable layout function: given the total ciphertext size,
/// produce the exact segment table the streaming decryptor would derive
/// by reading to EOF. The last (possibly only) segment is whatever remains
/// after all leading segments that exactly fill their maximum wire size.
///
/// Errors mirror the streaming decryptor's behavior for streams shorter
/// than a single tag.
pub fn segment_table(ct_total: u64) -> Result<Vec<SegmentSpan>> {
    if ct_total == 0 {
        return Err(Error::decrypt_failed(
            "truncated: no segment data (empty stream after headers)",
        ));
    }
    let mut spans = Vec::new();
    let mut remaining = ct_total;
    let mut off: u64 = 0;
    let mut index: u32 = 0;
    // The Tink stream header shares the first 1 MiB segment, so the first
    // segment's wire maximum is smaller.
    let mut max = WIRE_FIRST_MAX as u64;
    while remaining > max {
        spans.push(SegmentSpan {
            off,
            len: max,
            index,
            last: false,
        });
        off += max;
        remaining -= max;
        index = index
            .checked_add(1)
            .ok_or_else(|| Error::decrypt_failed("segment index overflow (>4 PiB stream)"))?;
        max = WIRE_MIDDLE_MAX as u64;
    }
    // `remaining` in [1, max] is the final segment. A remainder shorter
    // than a tag can never authenticate; reject here exactly as the
    // streaming decryptor does ("truncated segment").
    if remaining < TAG_SIZE as u64 {
        return Err(Error::decrypt_failed(format!(
            "truncated segment {} ({} bytes)",
            index, remaining
        )));
    }
    spans.push(SegmentSpan {
        off,
        len: remaining,
        index,
        last: true,
    });
    Ok(spans)
}

/// Summary of a successful verification.
#[derive(Debug, Clone, Copy)]
pub struct VerifyReport {
    /// Number of authenticated segments (including the final one).
    pub segments: u64,
    /// Total ciphertext bytes authenticated (segments only, headers excluded).
    pub ciphertext_bytes: u64,
}

/// Verify a whole jfcrypt file without producing plaintext.
///
/// Reads and validates the JSON header, recovers the main key via
/// `key.decrypt_key`, then authenticates the segment stream: in parallel
/// for binary-format files, serially (streaming decryptor into a sink)
/// for base64-format files.
pub fn verify_file(path: &Path, key: &mut KeySource) -> Result<VerifyReport> {
    // First pass: parse the JSON header line.
    let f = File::open(path)
        .map_err(|e| Error::decrypt_failed(format!("failed to open file: {}", e)))?;
    let mut br = BufReader::with_capacity(1024 * 1024, f);
    let header = parse_header(&mut br)?;

    if header.effective_format() != Format::Binary {
        // Base64: re-open and run the streaming decryptor into a sink.
        // `decrypt` re-parses the header itself.
        let f2 = File::open(path)
            .map_err(|e| Error::decrypt_failed(format!("failed to open file: {}", e)))?;
        crate::decrypt::decrypt(
            std::io::sink(),
            BufReader::with_capacity(1024 * 1024, f2),
            key,
        )?;
        return Ok(VerifyReport {
            segments: 0,
            ciphertext_bytes: 0,
        });
    }

    // Offset where the Tink stream header begins.
    let json_end = br
        .stream_position()
        .map_err(|e| Error::decrypt_failed(format!("seeking past JSON header: {}", e)))?;

    let main_key = key.decrypt_key(&header.kdf)?;
    verify_binary_at(path, json_end, &main_key)
}

/// Parallel verification of a binary-format stream. `data_base` is the
/// offset of the Tink stream header within the file. Workers each open
/// the file themselves (see the module doc on `try_clone`'s shared cursor).
fn verify_binary_at(path: &Path, data_base: u64, main_key: &[u8]) -> Result<VerifyReport> {
    if main_key.len() != 32 {
        return Err(Error::KeyLength);
    }

    // Read the Tink stream header: length byte || salt || nonce_prefix.
    let mut f = File::open(path)
        .map_err(|e| Error::decrypt_failed(format!("failed to open file: {}", e)))?;
    f.seek(SeekFrom::Start(data_base))
        .map_err(|e| Error::decrypt_failed(format!("seek to stream header: {}", e)))?;
    let mut hlen = [0u8; 1];
    f.read_exact(&mut hlen)
        .map_err(|e| Error::decrypt_failed(format!("reading stream header length: {}", e)))?;
    if hlen[0] as usize != HEADER_LEN {
        return Err(Error::decrypt_failed(format!(
            "unexpected stream header length {} (want {})",
            hlen[0], HEADER_LEN
        )));
    }
    let mut salt = [0u8; DERIVED_KEY_SIZE];
    f.read_exact(&mut salt)
        .map_err(|e| Error::decrypt_failed(format!("reading salt: {}", e)))?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    f.read_exact(&mut nonce_prefix)
        .map_err(|e| Error::decrypt_failed(format!("reading nonce prefix: {}", e)))?;

    let file_len = f
        .seek(SeekFrom::End(0))
        .map_err(|e| Error::decrypt_failed(format!("seeking to end: {}", e)))?;
    let total = file_len
        .checked_sub(data_base)
        .ok_or_else(|| Error::decrypt_failed("file size underflow"))?;
    if total < HEADER_LEN as u64 {
        return Err(Error::decrypt_failed(format!(
            "truncated: {} bytes at stream position, need at least the {}-byte stream header",
            total, HEADER_LEN
        )));
    }
    let ct_total = total - HEADER_LEN as u64;

    let spans = segment_table(ct_total)?;
    let segments = spans.len() as u64;

    // Derive the single whole-file segment key once. Workers each build
    // their own cipher instance from this read-only key.
    let mut derived = Zeroizing::new([0u8; DERIVED_KEY_SIZE]);
    derive_segment_key(main_key, &salt, &mut derived);

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(MAX_WORKERS)
        .min(segments as usize)
        .max(1);

    // Small streams: authenticate inline, no threads.
    if workers <= 1 {
        authenticate_range(
            path,
            data_base + HEADER_LEN as u64,
            &spans,
            &derived,
            &nonce_prefix,
        )
        .map_err(|(_, e)| e)
        .map(|_| VerifyReport {
            segments,
            ciphertext_bytes: ct_total,
        })
    } else {
        let per = spans.len().div_ceil(workers);
        let mut cursor = 0usize;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for w in 0..workers {
                let start = cursor;
                cursor = if w == workers - 1 {
                    spans.len()
                } else {
                    (start + per).min(spans.len())
                };
                if start == cursor {
                    continue;
                }
                let range = &spans[start..cursor];
                let derived = &*derived;
                let nonce_prefix = &nonce_prefix;
                handles.push(scope.spawn(move || {
                    authenticate_range(
                        path,
                        data_base + HEADER_LEN as u64,
                        range,
                        derived,
                        nonce_prefix,
                    )
                }));
            }
            // Join everything, then surface the lowest failing segment.
            let mut first: Option<(u32, Error)> = None;
            for h in handles {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err((idx, e))) => {
                        if first.as_ref().is_none_or(|(i, _)| idx < *i) {
                            first = Some((idx, e));
                        }
                    }
                    Err(_) => {
                        // A panicking worker is a bug; fail closed regardless.
                        if first.is_none() {
                            first = Some((
                                u32::MAX,
                                Error::decrypt_failed("verification worker panicked"),
                            ));
                        }
                    }
                }
            }
            match first {
                Some((_, e)) => Err(e),
                None => Ok(VerifyReport {
                    segments,
                    ciphertext_bytes: ct_total,
                }),
            }
        })
    }
}

/// Authenticate one contiguous range of segments, reading via a fresh
/// file handle (independent cursor) and positioned seeks. Returns the
/// index of the first failing segment on error. Plaintext is decrypted in
/// place into a reusable zeroizing buffer and discarded; nothing is
/// written anywhere.
fn authenticate_range(
    path: &Path,
    data_base: u64,
    spans: &[SegmentSpan],
    derived: &[u8; DERIVED_KEY_SIZE],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
) -> std::result::Result<(), (u32, Error)> {
    let cipher = Aes256Gcm::new_from_slice(derived)
        .expect("AES-256-GCM init from 32-byte key is infallible");
    let mut f = File::open(path).map_err(|e| {
        (
            u32::MAX,
            Error::decrypt_failed(format!("failed to open file: {}", e)),
        )
    })?;
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(SEGMENT_SIZE));
    for span in spans {
        buf.clear();
        buf.resize(span.len as usize, 0u8);
        f.seek(SeekFrom::Start(data_base + span.off)).map_err(|e| {
            (
                span.index,
                Error::decrypt_failed(format!("seek to segment {}: {}", span.index, e)),
            )
        })?;
        f.read_exact(&mut buf).map_err(|e| {
            (
                span.index,
                Error::decrypt_failed(format!("reading segment {}: {}", span.index, e)),
            )
        })?;
        let nonce = build_nonce(nonce_prefix, span.index, span.last);
        // authenticate + discard: `decrypt_in_place` fails closed on a
        // bad tag; on success the plaintext sits in `buf`, which is
        // zeroized here and on drop.
        cipher
            .decrypt_in_place(Nonce::from_slice(&nonce), b"", &mut *buf)
            .map_err(|e| {
                (
                    span.index,
                    Error::decrypt_failed(format!("segment {}: {}", span.index, e)),
                )
            })?;
        buf.zeroize();
    }
    Ok(())
}

/// Baseline serial verification for non-seekable input (stdin): run the
/// streaming decryptor into `io::sink()`.
pub fn verify_serial<R: Read>(src: R, key: &mut KeySource) -> Result<()> {
    crate::decrypt::decrypt(std::io::sink(), src, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans_of(ct_total: u64) -> Vec<(u64, u64, u32, bool)> {
        segment_table(ct_total)
            .unwrap()
            .iter()
            .map(|s| (s.off, s.len, s.index, s.last))
            .collect()
    }

    #[test]
    fn table_single_short_segment() {
        assert_eq!(spans_of(100), vec![(0, 100, 0, true)]);
    }

    #[test]
    fn table_empty_stream_is_truncated() {
        assert!(segment_table(0).is_err());
    }

    #[test]
    fn table_less_than_tag_is_truncated() {
        assert!(segment_table(15).is_err());
        assert!(segment_table(1).is_err());
    }

    #[test]
    fn table_exactly_tag() {
        assert_eq!(spans_of(TAG_SIZE as u64), vec![(0, 16, 0, true)]);
    }

    #[test]
    fn table_first_full_plus_tag_only() {
        // first segment exactly full, then a 16-byte tag-only final
        assert_eq!(
            spans_of(WIRE_FIRST_MAX as u64 + 16),
            vec![
                (0, WIRE_FIRST_MAX as u64, 0, false),
                (WIRE_FIRST_MAX as u64, 16, 1, true),
            ]
        );
    }

    #[test]
    fn table_first_full_exactly_is_single_final() {
        // No valid file looks like this (a full first segment is always
        // followed by a final one), but the conservative behavior is to
        // let the tag decide: it is laid out as one final segment and
        // fails authentication because its tag was created with last=0.
        assert_eq!(
            spans_of(WIRE_FIRST_MAX as u64),
            vec![(0, WIRE_FIRST_MAX as u64, 0, true)]
        );
    }

    #[test]
    fn table_two_full_plus_tail() {
        let tail = 1234u64;
        let total = WIRE_FIRST_MAX as u64 + WIRE_MIDDLE_MAX as u64 + tail;
        let t = spans_of(total);
        assert_eq!(t.len(), 3);
        assert_eq!(t[0], (0, WIRE_FIRST_MAX as u64, 0, false));
        assert_eq!(
            t[1],
            (WIRE_FIRST_MAX as u64, WIRE_MIDDLE_MAX as u64, 1, false)
        );
        assert_eq!(
            t[2],
            (
                WIRE_FIRST_MAX as u64 + WIRE_MIDDLE_MAX as u64,
                tail,
                2,
                true
            )
        );
    }

    #[test]
    fn table_exact_multiple_plus_tag_only() {
        // k full segments followed by a tag-only final (exact-boundary end)
        let total = WIRE_FIRST_MAX as u64 + 3 * WIRE_MIDDLE_MAX as u64 + TAG_SIZE as u64;
        let t = spans_of(total);
        assert_eq!(t.len(), 5);
        assert!(t[0..4].iter().all(|s| !s.3));
        assert_eq!(t[4], (total - 16, 16, 4, true));
    }

    #[test]
    fn table_tiles_ct_total_exactly() {
        // Property: offsets+lengths tile the stream with no gaps or overlap,
        // exactly one final segment, all others non-final.
        for &total in &[
            16u64,
            17,
            1000,
            WIRE_FIRST_MAX as u64,
            WIRE_FIRST_MAX as u64 + 16,
            WIRE_FIRST_MAX as u64 + WIRE_MIDDLE_MAX as u64,
            WIRE_FIRST_MAX as u64 + WIRE_MIDDLE_MAX as u64 + 40,
            WIRE_FIRST_MAX as u64 + 3 * WIRE_MIDDLE_MAX as u64 + 16,
        ] {
            let t = segment_table(total).unwrap_or_else(|e| panic!("total={total}: {e}"));
            let mut off = 0u64;
            for (i, s) in t.iter().enumerate() {
                assert_eq!(s.off, off, "total={total} seg={i}");
                assert!(s.len >= TAG_SIZE as u64, "total={total} seg={i}");
                assert_eq!(s.index, i as u32, "total={total} seg={i}");
                off += s.len;
            }
            assert_eq!(off, total, "total={total}");
            assert!(t.last().unwrap().last, "total={total}");
            assert!(t[..t.len() - 1].iter().all(|s| !s.last), "total={total}");
        }
    }

    #[test]
    fn table_sub_tag_tail_after_full_segments_is_truncated() {
        // A remainder of < TAG_SIZE after any number of full segments is a
        // truncated file: rejected without attempting authentication.
        for &total in &[
            WIRE_FIRST_MAX as u64 + 1,
            WIRE_FIRST_MAX as u64 + 15,
            WIRE_FIRST_MAX as u64 + WIRE_MIDDLE_MAX as u64 + 1,
        ] {
            assert!(
                segment_table(total).is_err(),
                "total={total} must be rejected"
            );
        }
    }
}
