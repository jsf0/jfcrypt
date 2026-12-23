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

use base64::engine::general_purpose::STANDARD as B64;
use base64::read::DecoderReader;
use std::cell::Cell;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::rc::Rc;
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

/// Compute the number of wire segments without materializing a segment table.
/// This is the layout path used by whole-file verification, so a sparse file
/// with millions of segments costs O(1) metadata rather than O(segments) RAM.
pub fn segment_count(ct_total: u64) -> Result<u64> {
    if ct_total == 0 {
        return Err(Error::decrypt_failed(
            "truncated: no segment data (empty stream after headers)",
        ));
    }

    let first = WIRE_FIRST_MAX as u64;
    let middle = WIRE_MIDDLE_MAX as u64;
    let (segments, last_len) = if ct_total <= first {
        (1u64, ct_total)
    } else {
        let after_first = ct_total - first;
        let full_middle = after_first / middle;
        let remainder = after_first % middle;
        if remainder == 0 {
            // The final full-size middle segment is positionally last.
            (1 + full_middle, middle)
        } else {
            (2 + full_middle, remainder)
        }
    };

    // Segment indices feed a u32 nonce field. Check the count before any
    // cast, including the exclusive upper bound u32::MAX + 1.
    if segments > u32::MAX as u64 + 1 {
        return Err(Error::decrypt_failed(
            "segment index overflow (>4 PiB stream)",
        ));
    }
    if last_len < TAG_SIZE as u64 {
        return Err(Error::decrypt_failed(format!(
            "truncated segment {} ({} bytes)",
            segments - 1,
            last_len
        )));
    }
    Ok(segments)
}

/// Build one span after the total has been validated and `index` bounds have
/// been checked. Keeping this arithmetic in one place makes the materialized
/// test oracle and the constant-memory verifier use identical layout rules.
fn segment_at_valid(ct_total: u64, index: u64, segments: u64) -> SegmentSpan {
    let first = WIRE_FIRST_MAX as u64;
    let middle = WIRE_MIDDLE_MAX as u64;
    let off = if index == 0 {
        0
    } else {
        first + (index - 1) * middle
    };
    let last = index + 1 == segments;
    let len = if last {
        ct_total - off
    } else if index == 0 {
        first
    } else {
        middle
    };
    SegmentSpan {
        off,
        len,
        index: index as u32,
        last,
    }
}

/// Return one wire span by zero-based index, computing its position directly.
pub fn segment_at(ct_total: u64, index: u64) -> Result<SegmentSpan> {
    let segments = segment_count(ct_total)?;
    if index >= segments {
        return Err(Error::decrypt_failed(format!(
            "segment index {} out of range ({} segments)",
            index, segments
        )));
    }
    Ok(segment_at_valid(ct_total, index, segments))
}

/// Materialize the exact segment table the streaming decryptor would derive
/// by reading to EOF. This is a test/fuzz oracle and necessarily uses
/// O(segments) memory; [`verify_file`] instead uses [`segment_count`] and
/// [`segment_at`] directly so its metadata stays bounded.
pub fn segment_table(ct_total: u64) -> Result<Vec<SegmentSpan>> {
    let segments = segment_count(ct_total)?;
    Ok((0..segments)
        .map(|index| segment_at_valid(ct_total, index, segments))
        .collect())
}

/// Summary of a successful verification.
#[derive(Debug, Clone, Copy)]
pub struct VerifyReport {
    /// Number of authenticated segments (including the final one).
    pub segments: u64,
    /// Total ciphertext bytes authenticated (segments only, headers excluded).
    pub ciphertext_bytes: u64,
}

/// The base64 decoder used by `decrypt` requires newlines to be removed
/// before decoding. Keep the same streaming behavior for measured verification.
struct NewlineTrimming<R: Read> {
    r: R,
}

impl<R: Read> Read for NewlineTrimming<R> {
    fn read(&mut self, p: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.r.read(p)?;
            if n == 0 {
                return Ok(0);
            }
            let mut w = 0;
            for i in 0..n {
                let b = p[i];
                if b != b'\n' && b != b'\r' {
                    p[w] = b;
                    w += 1;
                }
            }
            if w > 0 {
                return Ok(w);
            }
        }
    }
}

/// Count decoded bytes consumed by the serial decryptor. The Tink header is
/// included while reading and is removed when constructing the report.
struct CountingReader<R: Read> {
    inner: R,
    total: Rc<Cell<u64>>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, p: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(p)?;
        self.total.set(self.total.get() + n as u64);
        Ok(n)
    }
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
        // Base64: run the same streaming decryptor into a sink while counting
        // the decoded bytes it consumes, so the report is not a false zero.
        let main_key = key.decrypt_key(&header.kdf)?;
        let trim = NewlineTrimming { r: br };
        let b64 = DecoderReader::new(trim, &B64);
        let total = Rc::new(Cell::new(0u64));
        let counted = CountingReader {
            inner: b64,
            total: Rc::clone(&total),
        };
        let mut decryptor = crate::crypto::StreamDecryptor::new(counted, &main_key)?;
        std::io::copy(&mut decryptor, &mut std::io::sink()).map_err(Error::from_io)?;
        let ciphertext_bytes = total.get().checked_sub(HEADER_LEN as u64).ok_or_else(|| {
            Error::decrypt_failed("decoded stream is shorter than the Tink header")
        })?;
        let segments = segment_count(ciphertext_bytes)?;
        return Ok(VerifyReport {
            segments,
            ciphertext_bytes,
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

    let segments = segment_count(ct_total)?;

    // Derive the single whole-file segment key once. Workers each build
    // their own cipher instance from this read-only key.
    let mut derived = Zeroizing::new([0u8; DERIVED_KEY_SIZE]);
    derive_segment_key(main_key, &salt, &mut derived);

    let workers = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
        .min(MAX_WORKERS as u64)
        .min(segments)
        .max(1) as usize;

    // Small streams: authenticate inline, no threads.
    if workers <= 1 {
        authenticate_range(
            path,
            data_base + HEADER_LEN as u64,
            ct_total,
            0,
            segments,
            &derived,
            &nonce_prefix,
        )
        .map_err(|(_, e)| e)
        .map(|_| VerifyReport {
            segments,
            ciphertext_bytes: ct_total,
        })
    } else {
        let per = segments.div_ceil(workers as u64);
        let mut cursor = 0u64;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for w in 0..workers {
                let start = cursor;
                cursor = if w == workers - 1 {
                    segments
                } else {
                    (start + per).min(segments)
                };
                if start == cursor {
                    continue;
                }
                let derived = &*derived;
                let nonce_prefix = &nonce_prefix;
                handles.push(scope.spawn(move || {
                    authenticate_range(
                        path,
                        data_base + HEADER_LEN as u64,
                        ct_total,
                        start,
                        cursor,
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
    ct_total: u64,
    start: u64,
    end: u64,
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
    for index in start..end {
        let span = segment_at(ct_total, index).map_err(|e| (index as u32, e))?;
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

    #[test]
    fn arithmetic_layout_handles_sparse_file_without_materializing_spans() {
        // A 4 TiB logical ciphertext has over four million wire segments.
        // Verification must calculate this layout arithmetically, not build a
        // multi-million-entry Vec before authenticating the first segment.
        let total = 4 * 1024u64.pow(4);
        let count = segment_count(total).unwrap();
        assert!(count > 4_000_000);

        let last = segment_at(total, count - 1).unwrap();
        assert_eq!(last.index as u64, count - 1);
        assert!(last.last);
        assert_eq!(last.off + last.len, total);
        assert!(last.len >= TAG_SIZE as u64);
    }

    #[test]
    fn arithmetic_layout_rejects_overflow_without_iteration() {
        // This used to be uncomputable in practice because segment_table()
        // tried to allocate trillions of entries before reaching overflow.
        assert!(segment_count(u64::MAX).is_err());
    }
}
