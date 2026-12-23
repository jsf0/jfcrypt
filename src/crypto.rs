//! AES-256-GCM-HKDF Streaming AEAD — manual implementation of Tink's wire
//! format, interoperable byte-for-byte with `github.com/tink-crypto/tink-go/v2`.
//!
//! Wire format (per file):
//!
//! ```text
//! HEADER || C_0 || C_1 || ... || C_n
//!
//! HEADER = header_len_byte (1) || salt (derived_key_size bytes) || nonce_prefix (7)
//!        = 1 + 32 + 7 = 40 bytes for AES-256 keys
//!
//! C_i = AES-GCM(key = derived_key,
//!               nonce = nonce_prefix || i:be32 || last:u8,
//!               pt = plaintext_segment_i,
//!               aad = empty)   -> ciphertext || 16-byte tag
//! ```
//!
//! - Derived key: `HKDF-SHA256(ikm = main_key, salt = header_salt, info = aad, L = 32)`.
//!   `aad` is empty for jfcrypt.
//! - First plaintext segment max size  = `segment_size - header_len - tag_size`.
//! - Middle plaintext segment max size = `segment_size - tag_size`.
//! - Last segment may be shorter and is tagged with `last = 0x01`.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::io::{Read, Write};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, Result};

pub const SEGMENT_SIZE: usize = 1_048_576; // 1 MiB
pub const DERIVED_KEY_SIZE: usize = 32;
pub const NONCE_PREFIX_LEN: usize = 7;
pub const TAG_SIZE: usize = 16;
pub const HEADER_LEN: usize = 1 + DERIVED_KEY_SIZE + NONCE_PREFIX_LEN; // 40

pub const FIRST_PT_MAX: usize = SEGMENT_SIZE - HEADER_LEN - TAG_SIZE; // 1048520
pub const MIDDLE_PT_MAX: usize = SEGMENT_SIZE - TAG_SIZE; // 1048560

/// First segment's maximum size ON WIRE (plaintext + tag): the Tink stream
/// header shares the first 1 MiB segment.
pub const WIRE_FIRST_MAX: usize = SEGMENT_SIZE - HEADER_LEN; // 1048536
/// Every subsequent segment's maximum size on wire.
pub const WIRE_MIDDLE_MAX: usize = SEGMENT_SIZE; // 1048576

/// Writes the 32-byte HKDF-derived segment key into `out`. Caller is
/// responsible for zeroizing `out` once consumed (e.g. after constructing
/// the AES-GCM cipher). Both current callers do this. Taking `out` by
/// mutable reference avoids leaving a derived-key copy in a return-value
/// stack slot after the caller has already zeroized its local.
pub(crate) fn derive_segment_key(main_key: &[u8], salt: &[u8], out: &mut [u8; DERIVED_KEY_SIZE]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), main_key);
    // info = empty (jfcrypt uses empty associated data)
    hk.expand(b"", out)
        .expect("HKDF-SHA256 expand to 32 bytes is infallible");
}

pub(crate) fn build_nonce(prefix: &[u8], seg: u32, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    n[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4].copy_from_slice(&seg.to_be_bytes());
    n[11] = u8::from(last);
    n
}

#[derive(Debug)]
enum StickyError {
    Io {
        kind: std::io::ErrorKind,
        message: String,
    },
    Crypto(String),
}

impl StickyError {
    fn from_io(error: &std::io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn from_error(error: &Error) -> Self {
        match error {
            Error::Io(error) => Self::from_io(error),
            Error::Crypto(message) => Self::Crypto(message.clone()),
            other => Self::Crypto(other.to_string()),
        }
    }

    fn to_io_error(&self) -> std::io::Error {
        match self {
            Self::Io { kind, message } => std::io::Error::new(*kind, message.clone()),
            Self::Crypto(message) => std::io::Error::other(Error::Crypto(message.clone())),
        }
    }

    fn to_error(&self) -> Error {
        match self {
            Self::Io { kind, message } => Error::Io(std::io::Error::new(*kind, message.clone())),
            Self::Crypto(message) => Error::Crypto(message.clone()),
        }
    }
}

/// Streaming encrypting writer. Accumulates plaintext and emits ciphertext
/// segments as they fill up; the final (possibly short) segment is emitted on
/// [`StreamEncryptor::finish`].
pub struct StreamEncryptor<W: Write> {
    inner: W,
    cipher: Aes256Gcm,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    segment: u32,
    // Plaintext staging buffer. `Zeroizing` so every abandonment path
    // (error unwinding, a writer dropped without finish/abort) wipes it,
    // not just the explicit `abort()` call.
    buf: Zeroizing<Vec<u8>>,
    next_max: usize,
    finished: bool,
    // A failed write may already have emitted ciphertext while leaving the
    // segment counter unchanged. Never retry with another nonce value: all
    // later operations must return the first failure.
    sticky_error: Option<StickyError>,
}

impl<W: Write> StreamEncryptor<W> {
    /// Create a new encryptor, generating a random salt and nonce prefix and
    /// writing the Tink header to `inner`.
    pub fn new(mut inner: W, main_key: &[u8]) -> Result<Self> {
        if main_key.len() != 32 {
            return Err(Error::KeyLength);
        }
        let mut salt = [0u8; DERIVED_KEY_SIZE];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_prefix);

        // Write Tink stream header: length || salt || nonce_prefix
        inner.write_all(&[HEADER_LEN as u8])?;
        inner.write_all(&salt)?;
        inner.write_all(&nonce_prefix)?;

        let mut derived = [0u8; DERIVED_KEY_SIZE];
        derive_segment_key(main_key, &salt, &mut derived);
        let cipher = Aes256Gcm::new_from_slice(&derived)
            .expect("AES-256-GCM init from 32-byte key is infallible");
        derived.zeroize();

        Ok(Self {
            inner,
            cipher,
            nonce_prefix,
            segment: 0,
            buf: Zeroizing::new(Vec::with_capacity(MIDDLE_PT_MAX)),
            next_max: FIRST_PT_MAX,
            finished: false,
            sticky_error: None,
        })
    }

    fn poison(&mut self, error: &Error) {
        if self.sticky_error.is_none() {
            self.sticky_error = Some(StickyError::from_error(error));
        }
    }

    fn flush_segment(&mut self, last: bool) -> Result<()> {
        if let Some(error) = &self.sticky_error {
            return Err(error.to_error());
        }
        let nonce = build_nonce(&self.nonce_prefix, self.segment, last);
        // `buf` is `Zeroizing`, so the staged plaintext is wiped on every
        // abandonment path (error unwinding, dropped writer) as well as via
        // the explicit `abort()` call.
        let mut block = std::mem::replace(
            &mut self.buf,
            Zeroizing::new(Vec::with_capacity(MIDDLE_PT_MAX)),
        );
        if let Err(e) = self
            .cipher
            .encrypt_in_place(Nonce::from_slice(&nonce), b"", &mut *block)
        {
            let error = Error::crypto(format!("AES-GCM encrypt failed: {}", e));
            self.poison(&error);
            return Err(error);
        }
        if let Err(e) = self.inner.write_all(&block) {
            let error = Error::Io(e);
            self.poison(&error);
            return Err(error);
        }
        // u32 segment counter @ 1 MiB/segment => ~4 PiB stream before overflow.
        // Practically unreachable; bail loudly rather than return a recoverable error.
        self.segment = self
            .segment
            .checked_add(1)
            .unwrap_or_else(|| panic!("segment counter overflow — file exceeds 4 PiB"));
        // Subsequent segments (after the first) use MIDDLE_PT_MAX.
        self.next_max = MIDDLE_PT_MAX;
        Ok(())
    }

    /// Abandon the stream without emitting the final segment, wiping any
    /// buffered plaintext. The output written so far is unterminated and
    /// will NOT decrypt — which is exactly right for an aborted stream.
    pub fn abort(mut self) {
        self.buf.zeroize();
    }

    /// Finalize encryption: emits the final segment with the last-flag set.
    /// Must be called exactly once; subsequent calls are a no-op.
    pub fn finish(mut self) -> Result<W> {
        if let Some(error) = &self.sticky_error {
            return Err(error.to_error());
        }
        if self.finished {
            return Ok(self.inner);
        }
        self.finished = true;
        // SECURITY: Always emit a final segment with last=true, even if the
        // buffer is empty (yielding a 16-byte tag-only segment). This is the
        // anti-truncation marker — without it, a decryptor cannot distinguish
        // a complete stream from one truncated at a segment boundary. Do NOT
        // skip this call when `buf.is_empty()`.
        self.flush_segment(true)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for StreamEncryptor<W> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        if let Some(error) = &self.sticky_error {
            return Err(error.to_io_error());
        }
        let total = data.len();
        while !data.is_empty() {
            let space = self.next_max - self.buf.len();
            if data.len() < space {
                self.buf.extend_from_slice(data);
                break;
            }
            self.buf.extend_from_slice(&data[..space]);
            data = &data[space..];
            // Only emit a full segment (non-last) if more data follows; we
            // can't know yet if this is the final chunk the caller will send,
            // so we speculatively emit as non-last. If it turns out to be the
            // final one, `finish` will emit a final (last=true) segment with
            // whatever remains (possibly empty buffer -> 0-byte payload +
            // tag). That matches Tink's behavior.
            if let Err(e) = self.flush_segment(false) {
                // Preserve plain I/O errors; Error::from_io still recovers
                // tunneled cryptographic errors at the public API boundary.
                return Err(match e {
                    Error::Io(error) => error,
                    other => std::io::Error::other(other),
                });
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(error) = &self.sticky_error {
            return Err(error.to_io_error());
        }
        if let Err(error) = self.inner.flush() {
            if self.sticky_error.is_none() {
                self.sticky_error = Some(StickyError::from_io(&error));
            }
            return Err(error);
        }
        Ok(())
    }
}

/// Streaming decrypting reader. Reads the Tink header from `inner` on
/// construction, then yields plaintext as the caller reads from it.
pub struct StreamDecryptor<R: Read> {
    inner: R,
    cipher: Aes256Gcm,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    segment: u32,
    // Plaintext buffer for the current segment, drained as the caller reads.
    pt_buf: Vec<u8>,
    pt_pos: usize,
    // Ciphertext read buffer (holds the next raw segment as it's collected).
    ct_buf: Vec<u8>,
    /// Max plaintext size of the *next* segment (first or middle).
    next_ct_max: usize,
    /// Have we decrypted and returned the last (flag=1) segment already?
    done: bool,
    /// Have we peeked one byte of the next segment? Used to determine if the
    /// current accumulated segment is the last one.
    peek: Option<u8>,
}

impl<R: Read> StreamDecryptor<R> {
    /// Read the Tink header and return a decryptor ready to yield plaintext.
    pub fn new(mut inner: R, main_key: &[u8]) -> Result<Self> {
        if main_key.len() != 32 {
            return Err(Error::KeyLength);
        }
        // Read header length byte
        let mut hlen = [0u8; 1];
        inner
            .read_exact(&mut hlen)
            .map_err(|e| Error::decrypt_failed(format!("reading header length: {}", e)))?;
        if hlen[0] as usize != HEADER_LEN {
            return Err(Error::decrypt_failed(format!(
                "unexpected stream header length {} (want {})",
                hlen[0], HEADER_LEN
            )));
        }
        let mut salt = [0u8; DERIVED_KEY_SIZE];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        inner
            .read_exact(&mut salt)
            .map_err(|e| Error::decrypt_failed(format!("reading salt: {}", e)))?;
        inner
            .read_exact(&mut nonce_prefix)
            .map_err(|e| Error::decrypt_failed(format!("reading nonce prefix: {}", e)))?;

        let mut derived = [0u8; DERIVED_KEY_SIZE];
        derive_segment_key(main_key, &salt, &mut derived);
        let cipher = Aes256Gcm::new_from_slice(&derived)
            .expect("AES-256-GCM init from 32-byte key is infallible");
        derived.zeroize();

        Ok(Self {
            inner,
            cipher,
            nonce_prefix,
            segment: 0,
            pt_buf: Vec::new(),
            pt_pos: 0,
            ct_buf: Vec::new(),
            // First segment on wire = SEGMENT_SIZE - HEADER_LEN.
            next_ct_max: SEGMENT_SIZE - HEADER_LEN,
            done: false,
            peek: None,
        })
    }

    /// Read the next segment into `self.ct_buf`. Returns whether this
    /// segment is the last one in the stream (true if EOF reached while
    /// or after reading).
    fn fetch_segment(&mut self) -> Result<bool> {
        self.ct_buf.clear();
        self.ct_buf.reserve(self.next_ct_max);

        // Start with any previously-peeked byte.
        if let Some(b) = self.peek.take() {
            self.ct_buf.push(b);
        }

        // Fill up to next_ct_max from reader.
        let mut tmp = vec![0u8; 8192];
        while self.ct_buf.len() < self.next_ct_max {
            let want = (self.next_ct_max - self.ct_buf.len()).min(tmp.len());
            let n = self.inner.read(&mut tmp[..want])?;
            if n == 0 {
                // EOF while filling — this segment is the last.
                return Ok(true);
            }
            self.ct_buf.extend_from_slice(&tmp[..n]);
        }

        // We have a full segment. Peek one byte to check for more data.
        let mut one = [0u8; 1];
        let n = self.inner.read(&mut one)?;
        if n == 0 {
            Ok(true) // exactly at EOF
        } else {
            self.peek = Some(one[0]);
            Ok(false)
        }
    }

    fn decrypt_next(&mut self) -> Result<bool> {
        if self.done {
            return Ok(false);
        }
        let last = self.fetch_segment()?;
        if self.ct_buf.len() < TAG_SIZE {
            return Err(Error::decrypt_failed(format!(
                "truncated segment {} ({} bytes)",
                self.segment,
                self.ct_buf.len()
            )));
        }
        let nonce = build_nonce(&self.nonce_prefix, self.segment, last);
        let mut block = std::mem::take(&mut self.ct_buf);
        self.cipher
            .decrypt_in_place(Nonce::from_slice(&nonce), b"", &mut block)
            .map_err(|e| Error::decrypt_failed(format!("segment {}: {}", self.segment, e)))?;
        // Wipe the previous segment's plaintext before replacing.
        let mut old = std::mem::replace(&mut self.pt_buf, block);
        old.zeroize();
        self.pt_pos = 0;
        self.segment = self
            .segment
            .checked_add(1)
            .unwrap_or_else(|| panic!("segment counter overflow — file exceeds 4 PiB"));
        self.next_ct_max = SEGMENT_SIZE;
        if last {
            self.done = true;
        }
        Ok(true)
    }
}

impl<R: Read> Drop for StreamDecryptor<R> {
    fn drop(&mut self) {
        self.pt_buf.zeroize();
        self.ct_buf.zeroize();
    }
}

impl<R: Read> Read for StreamDecryptor<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.pt_pos < self.pt_buf.len() {
                let n = (self.pt_buf.len() - self.pt_pos).min(out.len());
                out[..n].copy_from_slice(&self.pt_buf[self.pt_pos..self.pt_pos + n]);
                self.pt_pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            match self.decrypt_next() {
                Ok(true) => continue,
                Ok(false) => return Ok(0),
                // Tunnel the real error; Error::from_io recovers it.
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
    }
}
