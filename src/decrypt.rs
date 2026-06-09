//! High-level decryption: reads header, unwraps optional base64, drives Tink stream.

use base64::engine::general_purpose::STANDARD as B64;
use base64::read::DecoderReader;
use std::io::{BufReader, Read, Write};
use zeroize::Zeroizing;

use crate::crypto::StreamDecryptor;
use crate::errors::{Error, Result};
use crate::header::{parse_header, Format, Header};
use crate::keysource::KeySource;

/// Decrypt all of `src` into `dst`.
pub fn decrypt<R: Read, W: Write>(mut dst: W, src: R, key: &mut KeySource) -> Result<()> {
    let mut result = DecryptingReader::new(src, key)?;
    // from_io recovers a jfcrypt error tunneled through the reader, and
    // keeps plain write-side io errors (e.g. disk full) reported as such.
    std::io::copy(&mut result, &mut dst).map_err(Error::from_io)?;
    Ok(())
}

/// Header + plaintext reader combination. Analogous to Go's `DecryptResult`.
pub struct DecryptingReader<R: Read> {
    pub header: Header,
    inner: InputStream<R>,
    // Kept alive to hold zeroizing guard over the derived key.
    _key: Zeroizing<Vec<u8>>,
}

// Box the larger Base64 arm to silence `large_enum_variant`.
enum InputStream<R: Read> {
    Binary(Box<StreamDecryptor<BufReader<R>>>),
    Base64(
        Box<
            StreamDecryptor<
                DecoderReader<
                    'static,
                    base64::engine::GeneralPurpose,
                    NewlineTrimming<BufReader<R>>,
                >,
            >,
        >,
    ),
}

impl<R: Read> DecryptingReader<R> {
    /// Read and parse the header, derive the key, and prepare to yield plaintext.
    pub fn new(src: R, key: &mut KeySource) -> Result<Self> {
        let mut buf = BufReader::with_capacity(1024 * 1024, src);
        let header = parse_header(&mut buf)?;
        let fmt = header.effective_format();
        let derived = key.decrypt_key(&header.kdf)?;

        let inner = match fmt {
            Format::Binary => {
                let dec = StreamDecryptor::new(buf, &derived)?;
                InputStream::Binary(Box::new(dec))
            }
            Format::Base64 => {
                // `NewlineTrimming` strips trailing `\n` / `\r` from each read
                // chunk. Required because `base64::read::DecoderReader` with
                // `STANDARD` (padding-aware) rejects line breaks mid-stream,
                // and we need to cross-decode Go output that appends a
                // trailing newline, as well as any tool that happens to wrap
                // the base64 across lines.
                let trim = NewlineTrimming { r: buf };
                let b64 = DecoderReader::new(trim, &B64);
                let dec = StreamDecryptor::new(b64, &derived)?;
                InputStream::Base64(Box::new(dec))
            }
        };

        Ok(DecryptingReader {
            header,
            inner,
            _key: derived,
        })
    }
}

impl<R: Read> Read for DecryptingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            InputStream::Binary(b) => b.read(buf),
            InputStream::Base64(b) => b.read(buf),
        }
    }
}

/// Strips ALL `\n`/`\r` bytes from each read chunk.
///
/// Needed because `base64::read::DecoderReader` with the `STANDARD` engine
/// rejects line-break whitespace. Go's `base64.StdEncoding` doesn't emit line
/// breaks, so our encrypt path never produces them inline — but:
///   1. the Go CLI appends a trailing `\n` after the final block, and
///   2. ciphertext may be hand-edited / line-wrapped by external tooling
///      (mailers, pastebins, etc.) and we want to tolerate that.
pub struct NewlineTrimming<R: Read> {
    r: R,
}

impl<R: Read> Read for NewlineTrimming<R> {
    fn read(&mut self, p: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.r.read(p)?;
            if n == 0 {
                return Ok(0);
            }
            // Filter out `\n` and `\r` in place, preserving order.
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
            // All bytes were line breaks; loop and read more (never return
            // (0, Ok) on non-EOF).
        }
    }
}
