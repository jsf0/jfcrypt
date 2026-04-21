//! High-level encryption: header + Tink stream + optional base64 wrap.

use base64::engine::general_purpose::STANDARD as B64;
use base64::write::EncoderWriter;
use std::io::{BufWriter, Read, Write};
use zeroize::Zeroizing;

use crate::crypto::StreamEncryptor;
use crate::errors::{Error, Result};
use crate::header::{write_header, Format, Header};
use crate::keysource::KeySource;
use crate::{apply_defaults, Options, ALGORITHM_AES256_GCM_HKDF, VERSION};

/// Encrypt all of `src` to `dst`. Convenience wrapper over [`EncryptingWriter`].
pub fn encrypt<R: Read, W: Write>(
    mut dst: W,
    mut src: R,
    key: &mut KeySource,
    opts: Option<&Options>,
) -> Result<()> {
    let mut w = EncryptingWriter::new(&mut dst, key, opts)?;
    let _ = std::io::copy(&mut src, &mut w).map_err(Error::Io)?;
    w.finish()?;
    Ok(())
}

/// Streaming writer. Writes the jfcrypt header on construction, accepts
/// plaintext via [`std::io::Write`], and finalizes on [`finish`][Self::finish].
///
/// If the value is dropped without calling [`finish`][Self::finish] and we
/// are not currently unwinding a panic, [`Drop`] will best-effort attempt to
/// finalize (emitting the anti-truncation marker segment) and write a warning
/// to stderr if that fails. Callers that want error propagation MUST call
/// `finish` explicitly.
pub struct EncryptingWriter<'a, W: Write + 'a> {
    // Inner chain: dst -> BufWriter -> [B64 encoder?] -> Tink stream encryptor.
    // `Option` so finalization can `take()` the inner values out in both
    // `finish(self)` and `Drop` paths.
    stream: Option<StreamEncryptor<OutputChain<'a, W>>>,
    // Derived key is kept purely so it stays alive + zeroized on drop.
    _key: Zeroizing<Vec<u8>>,
    finished: bool,
}

// Box the larger Base64 arm to silence `large_enum_variant`.
enum OutputChain<'a, W: Write + 'a> {
    Binary(BufWriter<&'a mut W>),
    Base64(Box<EncoderWriter<'a, base64::engine::GeneralPurpose, BufWriter<&'a mut W>>>),
}

impl<'a, W: Write + 'a> Write for OutputChain<'a, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            OutputChain::Binary(b) => b.write(buf),
            OutputChain::Base64(e) => e.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            OutputChain::Binary(b) => b.flush(),
            OutputChain::Base64(e) => e.flush(),
        }
    }
}

impl<'a, W: Write + 'a> EncryptingWriter<'a, W> {
    /// Begin encryption. Writes the jfcrypt header to `dst` immediately.
    pub fn new(dst: &'a mut W, key: &mut KeySource, opts: Option<&Options>) -> Result<Self> {
        let opts = apply_defaults(opts);
        let (derived_key, kdf_params) = key.encrypt_key(&opts)?;

        let header = Header {
            version: VERSION.to_string(),
            algorithm: ALGORITHM_AES256_GCM_HKDF.to_string(),
            format: Some(opts.format),
            kdf: kdf_params,
        };

        // Header writes directly to dst (not base64-wrapped).
        write_header(dst, &header).inspect_err(|_| {
            // derived_key is Zeroizing and will be wiped when dropped.
        })?;

        let buf = BufWriter::with_capacity(1024 * 1024, dst);
        let chain = if opts.format == Format::Base64 {
            OutputChain::Base64(Box::new(EncoderWriter::new(buf, &B64)))
        } else {
            OutputChain::Binary(buf)
        };

        let stream = StreamEncryptor::new(chain, &derived_key)?;

        Ok(EncryptingWriter {
            stream: Some(stream),
            _key: derived_key,
            finished: false,
        })
    }

    /// Finalize the stream, emit the final Tink segment, flush base64/buffers.
    /// Consumes `self` — the typical success path.
    pub fn finish(mut self) -> Result<()> {
        self.finish_inner()
    }

    fn finish_inner(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let stream = self
            .stream
            .take()
            .expect("stream is Some until finish_inner is called exactly once");
        let chain = stream.finish()?;
        match chain {
            OutputChain::Binary(mut b) => {
                b.flush().map_err(Error::Io)?;
            }
            OutputChain::Base64(mut enc) => {
                // Finish base64 encoding, then write trailing newline and flush.
                let mut buf = enc
                    .finish()
                    .map_err(|e| Error::crypto(format!("base64 finish: {}", e)))?;
                buf.write_all(b"\n").map_err(Error::Io)?;
                buf.flush().map_err(Error::Io)?;
            }
        }
        Ok(())
    }
}

impl<W: Write> Write for EncryptingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream
            .as_mut()
            .expect("stream is Some until finish is called")
            .write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream
            .as_mut()
            .expect("stream is Some until finish is called")
            .flush()
    }
}

impl<W: Write> Drop for EncryptingWriter<'_, W> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if std::thread::panicking() {
            // Don't double-panic; the caller has bigger problems.
            return;
        }
        if let Err(e) = self.finish_inner() {
            eprintln!(
                "jfcrypt: warning: EncryptingWriter dropped without finish(); \
                 best-effort finalize failed: {}",
                e
            );
        }
    }
}
