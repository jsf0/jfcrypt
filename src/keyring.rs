//! Local ML-DSA public/private key storage with an explicit trust allowlist.

use crate::errors::{Error, Result};
use crate::signing::{
    decode_public_key, encode_public_key, normalize_signing_fingerprint, signing_fingerprint,
    signing_key_id, MlDsaVerifyingKey,
};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PUBLIC_CAP: usize = 8192;
const PRIVATE_CAP: usize = 1024 * 1024;
const TRUST_CAP: usize = 32;
const CONFIG_CAP: usize = 4096;
static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub fingerprint: String,
    pub trusted: bool,
    pub has_private: bool,
}

#[derive(Debug)]
pub struct Keyring {
    root: PathBuf,
}

impl Keyring {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    fn public_dir(&self) -> PathBuf {
        self.root.join("public")
    }

    fn private_dir(&self) -> PathBuf {
        self.root.join("private")
    }

    fn trust_dir(&self) -> PathBuf {
        self.root.join("trust")
    }

    pub fn ensure(&self) -> Result<()> {
        secure_root(&self.root)?;
        for directory in [self.public_dir(), self.private_dir(), self.trust_dir()] {
            secure_directory(&directory, true)?;
        }
        Ok(())
    }

    fn fingerprint_path(
        &self,
        directory: PathBuf,
        fingerprint: &str,
        suffix: &str,
    ) -> Result<PathBuf> {
        let fingerprint = normalize_signing_fingerprint(fingerprint)?;
        Ok(directory.join(format!("{fingerprint}{suffix}")))
    }

    pub fn public_path(&self, fingerprint: &str) -> Result<PathBuf> {
        self.ensure()?;
        self.fingerprint_path(self.public_dir(), fingerprint, ".der")
    }

    pub fn private_path(&self, fingerprint: &str) -> Result<PathBuf> {
        self.ensure()?;
        self.fingerprint_path(self.private_dir(), fingerprint, ".jfc")
    }

    fn trust_path(&self, fingerprint: &str) -> Result<PathBuf> {
        self.fingerprint_path(self.trust_dir(), fingerprint, "")
    }

    pub fn import_public_der(&self, data: &[u8]) -> Result<String> {
        self.ensure()?;
        let public = decode_public_key(data)?;
        if encode_public_key(&public)? != data {
            return Err(Error::invalid_keyring(
                "public key is not canonical SPKI DER",
            ));
        }
        let fingerprint = signing_fingerprint(&public)?;
        let path = self.public_path(&fingerprint)?;
        atomic_create(&path, data, 0o644)?;
        Ok(fingerprint)
    }

    pub fn import_keypair(&self, public_der: &[u8], sealed_private: &[u8]) -> Result<String> {
        if sealed_private.len() > PRIVATE_CAP {
            return Err(Error::invalid_keyring("private key container exceeds cap"));
        }
        let fingerprint = self.import_public_der(public_der)?;
        let path = self.private_path(&fingerprint)?;
        atomic_create(&path, sealed_private, 0o600)?;
        Ok(fingerprint)
    }

    pub fn read_public(&self, fingerprint: &str) -> Result<(String, MlDsaVerifyingKey)> {
        self.ensure()?;
        let normalized = normalize_signing_fingerprint(fingerprint)?;
        let path = self.public_path(&normalized)?;
        let data = read_regular(&path, PUBLIC_CAP, false)?;
        let public = decode_public_key(&data)?;
        if encode_public_key(&public)? != data || signing_fingerprint(&public)? != normalized {
            return Err(Error::invalid_keyring(
                "public key filename/content fingerprint mismatch",
            ));
        }
        Ok((normalized, public))
    }

    pub fn read_private(&self, fingerprint: &str) -> Result<Vec<u8>> {
        let (normalized, _) = self.read_public(fingerprint)?;
        let path = self.private_path(&normalized)?;
        read_regular(&path, PRIVATE_CAP, true)
    }

    pub fn set_trust(&self, fingerprint: &str, trusted: bool) -> Result<()> {
        self.ensure()?;
        let (normalized, _) = self.read_public(fingerprint)?;
        let path = self.trust_path(&normalized)?;
        let contents: &[u8] = if trusted {
            b"trusted\n"
        } else {
            b"untrusted\n"
        };
        atomic_replace(&path, contents, 0o600)
    }

    fn is_trusted(&self, fingerprint: &str) -> Result<bool> {
        let path = self.trust_path(fingerprint)?;
        match read_regular(&path, TRUST_CAP, true) {
            Ok(contents) if contents == b"trusted\n" => Ok(true),
            Ok(contents) if contents == b"untrusted\n" => Ok(false),
            Ok(_) => Err(Error::invalid_keyring(
                "trust record is not exact trusted/untrusted state",
            )),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn trusted_public_key(&self, key_id: &[u8; 64]) -> Result<MlDsaVerifyingKey> {
        self.ensure()?;
        let fingerprint = lower_hex(key_id);
        if !self.is_trusted(&fingerprint)? {
            return Err(Error::invalid_keyring(
                "signing key is absent or not explicitly trusted",
            ));
        }
        let (_, public) = self.read_public(&fingerprint)?;
        if &signing_key_id(&public)? != key_id {
            return Err(Error::invalid_keyring(
                "trusted key ID does not match packet",
            ));
        }
        Ok(public)
    }

    pub fn list(&self) -> Result<Vec<KeyEntry>> {
        self.ensure()?;
        let private = fingerprint_names(&self.private_dir(), ".jfc")?;
        let trusted = fingerprint_names(&self.trust_dir(), "")?;
        let public = fingerprint_names(&self.public_dir(), ".der")?;
        let mut entries = Vec::new();
        for fingerprint in &public {
            let (_, _) = self.read_public(fingerprint)?;
            entries.push(KeyEntry {
                fingerprint: fingerprint.clone(),
                trusted: self.is_trusted(fingerprint)?,
                has_private: private.contains(fingerprint),
            });
        }
        for fingerprint in private.union(&trusted) {
            if !public.contains(fingerprint) {
                return Err(Error::invalid_keyring(
                    "private/trust entry has no matching public key",
                ));
            }
        }
        entries.sort_by(|left, right| left.fingerprint.cmp(&right.fingerprint));
        Ok(entries)
    }

    fn configured_default(&self) -> Result<Option<String>> {
        self.ensure()?;
        let path = self.root.join("config");
        let contents = match read_regular(&path, CONFIG_CAP, true) {
            Ok(contents) => contents,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        let text = std::str::from_utf8(&contents)
            .map_err(|_| Error::invalid_keyring("config is not UTF-8"))?;
        let fingerprint = text
            .strip_prefix("default-key=")
            .and_then(|value| value.strip_suffix('\n'))
            .filter(|value| !value.contains('\n'))
            .ok_or_else(|| {
                Error::invalid_keyring("config must be exactly default-key=FULL_FINGERPRINT")
            })?;
        normalize_signing_fingerprint(fingerprint).map(Some)
    }

    pub fn default_fingerprint(&self) -> Result<Option<String>> {
        if let Some(fingerprint) = self.configured_default()? {
            self.read_private(&fingerprint)?;
            Ok(Some(fingerprint))
        } else {
            Ok(None)
        }
    }

    pub fn delete_private(&self, fingerprint: &str) -> Result<()> {
        let (normalized, _) = self.read_public(fingerprint)?;
        let path = self.private_path(&normalized)?;
        let _ = read_regular(&path, PRIVATE_CAP, true)?;
        fs::remove_file(path)?;
        Ok(())
    }

    pub fn delete_public(&self, fingerprint: &str) -> Result<()> {
        let (normalized, _) = self.read_public(fingerprint)?;
        if self.configured_default()?.as_deref() == Some(normalized.as_str()) {
            return Err(Error::invalid_keyring(
                "remove the default-key config before deleting its public key",
            ));
        }
        let private = self.private_path(&normalized)?;
        if fs::symlink_metadata(&private).is_ok() {
            return Err(Error::invalid_keyring(
                "private key exists; use --delete-secret-key first",
            ));
        }
        fs::remove_file(self.public_path(&normalized)?)?;
        let trust = self.trust_path(&normalized)?;
        match fs::remove_file(&trust) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

fn lower_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn secure_root(root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        return Err(Error::invalid_keyring("empty keyring root"));
    }
    let absolute = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::invalid_keyring("keyring root may not contain '..'"))
            }
            Component::Normal(part) => {
                current.push(part);
                secure_directory(&current, current == absolute)?;
            }
        }
    }
    Ok(())
}

fn secure_directory(path: &Path, check_permissions: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let creation = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder.create(path)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(path)
                }
            };
            if let Err(error) = creation {
                // A concurrent initializer may win the create race. Its result
                // is not trusted blindly: metadata, type, symlink, ownership,
                // and permissions are still validated immediately below.
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
        }
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::invalid_keyring(format!(
            "{} is not a non-symlink directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    if check_permissions {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::invalid_keyring(format!(
                "{} must be owned by the caller and mode 0700",
                path.display()
            )));
        }
    }
    let _ = check_permissions;
    Ok(())
}

fn read_regular(path: &Path, cap: usize, sensitive: bool) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(Error::invalid_keyring(format!(
            "{} is not a regular non-symlink file",
            path.display()
        )));
    }
    if metadata.len() > cap as u64 {
        return Err(Error::invalid_keyring(format!(
            "{} exceeds its size cap",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if (sensitive && mode & 0o077 != 0) || (!sensitive && mode & 0o022 != 0) {
            return Err(Error::invalid_keyring(format!(
                "{} has unsafe permissions",
                path.display()
            )));
        }
    }
    let _ = sensitive;
    let file = fs::File::open(path)?;
    let mut limited = std::io::Read::take(file, (cap + 1) as u64);
    let mut data = Vec::with_capacity(metadata.len() as usize);
    std::io::Read::read_to_end(&mut limited, &mut data)?;
    if data.len() > cap {
        return Err(Error::invalid_keyring(format!(
            "{} exceeds its size cap",
            path.display()
        )));
    }
    Ok(data)
}

fn temporary_path(target: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    target.with_file_name(format!(
        ".{}.tmp.{}.{}",
        target
            .file_name()
            .expect("keyring target has a filename")
            .to_string_lossy(),
        std::process::id(),
        counter
    ))
}

fn write_temp(target: &Path, data: &[u8], mode: u32) -> Result<PathBuf> {
    let temporary = temporary_path(target);
    let result = (|| {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&temporary)?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, data)?;
        std::io::Write::flush(&mut file)?;
        file.sync_all()?;
        Ok(file)
    })();
    match result {
        Ok(file) => {
            drop(file);
            Ok(temporary)
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn atomic_create(target: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Ok(existing) = read_regular(target, data.len().max(1), mode == 0o600) {
        if existing == data {
            return Ok(());
        }
        return Err(Error::invalid_keyring(
            "refusing to overwrite different existing key material",
        ));
    }
    let temporary = write_temp(target, data, mode)?;
    match fs::hard_link(&temporary, target) {
        Ok(()) => {
            fs::remove_file(&temporary)?;
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            if error.kind() == std::io::ErrorKind::AlreadyExists
                && read_regular(target, data.len().max(1), mode == 0o600)? == data
            {
                return Ok(());
            }
            Err(error.into())
        }
    }
}

fn atomic_replace(target: &Path, data: &[u8], mode: u32) -> Result<()> {
    let temporary = write_temp(target, data, mode)?;
    match fs::rename(&temporary, target) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error.into())
        }
    }
}

fn fingerprint_names(directory: &Path, suffix: &str) -> Result<std::collections::BTreeSet<String>> {
    let mut names = std::collections::BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let fingerprint = name
            .strip_suffix(suffix)
            .filter(|value| value.len() == 128)
            .ok_or_else(|| {
                Error::invalid_keyring(format!("unexpected keyring filename: {name}"))
            })?;
        let normalized = normalize_signing_fingerprint(fingerprint)?;
        if name != format!("{normalized}{suffix}") {
            return Err(Error::invalid_keyring(format!(
                "noncanonical keyring filename: {name}"
            )));
        }
        let path = entry.path();
        let _ = read_regular(
            &path,
            if suffix == ".der" {
                PUBLIC_CAP
            } else {
                PRIVATE_CAP
            },
            suffix != ".der",
        )?;
        names.insert(normalized);
    }
    Ok(names)
}
