//! Local ML-DSA public/private key storage with an explicit trust allowlist.
//!
//! SQLite stores public keys, trust/default metadata, and independently sealed
//! private-key containers. Private plaintext is never written to SQLite or its
//! journals. Public metadata operations do not require a private-key passphrase.
//!
//! The durable migration sentinel is deliberately separate from `migration-complete`:
//! deleting the database and the legacy sentinel must not authorize another import.
//! To intentionally start over, an operator must remove `keyring.sqlite`,
//! `migration-complete`, the durable sentinel, and retained legacy state; otherwise
//! ambiguous state fails closed.

use crate::errors::{Error, Result};
use crate::signing::{
    decode_public_key, encode_public_key, normalize_signing_fingerprint, signing_fingerprint,
    signing_key_id, validate_protected_private_key, MlDsaVerifyingKey,
};
use rusqlite::{Connection, OptionalExtension, Transaction};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PUBLIC_CAP: usize = 8192;
const PRIVATE_CAP: usize = 1024 * 1024;
const TRUST_CAP: usize = 32;
const CONFIG_CAP: usize = 4096;
const DATABASE_CAP: u64 = 64 * 1024 * 1024;
const DATABASE_NAME: &str = "keyring.sqlite";
const MIGRATION_SENTINEL_NAME: &str = "migration-complete";
const MIGRATION_SENTINEL_CONTENT: &[u8] = b"jfcrypt-sqlite-keyring-v1\n";
const DURABLE_MIGRATION_SENTINEL_NAME: &str = "sqlite-keyring-migration-v1";
const DURABLE_MIGRATION_SENTINEL_CONTENT: &[u8] = b"jfcrypt-sqlite-keyring-durable-v1\n";
static SENTINEL_COUNTER: AtomicUsize = AtomicUsize::new(0);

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

    fn database_path(&self) -> PathBuf {
        self.root.join(DATABASE_NAME)
    }

    fn connection(&self) -> Result<Connection> {
        secure_root(&self.root)?;
        let database_path = self.database_path();
        let sentinel = self.root.join(MIGRATION_SENTINEL_NAME);
        let migration_completed = match fs::symlink_metadata(&sentinel) {
            Ok(_) => {
                validate_migration_sentinel(&sentinel)?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let durable_sentinel = self.root.join(DURABLE_MIGRATION_SENTINEL_NAME);
        let durable_migration_completed = match fs::symlink_metadata(&durable_sentinel) {
            Ok(_) => {
                validate_durable_migration_sentinel(&durable_sentinel)?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = fs::symlink_metadata(&database_path) {
            if error.kind() == std::io::ErrorKind::NotFound {
                if migration_completed || durable_migration_completed {
                    return Err(Error::invalid_keyring(format!(
                        "SQLite keyring is missing; refusing automatic legacy re-migration; restore the original database or explicitly remove {DURABLE_MIGRATION_SENTINEL_NAME}, migration-complete, the database, and retained legacy state to start over"
                    )));
                }
            } else {
                return Err(error.into());
            }
        }
        ensure_database_file(&database_path)?;
        let mut connection = Connection::open(database_path).map_err(database_error)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 PRAGMA temp_store=MEMORY;
                 PRAGMA synchronous=FULL;
                 PRAGMA busy_timeout=5000;",
            )
            .map_err(database_error)?;
        connection
            .query_row("PRAGMA journal_mode=DELETE", [], |row| {
                row.get::<_, String>(0)
            })
            .map_err(database_error)?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS metadata (
                     key TEXT PRIMARY KEY,
                     value TEXT NOT NULL
                 );
                 INSERT OR IGNORE INTO metadata VALUES ('schema-version', '1');
                 INSERT OR IGNORE INTO metadata VALUES ('legacy-migrated', '0');
                 CREATE TABLE IF NOT EXISTS keys (
                     fingerprint TEXT PRIMARY KEY CHECK(length(fingerprint) = 128),
                     public_der BLOB NOT NULL CHECK(length(public_der) = 2614),
                     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                 );
                 CREATE TABLE IF NOT EXISTS private_keys (
                     fingerprint TEXT PRIMARY KEY
                         REFERENCES keys(fingerprint) ON DELETE RESTRICT,
                     sealed_private BLOB NOT NULL
                         CHECK(length(sealed_private) BETWEEN 1 AND 1048576)
                 );
                 CREATE TABLE IF NOT EXISTS trust (
                     fingerprint TEXT PRIMARY KEY
                         REFERENCES keys(fingerprint) ON DELETE CASCADE,
                     trusted INTEGER NOT NULL CHECK(trusted IN (0, 1))
                 );
                 CREATE TABLE IF NOT EXISTS config (
                     key TEXT PRIMARY KEY,
                     value TEXT NOT NULL
                 );",
            )
            .map_err(database_error)?;
        let schema_version = connection
            .query_row(
                "SELECT value FROM metadata WHERE key = 'schema-version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(database_error)?;
        if schema_version != "1" {
            return Err(Error::invalid_keyring(format!(
                "unsupported SQLite keyring schema version: {schema_version}"
            )));
        }
        if durable_migration_completed || migration_completed {
            let migrated = connection
                .query_row(
                    "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .map_err(database_error)?;
            if migrated != "1" {
                return Err(Error::invalid_keyring(format!(
                    "completed SQLite keyring has invalid migration state; refusing automatic legacy re-migration; restore a matching database or explicitly remove {DURABLE_MIGRATION_SENTINEL_NAME}, migration-complete, the database, and retained legacy state to start over"
                )));
            }
            if !migration_completed {
                ensure_migration_sentinel(&self.root)?;
            }
        } else {
            migrate_legacy(&self.root, &mut connection)?;
            ensure_migration_sentinel(&self.root)?;
        }
        ensure_durable_migration_sentinel(&self.root)?;
        Ok(connection)
    }

    pub fn ensure(&self) -> Result<()> {
        drop(self.connection()?);
        Ok(())
    }

    pub fn import_public_der(&self, data: &[u8]) -> Result<String> {
        let public = decode_public_key(data)?;
        if encode_public_key(&public)? != data {
            return Err(Error::invalid_keyring(
                "public key is not canonical SPKI DER",
            ));
        }
        let fingerprint = signing_fingerprint(&public)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction().map_err(database_error)?;
        insert_public(&transaction, &fingerprint, data)?;
        transaction.commit().map_err(database_error)?;
        Ok(fingerprint)
    }

    pub fn import_keypair(&self, public_der: &[u8], sealed_private: &[u8]) -> Result<String> {
        if sealed_private.is_empty() || sealed_private.len() > PRIVATE_CAP {
            return Err(Error::invalid_keyring(
                "private key container is empty or exceeds cap",
            ));
        }
        if sealed_private.first() != Some(&b'{') {
            return Err(Error::invalid_keyring(
                "private key material must be a protected jfcrypt container",
            ));
        }
        validate_protected_private_key(sealed_private)?;
        let public = decode_public_key(public_der)?;
        if encode_public_key(&public)? != public_der {
            return Err(Error::invalid_keyring(
                "public key is not canonical SPKI DER",
            ));
        }
        let fingerprint = signing_fingerprint(&public)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction().map_err(database_error)?;
        insert_public(&transaction, &fingerprint, public_der)?;
        insert_private(&transaction, &fingerprint, sealed_private)?;
        transaction.commit().map_err(database_error)?;
        Ok(fingerprint)
    }

    pub fn read_public(&self, fingerprint: &str) -> Result<(String, MlDsaVerifyingKey)> {
        let normalized = normalize_signing_fingerprint(fingerprint)?;
        let connection = self.connection()?;
        let data = connection
            .query_row(
                "SELECT public_der FROM keys WHERE fingerprint = ?1",
                (&normalized,),
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(database_error)?
            .ok_or_else(|| Error::invalid_keyring("public signing key not found"))?;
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
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT sealed_private FROM private_keys WHERE fingerprint = ?1",
                (&normalized,),
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(database_error)?
            .ok_or_else(|| Error::invalid_keyring("private signing key not found"))
    }

    pub fn set_trust(&self, fingerprint: &str, trusted: bool) -> Result<()> {
        let (normalized, _) = self.read_public(fingerprint)?;
        let connection = self.connection()?;
        connection
            .execute(
                "INSERT INTO trust(fingerprint, trusted) VALUES (?1, ?2)
                 ON CONFLICT(fingerprint) DO UPDATE SET trusted = excluded.trusted",
                (&normalized, i64::from(trusted)),
            )
            .map_err(database_error)?;
        Ok(())
    }

    fn is_trusted(&self, fingerprint: &str) -> Result<bool> {
        let normalized = normalize_signing_fingerprint(fingerprint)?;
        let connection = self.connection()?;
        let state = connection
            .query_row(
                "SELECT trusted FROM trust WHERE fingerprint = ?1",
                (&normalized,),
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(database_error)?;
        match state {
            None | Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(_) => Err(Error::invalid_keyring(
                "trust record is not exact trusted/untrusted state",
            )),
        }
    }

    pub fn trusted_public_key(&self, key_id: &[u8; 64]) -> Result<MlDsaVerifyingKey> {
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
        let connection = self.connection()?;
        let orphans = connection
            .query_row(
                "SELECT
                     (SELECT COUNT(*) FROM private_keys AS p
                      LEFT JOIN keys AS k ON k.fingerprint = p.fingerprint
                      WHERE k.fingerprint IS NULL)
                     +
                     (SELECT COUNT(*) FROM trust AS t
                      LEFT JOIN keys AS k ON k.fingerprint = t.fingerprint
                      WHERE k.fingerprint IS NULL)",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?;
        if orphans != 0 {
            return Err(Error::invalid_keyring(
                "private/trust entry has no matching public key",
            ));
        }
        let mut statement = connection
            .prepare(
                "SELECT k.fingerprint, k.public_der,
                        COALESCE(t.trusted, 0),
                        EXISTS(SELECT 1 FROM private_keys AS p WHERE p.fingerprint = k.fingerprint)
                 FROM keys AS k
                 LEFT JOIN trust AS t ON t.fingerprint = k.fingerprint
                 ORDER BY k.fingerprint",
            )
            .map_err(database_error)?;
        let mut rows = statement.query([]).map_err(database_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(database_error)? {
            let fingerprint: String = row.get(0).map_err(database_error)?;
            let data: Vec<u8> = row.get(1).map_err(database_error)?;
            let trusted = match row.get::<_, i64>(2).map_err(database_error)? {
                0 => false,
                1 => true,
                _ => {
                    return Err(Error::invalid_keyring(
                        "trust record is not exact trusted/untrusted state",
                    ));
                }
            };
            let has_private = row.get::<_, i64>(3).map_err(database_error)? != 0;
            let public = decode_public_key(&data)?;
            if encode_public_key(&public)? != data || signing_fingerprint(&public)? != fingerprint {
                return Err(Error::invalid_keyring(
                    "public key filename/content fingerprint mismatch",
                ));
            }
            entries.push(KeyEntry {
                fingerprint,
                trusted,
                has_private,
            });
        }
        Ok(entries)
    }

    fn configured_default(&self) -> Result<Option<String>> {
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT value FROM config WHERE key = 'default-key'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(database_error)?
            .map(|fingerprint| normalize_signing_fingerprint(&fingerprint))
            .transpose()
    }

    pub fn set_default(&self, fingerprint: &str) -> Result<()> {
        let (normalized, _) = self.read_public(fingerprint)?;
        self.read_private(&normalized)?;
        let connection = self.connection()?;
        connection
            .execute(
                "INSERT INTO config(key, value) VALUES ('default-key', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (&normalized,),
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn clear_default(&self) -> Result<()> {
        let connection = self.connection()?;
        connection
            .execute("DELETE FROM config WHERE key = 'default-key'", ())
            .map_err(database_error)?;
        Ok(())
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
        let connection = self.connection()?;
        let removed = connection
            .execute(
                "DELETE FROM private_keys WHERE fingerprint = ?1",
                (&normalized,),
            )
            .map_err(database_error)?;
        if removed != 1 {
            return Err(Error::invalid_keyring("private signing key not found"));
        }
        Ok(())
    }

    pub fn delete_public(&self, fingerprint: &str) -> Result<()> {
        let (normalized, _) = self.read_public(fingerprint)?;
        if self.configured_default()?.as_deref() == Some(normalized.as_str()) {
            return Err(Error::invalid_keyring(
                "clear the default with clear-default-key before deleting its public key",
            ));
        }
        let connection = self.connection()?;
        let has_private = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM private_keys WHERE fingerprint = ?1)",
                (&normalized,),
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?
            != 0;
        if has_private {
            return Err(Error::invalid_keyring(
                "private key exists; use delete-key --secret first",
            ));
        }
        connection
            .execute("DELETE FROM keys WHERE fingerprint = ?1", (&normalized,))
            .map_err(database_error)?;
        Ok(())
    }
}

fn insert_public(transaction: &Transaction, fingerprint: &str, data: &[u8]) -> Result<()> {
    transaction
        .execute(
            "INSERT OR IGNORE INTO keys(fingerprint, public_der) VALUES (?1, ?2)",
            (fingerprint, data),
        )
        .map_err(database_error)?;
    let stored = transaction
        .query_row(
            "SELECT public_der FROM keys WHERE fingerprint = ?1",
            (fingerprint,),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map_err(database_error)?;
    if stored != data {
        return Err(Error::invalid_keyring(
            "refusing to overwrite different existing key material",
        ));
    }
    Ok(())
}

fn insert_private(transaction: &Transaction, fingerprint: &str, data: &[u8]) -> Result<()> {
    transaction
        .execute(
            "INSERT OR IGNORE INTO private_keys(fingerprint, sealed_private) VALUES (?1, ?2)",
            (fingerprint, data),
        )
        .map_err(database_error)?;
    let stored = transaction
        .query_row(
            "SELECT sealed_private FROM private_keys WHERE fingerprint = ?1",
            (fingerprint,),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map_err(database_error)?;
    if stored != data {
        return Err(Error::invalid_keyring(
            "refusing to overwrite different existing key material",
        ));
    }
    Ok(())
}

fn migrate_legacy(root: &Path, connection: &mut Connection) -> Result<()> {
    let migrated = connection
        .query_row(
            "SELECT value FROM metadata WHERE key = 'legacy-migrated'",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(database_error)?;
    match migrated.as_str() {
        "1" => return Ok(()),
        "0" => {}
        _ => return Err(Error::invalid_keyring("invalid legacy migration state")),
    }
    let has_legacy = ["public", "private", "trust", "config"]
        .iter()
        .any(|name| fs::symlink_metadata(root.join(name)).is_ok());
    if !has_legacy {
        connection
            .execute(
                "UPDATE metadata SET value = '1' WHERE key = 'legacy-migrated'",
                (),
            )
            .map_err(database_error)?;
        return Ok(());
    }

    for name in ["public", "private", "trust"] {
        secure_directory(&root.join(name), true)?;
    }
    let public_names = legacy_fingerprint_names(&root.join("public"), ".der")?;
    let private_names = legacy_fingerprint_names(&root.join("private"), ".jfc")?;
    let trust_names = legacy_fingerprint_names(&root.join("trust"), "")?;
    for fingerprint in private_names.union(&trust_names) {
        if !public_names.contains(fingerprint) {
            return Err(Error::invalid_keyring(
                "private/trust entry has no matching public key",
            ));
        }
    }

    let mut publics = Vec::new();
    for fingerprint in &public_names {
        let data = read_legacy_regular(
            &root.join("public").join(format!("{fingerprint}.der")),
            PUBLIC_CAP,
            false,
        )?;
        let public = decode_public_key(&data)?;
        if encode_public_key(&public)? != data || signing_fingerprint(&public)? != *fingerprint {
            return Err(Error::invalid_keyring(
                "public key filename/content fingerprint mismatch",
            ));
        }
        publics.push((fingerprint.clone(), data));
    }
    let mut private_keys = Vec::new();
    for fingerprint in &private_names {
        let data = read_legacy_regular(
            &root.join("private").join(format!("{fingerprint}.jfc")),
            PRIVATE_CAP,
            true,
        )?;
        if data.first() != Some(&b'{') {
            return Err(Error::invalid_keyring(
                "private key material must be a protected jfcrypt container",
            ));
        }
        validate_protected_private_key(&data)?;
        private_keys.push((fingerprint.clone(), data));
    }
    let mut trust = Vec::new();
    for fingerprint in &trust_names {
        let contents = read_legacy_regular(&root.join("trust").join(fingerprint), TRUST_CAP, true)?;
        let state = match &contents[..] {
            b"trusted\n" => 1,
            b"untrusted\n" => 0,
            _ => {
                return Err(Error::invalid_keyring(
                    "trust record is not exact trusted/untrusted state",
                ));
            }
        };
        trust.push((fingerprint.clone(), state));
    }
    let default_key = match read_legacy_regular(&root.join("config"), CONFIG_CAP, true) {
        Ok(contents) => {
            let text = std::str::from_utf8(&contents)
                .map_err(|_| Error::invalid_keyring("config is not UTF-8"))?;
            let fingerprint = text
                .strip_prefix("default-key=")
                .and_then(|value| value.strip_suffix('\n'))
                .filter(|value| !value.contains('\n'))
                .ok_or_else(|| {
                    Error::invalid_keyring("config must be exactly default-key=FULL_FINGERPRINT")
                })?;
            let normalized = normalize_signing_fingerprint(fingerprint)?;
            if !private_names.contains(&normalized) {
                return Err(Error::invalid_keyring("private signing key not found"));
            }
            Some(normalized)
        }
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };

    let transaction = connection.transaction().map_err(database_error)?;
    for (fingerprint, data) in publics {
        insert_public(&transaction, &fingerprint, &data)?;
    }
    for (fingerprint, data) in private_keys {
        insert_private(&transaction, &fingerprint, &data)?;
    }
    for (fingerprint, state) in trust {
        transaction
            .execute(
                "INSERT OR IGNORE INTO trust(fingerprint, trusted) VALUES (?1, ?2)",
                (&fingerprint, state),
            )
            .map_err(database_error)?;
        let existing = transaction
            .query_row(
                "SELECT trusted FROM trust WHERE fingerprint = ?1",
                (&fingerprint,),
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?;
        if existing != state {
            return Err(Error::invalid_keyring(
                "legacy trust conflicts with existing SQLite trust state",
            ));
        }
    }
    if let Some(fingerprint) = default_key {
        transaction
            .execute(
                "INSERT OR IGNORE INTO config(key, value) VALUES ('default-key', ?1)",
                (&fingerprint,),
            )
            .map_err(database_error)?;
        let existing = transaction
            .query_row(
                "SELECT value FROM config WHERE key = 'default-key'",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(database_error)?;
        if existing != fingerprint {
            return Err(Error::invalid_keyring(
                "legacy default-key conflicts with existing SQLite default",
            ));
        }
    }
    transaction
        .execute(
            "UPDATE metadata SET value = '1' WHERE key = 'legacy-migrated'",
            (),
        )
        .map_err(database_error)?;
    transaction.commit().map_err(database_error)?;
    Ok(())
}

fn legacy_fingerprint_names(
    directory: &Path,
    suffix: &str,
) -> Result<std::collections::BTreeSet<String>> {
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
        let _ = read_legacy_regular(
            &entry.path(),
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

fn read_legacy_regular(path: &Path, cap: usize, sensitive: bool) -> Result<Vec<u8>> {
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

fn validate_sentinel(path: &Path, expected: &[u8]) -> Result<()> {
    let contents = read_legacy_regular(path, 64, true)?;
    if contents.as_slice() != expected {
        return Err(Error::invalid_keyring(format!(
            "{} is not an exact SQLite migration sentinel",
            path.display()
        )));
    }
    Ok(())
}

fn validate_migration_sentinel(path: &Path) -> Result<()> {
    validate_sentinel(path, MIGRATION_SENTINEL_CONTENT)
}

fn validate_durable_migration_sentinel(path: &Path) -> Result<()> {
    validate_sentinel(path, DURABLE_MIGRATION_SENTINEL_CONTENT)
}

fn ensure_migration_sentinel(root: &Path) -> Result<()> {
    ensure_sentinel_file(
        &root.join(MIGRATION_SENTINEL_NAME),
        MIGRATION_SENTINEL_CONTENT,
    )
}

fn ensure_durable_migration_sentinel(root: &Path) -> Result<()> {
    ensure_sentinel_file(
        &root.join(DURABLE_MIGRATION_SENTINEL_NAME),
        DURABLE_MIGRATION_SENTINEL_CONTENT,
    )
}

fn ensure_sentinel_file(target: &Path, contents: &[u8]) -> Result<()> {
    if fs::symlink_metadata(target).is_ok() {
        return validate_sentinel(target, contents);
    }
    let counter = SENTINEL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let temporary = target.with_file_name(format!(".{name}.tmp.{}.{counter}", std::process::id()));
    let creation = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
        }
    };
    let mut file = match creation {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if fs::symlink_metadata(target).is_ok() {
                return validate_sentinel(target, contents);
            }
            return Err(error.into());
        }
        Err(error) => return Err(error.into()),
    };
    let written = (|| {
        std::io::Write::write_all(&mut file, contents)?;
        std::io::Write::flush(&mut file)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    match fs::hard_link(&temporary, target) {
        Ok(()) => {
            fs::remove_file(&temporary)?;
            validate_sentinel(target, contents)
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                validate_sentinel(target, contents)
            } else {
                Err(error.into())
            }
        }
    }
}

fn database_error(error: rusqlite::Error) -> Error {
    Error::invalid_keyring(format!("SQLite keyring error: {error}"))
}

fn lower_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ensure_database_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_database_metadata(path, &metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let creation = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                }
                #[cfg(not(unix))]
                {
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)
                }
            };
            match creation {
                Ok(_) => validate_database_metadata(path, &fs::symlink_metadata(path)?),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    validate_database_metadata(path, &fs::symlink_metadata(path)?)
                }
                Err(error) => Err(error.into()),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_database_metadata(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    if !metadata.file_type().is_file() {
        return Err(Error::invalid_keyring(format!(
            "{} is not a regular non-symlink file",
            path.display()
        )));
    }
    if metadata.len() > DATABASE_CAP {
        return Err(Error::invalid_keyring(format!(
            "{} exceeds its size cap",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::invalid_keyring(format!(
                "{} has unsafe permissions",
                path.display()
            )));
        }
    }
    Ok(())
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
                return Err(Error::invalid_keyring("keyring root may not contain '..'"));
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
                    builder.mode(0o700).create(path)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(path)
                }
            };
            if let Err(error) = creation {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preexisting_sentinel_temporary_is_not_deleted() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let target = root.join(MIGRATION_SENTINEL_NAME);
        let counter = SENTINEL_COUNTER.load(Ordering::Relaxed);
        let temporary = target.with_file_name(format!(
            ".{MIGRATION_SENTINEL_NAME}.tmp.{}.{counter}",
            std::process::id()
        ));
        fs::write(&temporary, b"pre-existing owner").unwrap();
        assert!(ensure_migration_sentinel(root).is_err());
        assert_eq!(fs::read(&temporary).unwrap(), b"pre-existing owner");
    }
}
