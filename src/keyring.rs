//! Local identity keyring: public identity bundles, independently sealed
//! private identity containers, explicit verification trust, and default
//! identity metadata.
//!
//! Each identity is one ML-DSA-87 signing keypair plus one X-Wing encryption
//! keypair. The identity fingerprint binds both public keys. Public metadata
//! operations do not require a private-key passphrase; the sealed private
//! bundle is a jfcrypt passphrase container and is validated structurally
//! before storage.

use crate::errors::{Error, Result};
use crate::identity::{
    normalize_identity_fingerprint, Identity, PublicIdentity, IDENTITY_PUBLIC_FILE_CAP,
};
use crate::keysource;
use crate::signing::{signing_fingerprint, MlDsaVerifyingKey};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Transaction, TransactionBehavior};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const PRIVATE_CAP: usize = 1024 * 1024;
const DATABASE_CAP: u64 = 64 * 1024 * 1024;
const DATABASE_NAME: &str = "keyring.sqlite";
const SCHEMA_VERSION: &str = "2";
const CONNECTION_RETRY_WINDOW: Duration = Duration::from_secs(15);
const SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    INSERT OR IGNORE INTO metadata VALUES ('schema-version', '2');
    CREATE TABLE IF NOT EXISTS identities (
        identity_id TEXT PRIMARY KEY
            CHECK(length(identity_id) = 128),
        signing_key_id TEXT NOT NULL UNIQUE
            CHECK(length(signing_key_id) = 128),
        encryption_fingerprint TEXT NOT NULL UNIQUE
            CHECK(length(encryption_fingerprint) = 32),
        public_bundle BLOB NOT NULL
            CHECK(length(public_bundle) BETWEEN 1 AND 16384),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS private_identities (
        identity_id TEXT PRIMARY KEY
            REFERENCES identities(identity_id) ON DELETE CASCADE,
        sealed_private BLOB NOT NULL
            CHECK(length(sealed_private) BETWEEN 1 AND 1048576)
    );
    CREATE TABLE IF NOT EXISTS trust (
        identity_id TEXT PRIMARY KEY
            REFERENCES identities(identity_id) ON DELETE CASCADE,
        trusted_signing INTEGER NOT NULL
            CHECK(trusted_signing IN (0, 1))
    );
    CREATE TABLE IF NOT EXISTS config (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );";

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if matches!(failure.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub identity_id: String,
    pub signing_fingerprint: String,
    pub encryption_fingerprint: String,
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
        ensure_database_file(&database_path)?;
        let connection = Connection::open(database_path).map_err(database_error)?;
        connection
            .busy_timeout(Duration::from_secs(10))
            .map_err(database_error)?;

        // First-use initialization can race with another process creating the
        // same schema. SQLite may report SQLITE_BUSY from PRAGMA journal_mode
        // without invoking the busy handler and can report a locked schema
        // while a peer's initialization statement is in flight. Retry the
        // idempotent setup within a bounded window.
        let deadline = Instant::now() + CONNECTION_RETRY_WINDOW;
        loop {
            let setup = (|| -> rusqlite::Result<()> {
                connection.execute_batch(
                    "PRAGMA foreign_keys=ON;
                     PRAGMA temp_store=MEMORY;
                     PRAGMA synchronous=FULL;",
                )?;
                let journal_mode: String =
                    connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
                if !journal_mode.eq_ignore_ascii_case("delete") {
                    let _: String =
                        connection.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
                }
                connection.execute_batch(SCHEMA_SQL)?;
                Ok(())
            })();
            match setup {
                Ok(()) => break,
                Err(error) if is_busy(&error) && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(database_error(error)),
            }
        }

        let schema_version = connection
            .query_row(
                "SELECT value FROM metadata WHERE key = 'schema-version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(database_error)?;
        if schema_version != SCHEMA_VERSION {
            return Err(Error::invalid_keyring(format!(
                "unsupported SQLite keyring schema version: {schema_version} (this build requires {SCHEMA_VERSION}; recreate the keyring database)"
            )));
        }
        Ok(connection)
    }

    pub fn ensure(&self) -> Result<()> {
        drop(self.connection()?);
        Ok(())
    }

    pub fn import_public(&self, public: &PublicIdentity) -> Result<String> {
        let canonical = public.to_json_bytes()?;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        insert_public(&transaction, public, &canonical)?;
        transaction.commit().map_err(database_error)?;
        Ok(public.fingerprint().to_string())
    }

    pub fn import_keypair(&self, public: &PublicIdentity, sealed_private: &[u8]) -> Result<String> {
        if sealed_private.len() > PRIVATE_CAP {
            return Err(Error::invalid_keyring(
                "sealed private identity exceeds size cap",
            ));
        }
        Identity::validate_sealed_private(sealed_private)?;
        let canonical = public.to_json_bytes()?;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(database_error)?;
        insert_public(&transaction, public, &canonical)?;
        insert_private(&transaction, public.fingerprint(), sealed_private)?;
        transaction.commit().map_err(database_error)?;
        Ok(public.fingerprint().to_string())
    }

    pub fn read_public(&self, identity_id: &str) -> Result<(String, PublicIdentity)> {
        let normalized = normalize_identity_fingerprint(identity_id)?;
        let connection = self.connection()?;
        let bundle: Vec<u8> = connection
            .query_row(
                "SELECT public_bundle FROM identities WHERE identity_id = ?1",
                (&normalized,),
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?
            .ok_or_else(|| Error::invalid_keyring("identity not found"))?;
        let public = PublicIdentity::parse(&bundle)?;
        validate_stored_identity(&public, &normalized, &bundle)?;
        Ok((normalized, public))
    }

    pub fn read_private(&self, identity_id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (normalized, _) = self.read_public(identity_id)?;
        let connection = self.connection()?;
        let sealed: Vec<u8> = connection
            .query_row(
                "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
                (&normalized,),
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?
            .ok_or_else(|| Error::invalid_keyring("private identity not found"))?;
        Ok(Zeroizing::new(sealed))
    }

    pub fn set_trust(&self, identity_id: &str, trusted: bool) -> Result<()> {
        let (normalized, _) = self.read_public(identity_id)?;
        let connection = self.connection()?;
        connection
            .execute(
                "INSERT INTO trust(identity_id, trusted_signing) VALUES (?1, ?2)
                 ON CONFLICT(identity_id) DO UPDATE SET trusted_signing = excluded.trusted_signing",
                (&normalized, i64::from(trusted)),
            )
            .map_err(database_error)?;
        Ok(())
    }

    /// Resolve a signature packet key ID (64-byte SHA-512 of the signing SPKI)
    /// to a trusted identity's ML-DSA verifying key.
    pub fn trusted_public_key(&self, key_id: &[u8; 64]) -> Result<MlDsaVerifyingKey> {
        let signing_key_id = lower_hex(key_id);
        let connection = self.connection()?;
        let bundle: Option<Vec<u8>> = connection
            .query_row(
                "SELECT i.public_bundle
                 FROM identities AS i
                 JOIN trust AS t ON t.identity_id = i.identity_id
                 WHERE i.signing_key_id = ?1 AND t.trusted_signing = 1",
                (&signing_key_id,),
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?;
        let bundle = bundle.ok_or_else(|| {
            Error::invalid_keyring("signing key is absent or not explicitly trusted")
        })?;
        let public = PublicIdentity::parse(&bundle)?;
        let actual = public.signing_key_id()?;
        if actual != *key_id || signing_fingerprint(public.signing_key())? != signing_key_id {
            return Err(Error::invalid_keyring(
                "trusted identity signing key does not match packet key ID",
            ));
        }
        Ok(public.signing_key().clone())
    }

    pub fn list(&self) -> Result<Vec<KeyEntry>> {
        let connection = self.connection()?;
        let orphans = connection
            .query_row(
                "SELECT
                     (SELECT COUNT(*) FROM private_identities AS p
                      LEFT JOIN identities AS i ON i.identity_id = p.identity_id
                      WHERE i.identity_id IS NULL)
                     +
                     (SELECT COUNT(*) FROM trust AS t
                      LEFT JOIN identities AS i ON i.identity_id = t.identity_id
                      WHERE i.identity_id IS NULL)",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?;
        if orphans != 0 {
            return Err(Error::invalid_keyring(
                "private/trust entry has no matching identity",
            ));
        }
        let mut statement = connection
            .prepare(
                "SELECT i.identity_id, i.signing_key_id, i.encryption_fingerprint,
                        i.public_bundle, COALESCE(t.trusted_signing, 0),
                        EXISTS(SELECT 1 FROM private_identities AS p
                               WHERE p.identity_id = i.identity_id)
                 FROM identities AS i
                 LEFT JOIN trust AS t ON t.identity_id = i.identity_id
                 ORDER BY i.identity_id",
            )
            .map_err(database_error)?;
        let mut rows = statement.query([]).map_err(database_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(database_error)? {
            let identity_id: String = row.get(0).map_err(database_error)?;
            let signing_key_id: String = row.get(1).map_err(database_error)?;
            let encryption_fingerprint: String = row.get(2).map_err(database_error)?;
            let bundle: Vec<u8> = row.get(3).map_err(database_error)?;
            let trusted = match row.get::<_, i64>(4).map_err(database_error)? {
                0 => false,
                1 => true,
                _ => {
                    return Err(Error::invalid_keyring(
                        "trust record is not exact trusted/untrusted state",
                    ));
                }
            };
            let has_private = row.get::<_, i64>(5).map_err(database_error)? != 0;
            let public = PublicIdentity::parse(&bundle)?;
            validate_stored_identity(&public, &identity_id, &bundle)?;
            if public.signing_fingerprint()? != signing_key_id
                || public.encryption_fingerprint_compact() != encryption_fingerprint
            {
                return Err(Error::invalid_keyring(
                    "identity index columns do not match public bundle",
                ));
            }
            entries.push(KeyEntry {
                identity_id,
                signing_fingerprint: signing_key_id,
                encryption_fingerprint,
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
                "SELECT value FROM config WHERE key = 'default-identity'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(database_error)?
            .map(|identity_id| normalize_identity_fingerprint(&identity_id))
            .transpose()
    }

    pub fn set_default(&self, identity_id: &str) -> Result<()> {
        let (normalized, _) = self.read_public(identity_id)?;
        self.read_private(&normalized)?;
        let connection = self.connection()?;
        connection
            .execute(
                "INSERT INTO config(key, value) VALUES ('default-identity', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (&normalized,),
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn clear_default(&self) -> Result<()> {
        let connection = self.connection()?;
        connection
            .execute("DELETE FROM config WHERE key = 'default-identity'", ())
            .map_err(database_error)?;
        Ok(())
    }

    pub fn default_identity_id(&self) -> Result<Option<String>> {
        if let Some(identity_id) = self.configured_default()? {
            self.read_private(&identity_id)?;
            Ok(Some(identity_id))
        } else {
            Ok(None)
        }
    }

    pub fn delete_private(&self, identity_id: &str) -> Result<()> {
        let (normalized, _) = self.read_public(identity_id)?;
        if self.configured_default()?.as_deref() == Some(normalized.as_str()) {
            return Err(Error::invalid_keyring(
                "clear the default key before deleting its private material",
            ));
        }
        let connection = self.connection()?;
        let removed = connection
            .execute(
                "DELETE FROM private_identities WHERE identity_id = ?1",
                (&normalized,),
            )
            .map_err(database_error)?;
        if removed != 1 {
            return Err(Error::invalid_keyring("private identity not found"));
        }
        Ok(())
    }

    pub fn delete_public(&self, identity_id: &str) -> Result<()> {
        let (normalized, _) = self.read_public(identity_id)?;
        if self.configured_default()?.as_deref() == Some(normalized.as_str()) {
            return Err(Error::invalid_keyring(
                "clear the default key before deleting its identity",
            ));
        }
        let connection = self.connection()?;
        let has_private = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM private_identities WHERE identity_id = ?1)",
                (&normalized,),
                |row| row.get::<_, i64>(0),
            )
            .map_err(database_error)?
            != 0;
        if has_private {
            return Err(Error::invalid_keyring(
                "private identity exists; use delete-key --secret «redacted-secret»",
            ));
        }
        connection
            .execute(
                "DELETE FROM identities WHERE identity_id = ?1",
                (&normalized,),
            )
            .map_err(database_error)?;
        Ok(())
    }

    /// Resolve a keyring recipient by identity fingerprint or by the
    /// colon-separated/compact 128-bit X-Wing encryption fingerprint.
    pub fn recipient_public_identity(&self, query: &str) -> Result<(String, PublicIdentity)> {
        if let Ok(identity_id) = normalize_identity_fingerprint(query) {
            return self.read_public(&identity_id);
        }
        let encryption_fingerprint = keysource::normalize_fingerprint(query)?;
        let connection = self.connection()?;
        let bundle: Option<Vec<u8>> = connection
            .query_row(
                "SELECT public_bundle FROM identities WHERE encryption_fingerprint = ?1",
                (&encryption_fingerprint,),
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?;
        let bundle =
            bundle.ok_or_else(|| Error::invalid_keyring("recipient identity not found"))?;
        let public = PublicIdentity::parse(&bundle)?;
        let identity_id = public.fingerprint().to_string();
        validate_stored_identity(&public, &identity_id, &bundle)?;
        Ok((identity_id, public))
    }

    /// Normalize and validate identity public material independent of storage.
    pub fn validate_public_bytes(data: &[u8]) -> Result<PublicIdentity> {
        if data.len() > IDENTITY_PUBLIC_FILE_CAP {
            return Err(Error::invalid_identity(format!(
                "public identity exceeds {IDENTITY_PUBLIC_FILE_CAP}-byte cap"
            )));
        }
        PublicIdentity::parse(data)
    }
}

fn lower_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_stored_identity(
    public: &PublicIdentity,
    expected_identity_id: &str,
    bundle: &[u8],
) -> Result<()> {
    if public.fingerprint() != expected_identity_id || public.to_json_bytes()?.as_slice() != bundle
    {
        return Err(Error::invalid_keyring(
            "stored identity bundle/fingerprint mismatch",
        ));
    }
    Ok(())
}

fn insert_public(
    transaction: &Transaction,
    public: &PublicIdentity,
    canonical: &[u8],
) -> Result<()> {
    let identity_id = public.fingerprint();
    let signing_key_id = public.signing_fingerprint()?;
    let encryption_fingerprint = public.encryption_fingerprint_compact();

    let existing: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT public_bundle FROM identities WHERE identity_id = ?1",
            (identity_id,),
            |row| row.get(0),
        )
        .optional()
        .map_err(database_error)?;
    if let Some(stored) = existing {
        if stored != canonical {
            return Err(Error::invalid_keyring(
                "refusing to overwrite different existing identity material",
            ));
        }
    } else {
        let conflicting: Option<String> = transaction
            .query_row(
                "SELECT identity_id FROM identities
                 WHERE signing_key_id = ?1 OR encryption_fingerprint = ?2",
                (&signing_key_id, &encryption_fingerprint),
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)?;
        if let Some(conflict) = conflicting {
            return Err(Error::invalid_keyring(format!(
                "identity key material already belongs to another identity ({conflict})"
            )));
        }
        transaction
            .execute(
                "INSERT INTO identities(identity_id, signing_key_id, encryption_fingerprint, public_bundle)
                 VALUES (?1, ?2, ?3, ?4)",
                (
                    identity_id,
                    &signing_key_id,
                    &encryption_fingerprint,
                    canonical,
                ),
            )
            .map_err(database_error)?;
    }
    Ok(())
}

fn insert_private(transaction: &Transaction, identity_id: &str, data: &[u8]) -> Result<()> {
    let existing: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT sealed_private FROM private_identities WHERE identity_id = ?1",
            (identity_id,),
            |row| row.get(0),
        )
        .optional()
        .map_err(database_error)?;
    if let Some(stored) = existing {
        if stored != data {
            return Err(Error::invalid_keyring(
                "refusing to overwrite different existing sealed private identity",
            ));
        }
    } else {
        transaction
            .execute(
                "INSERT INTO private_identities(identity_id, sealed_private) VALUES (?1, ?2)",
                (identity_id, data),
            )
            .map_err(database_error)?;
    }
    Ok(())
}

fn database_error(error: rusqlite::Error) -> Error {
    Error::invalid_keyring(format!("SQLite keyring error: {error}"))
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
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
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
