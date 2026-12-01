//! Single-host, local-filesystem scheduling storage, not execution/signing authority.
//!
//! A successful mutation means file fsync, atomic rename, then directory fsync.
//! This assumes a local filesystem implementing those operations durably; SIGKILL
//! tests exercise process crashes, not physical power loss. An I/O error after
//! rename is an indeterminate commit: reopen/read before deciding whether to retry.
//! The caller must keep the existing parent directory trusted and stable. Linux
//! procfs descriptor paths pin all cell operations to the opened root directory.

use crate::model::{ApplyOutcome, Command, TransitionError, WorkKey, WorkState};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const SCHEMA: u32 = 1;
const MAX_CELL_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESOURCE_BYTES: usize = 2048;
const MAX_ETAG_BYTES: usize = 8192;
const TEMP_PREFIX: &str = ".mm-ledger-tmp-";
const TEMP_SUFFIX: &str = ".tmp";
const LOCK_NAME: &str = ".daemon.lock";

/// Independently bound discovery subject; resource is nonempty and bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryKey {
    pub repository_id: u64,
    pub resource: String,
}

/// Opaque HTTP `ETag`, bounded and free of control characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryCursor {
    pub etag: String,
    /// Legacy ETag-only cursors are read, but never used for conditional requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<CachedResponse>,
}

/// Snapshot required to interpret a 304 without dropping pagination or subjects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedResponse {
    pub path: String,
    pub json: String,
    pub link: Option<String>,
}

/// Persist before polling so crashes and repeated invocations cannot tight-loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryPoll {
    pub not_before: u64,
}

/// Actionable refusal: repair ownership/modes/input, never silently reset state.
#[derive(Debug)]
pub enum Refusal {
    UnsafeFileType,
    WrongOwner { expected: u32, actual: u32 },
    WrongPermissions { expected: u32, actual: u32 },
    MultipleLinks,
    InvalidDiscoveryKey,
    InvalidEtag,
    InvalidCache,
    InvalidPoll,
    TooLarge { maximum: usize },
    InvalidRoot,
}

/// Persisted bytes exist but cannot be trusted as the requested ledger cell.
#[derive(Debug)]
pub enum Corruption {
    Json(serde_json::Error),
    Schema { found: u32 },
    KeyMismatch,
    FilenameMismatch,
    InvalidState(TransitionError),
    InvalidCursor,
    TooLarge { maximum: usize },
}

/// Storage failures retain operation/path context and never imply missing state.
#[derive(Debug)]
pub enum LedgerError {
    AlreadyRunning {
        path: PathBuf,
    },
    Refused {
        path: PathBuf,
        reason: Refusal,
    },
    Corrupt {
        path: PathBuf,
        reason: Corruption,
    },
    Model(TransitionError),
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// Rename succeeded, but durability acknowledgement failed. Read before retry.
    CommitIndeterminate {
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning { path } => {
                write!(f, "ledger {} is already locked by a daemon", path.display())
            }
            Self::Refused { path, reason } => {
                write!(f, "ledger refused {}: {reason:?}", path.display())
            }
            Self::Corrupt { path, reason } => {
                write!(f, "corrupt ledger cell {}: {reason:?}", path.display())
            }
            Self::Model(error) => write!(f, "ledger transition refused: {error:?}"),
            Self::Io {
                operation,
                path,
                source,
            } => write!(f, "ledger {operation} {}: {source}", path.display()),
            Self::CommitIndeterminate { path, source } => write!(
                f,
                "ledger rename succeeded but directory sync failed for {}: {source}; read before retry",
                path.display()
            ),
        }
    }
}

impl std::error::Error for LedgerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::CommitIndeterminate { source, .. } => Some(source),
            Self::Model(source)
            | Self::Corrupt {
                reason: Corruption::InvalidState(source),
                ..
            } => Some(source),
            Self::Corrupt {
                reason: Corruption::Json(source),
                ..
            } => Some(source),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkEnvelope {
    schema: u32,
    key: WorkKey,
    state: WorkState,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorEnvelope {
    schema: u32,
    key: DiscoveryKey,
    cursor: DiscoveryCursor,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PollEnvelope {
    schema: u32,
    key: DiscoveryKey,
    poll: DiscoveryPoll,
}

/// Owns a nonblocking exclusive daemon lock for its entire lifetime.
pub struct Ledger {
    root: PathBuf,
    directory: File,
    // Never unlink this file: replacing its inode would defeat lifetime exclusion.
    lock: File,
    uid: u32,
    #[cfg(test)]
    hook: Option<Box<dyn FnMut(Checkpoint) -> io::Result<()>>>,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        // fork/dup aliases can outlive this descriptor; close alone need not
        // release its open-description lock. Never unlink the shared inode.
        // Drop cannot return an unlock error; descriptor close is the fallback.
        let _ = self.lock.unlock();
    }
}

impl Ledger {
    /// Opens or creates only the final private directory under an existing parent.
    ///
    /// # Errors
    /// Returns `AlreadyRunning` for a competing owner, `Refused` for unsafe files,
    /// or contextual `Io` for filesystem failures. No existing modes are repaired.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let requested = path.as_ref();
        // Strip trailing slashes so O_NOFOLLOW protects the final component.
        let root = requested.parent().unwrap_or_else(|| Path::new(".")).join(
            requested
                .file_name()
                .ok_or_else(|| refused(requested, Refusal::InvalidRoot))?,
        );
        let parent = root
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if root.file_name().is_none() {
            return Err(refused(&root, Refusal::InvalidRoot));
        }
        let parent_handle = open_directory(parent)?;
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => {
                return Err(io_error(
                    "create private root beneath existing parent",
                    &root,
                    e,
                ));
            }
        }
        let directory = open_directory(&root)?;
        // A pre-created systemd StateDirectory may have a non-writable parent.
        // Establish the effective UID inside the pinned root, not that parent.
        let owner_probe = tempfile::tempfile_in(descriptor_path(&directory))
            .map_err(|e| io_error("establish caller ownership", &root, e))?;
        let uid = owner_probe
            .metadata()
            .map_err(|e| io_error("stat caller ownership", &root, e))?
            .uid();
        check_metadata(
            &root,
            &directory
                .metadata()
                .map_err(|e| io_error("stat root", &root, e))?,
            uid,
            true,
        )?;
        // Also finish durability if an earlier opener died just after mkdir.
        parent_handle
            .sync_all()
            .map_err(|e| io_error("sync root parent", parent, e))?;
        let pinned = descriptor_path(&directory);
        let lock_path = pinned.join(LOCK_NAME);
        let lock = secure_open(&lock_path, true)?;
        check_metadata(
            &root.join(LOCK_NAME),
            &lock
                .metadata()
                .map_err(|e| io_error("stat daemon lock", &root, e))?,
            uid,
            false,
        )?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => {
                return Err(LedgerError::AlreadyRunning { path: root });
            }
            Err(TryLockError::Error(e)) => return Err(io_error("lock daemon", &root, e)),
        }
        let ledger = Self {
            root,
            directory,
            lock,
            uid,
            #[cfg(test)]
            hook: None,
        };
        ledger.clean_orphans()?;
        Ok(ledger)
    }

    /// Reads a validated snapshot; only an absent cell yields an empty state.
    ///
    /// # Errors
    /// Returns model-key refusal, corruption, unsafe-file refusal, or I/O errors.
    pub fn read(&self, key: &WorkKey) -> Result<WorkState, LedgerError> {
        key.validate().map_err(LedgerError::Model)?;
        let name = cell_name("work", key)?;
        let Some(envelope) = self.load::<WorkEnvelope>(&name)? else {
            return WorkState::new(key.clone()).map_err(LedgerError::Model);
        };
        self.check_schema(&name, envelope.schema)?;
        if &envelope.key != key || envelope.state.key() != key {
            return Err(self.corrupt(&name, Corruption::KeyMismatch));
        }
        envelope
            .state
            .validate()
            .map_err(|e| self.corrupt(&name, Corruption::InvalidState(e)))?;
        Ok(envelope.state)
    }

    /// Applies one pure transition and durably publishes changed state.
    ///
    /// # Errors
    /// Model refusals and pre-rename errors leave the old snapshot intact.
    /// `CommitIndeterminate` means rename succeeded but directory sync failed.
    pub fn apply(&mut self, key: &WorkKey, command: Command) -> Result<ApplyOutcome, LedgerError> {
        let mut state = self.read(key)?;
        let outcome = state.apply(command).map_err(LedgerError::Model)?;
        if outcome.changed {
            state.validate().map_err(LedgerError::Model)?;
            self.publish(
                &cell_name("work", key)?,
                &WorkEnvelope {
                    schema: SCHEMA,
                    key: key.clone(),
                    state,
                },
            )?;
        }
        Ok(outcome)
    }

    /// Reads the independently bound cursor, or `None` only when absent.
    ///
    /// # Errors
    /// Returns invalid-input refusal, corrupt envelope, unsafe-file or I/O errors.
    pub fn cursor(&self, key: &DiscoveryKey) -> Result<Option<DiscoveryCursor>, LedgerError> {
        validate_discovery_key(key).map_err(|reason| refused(&self.root, reason))?;
        let name = cell_name("cursor", key)?;
        let Some(envelope) = self.load::<CursorEnvelope>(&name)? else {
            return Ok(None);
        };
        self.check_schema(&name, envelope.schema)?;
        if &envelope.key != key {
            return Err(self.corrupt(&name, Corruption::KeyMismatch));
        }
        validate_cursor(&envelope.cursor)
            .map_err(|_| self.corrupt(&name, Corruption::InvalidCursor))?;
        Ok(Some(envelope.cursor))
    }

    /// Durably replaces a valid cursor; work must be committed before calling.
    ///
    /// # Errors
    /// Refuses invalid input or corrupt old cells. Post-rename sync failure is
    /// `CommitIndeterminate`; other filesystem failures retain their operation.
    pub fn set_cursor(
        &mut self,
        key: &DiscoveryKey,
        cursor: DiscoveryCursor,
    ) -> Result<(), LedgerError> {
        validate_discovery_key(key).map_err(|reason| refused(&self.root, reason))?;
        validate_cursor(&cursor).map_err(|reason| refused(&self.root, reason))?;
        // Do not silently replace an existing corrupt, unsafe, or wrongly bound cell.
        self.cursor(key)?;
        self.publish(
            &cell_name("cursor", key)?,
            &CursorEnvelope {
                schema: SCHEMA,
                key: key.clone(),
                cursor,
            },
        )
    }

    /// Read a durable per-repository minimum interval/backoff.
    ///
    /// # Errors
    /// Refuses corrupt or incorrectly bound cells instead of resetting backoff.
    pub fn poll(&self, key: &DiscoveryKey) -> Result<Option<DiscoveryPoll>, LedgerError> {
        validate_discovery_key(key).map_err(|reason| refused(&self.root, reason))?;
        let name = cell_name("poll", key)?;
        let Some(envelope) = self.load::<PollEnvelope>(&name)? else {
            return Ok(None);
        };
        self.check_schema(&name, envelope.schema)?;
        if &envelope.key != key {
            return Err(self.corrupt(&name, Corruption::KeyMismatch));
        }
        validate_poll(&envelope.poll)
            .map_err(|_| self.corrupt(&name, Corruption::InvalidCursor))?;
        Ok(Some(envelope.poll))
    }

    /// Persist admission cooldown before any network request.
    ///
    /// # Errors
    /// Same durable publication and indeterminate-commit rules as work cells.
    pub fn set_poll(&mut self, key: &DiscoveryKey, poll: DiscoveryPoll) -> Result<(), LedgerError> {
        validate_discovery_key(key).map_err(|reason| refused(&self.root, reason))?;
        validate_poll(&poll).map_err(|reason| refused(&self.root, reason))?;
        self.poll(key)?;
        self.publish(
            &cell_name("poll", key)?,
            &PollEnvelope {
                schema: SCHEMA,
                key: key.clone(),
                poll,
            },
        )
    }

    /// Enumerates validated work subjects, including closed and in-flight work.
    /// Only one full state is resident at a time; cursors and tempfiles are ignored.
    ///
    /// # Errors
    /// Returns corruption for invalid envelopes or digest/name mismatches, and
    /// contextual refusal/I/O failures rather than hiding an unreadable subject.
    pub fn work_keys(&self) -> Result<Vec<WorkKey>, LedgerError> {
        let mut keys = Vec::new();
        for entry in
            fs::read_dir(self.pinned()).map_err(|e| io_error("enumerate work", &self.root, e))?
        {
            let entry = entry.map_err(|e| io_error("read work entry", &self.root, e))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with("work-")
                || Path::new(name).extension().is_none_or(|ext| ext != "json")
            {
                continue;
            }
            let envelope = self.load::<WorkEnvelope>(name)?.ok_or_else(|| {
                io_error(
                    "enumerated work disappeared",
                    &self.root.join(name),
                    io::Error::from(io::ErrorKind::NotFound),
                )
            })?;
            self.check_schema(name, envelope.schema)?;
            if cell_name("work", &envelope.key)? != name {
                return Err(self.corrupt(name, Corruption::FilenameMismatch));
            }
            if envelope.state.key() != &envelope.key {
                return Err(self.corrupt(name, Corruption::KeyMismatch));
            }
            envelope
                .state
                .validate()
                .map_err(|e| self.corrupt(name, Corruption::InvalidState(e)))?;
            keys.push(envelope.key);
        }
        Ok(keys)
    }

    fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, LedgerError> {
        let path = self.pinned().join(name);
        let file = match secure_open(&path, false) {
            Ok(file) => file,
            Err(LedgerError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let metadata = file
            .metadata()
            .map_err(|e| io_error("stat cell", &path, e))?;
        check_metadata(&path, &metadata, self.uid, false)?;
        if metadata.len() > MAX_CELL_BYTES as u64 {
            return Err(self.corrupt(
                name,
                Corruption::TooLarge {
                    maximum: MAX_CELL_BYTES,
                },
            ));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).map_err(|_| {
            self.corrupt(
                name,
                Corruption::TooLarge {
                    maximum: MAX_CELL_BYTES,
                },
            )
        })?);
        file.take(MAX_CELL_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error("read cell", &path, e))?;
        if bytes.len() > MAX_CELL_BYTES {
            return Err(self.corrupt(
                name,
                Corruption::TooLarge {
                    maximum: MAX_CELL_BYTES,
                },
            ));
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| self.corrupt(name, Corruption::Json(e)))
    }

    fn publish<T: Serialize>(&mut self, name: &str, value: &T) -> Result<(), LedgerError> {
        let mut bytes = BoundedBytes(Vec::new(), false);
        serde_json::to_writer(&mut bytes, value).map_err(|e| {
            if bytes.1 {
                refused(
                    &self.root.join(name),
                    Refusal::TooLarge {
                        maximum: MAX_CELL_BYTES,
                    },
                )
            } else {
                io_error("serialize cell", &self.root.join(name), io::Error::other(e))
            }
        })?;
        let pinned = self.pinned();
        let mut temp = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .suffix(TEMP_SUFFIX)
            .rand_bytes(16)
            .tempfile_in(&pinned)
            .map_err(|e| io_error("create unique cell tempfile", &self.root, e))?;
        check_metadata(
            temp.path(),
            &temp
                .as_file()
                .metadata()
                .map_err(|e| io_error("stat tempfile", &self.root, e))?,
            self.uid,
            false,
        )?;
        temp.write_all(&bytes.0)
            .map_err(|e| io_error("write tempfile", temp.path(), e))?;
        temp.as_file()
            .sync_all()
            .map_err(|e| io_error("sync cell tempfile", temp.path(), e))?;
        #[cfg(test)]
        self.checkpoint(Checkpoint::FileSynced)?;
        #[cfg(test)]
        self.checkpoint(Checkpoint::BeforeRename)?;
        temp.persist(pinned.join(name))
            .map_err(|e| io_error("rename cell", &self.root.join(name), e.error))?;
        #[cfg(test)]
        self.checkpoint(Checkpoint::AfterRename)
            .map_err(|error| match error {
                LedgerError::Io { source, .. } => LedgerError::CommitIndeterminate {
                    path: self.root.join(name),
                    source,
                },
                other => other,
            })?;
        self.directory
            .sync_all()
            .map_err(|source| LedgerError::CommitIndeterminate {
                path: self.root.join(name),
                source,
            })?;
        #[cfg(test)]
        self.checkpoint(Checkpoint::AfterDirectorySync)?;
        Ok(())
    }

    fn pinned(&self) -> PathBuf {
        descriptor_path(&self.directory)
    }
    fn corrupt(&self, name: &str, reason: Corruption) -> LedgerError {
        LedgerError::Corrupt {
            path: self.root.join(name),
            reason,
        }
    }
    fn check_schema(&self, name: &str, found: u32) -> Result<(), LedgerError> {
        if found == SCHEMA {
            Ok(())
        } else {
            Err(self.corrupt(name, Corruption::Schema { found }))
        }
    }

    fn clean_orphans(&self) -> Result<(), LedgerError> {
        let mut removed = false;
        for entry in fs::read_dir(self.pinned())
            .map_err(|e| io_error("list orphan tempfiles", &self.root, e))?
        {
            let entry = entry.map_err(|e| io_error("read orphan entry", &self.root, e))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(random) = name
                .strip_prefix(TEMP_PREFIX)
                .and_then(|s| s.strip_suffix(TEMP_SUFFIX))
            else {
                continue;
            };
            if random.len() != 16 || !random.bytes().all(|b| b.is_ascii_alphanumeric()) {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())
                .map_err(|e| io_error("stat orphan tempfile", &entry.path(), e))?;
            check_metadata(&entry.path(), &metadata, self.uid, false)?;
            fs::remove_file(entry.path())
                .map_err(|e| io_error("remove orphan tempfile", &entry.path(), e))?;
            removed = true;
        }
        if removed {
            self.directory
                .sync_all()
                .map_err(|e| io_error("sync orphan cleanup", &self.root, e))?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn checkpoint(&mut self, point: Checkpoint) -> Result<(), LedgerError> {
        if let Some(hook) = &mut self.hook {
            hook(point).map_err(|e| io_error("test checkpoint", &self.root, e))?;
        }
        Ok(())
    }
}

fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
fn refused(path: &Path, reason: Refusal) -> LedgerError {
    LedgerError::Refused {
        path: path.to_path_buf(),
        reason,
    }
}
fn io_error(operation: &'static str, path: &Path, source: io::Error) -> LedgerError {
    LedgerError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}
fn open_directory(path: &Path) -> Result<File, LedgerError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) {
                refused(path, Refusal::UnsafeFileType)
            } else {
                io_error("open directory", path, e)
            }
        })
}
fn secure_open(path: &Path, create: bool) -> Result<File, LedgerError> {
    OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                refused(path, Refusal::UnsafeFileType)
            } else {
                io_error("open private file", path, e)
            }
        })
}
fn check_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    uid: u32,
    directory: bool,
) -> Result<(), LedgerError> {
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(refused(path, Refusal::UnsafeFileType));
    }
    if metadata.uid() != uid {
        return Err(refused(
            path,
            Refusal::WrongOwner {
                expected: uid,
                actual: metadata.uid(),
            },
        ));
    }
    let expected = if directory { 0o700 } else { 0o600 };
    let actual = metadata.mode() & 0o7777;
    if actual != expected {
        return Err(refused(
            path,
            Refusal::WrongPermissions { expected, actual },
        ));
    }
    if !directory && metadata.nlink() != 1 {
        return Err(refused(path, Refusal::MultipleLinks));
    }
    Ok(())
}
fn cell_name<T: Serialize>(kind: &str, key: &T) -> Result<String, LedgerError> {
    let bytes = serde_json::to_vec(key)
        .map_err(|e| io_error("serialize key", Path::new(kind), io::Error::other(e)))?;
    let hash = Sha256::digest(bytes);
    Ok(format!("{kind}-{hash:x}.json"))
}
fn validate_discovery_key(key: &DiscoveryKey) -> Result<(), Refusal> {
    if key.repository_id == 0
        || key.resource.is_empty()
        || key.resource.len() > MAX_RESOURCE_BYTES
        || key.resource.trim() != key.resource
        || key.resource.chars().any(char::is_control)
    {
        Err(Refusal::InvalidDiscoveryKey)
    } else {
        Ok(())
    }
}
fn validate_cursor(cursor: &DiscoveryCursor) -> Result<(), Refusal> {
    if cursor.etag.is_empty()
        || cursor.etag.len() > MAX_ETAG_BYTES
        || cursor.etag.chars().any(char::is_control)
    {
        return Err(Refusal::InvalidEtag);
    }
    if let Some(response) = &cursor.response
        && (response.path.is_empty()
            || response.path.len() > MAX_RESOURCE_BYTES
            || response.path.chars().any(char::is_control)
            || response.json.len() > 1_048_576
            || response.link.as_ref().is_some_and(|link| {
                link.len() > MAX_ETAG_BYTES || link.chars().any(char::is_control)
            }))
    {
        return Err(Refusal::InvalidCache);
    }
    Ok(())
}

fn validate_poll(poll: &DiscoveryPoll) -> Result<(), Refusal> {
    if poll.not_before > 253_402_300_799 {
        Err(Refusal::InvalidPoll)
    } else {
        Ok(())
    }
}
struct BoundedBytes(Vec<u8>, bool);
impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_CELL_BYTES - self.0.len() {
            self.1 = true;
            return Err(io::Error::other("cell exceeds size bound"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checkpoint {
    FileSynced,
    BeforeRename,
    AfterRename,
    AfterDirectorySync,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AttemptHandle, Completion, EventStream, Occurrence, WorkDescriptor};
    use std::cell::RefCell;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command as ProcessCommand, Stdio};
    use std::rc::Rc;

    fn work_key(number: u64) -> WorkKey {
        WorkKey {
            repository_id: 1,
            lane: "test".into(),
            stream: EventStream::PullRequest { number },
        }
    }

    fn cursor_key() -> DiscoveryKey {
        DiscoveryKey {
            repository_id: 1,
            resource: "/repos/example/project/pulls".into(),
        }
    }

    fn descriptor(head: char) -> WorkDescriptor {
        WorkDescriptor {
            repository: "example/project".into(),
            base_ref: "refs/heads/main".into(),
            base: "a".repeat(40),
            head: head.to_string().repeat(40),
            tree: "c".repeat(40),
            policy_digest: "d".repeat(64),
            input_digest: "e".repeat(64),
            launcher_identity: "example-launcher-v1".into(),
        }
    }

    fn observe(generation: u64, head: char) -> Command {
        Command::Observe {
            generation,
            descriptor: descriptor(head),
        }
    }

    fn etag(value: &str) -> DiscoveryCursor {
        DiscoveryCursor {
            etag: value.into(),
            response: None,
        }
    }

    fn private_write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn restart_preserves_independent_work_and_cursor_cells() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let mut ledger = Ledger::open(&root).unwrap();
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            ledger.read(&work_key(1)).unwrap(),
            WorkState::new(work_key(1)).unwrap()
        );
        assert!(ledger.cursor(&cursor_key()).unwrap().is_none());
        ledger.apply(&work_key(1), observe(1, 'b')).unwrap();
        ledger.apply(&work_key(2), observe(1, 'f')).unwrap();
        ledger.set_cursor(&cursor_key(), etag("W/\"v1\"")).unwrap();
        let first = ledger.read(&work_key(1)).unwrap();
        let second = ledger.read(&work_key(2)).unwrap();
        for entry in fs::read_dir(&root).unwrap() {
            assert_eq!(entry.unwrap().metadata().unwrap().mode() & 0o777, 0o600);
        }
        drop(ledger);
        let ledger = Ledger::open(&root).unwrap();
        assert_eq!(ledger.read(&work_key(1)).unwrap(), first);
        assert_eq!(ledger.read(&work_key(2)).unwrap(), second);
        assert_eq!(
            ledger.cursor(&cursor_key()).unwrap(),
            Some(etag("W/\"v1\""))
        );
    }

    #[test]
    fn lock_is_exclusive_until_owner_drops() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let ledger = Ledger::open(&root).unwrap();
        assert!(matches!(
            Ledger::open(&root),
            Err(LedgerError::AlreadyRunning { .. })
        ));
        drop(ledger);
        assert!(Ledger::open(&root).is_ok());
    }

    #[test]
    fn dropped_daemon_unlocks_despite_an_inherited_descriptor_alias() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let ledger = Ledger::open(&root).unwrap();
        // dup/fork aliases share the lock's open file description.
        let inherited = ledger.lock.try_clone().unwrap();
        drop(ledger);
        let reopened = Ledger::open(&root);
        drop(inherited);
        assert!(
            reopened.is_ok(),
            "old descriptor alias retained the lock: {:?}",
            reopened.err()
        );
    }

    #[test]
    fn precreated_state_directory_needs_no_parent_write_access() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let opened = Ledger::open(&root);
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            opened.is_ok(),
            "pre-created StateDirectory must open: {:?}",
            opened.err()
        );
    }

    #[test]
    fn missing_malformed_schema_key_and_invalid_state_are_distinct() {
        let parent = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(parent.path().join("ledger")).unwrap();
        let key = work_key(1);
        let path = ledger.root.join(cell_name("work", &key).unwrap());
        assert!(ledger.read(&key).is_ok());
        private_write(&path, b"{");
        assert!(matches!(
            ledger.read(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::Json(_),
                ..
            })
        ));
        fs::remove_file(&path).unwrap();
        ledger.apply(&key, observe(1, 'b')).unwrap();
        let original = fs::read(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["schema"] = 99.into();
        private_write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(matches!(
            ledger.read(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::Schema { found: 99 },
                ..
            })
        ));
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["key"]["repository_id"] = 2.into();
        private_write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(matches!(
            ledger.read(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::KeyMismatch,
                ..
            })
        ));
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["unexpected"] = true.into();
        private_write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(matches!(
            ledger.read(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::Json(_),
                ..
            })
        ));
        private_write(&path, &original);
        assert!(matches!(
            ledger.apply(&key, observe(0, 'f')),
            Err(LedgerError::Model(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn refuses_unsafe_paths_modes_and_missing_parent() {
        let parent = tempfile::tempdir().unwrap();
        assert!(matches!(
            Ledger::open(parent.path().join("missing").join("ledger")),
            Err(LedgerError::Io { .. })
        ));
        let root = parent.path().join("ledger");
        let mut ledger = Ledger::open(&root).unwrap();
        ledger.set_cursor(&cursor_key(), etag("\"old\"")).unwrap();
        let cell = root.join(cell_name("cursor", &cursor_key()).unwrap());
        fs::set_permissions(&cell, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ledger.cursor(&cursor_key()),
            Err(LedgerError::Refused {
                reason: Refusal::WrongPermissions { .. },
                ..
            })
        ));
        fs::remove_file(&cell).unwrap();
        symlink(parent.path().join("absent"), &cell).unwrap();
        assert!(matches!(
            ledger.cursor(&cursor_key()),
            Err(LedgerError::Refused {
                reason: Refusal::UnsafeFileType,
                ..
            })
        ));
        assert!(ledger.set_cursor(&cursor_key(), etag("\"new\"")).is_err());
        drop(ledger);
        let alias = parent.path().join("alias");
        symlink(&root, &alias).unwrap();
        assert!(matches!(
            Ledger::open(&alias),
            Err(LedgerError::Refused { .. })
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            Ledger::open(&root),
            Err(LedgerError::Refused {
                reason: Refusal::WrongPermissions { .. },
                ..
            })
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(root.join(LOCK_NAME)).unwrap();
        symlink(parent.path().join("no-lock"), root.join(LOCK_NAME)).unwrap();
        assert!(matches!(
            Ledger::open(&root),
            Err(LedgerError::Refused { .. })
        ));
    }

    #[test]
    fn cursor_binding_bounds_and_corruption_never_overwrite_old_state() {
        let parent = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(parent.path().join("ledger")).unwrap();
        let key = cursor_key();
        ledger.set_cursor(&key, etag("\"old\"")).unwrap();
        let path = ledger.root.join(cell_name("cursor", &key).unwrap());
        let old = fs::read(&path).unwrap();
        for invalid in [
            String::new(),
            "x".repeat(MAX_ETAG_BYTES + 1),
            "bad\netag".into(),
        ] {
            assert!(matches!(
                ledger.set_cursor(&key, etag(&invalid)),
                Err(LedgerError::Refused {
                    reason: Refusal::InvalidEtag,
                    ..
                })
            ));
            assert_eq!(fs::read(&path).unwrap(), old);
        }
        let mut wrong: serde_json::Value = serde_json::from_slice(&old).unwrap();
        wrong["key"]["resource"] = "/other".into();
        private_write(&path, &serde_json::to_vec(&wrong).unwrap());
        assert!(matches!(
            ledger.cursor(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::KeyMismatch,
                ..
            })
        ));
        assert!(ledger.set_cursor(&key, etag("\"new\"")).is_err());
        private_write(&path, &vec![b' '; MAX_CELL_BYTES + 1]);
        assert!(matches!(
            ledger.cursor(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::TooLarge { .. },
                ..
            })
        ));
        let bad_key = DiscoveryKey {
            repository_id: 1,
            resource: "x".repeat(MAX_RESOURCE_BYTES + 1),
        };
        assert!(matches!(
            ledger.cursor(&bad_key),
            Err(LedgerError::Refused {
                reason: Refusal::InvalidDiscoveryKey,
                ..
            })
        ));
    }

    #[test]
    fn file_sync_precedes_rename_and_directory_sync_and_precommit_errors_preserve_old() {
        let parent = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(parent.path().join("ledger")).unwrap();
        let key = cursor_key();
        ledger.set_cursor(&key, etag("\"old\"")).unwrap();
        let points = Rc::new(RefCell::new(Vec::new()));
        let captured = Rc::clone(&points);
        let visible = ledger.root.join(cell_name("cursor", &key).unwrap());
        ledger.hook = Some(Box::new(move |point| {
            let value: CursorEnvelope =
                serde_json::from_slice(&fs::read(&visible).unwrap()).unwrap();
            let expected = if matches!(point, Checkpoint::FileSynced | Checkpoint::BeforeRename) {
                "\"old\""
            } else {
                "\"new\""
            };
            assert_eq!(value.cursor.etag, expected);
            captured.borrow_mut().push(point);
            Ok(())
        }));
        ledger.set_cursor(&key, etag("\"new\"")).unwrap();
        assert_eq!(
            *points.borrow(),
            [
                Checkpoint::FileSynced,
                Checkpoint::BeforeRename,
                Checkpoint::AfterRename,
                Checkpoint::AfterDirectorySync
            ]
        );
        ledger.hook = Some(Box::new(|point| {
            if point == Checkpoint::BeforeRename {
                Err(io::Error::other("injected precommit failure"))
            } else {
                Ok(())
            }
        }));
        assert!(matches!(
            ledger.set_cursor(&key, etag("\"failed\"")),
            Err(LedgerError::Io { .. })
        ));
        assert_eq!(ledger.cursor(&key).unwrap(), Some(etag("\"new\"")));
    }

    #[test]
    fn orphan_cleanup_is_narrow_and_requires_lock() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let ledger = Ledger::open(&root).unwrap();
        let orphan = root.join(format!("{TEMP_PREFIX}{}{}", "a".repeat(16), TEMP_SUFFIX));
        private_write(&orphan, b"partial");
        let unrelated = root.join(".mm-ledger-tmp-user.tmp");
        private_write(&unrelated, b"keep");
        assert!(matches!(
            Ledger::open(&root),
            Err(LedgerError::AlreadyRunning { .. })
        ));
        assert!(orphan.exists());
        drop(ledger);
        let _ledger = Ledger::open(&root).unwrap();
        assert!(!orphan.exists());
        assert!(unrelated.exists());
    }

    fn handle() -> AttemptHandle {
        AttemptHandle {
            host: "executor-host".into(),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            unit: "example-attempt.service".into(),
            invocation_id: "a".repeat(32),
            attempt: 1,
        }
    }

    fn operation_key(operation: &str) -> WorkKey {
        if operation == "occurrence" {
            WorkKey {
                repository_id: 1,
                lane: "test".into(),
                stream: EventStream::Schedule {
                    name: "weekly".into(),
                },
            }
        } else {
            work_key(1)
        }
    }

    fn operation_command(operation: &str) -> Command {
        match operation {
            "start" => Command::ClaimStart {
                generation: 1,
                descriptor: descriptor('b'),
                handle: handle(),
            },
            "close" => Command::Complete {
                generation: 1,
                handle: handle(),
                completion: Completion::NotRun,
            },
            "occurrence" => Command::AdmitOccurrence {
                generation: 2,
                descriptor: descriptor('f'),
                occurrence: Occurrence {
                    name: "weekly".into(),
                    unix_seconds_utc: 1_800_000_000,
                },
            },
            _ => observe(2, 'f'),
        }
    }

    #[test]
    fn enumeration_validates_digest_and_retains_closed_subjects() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let mut ledger = Ledger::open(&root).unwrap();
        ledger.apply(&work_key(1), observe(1, 'b')).unwrap();
        ledger.apply(&work_key(2), observe(1, 'f')).unwrap();
        ledger
            .apply(
                &work_key(2),
                Command::Close {
                    reason: crate::model::CancellationReason::DeEnrolled,
                },
            )
            .unwrap();
        ledger
            .set_cursor(&cursor_key(), etag("\"cursor\""))
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&root).unwrap();
        let keys = ledger.work_keys().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&work_key(1)) && keys.contains(&work_key(2)));
        let original = root.join(cell_name("work", &work_key(1)).unwrap());
        fs::rename(
            &original,
            root.join(format!("work-{}.json", "0".repeat(64))),
        )
        .unwrap();
        assert!(matches!(
            ledger.work_keys(),
            Err(LedgerError::Corrupt {
                reason: Corruption::FilenameMismatch,
                ..
            })
        ));
    }

    #[test]
    fn invalid_loaded_state_and_oversized_publication_are_refused() {
        let parent = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(parent.path().join("ledger")).unwrap();
        let key = work_key(1);
        ledger.apply(&key, observe(1, 'b')).unwrap();
        let name = cell_name("work", &key).unwrap();
        let path = ledger.root.join(&name);
        let old = fs::read(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&old).unwrap();
        value["state"]["version"] = 0.into();
        private_write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(matches!(
            ledger.read(&key),
            Err(LedgerError::Corrupt {
                reason: Corruption::InvalidState(_),
                ..
            })
        ));
        private_write(&path, &old);
        assert!(matches!(
            ledger.publish(&name, &"x".repeat(MAX_CELL_BYTES)),
            Err(LedgerError::Refused {
                reason: Refusal::TooLarge { .. },
                ..
            })
        ));
        assert_eq!(fs::read(&path).unwrap(), old);
    }

    #[test]
    fn postrename_failure_reports_indeterminate_publication() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("ledger");
        let mut ledger = Ledger::open(&root).unwrap();
        ledger.set_cursor(&cursor_key(), etag("\"old\"")).unwrap();
        ledger.hook = Some(Box::new(|point| {
            if point == Checkpoint::AfterRename {
                Err(io::Error::other("injected failure before directory sync"))
            } else {
                Ok(())
            }
        }));
        assert!(matches!(
            ledger.set_cursor(&cursor_key(), etag("\"new\"")),
            Err(LedgerError::CommitIndeterminate { .. })
        ));
        drop(ledger);
        assert_eq!(
            Ledger::open(&root).unwrap().cursor(&cursor_key()).unwrap(),
            Some(etag("\"new\""))
        );
    }

    // Each parent invokes this exact fixture in a fresh test process. Its hook
    // acknowledges a completed checkpoint, then blocks on a pipe until SIGKILL.
    // No elapsed-time guess determines crash placement.
    #[test]
    #[ignore = "subprocess fixture invoked by crash_checkpoints"]
    fn crash_child() {
        let Some(root) = std::env::var_os("MM_TEST_LEDGER_ROOT") else {
            return;
        };
        let point = std::env::var("MM_TEST_CRASH_POINT").unwrap();
        let operation = std::env::var("MM_TEST_OPERATION").unwrap();
        let mut ledger = Ledger::open(root).unwrap();
        ledger.hook = Some(Box::new(move |actual| {
            if format!("{actual:?}") == point {
                println!("CHECKPOINT {actual:?}");
                io::stdout().flush().unwrap();
                let mut byte = [0];
                io::stdin().read_exact(&mut byte).unwrap();
                panic!("parent must kill child instead of releasing checkpoint");
            }
            Ok(())
        }));
        if operation == "cursor" {
            ledger.set_cursor(&cursor_key(), etag("\"new\"")).unwrap();
        } else {
            ledger
                .apply(&operation_key(&operation), operation_command(&operation))
                .unwrap();
        }
        panic!("requested crash checkpoint not reached");
    }

    #[test]
    fn crash_checkpoints() {
        for operation in ["cursor", "work", "start", "close", "occurrence"] {
            for point in [
                Checkpoint::BeforeRename,
                Checkpoint::AfterRename,
                Checkpoint::AfterDirectorySync,
            ] {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("ledger");
                let mut ledger = Ledger::open(&root).unwrap();
                let key = operation_key(operation);
                if operation == "occurrence" {
                    ledger
                        .apply(
                            &key,
                            Command::AdmitOccurrence {
                                generation: 1,
                                descriptor: descriptor('b'),
                                occurrence: Occurrence {
                                    name: "weekly".into(),
                                    unix_seconds_utc: 1_799_000_000,
                                },
                            },
                        )
                        .unwrap();
                } else {
                    ledger.apply(&key, observe(1, 'b')).unwrap();
                }
                if operation == "close" {
                    ledger.apply(&key, operation_command("start")).unwrap();
                }
                ledger.set_cursor(&cursor_key(), etag("\"old\"")).unwrap();
                let old_work = ledger.read(&key).unwrap();
                let mut new_work = old_work.clone();
                if operation != "cursor" {
                    new_work.apply(operation_command(operation)).unwrap();
                }
                drop(ledger);
                let mut child = ProcessCommand::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "storage::tests::crash_child",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("MM_TEST_LEDGER_ROOT", &root)
                    .env("MM_TEST_CRASH_POINT", format!("{point:?}"))
                    .env("MM_TEST_OPERATION", operation)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap();
                let mut output = BufReader::new(child.stdout.take().unwrap());
                let expected_line = format!("CHECKPOINT {point:?}");
                loop {
                    let mut line = String::new();
                    assert_ne!(
                        output.read_line(&mut line).unwrap(),
                        0,
                        "child exited before checkpoint"
                    );
                    if line.trim() == expected_line {
                        break;
                    }
                }
                assert!(matches!(
                    Ledger::open(&root),
                    Err(LedgerError::AlreadyRunning { .. })
                ));
                child.kill().unwrap(); // std uses SIGKILL on Unix.
                assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
                let ledger = Ledger::open(&root).unwrap();
                let before = point == Checkpoint::BeforeRename;
                assert_eq!(
                    ledger.read(&key).unwrap(),
                    if operation != "cursor" && !before {
                        new_work
                    } else {
                        old_work
                    }
                );
                assert_eq!(
                    ledger.cursor(&cursor_key()).unwrap(),
                    Some(etag(if operation == "cursor" && !before {
                        "\"new\""
                    } else {
                        "\"old\""
                    }))
                );
                assert!(!fs::read_dir(&root).unwrap().any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(TEMP_PREFIX)
                }));
            }
        }
    }
}
