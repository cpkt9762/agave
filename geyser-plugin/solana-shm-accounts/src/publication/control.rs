//! Control region mmap (`LSBCTRL2`) and local Unix `SOCK_STREAM` IPC / Pin protocol (§2.1.1, §2.1.7, §2.2.2).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use memmap2::{Mmap, MmapMut};

use crate::publication::codec::{
    decode_limits, decode_source, encode_source, is_all_zero, read_array, read_u16, read_u32,
    read_u64,
};
use crate::publication::error::{Invalidation, IpcErrorCode, PublicationError};
use crate::publication::identity::{SourceRecord, domain_hash, encode_limits_bytes, schema_id};
use crate::publication::layout::{
    CTRL_HEADER_LEN, CTRL_MAGIC, ControlState, FORMAT_MAJOR, FORMAT_MINOR,
    HARD_LIMIT_MANIFEST_KEYS, IPC_ERROR_OPCODE, IPC_HEADER_LEN, IPC_MAGIC,
    IPC_MAX_ERROR_DETAIL_LEN, IpcOpcode, LIMITS_RECORD_LEN, Limits, SOURCE_RECORD_LEN,
    WATERMARK_OFFSET, WATERMARK_STRIDE, align4096, u64_to_usize, usize_to_u32, usize_to_u64,
};

const CTRL_OFFSET_LATEST_GENERATION: usize = 64;
const CTRL_OFFSET_COVERAGE_EPOCH: usize = 72;
const CTRL_OFFSET_REVOCATION_EPOCH: usize = 80;
const CTRL_OFFSET_STATE: usize = 88;
const CTRL_OFFSET_HEARTBEAT_MONO_NS: usize = 96;
const CTRL_OFFSET_INGRESS_HIGH_SEQ: usize = 104;
const CTRL_OFFSET_CALLBACK_SLOT_HIGH_WATER: usize = 112;
const CTRL_OFFSET_FATAL_CODE: usize = 120;

/// Device + inode + byte length fingerprint of an open regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
}

/// Acquire snapshot of all atomic fields in the control area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSnapshot {
    pub state_raw: u64,
    pub state: Option<ControlState>,
    pub latest_generation: u64,
    pub coverage_epoch: u64,
    pub revocation_epoch: u64,
    pub heartbeat_mono_ns: u64,
    pub ingress_high_seq: u64,
    pub callback_slot_high_water: u64,
    pub fatal_code: u64,
}

/// Reads `CLOCK_MONOTONIC` in nanoseconds.
pub fn monotonic_now_ns() -> Result<u64, PublicationError> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, aligned writable `libc::timespec` on the stack.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return Err(PublicationError::Io(std::io::Error::last_os_error()));
    }
    let secs = u64::try_from(ts.tv_sec)
        .map_err(|_| PublicationError::ArithmeticOverflow { context: "monotonic_now_ns_sec" })?;
    let nsecs = u64::try_from(ts.tv_nsec)
        .map_err(|_| PublicationError::ArithmeticOverflow { context: "monotonic_now_ns_nsec" })?;
    secs.checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nsecs))
        .ok_or(PublicationError::ArithmeticOverflow { context: "monotonic_now_ns" })
}

/// Returns the current effective user ID.
#[must_use]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

/// Formats `source_uuid` as 32 lowercase hex characters (§2.1).
#[must_use]
pub fn format_source_dir_name(source_uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in source_uuid {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Formats coverage directory name `coverage-<20-digit decimal epoch>` (§2.1).
#[must_use]
pub fn format_coverage_dir_name(coverage_epoch: u64) -> String {
    format!("coverage-{coverage_epoch:020}")
}

/// Formats generation file name `gen-<20-digit decimal generation>.shm` (§2.1).
#[must_use]
pub fn format_generation_file_name(generation: u64) -> String {
    format!("gen-{generation:020}.shm")
}

/// Creates a `0700` directory, rejecting symlinks and non-directories.
pub fn ensure_private_dir(path: &Path) -> Result<(), PublicationError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PublicationError::UnsafePath { reason: "directory path is a symlink" });
            }
            if !meta.is_dir() {
                return Err(PublicationError::UnsafePath {
                    reason: "path exists and is not a directory",
                });
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).recursive(true);
            builder.create(path)?;
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PublicationError::UnsafePath {
                    reason: "created directory path is invalid",
                });
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) => Err(PublicationError::Io(err)),
    }
}

/// Creates a brand-new `0600` regular file with `O_CREAT | O_EXCL | O_NOFOLLOW` and sets its length.
pub fn create_new_private_file(
    path: &Path,
    len: u64,
) -> Result<(File, FileIdentity), PublicationError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_len(len)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PublicationError::UnsafePath {
            reason: "created descriptor is not a regular file",
        });
    }
    let id = FileIdentity { dev: meta.dev(), ino: meta.ino(), len: meta.len() };
    if id.len != len {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: len,
            actual: id.len,
        });
    }
    Ok((file, id))
}

/// Opens an existing regular file read-only with `O_NOFOLLOW` and checks exact byte length.
pub fn open_readonly_regular_file(
    path: &Path,
    expected_len: Option<u64>,
) -> Result<(File, FileIdentity), PublicationError> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PublicationError::UnsafePath {
            reason: "opened descriptor is not a regular file",
        });
    }
    let id = FileIdentity { dev: meta.dev(), ino: meta.ino(), len: meta.len() };
    if let Some(exp) = expected_len
        && id.len != exp
    {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: exp,
            actual: id.len,
        });
    }
    Ok((file, id))
}

/// Verifies an already-open file descriptor still refers to the same `(dev, ino, len)`.
pub fn check_fd_identity(file: &File, expected: FileIdentity) -> Result<(), PublicationError> {
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PublicationError::UnsafePath {
            reason: "descriptor is no longer a regular file",
        });
    }
    if meta.dev() != expected.dev || meta.ino() != expected.ino || meta.len() != expected.len {
        return Err(PublicationError::UnsafePath {
            reason: "file identity or length changed during read",
        });
    }
    Ok(())
}

/// Returns the peer effective UID of a connected Unix domain stream socket.
#[cfg(target_os = "linux")]
pub fn peer_effective_uid(stream: &UnixStream) -> Result<u32, PublicationError> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream.as_raw_fd()` is an open Unix stream socket, `cred` is writable and sized by `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(PublicationError::Io(std::io::Error::last_os_error()));
    }
    Ok(cred.uid)
}

/// Returns the peer effective UID of a connected Unix domain stream socket on macOS.
#[cfg(target_os = "macos")]
pub fn peer_effective_uid(stream: &UnixStream) -> Result<u32, PublicationError> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `stream.as_raw_fd()` is an open Unix stream socket and `euid`/`egid` are valid stack pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(PublicationError::Io(std::io::Error::last_os_error()));
    }
    Ok(euid)
}

// ---------------------------------------------------------------------------
// Control region mmap writer & reader (§2.1.1)
// ---------------------------------------------------------------------------

/// Writable handle to a single coverage epoch's `control.shm`.
#[derive(Debug)]
pub struct ControlRegionWriter {
    mmap: MmapMut,
    path: PathBuf,
    file_identity: FileIdentity,
    source_uuid: [u8; 16],
    os_boot_id: [u8; 16],
    coverage_epoch: u64,
    manifest_digest: [u8; 32],
    keys: Vec<[u8; 32]>,
}

impl ControlRegionWriter {
    /// Creates a brand-new `control.shm` using `create-new` semantics (never overwrites an existing inode).
    pub fn create_new(
        path: &Path,
        source_uuid: [u8; 16],
        os_boot_id: [u8; 16],
        coverage_epoch: u64,
        manifest_digest: [u8; 32],
        keys: &[[u8; 32]],
        initial_heartbeat_mono_ns: u64,
    ) -> Result<Self, PublicationError> {
        if coverage_epoch == 0 {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage_epoch must be >= 1",
            });
        }
        if keys.is_empty() || (keys.len() as u64) > HARD_LIMIT_MANIFEST_KEYS {
            return Err(PublicationError::InvalidLength {
                section: "control_key_count",
                expected: HARD_LIMIT_MANIFEST_KEYS,
                actual: keys.len() as u64,
            });
        }
        for i in 1..keys.len() {
            if keys[i - 1] == keys[i] {
                return Err(PublicationError::DuplicateKey { key: keys[i] });
            }
            if keys[i - 1] > keys[i] {
                return Err(PublicationError::UnsortedKeys { index: i });
            }
        }

        let wm_bytes = (keys.len() as u64)
            .checked_mul(WATERMARK_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "control_wm_bytes" })?;
        let raw_len = (CTRL_HEADER_LEN as u64)
            .checked_add(wm_bytes)
            .ok_or(PublicationError::ArithmeticOverflow { context: "control_raw_len" })?;
        let total_len = align4096(raw_len)?;

        let (file, file_identity) = create_new_private_file(path, total_len)?;
        // SAFETY: `file` is a freshly created regular file of exact length `total_len`, exclusively initialized here before sharing.
        let mut mmap = unsafe { MmapMut::map_mut(&file)? };
        mmap.fill(0);

        // Fixed header fields.
        let sid = schema_id();
        let key_count_u32 = usize_to_u32(keys.len(), "control_key_count")?;
        mmap[0..8].copy_from_slice(&CTRL_MAGIC);
        mmap[8..10].copy_from_slice(&FORMAT_MAJOR.to_le_bytes());
        mmap[10..12].copy_from_slice(&FORMAT_MINOR.to_le_bytes());
        mmap[12..16].copy_from_slice(&(CTRL_HEADER_LEN as u32).to_le_bytes());
        mmap[16..32].copy_from_slice(&source_uuid);
        mmap[32..64].copy_from_slice(&sid);
        mmap[128..132].copy_from_slice(&key_count_u32.to_le_bytes());
        mmap[132..136].copy_from_slice(&(WATERMARK_STRIDE as u32).to_le_bytes());
        mmap[136..144].copy_from_slice(&WATERMARK_OFFSET.to_le_bytes());
        mmap[144..160].copy_from_slice(&os_boot_id);
        mmap[160..192].copy_from_slice(&manifest_digest);

        // Populate immutable sorted watermark keys.
        for (i, key) in keys.iter().enumerate() {
            let base = CTRL_HEADER_LEN + i * WATERMARK_STRIDE;
            mmap[base..base + 32].copy_from_slice(key);
        }

        let writer = Self {
            mmap,
            path: path.to_path_buf(),
            file_identity,
            source_uuid,
            os_boot_id,
            coverage_epoch,
            manifest_digest,
            keys: keys.to_vec(),
        };

        // Initialize atomic fields in strict order before exposing the control file.
        writer.atomic_u64(CTRL_OFFSET_LATEST_GENERATION).store(0, Ordering::Release);
        writer.atomic_u64(CTRL_OFFSET_COVERAGE_EPOCH).store(coverage_epoch, Ordering::Release);
        writer.atomic_u64(CTRL_OFFSET_REVOCATION_EPOCH).store(1, Ordering::Release);
        writer
            .atomic_u64(CTRL_OFFSET_HEARTBEAT_MONO_NS)
            .store(initial_heartbeat_mono_ns, Ordering::Release);
        writer.atomic_u64(CTRL_OFFSET_INGRESS_HIGH_SEQ).store(0, Ordering::Release);
        writer.atomic_u64(CTRL_OFFSET_CALLBACK_SLOT_HIGH_WATER).store(0, Ordering::Release);
        writer.atomic_u64(CTRL_OFFSET_FATAL_CODE).store(0, Ordering::Release);
        writer
            .atomic_u64(CTRL_OFFSET_STATE)
            .store(ControlState::CatchingUp.as_u64(), Ordering::Release);

        Ok(writer)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn file_identity(&self) -> FileIdentity {
        self.file_identity
    }

    #[must_use]
    pub const fn source_uuid(&self) -> [u8; 16] {
        self.source_uuid
    }

    #[must_use]
    pub const fn os_boot_id(&self) -> [u8; 16] {
        self.os_boot_id
    }

    #[must_use]
    pub const fn coverage_epoch(&self) -> u64 {
        self.coverage_epoch
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    /// Publishes `latest_generation` with `Release`, and optionally transitions `CatchingUp -> Ready` (`Release`).
    pub fn publish_generation(&self, generation: u64, mark_ready: bool) {
        self.atomic_u64(CTRL_OFFSET_LATEST_GENERATION).store(generation, Ordering::Release);
        if mark_ready {
            self.atomic_u64(CTRL_OFFSET_STATE)
                .store(ControlState::Ready.as_u64(), Ordering::Release);
        }
    }

    /// Invalidates the control region in strict §2.2.5 order:
    /// 1. preserve first `fatal_code`;
    /// 2. `revocation_epoch.fetch_add(1, AcqRel)`;
    /// 3. `state.store(Invalid, Release)`.
    pub fn invalidate(&self, reason: Invalidation) -> u64 {
        let _ = self.atomic_u64(CTRL_OFFSET_FATAL_CODE).compare_exchange(
            0,
            reason.code(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let prev = self.atomic_u64(CTRL_OFFSET_REVOCATION_EPOCH).fetch_add(1, Ordering::AcqRel);
        self.atomic_u64(CTRL_OFFSET_STATE).store(ControlState::Invalid.as_u64(), Ordering::Release);
        prev.saturating_add(1)
    }

    /// Updates the publisher event-loop `CLOCK_MONOTONIC` heartbeat (`Release`).
    pub fn update_heartbeat(&self, mono_ns: u64) {
        self.atomic_u64(CTRL_OFFSET_HEARTBEAT_MONO_NS).store(mono_ns, Ordering::Release);
    }

    /// Updates a tracked key's observed ingress sequence and global high-water marks (`Release`).
    pub fn update_watermark(
        &self,
        key: &[u8; 32],
        ingress_seq: u64,
        callback_slot: u64,
    ) -> Result<(), PublicationError> {
        let idx = self
            .keys
            .binary_search(key)
            .map_err(|_| PublicationError::MissingManifestKey { key: *key })?;
        let wm_seq_off = CTRL_HEADER_LEN + idx * WATERMARK_STRIDE + 32;
        self.atomic_u64(wm_seq_off).store(ingress_seq, Ordering::Release);
        self.atomic_u64(CTRL_OFFSET_INGRESS_HIGH_SEQ).fetch_max(ingress_seq, Ordering::AcqRel);
        self.atomic_u64(CTRL_OFFSET_CALLBACK_SLOT_HIGH_WATER)
            .fetch_max(callback_slot, Ordering::AcqRel);
        Ok(())
    }

    /// Reads an `Acquire` snapshot of control-area atomics.
    #[must_use]
    pub fn read_snapshot(&self) -> ControlSnapshot {
        read_control_snapshot_from_bytes(&self.mmap)
    }

    fn atomic_u64(&self, offset: usize) -> &AtomicU64 {
        // SAFETY: `mmap` is page-aligned (4096B) and all callers pass 8-byte aligned offsets within bounds.
        unsafe { atomic_u64_at(&self.mmap, offset) }
    }
}

/// Read-only mmap handle to a coverage epoch's `control.shm`.
#[derive(Debug)]
pub struct ControlRegionReader {
    mmap: Mmap,
    path: PathBuf,
    file_identity: FileIdentity,
    source_uuid: [u8; 16],
    os_boot_id: [u8; 16],
    manifest_digest: [u8; 32],
    keys: Vec<[u8; 32]>,
}

impl ControlRegionReader {
    /// Opens and strictly validates a `control.shm` file (rejects v1, symlinks, bad header/reserved/keys).
    pub fn open(path: &Path) -> Result<Self, PublicationError> {
        let (file, file_identity) = open_readonly_regular_file(path, None)?;
        if file_identity.len < CTRL_HEADER_LEN as u64 {
            if file_identity.len >= 12 {
                // Probe magic/version so v1 files still return UnsupportedFormat.
                let mut head = [0u8; 12];
                let mut reader = &file;
                reader.read_exact(&mut head)?;
                let magic = read_array::<8>(&head, 0)?;
                let major = read_u16(&head, 8)?;
                let minor = read_u16(&head, 10)?;
                if magic != CTRL_MAGIC || major != FORMAT_MAJOR || minor != FORMAT_MINOR {
                    return Err(PublicationError::UnsupportedFormat { magic, major, minor });
                }
            }
            return Err(PublicationError::TruncatedInput {
                expected: CTRL_HEADER_LEN,
                actual: u64_to_usize(file_identity.len, "control_file_len")?,
            });
        }

        // SAFETY: `file` is a regular file of validated length >= 4096; only the fixed header and AtomicU64 fields are read.
        let mmap = unsafe { Mmap::map(&file)? };
        if mmap.len() as u64 != file_identity.len {
            return Err(PublicationError::InvalidLength {
                section: "control_mmap",
                expected: file_identity.len,
                actual: mmap.len() as u64,
            });
        }

        let magic = read_array::<8>(&mmap, 0)?;
        let major = read_u16(&mmap, 8)?;
        let minor = read_u16(&mmap, 10)?;
        if magic != CTRL_MAGIC || major != FORMAT_MAJOR || minor != FORMAT_MINOR {
            return Err(PublicationError::UnsupportedFormat { magic, major, minor });
        }

        let header_len = read_u32(&mmap, 12)?;
        if header_len != CTRL_HEADER_LEN as u32 {
            return Err(PublicationError::InvalidHeaderField { field: "control_header_len" });
        }
        let source_uuid = read_array::<16>(&mmap, 16)?;
        let actual_schema = read_array::<32>(&mmap, 32)?;
        let expected_schema = schema_id();
        if actual_schema != expected_schema {
            return Err(PublicationError::UnsupportedSchema {
                expected: expected_schema,
                actual: actual_schema,
            });
        }

        let key_count = read_u32(&mmap, 128)?;
        let wm_stride = read_u32(&mmap, 132)?;
        let wm_offset = read_u64(&mmap, 136)?;
        if wm_stride != WATERMARK_STRIDE as u32 || wm_offset != WATERMARK_OFFSET {
            return Err(PublicationError::InvalidHeaderField { field: "watermark_layout" });
        }
        if key_count == 0 || u64::from(key_count) > HARD_LIMIT_MANIFEST_KEYS {
            return Err(PublicationError::InvalidLength {
                section: "control_key_count",
                expected: HARD_LIMIT_MANIFEST_KEYS,
                actual: u64::from(key_count),
            });
        }

        let os_boot_id = read_array::<16>(&mmap, 144)?;
        let manifest_digest = read_array::<32>(&mmap, 160)?;
        if !is_all_zero(&mmap[192..CTRL_HEADER_LEN]) {
            return Err(PublicationError::NonZeroReserved { section: "control_header" });
        }

        let wm_len = u64::from(key_count)
            .checked_mul(WATERMARK_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "control_wm_len" })?;
        let data_end = (CTRL_HEADER_LEN as u64)
            .checked_add(wm_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "control_data_end" })?;
        let expected_file_len = align4096(data_end)?;
        if file_identity.len != expected_file_len {
            return Err(PublicationError::InvalidLength {
                section: "control_file_len",
                expected: expected_file_len,
                actual: file_identity.len,
            });
        }

        let count = key_count as usize;
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let base = CTRL_HEADER_LEN + i * WATERMARK_STRIDE;
            let key = read_array::<32>(&mmap, base)?;
            if !is_all_zero(&mmap[base + 40..base + WATERMARK_STRIDE]) {
                return Err(PublicationError::NonZeroReserved { section: "control_watermark" });
            }
            if i > 0 {
                if keys[i - 1] == key {
                    return Err(PublicationError::DuplicateKey { key });
                }
                if keys[i - 1] > key {
                    return Err(PublicationError::UnsortedKeys { index: i });
                }
            }
            keys.push(key);
        }

        let data_end_usize = u64_to_usize(data_end, "control_data_end")?;
        if !is_all_zero(&mmap[data_end_usize..]) {
            return Err(PublicationError::NonZeroPadding { section: "control_tail" });
        }

        Ok(Self {
            mmap,
            path: path.to_path_buf(),
            file_identity,
            source_uuid,
            os_boot_id,
            manifest_digest,
            keys,
        })
    }

    #[must_use]
    pub const fn source_uuid(&self) -> [u8; 16] {
        self.source_uuid
    }

    #[must_use]
    pub const fn os_boot_id(&self) -> [u8; 16] {
        self.os_boot_id
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn file_identity(&self) -> FileIdentity {
        self.file_identity
    }

    #[must_use]
    pub fn keys(&self) -> &[[u8; 32]] {
        &self.keys
    }

    /// Confirms the pathname still points to the same inode and file length opened initially.
    pub fn verify_path_inode(&self) -> Result<(), PublicationError> {
        let meta = fs::symlink_metadata(&self.path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PublicationError::SourceUnhealthy {
                reason: "control path is no longer a regular file",
            });
        }
        if meta.dev() != self.file_identity.dev
            || meta.ino() != self.file_identity.ino
            || meta.len() != self.file_identity.len
        {
            return Err(PublicationError::SourceUnhealthy {
                reason: "control file inode or length changed",
            });
        }
        Ok(())
    }

    /// Reads an `Acquire` snapshot of the control region's atomic fields.
    #[must_use]
    pub fn read_snapshot(&self) -> ControlSnapshot {
        read_control_snapshot_from_bytes(&self.mmap)
    }

    /// Reads the `Acquire` observed ingress sequence for a manifest key.
    #[must_use]
    pub fn read_key_observed_seq(&self, key: &[u8; 32]) -> Option<u64> {
        let idx = self.keys.binary_search(key).ok()?;
        let off = CTRL_HEADER_LEN + idx * WATERMARK_STRIDE + 32;
        // SAFETY: `off` is 8-byte aligned and guaranteed inside `self.mmap` because `idx < self.keys.len()`.
        Some(unsafe { atomic_u64_at(&self.mmap, off) }.load(Ordering::Acquire))
    }
}

fn read_control_snapshot_from_bytes(bytes: &[u8]) -> ControlSnapshot {
    let load_at = |offset: usize| -> u64 {
        // SAFETY: `bytes` is a page-aligned control mmap of length >= 4096 and all CTRL_OFFSET_* constants are 8-byte aligned and < 128.
        unsafe { atomic_u64_at(bytes, offset) }.load(Ordering::Acquire)
    };
    let state_raw = load_at(CTRL_OFFSET_STATE);
    let revocation_epoch = load_at(CTRL_OFFSET_REVOCATION_EPOCH);
    let coverage_epoch = load_at(CTRL_OFFSET_COVERAGE_EPOCH);
    let latest_generation = load_at(CTRL_OFFSET_LATEST_GENERATION);
    let heartbeat_mono_ns = load_at(CTRL_OFFSET_HEARTBEAT_MONO_NS);
    let ingress_high_seq = load_at(CTRL_OFFSET_INGRESS_HIGH_SEQ);
    let callback_slot_high_water = load_at(CTRL_OFFSET_CALLBACK_SLOT_HIGH_WATER);
    let fatal_code = load_at(CTRL_OFFSET_FATAL_CODE);
    ControlSnapshot {
        state_raw,
        state: ControlState::from_u64(state_raw),
        latest_generation,
        coverage_epoch,
        revocation_epoch,
        heartbeat_mono_ns,
        ingress_high_seq,
        callback_slot_high_water,
        fatal_code,
    }
}

/// # Safety
/// `bytes.as_ptr()` must be at least 8-byte aligned, `offset` must be a multiple of 8,
/// and `offset + 8 <= bytes.len()`.
unsafe fn atomic_u64_at(bytes: &[u8], offset: usize) -> &AtomicU64 {
    debug_assert!(offset.is_multiple_of(8));
    debug_assert!(offset + 8 <= bytes.len());
    // SAFETY: Caller guarantees alignment and bounds; `AtomicU64` has the same size and alignment as `u64`.
    unsafe { &*(bytes.as_ptr().add(offset).cast::<AtomicU64>()) }
}

// ---------------------------------------------------------------------------
// Local Unix SOCK_STREAM IPC Framing & Pin Protocol (§2.2.2, §2.1.7)
// ---------------------------------------------------------------------------

/// Fixed 48-byte IPC frame header (`LSBIPC02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcFrameHeader {
    pub magic: [u8; 8],
    pub major: u16,
    pub opcode: u16,
    pub flags: u32,
    pub request_id: u64,
    pub payload_len: u64,
    pub coverage_epoch: u64,
}

impl IpcFrameHeader {
    /// Encodes the 48-byte LE frame header.
    #[must_use]
    pub fn encode(&self) -> [u8; IPC_HEADER_LEN] {
        let mut out = [0u8; IPC_HEADER_LEN];
        out[0..8].copy_from_slice(&self.magic);
        out[8..10].copy_from_slice(&self.major.to_le_bytes());
        out[10..12].copy_from_slice(&self.opcode.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.request_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.payload_len.to_le_bytes());
        out[32..40].copy_from_slice(&self.coverage_epoch.to_le_bytes());
        out
    }

    /// Decodes and validates a 48-byte LE frame header.
    pub fn decode(bytes: &[u8], max_frame_bytes: u64) -> Result<Self, PublicationError> {
        if bytes.len() != IPC_HEADER_LEN {
            return Err(PublicationError::TruncatedInput {
                expected: IPC_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic = read_array::<8>(bytes, 0)?;
        let major = read_u16(bytes, 8)?;
        if magic != IPC_MAGIC || major != FORMAT_MAJOR {
            return Err(PublicationError::UnsupportedFormat { magic, major, minor: 0 });
        }
        let opcode = read_u16(bytes, 10)?;
        let flags = read_u32(bytes, 12)?;
        if flags != 0 {
            return Err(PublicationError::UnknownFlags {
                section: "ipc_header",
                flags: u64::from(flags),
            });
        }
        if !is_all_zero(&bytes[40..48]) {
            return Err(PublicationError::NonZeroReserved { section: "ipc_header" });
        }
        let request_id = read_u64(bytes, 16)?;
        let payload_len = read_u64(bytes, 24)?;
        let coverage_epoch = read_u64(bytes, 32)?;
        let max_payload = max_frame_bytes.saturating_sub(IPC_HEADER_LEN as u64);
        if payload_len > max_payload {
            return Err(PublicationError::InvalidLength {
                section: "ipc_payload",
                expected: max_payload,
                actual: payload_len,
            });
        }
        Ok(Self { magic, major, opcode, flags, request_id, payload_len, coverage_epoch })
    }
}

/// Writes an exact IPC frame (header + payload) and flushes.
pub fn write_ipc_frame(
    stream: &mut UnixStream,
    opcode: u16,
    request_id: u64,
    coverage_epoch: u64,
    payload: &[u8],
    max_frame_bytes: u64,
) -> Result<(), PublicationError> {
    let payload_len = usize_to_u64(payload.len(), "ipc_write_payload_len")?;
    let max_payload = max_frame_bytes.saturating_sub(IPC_HEADER_LEN as u64);
    if payload_len > max_payload {
        return Err(PublicationError::InvalidLength {
            section: "ipc_payload",
            expected: max_payload,
            actual: payload_len,
        });
    }
    let header = IpcFrameHeader {
        magic: IPC_MAGIC,
        major: FORMAT_MAJOR,
        opcode,
        flags: 0,
        request_id,
        payload_len,
        coverage_epoch,
    };
    stream.write_all(&header.encode())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok(())
}

/// Reads an exact IPC frame; returns `Ok(None)` only if idle before the first byte times out.
fn read_ipc_frame_idle_tolerant(
    stream: &mut UnixStream,
    max_frame_bytes: u64,
) -> Result<Option<(IpcFrameHeader, Vec<u8>)>, PublicationError> {
    let mut hdr_buf = [0u8; IPC_HEADER_LEN];
    let first_read = match stream.read(&mut hdr_buf[..1]) {
        Ok(0) => {
            return Err(PublicationError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "peer closed ipc stream",
            )));
        }
        Ok(n) => n,
        Err(err) if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::TimedOut => {
            return Ok(None);
        }
        Err(err) => return Err(PublicationError::Io(err)),
    };
    if first_read < IPC_HEADER_LEN {
        stream.read_exact(&mut hdr_buf[first_read..])?;
    }
    let header = IpcFrameHeader::decode(&hdr_buf, max_frame_bytes)?;
    let payload_len = u64_to_usize(header.payload_len, "ipc_read_payload_len")?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok(Some((header, payload)))
}

/// Reads an exact IPC frame; fails closed on EOF, short read, or oversized payload.
pub fn read_ipc_frame(
    stream: &mut UnixStream,
    max_frame_bytes: u64,
) -> Result<(IpcFrameHeader, Vec<u8>), PublicationError> {
    let mut hdr_buf = [0u8; IPC_HEADER_LEN];
    stream.read_exact(&mut hdr_buf)?;
    let header = IpcFrameHeader::decode(&hdr_buf, max_frame_bytes)?;
    let payload_len = u64_to_usize(header.payload_len, "ipc_read_payload_len")?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((header, payload))
}

/// Encodes an IPC error payload `u32(code) || u32(detail_len) || UTF8(detail)`.
pub fn encode_ipc_error_payload(code: IpcErrorCode, detail: &str) -> Vec<u8> {
    let detail_bytes = detail.as_bytes();
    let clamped_len = detail_bytes.len().min(IPC_MAX_ERROR_DETAIL_LEN);
    let mut clamped = &detail_bytes[..clamped_len];
    while !clamped.is_empty() && std::str::from_utf8(clamped).is_err() {
        clamped = &clamped[..clamped.len() - 1];
    }
    let mut out = Vec::with_capacity(8 + clamped.len());
    out.extend_from_slice(&code.code().to_le_bytes());
    out.extend_from_slice(&(clamped.len() as u32).to_le_bytes());
    out.extend_from_slice(clamped);
    out
}

/// Decodes an IPC error payload into `(IpcErrorCode, detail)`.
pub fn decode_ipc_error_payload(
    payload: &[u8],
) -> Result<(IpcErrorCode, String), PublicationError> {
    if payload.len() < 8 {
        return Err(PublicationError::TruncatedInput { expected: 8, actual: payload.len() });
    }
    let raw_code = read_u32(payload, 0)?;
    let detail_len = read_u32(payload, 4)? as usize;
    if detail_len > IPC_MAX_ERROR_DETAIL_LEN || payload.len() != 8 + detail_len {
        return Err(PublicationError::InvalidProtocol {
            detail: "invalid ipc error payload length".to_owned(),
        });
    }
    let code = IpcErrorCode::from_code(raw_code).ok_or(PublicationError::InvalidEnumValue {
        section: "ipc_error",
        field: "code",
        value: u64::from(raw_code),
    })?;
    let detail = std::str::from_utf8(&payload[8..])
        .map_err(|_| PublicationError::InvalidProtocol {
            detail: "ipc error detail is not valid UTF-8".to_owned(),
        })?
        .to_owned();
    Ok((code, detail))
}

/// Response returned by `Pin` ACK (§2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinAck {
    pub pin_id: u64,
    pub generation: u64,
    pub file_len: u64,
    pub publication_id: [u8; 32],
}

/// Immutable descriptor for a retained generation file held in the publish/pin registry.
#[derive(Debug, Clone)]
pub(crate) struct RetainedGeneration {
    pub file_len: u64,
    pub publication_id: [u8; 32],
    pub path: PathBuf,
    pub pin_count: usize,
}

/// Shared state protected by the single publish/pin mutex (§2.1.7).
pub(crate) struct PublishRegistryState {
    pub source: SourceRecord,
    pub source_digest: [u8; 32],
    pub limits: Limits,
    pub coverage_epoch: u64,
    pub latest_generation: u64,
    pub last_publication_id: Option<[u8; 32]>,
    pub revoked: bool,
    pub fatal_reason: Option<Invalidation>,
    pub retained: BTreeMap<u64, RetainedGeneration>,
    pub retained_shm_bytes: u64,
    pub active_readers: usize,
    pub next_pin_id: u64,
    pub active_pins: HashMap<u64, (u64, u64)>, // pin_id -> (session_id, generation)
}

impl PublishRegistryState {
    pub(crate) fn new(source: SourceRecord, limits: Limits, coverage_epoch: u64) -> Self {
        let source_bytes = encode_source(&source);
        let source_digest = domain_hash("source", &source_bytes);
        Self {
            source,
            source_digest,
            limits,
            coverage_epoch,
            latest_generation: 0,
            last_publication_id: None,
            revoked: false,
            fatal_reason: None,
            retained: BTreeMap::new(),
            retained_shm_bytes: 0,
            active_readers: 0,
            next_pin_id: 1,
            active_pins: HashMap::new(),
        }
    }

    /// Reclaims old unpinned generations that are not the current `latest_generation`.
    pub(crate) fn reclaim_unpinned_old(&mut self) {
        let latest = self.latest_generation;
        let to_remove: Vec<u64> = self
            .retained
            .iter()
            .filter(|&(&gen_id, desc)| gen_id != latest && desc.pin_count == 0)
            .map(|(&gen_id, _)| gen_id)
            .collect();
        for gen_id in to_remove {
            if let Some(desc) = self.retained.remove(&gen_id) {
                self.retained_shm_bytes = self.retained_shm_bytes.saturating_sub(desc.file_len);
                // Best-effort unlink; kernel retains inode for any still-open fd.
                let _ = fs::remove_file(&desc.path);
            }
        }
    }

    /// Releases every pin held by a disconnected reader session.
    pub(crate) fn release_session_pins(&mut self, session_id: u64) {
        let owned: Vec<(u64, u64)> = self
            .active_pins
            .iter()
            .filter(|&(_, &(sid, _))| sid == session_id)
            .map(|(&pid, &(_, gen_id))| (pid, gen_id))
            .collect();
        for (pid, gen_id) in owned {
            self.active_pins.remove(&pid);
            if let Some(desc) = self.retained.get_mut(&gen_id) {
                desc.pin_count = desc.pin_count.saturating_sub(1);
            }
        }
    }
}

/// Local Unix socket server serving `Hello`, `Pin`, `ReleasePin`, and `Close` for a writer.
pub(crate) struct PinServer {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl PinServer {
    pub(crate) fn start(
        socket_path: PathBuf,
        consumer_uid: u32,
        registry: Arc<Mutex<PublishRegistryState>>,
    ) -> Result<Self, PublicationError> {
        if let Some(parent) = socket_path.parent() {
            ensure_private_dir(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_symlink() {
                return Err(PublicationError::UnsafePath {
                    reason: "control socket path is a symlink",
                });
            }
            return Err(PublicationError::UnsafePath {
                reason: "control socket path already exists",
            });
        }

        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let accept_thread = thread::spawn(move || {
            let mut next_session_id: u64 = 1;
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !shutdown_clone.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let session_id = next_session_id;
                        next_session_id = next_session_id.saturating_add(1);
                        let reg = Arc::clone(&registry);
                        let sd = Arc::clone(&shutdown_clone);
                        workers.push(thread::spawn(move || {
                            handle_pin_connection(stream, session_id, consumer_uid, reg, sd);
                        }));
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(Self { socket_path, shutdown, accept_thread: Some(accept_thread) })
    }

    pub(crate) fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for PinServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_pin_connection(
    mut stream: UnixStream,
    session_id: u64,
    consumer_uid: u32,
    registry: Arc<Mutex<PublishRegistryState>>,
    shutdown: Arc<AtomicBool>,
) {
    // On BSD/macOS, accepted sockets inherit O_NONBLOCK from a nonblocking listener.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));

    let max_frame_bytes = match registry.lock() {
        Ok(guard) => guard.limits.control_frame_bytes,
        Err(_) => return,
    };

    // Enforce peer UID check immediately.
    match peer_effective_uid(&stream) {
        Ok(uid) if uid == consumer_uid => {}
        Ok(_) => {
            let err_payload =
                encode_ipc_error_payload(IpcErrorCode::PeerRejected, "peer uid mismatch");
            let _ =
                write_ipc_frame(&mut stream, IPC_ERROR_OPCODE, 0, 0, &err_payload, max_frame_bytes);
            return;
        }
        Err(_) => return,
    }

    // Enforce reader count limit.
    let admitted_reader = match registry.lock() {
        Ok(mut guard) => {
            if (guard.active_readers as u64) >= guard.limits.readers {
                false
            } else {
                guard.active_readers += 1;
                true
            }
        }
        Err(_) => return,
    };
    if !admitted_reader {
        let err_payload =
            encode_ipc_error_payload(IpcErrorCode::ResourceLimit, "reader limit reached");
        let _ = write_ipc_frame(&mut stream, IPC_ERROR_OPCODE, 0, 0, &err_payload, max_frame_bytes);
        return;
    }

    let mut hello_done = false;
    let mut expected_req_id: u64 = 1;
    let mut session_pins: Vec<u64> = Vec::new();

    while !shutdown.load(Ordering::Acquire) {
        let (hdr, payload) = match read_ipc_frame_idle_tolerant(&mut stream, max_frame_bytes) {
            Ok(Some(frame)) => frame,
            Ok(None) => continue,
            Err(_) => break,
        };

        if hdr.request_id != expected_req_id {
            let err_payload =
                encode_ipc_error_payload(IpcErrorCode::InvalidRequest, "request_id out of order");
            let _ = write_ipc_frame(
                &mut stream,
                IPC_ERROR_OPCODE,
                hdr.request_id,
                hdr.coverage_epoch,
                &err_payload,
                max_frame_bytes,
            );
            break;
        }
        expected_req_id = expected_req_id.saturating_add(1);

        let Ok(opcode) = IpcOpcode::from_u16(hdr.opcode) else {
            let err_payload =
                encode_ipc_error_payload(IpcErrorCode::InvalidRequest, "unknown opcode");
            let _ = write_ipc_frame(
                &mut stream,
                IPC_ERROR_OPCODE,
                hdr.request_id,
                hdr.coverage_epoch,
                &err_payload,
                max_frame_bytes,
            );
            break;
        };

        match opcode {
            IpcOpcode::Hello => {
                if !payload.is_empty() || hdr.coverage_epoch != 0 {
                    let err_payload = encode_ipc_error_payload(
                        IpcErrorCode::InvalidRequest,
                        "Hello requires empty payload and epoch=0",
                    );
                    let _ = write_ipc_frame(
                        &mut stream,
                        IPC_ERROR_OPCODE,
                        hdr.request_id,
                        0,
                        &err_payload,
                        max_frame_bytes,
                    );
                    break;
                }
                let ack_payload = match registry.lock() {
                    Ok(guard) => {
                        let mut out = Vec::with_capacity(SOURCE_RECORD_LEN + LIMITS_RECORD_LEN);
                        out.extend_from_slice(&encode_source(&guard.source));
                        out.extend_from_slice(&encode_limits_bytes(&guard.limits));
                        out
                    }
                    Err(_) => break,
                };
                hello_done = true;
                if write_ipc_frame(
                    &mut stream,
                    IpcOpcode::Hello.ack_code(),
                    hdr.request_id,
                    0,
                    &ack_payload,
                    max_frame_bytes,
                )
                .is_err()
                {
                    break;
                }
            }
            IpcOpcode::Pin => {
                if !hello_done {
                    let err_payload = encode_ipc_error_payload(
                        IpcErrorCode::InvalidRequest,
                        "Hello required before Pin",
                    );
                    let _ = write_ipc_frame(
                        &mut stream,
                        IPC_ERROR_OPCODE,
                        hdr.request_id,
                        hdr.coverage_epoch,
                        &err_payload,
                        max_frame_bytes,
                    );
                    break;
                }
                if payload.len() != 72 {
                    let err_payload = encode_ipc_error_payload(
                        IpcErrorCode::InvalidRequest,
                        "Pin payload must be 72 bytes",
                    );
                    let _ = write_ipc_frame(
                        &mut stream,
                        IPC_ERROR_OPCODE,
                        hdr.request_id,
                        hdr.coverage_epoch,
                        &err_payload,
                        max_frame_bytes,
                    );
                    break;
                }
                let Ok(req_src_digest) = read_array::<32>(&payload, 0) else {
                    break;
                };
                let Ok(req_gen) = read_u64(&payload, 32) else {
                    break;
                };
                let Ok(req_pub_id) = read_array::<32>(&payload, 40) else {
                    break;
                };

                let pin_result: Result<PinAck, (IpcErrorCode, &'static str)> = match registry.lock()
                {
                    Ok(mut guard) => {
                        if guard.revoked {
                            let code = guard
                                .fatal_reason
                                .map(IpcErrorCode::from)
                                .unwrap_or(IpcErrorCode::SourceChanged);
                            Err((code, "publication source revoked"))
                        } else if hdr.coverage_epoch != guard.coverage_epoch {
                            Err((IpcErrorCode::CoverageChanged, "coverage epoch mismatch"))
                        } else if req_src_digest != guard.source_digest {
                            Err((IpcErrorCode::SourceChanged, "source digest mismatch"))
                        } else if (session_pins.len() as u64) >= guard.limits.pins_per_reader {
                            Err((IpcErrorCode::ResourceLimit, "pins_per_reader limit reached"))
                        } else if let Some(desc) = guard.retained.get_mut(&req_gen) {
                            if req_pub_id != [0u8; 32] && desc.publication_id != req_pub_id {
                                Err((IpcErrorCode::InvalidPublication, "publication_id mismatch"))
                            } else {
                                desc.pin_count += 1;
                                let file_len = desc.file_len;
                                let pub_id = desc.publication_id;
                                let pin_id = guard.next_pin_id;
                                guard.next_pin_id = guard.next_pin_id.saturating_add(1);
                                guard.active_pins.insert(pin_id, (session_id, req_gen));
                                session_pins.push(pin_id);
                                Ok(PinAck {
                                    pin_id,
                                    generation: req_gen,
                                    file_len,
                                    publication_id: pub_id,
                                })
                            }
                        } else {
                            Err((IpcErrorCode::PublicationGone, "generation no longer retained"))
                        }
                    }
                    Err(_) => break,
                };

                match pin_result {
                    Ok(ack) => {
                        let mut ack_buf = [0u8; 56];
                        ack_buf[0..8].copy_from_slice(&ack.pin_id.to_le_bytes());
                        ack_buf[8..16].copy_from_slice(&ack.generation.to_le_bytes());
                        ack_buf[16..24].copy_from_slice(&ack.file_len.to_le_bytes());
                        ack_buf[24..56].copy_from_slice(&ack.publication_id);
                        if write_ipc_frame(
                            &mut stream,
                            IpcOpcode::Pin.ack_code(),
                            hdr.request_id,
                            hdr.coverage_epoch,
                            &ack_buf,
                            max_frame_bytes,
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err((code, detail)) => {
                        let err_payload = encode_ipc_error_payload(code, detail);
                        if write_ipc_frame(
                            &mut stream,
                            IPC_ERROR_OPCODE,
                            hdr.request_id,
                            hdr.coverage_epoch,
                            &err_payload,
                            max_frame_bytes,
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            IpcOpcode::ReleasePin => {
                if payload.len() != 8 {
                    let err_payload = encode_ipc_error_payload(
                        IpcErrorCode::InvalidRequest,
                        "ReleasePin payload must be 8 bytes",
                    );
                    let _ = write_ipc_frame(
                        &mut stream,
                        IPC_ERROR_OPCODE,
                        hdr.request_id,
                        hdr.coverage_epoch,
                        &err_payload,
                        max_frame_bytes,
                    );
                    break;
                }
                let Ok(pin_id) = read_u64(&payload, 0) else {
                    break;
                };
                let release_ok = match registry.lock() {
                    Ok(mut guard) => {
                        if let Some(&(owner_sid, gen_id)) = guard.active_pins.get(&pin_id) {
                            if owner_sid == session_id {
                                guard.active_pins.remove(&pin_id);
                                if let Some(pos) = session_pins.iter().position(|&p| p == pin_id) {
                                    session_pins.swap_remove(pos);
                                }
                                if let Some(desc) = guard.retained.get_mut(&gen_id) {
                                    desc.pin_count = desc.pin_count.saturating_sub(1);
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    }
                    Err(_) => break,
                };
                if release_ok {
                    if write_ipc_frame(
                        &mut stream,
                        IpcOpcode::ReleasePin.ack_code(),
                        hdr.request_id,
                        hdr.coverage_epoch,
                        &[],
                        max_frame_bytes,
                    )
                    .is_err()
                    {
                        break;
                    }
                } else {
                    let err_payload = encode_ipc_error_payload(
                        IpcErrorCode::UnknownPin,
                        "unknown or duplicate pin_id",
                    );
                    if write_ipc_frame(
                        &mut stream,
                        IPC_ERROR_OPCODE,
                        hdr.request_id,
                        hdr.coverage_epoch,
                        &err_payload,
                        max_frame_bytes,
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
            IpcOpcode::Close => {
                if let Ok(mut guard) = registry.lock() {
                    guard.release_session_pins(session_id);
                }
                session_pins.clear();
                let _ = write_ipc_frame(
                    &mut stream,
                    IpcOpcode::Close.ack_code(),
                    hdr.request_id,
                    hdr.coverage_epoch,
                    &[],
                    max_frame_bytes,
                );
                break;
            }
            _ => {
                let err_payload = encode_ipc_error_payload(
                    IpcErrorCode::InvalidRequest,
                    "opcode not supported on reader pin session",
                );
                let _ = write_ipc_frame(
                    &mut stream,
                    IPC_ERROR_OPCODE,
                    hdr.request_id,
                    hdr.coverage_epoch,
                    &err_payload,
                    max_frame_bytes,
                );
                break;
            }
        }
    }

    if let Ok(mut guard) = registry.lock() {
        guard.release_session_pins(session_id);
        guard.active_readers = guard.active_readers.saturating_sub(1);
    }
}

/// Client side of the local Unix `SOCK_STREAM` Pin protocol (§2.1.7, §2.2.2).
pub struct PinClient {
    stream: UnixStream,
    source: SourceRecord,
    source_digest: [u8; 32],
    limits: Limits,
    next_request_id: u64,
    session_alive: Arc<AtomicBool>,
}

impl PinClient {
    /// Connects to `socket_path`, performs `Hello`, and verifies `Source256` and `Limits128`.
    pub fn connect(socket_path: &Path, pin_timeout: Duration) -> Result<Self, PublicationError> {
        let meta = fs::symlink_metadata(socket_path)?;
        if meta.file_type().is_symlink() {
            return Err(PublicationError::UnsafePath {
                reason: "control socket path is a symlink",
            });
        }
        let mut stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(pin_timeout))?;
        stream.set_write_timeout(Some(pin_timeout))?;

        let max_initial = crate::publication::layout::HARD_LIMIT_CONTROL_FRAME_BYTES;
        write_ipc_frame(&mut stream, IpcOpcode::Hello.as_u16(), 1, 0, &[], max_initial)
            .map_err(map_pin_io_err)?;
        let (hdr, payload) = read_ipc_frame(&mut stream, max_initial).map_err(map_pin_io_err)?;
        if hdr.opcode == IPC_ERROR_OPCODE {
            return Err(ipc_error_to_publication_error(&payload, 0, 0));
        }
        if hdr.opcode != IpcOpcode::Hello.ack_code() || hdr.request_id != 1 {
            return Err(PublicationError::InvalidProtocol {
                detail: "unexpected Hello ACK header".to_owned(),
            });
        }
        if payload.len() != SOURCE_RECORD_LEN + LIMITS_RECORD_LEN {
            return Err(PublicationError::InvalidLength {
                section: "hello_ack",
                expected: (SOURCE_RECORD_LEN + LIMITS_RECORD_LEN) as u64,
                actual: payload.len() as u64,
            });
        }
        let source = decode_source(&payload[..SOURCE_RECORD_LEN])?;
        let limits = decode_limits(&payload[SOURCE_RECORD_LEN..])?;
        limits.validate()?;
        let source_digest = domain_hash("source", &payload[..SOURCE_RECORD_LEN]);

        Ok(Self {
            stream,
            source,
            source_digest,
            limits,
            next_request_id: 2,
            session_alive: Arc::new(AtomicBool::new(true)),
        })
    }

    #[must_use]
    pub const fn source(&self) -> &SourceRecord {
        &self.source
    }

    #[must_use]
    pub const fn source_digest(&self) -> [u8; 32] {
        self.source_digest
    }

    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    #[must_use]
    pub fn session_alive_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.session_alive)
    }

    /// Requests a pin lease on `generation` for `coverage_epoch`.
    pub fn pin(
        &mut self,
        coverage_epoch: u64,
        generation: u64,
        expected_publication_id: [u8; 32],
    ) -> Result<PinAck, PublicationError> {
        if !self.session_alive.load(Ordering::Acquire) {
            return Err(PublicationError::Revoked {
                reason: Invalidation::SourceChanged,
                revocation_epoch: 0,
            });
        }
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);

        let mut payload = [0u8; 72];
        payload[0..32].copy_from_slice(&self.source_digest);
        payload[32..40].copy_from_slice(&generation.to_le_bytes());
        payload[40..72].copy_from_slice(&expected_publication_id);

        if let Err(err) = write_ipc_frame(
            &mut self.stream,
            IpcOpcode::Pin.as_u16(),
            req_id,
            coverage_epoch,
            &payload,
            self.limits.control_frame_bytes,
        ) {
            self.session_alive.store(false, Ordering::Release);
            return Err(map_pin_io_err(err));
        }

        let (hdr, resp) = match read_ipc_frame(&mut self.stream, self.limits.control_frame_bytes) {
            Ok(v) => v,
            Err(err) => {
                self.session_alive.store(false, Ordering::Release);
                return Err(map_pin_io_err(err));
            }
        };

        if hdr.opcode == IPC_ERROR_OPCODE {
            let err = ipc_error_to_publication_error(&resp, generation, 0);
            if !matches!(
                err,
                PublicationError::PublicationGone { .. } | PublicationError::ResourceLimit { .. }
            ) {
                self.session_alive.store(false, Ordering::Release);
            }
            return Err(err);
        }
        if hdr.opcode != IpcOpcode::Pin.ack_code() || hdr.request_id != req_id || resp.len() != 56 {
            self.session_alive.store(false, Ordering::Release);
            return Err(PublicationError::InvalidProtocol {
                detail: "invalid Pin ACK frame".to_owned(),
            });
        }

        let pin_id = read_u64(&resp, 0)?;
        let ack_gen = read_u64(&resp, 8)?;
        let file_len = read_u64(&resp, 16)?;
        let publication_id = read_array::<32>(&resp, 24)?;
        if ack_gen != generation {
            self.session_alive.store(false, Ordering::Release);
            return Err(PublicationError::GenerationMismatch {
                expected: generation,
                actual: ack_gen,
            });
        }
        Ok(PinAck { pin_id, generation: ack_gen, file_len, publication_id })
    }

    /// Releases a previously acquired `pin_id`.
    pub fn release_pin(
        &mut self,
        coverage_epoch: u64,
        pin_id: u64,
    ) -> Result<(), PublicationError> {
        if !self.session_alive.load(Ordering::Acquire) {
            return Err(PublicationError::Revoked {
                reason: Invalidation::SourceChanged,
                revocation_epoch: 0,
            });
        }
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        let payload = pin_id.to_le_bytes();

        if let Err(err) = write_ipc_frame(
            &mut self.stream,
            IpcOpcode::ReleasePin.as_u16(),
            req_id,
            coverage_epoch,
            &payload,
            self.limits.control_frame_bytes,
        ) {
            self.session_alive.store(false, Ordering::Release);
            return Err(map_pin_io_err(err));
        }

        let (hdr, resp) = match read_ipc_frame(&mut self.stream, self.limits.control_frame_bytes) {
            Ok(v) => v,
            Err(err) => {
                self.session_alive.store(false, Ordering::Release);
                return Err(map_pin_io_err(err));
            }
        };

        if hdr.opcode == IPC_ERROR_OPCODE {
            return Err(ipc_error_to_publication_error(&resp, 0, pin_id));
        }
        if hdr.opcode != IpcOpcode::ReleasePin.ack_code()
            || hdr.request_id != req_id
            || !resp.is_empty()
        {
            self.session_alive.store(false, Ordering::Release);
            return Err(PublicationError::InvalidProtocol {
                detail: "invalid ReleasePin ACK frame".to_owned(),
            });
        }
        Ok(())
    }

    /// Closes the pin session explicitly, revoking execution eligibility for derived snapshots.
    pub fn close(&mut self, coverage_epoch: u64) -> Result<(), PublicationError> {
        let was_alive = self.session_alive.swap(false, Ordering::AcqRel);
        if !was_alive {
            return Ok(());
        }
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        let _ = write_ipc_frame(
            &mut self.stream,
            IpcOpcode::Close.as_u16(),
            req_id,
            coverage_epoch,
            &[],
            self.limits.control_frame_bytes,
        );
        let _ = read_ipc_frame(&mut self.stream, self.limits.control_frame_bytes);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    }

    /// Checks whether the underlying Unix socket peer has disconnected without consuming bytes.
    #[must_use]
    pub fn poll_peer_alive(&self) -> bool {
        if !self.session_alive.load(Ordering::Acquire) {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `libc::pollfd` for the open Unix socket fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            self.session_alive.store(false, Ordering::Release);
            return false;
        }
        if rc > 0 {
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                self.session_alive.store(false, Ordering::Release);
                return false;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                let mut byte = [0u8; 1];
                // SAFETY: `MSG_PEEK | MSG_DONTWAIT` inspects readiness without removing bytes from the stream.
                let peeked = unsafe {
                    libc::recv(
                        self.stream.as_raw_fd(),
                        byte.as_mut_ptr().cast::<libc::c_void>(),
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if peeked == 0 {
                    self.session_alive.store(false, Ordering::Release);
                    return false;
                }
            }
        }
        true
    }
}

impl Drop for PinClient {
    fn drop(&mut self) {
        self.session_alive.store(false, Ordering::Release);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

fn map_pin_io_err(err: PublicationError) -> PublicationError {
    match err {
        PublicationError::Io(ref io_err)
            if io_err.kind() == ErrorKind::TimedOut || io_err.kind() == ErrorKind::WouldBlock =>
        {
            PublicationError::PinTimeout
        }
        other => other,
    }
}

fn ipc_error_to_publication_error(
    payload: &[u8],
    generation: u64,
    pin_id: u64,
) -> PublicationError {
    match decode_ipc_error_payload(payload) {
        Ok((IpcErrorCode::PublicationGone, _)) => PublicationError::PublicationGone { generation },
        Ok((IpcErrorCode::UnknownPin, _)) => PublicationError::UnknownPin { pin_id },
        Ok((IpcErrorCode::PeerRejected, _)) => {
            PublicationError::PeerRejected { expected_uid: 0, actual_uid: 0 }
        }
        Ok((IpcErrorCode::SessionBusy, _)) => PublicationError::SessionBusy,
        Ok((IpcErrorCode::ResourceLimit, _)) => {
            PublicationError::ResourceLimit { resource: "pin_or_reader", current: 0, limit: 0 }
        }
        Ok((IpcErrorCode::NotReady, _)) => PublicationError::NotReady { state: 0 },
        Ok((IpcErrorCode::CoverageChanged, _)) => {
            PublicationError::Revoked { reason: Invalidation::CoverageChanged, revocation_epoch: 0 }
        }
        Ok((IpcErrorCode::SourceChanged, _)) => {
            PublicationError::Revoked { reason: Invalidation::SourceChanged, revocation_epoch: 0 }
        }
        Ok((code, detail)) => {
            if let Some(inv) = Invalidation::from_code(u64::from(code.code())) {
                PublicationError::Revoked { reason: inv, revocation_epoch: 0 }
            } else {
                PublicationError::InvalidProtocol { detail }
            }
        }
        Err(err) => err,
    }
}
