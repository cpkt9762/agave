//! Control region mmap (`LSBCTRL2`) and local Unix `SOCK_STREAM` IPC / Pin protocol (§2.1.1, §2.1.7, §2.2.2).

#[cfg(any(test, feature = "test-util"))]
use std::collections::HashSet;
#[cfg(any(test, feature = "producer"))]
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(any(test, feature = "producer"))]
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(any(test, feature = "producer"))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(any(test, feature = "producer"))]
use std::thread::{self, JoinHandle};
use std::time::Duration;

use memmap2::{MmapOptions, MmapRaw};

#[cfg(any(test, feature = "producer"))]
use crate::publication::codec::encode_source;
use crate::publication::codec::{
    decode_limits, decode_source, read_array, read_u16, read_u32, read_u64,
};
use crate::publication::error::{Invalidation, IpcErrorCode, PublicationError};
#[cfg(any(test, feature = "producer"))]
use crate::publication::identity::encode_limits_bytes;
use crate::publication::identity::{SourceRecord, domain_hash, schema_id};
#[cfg(any(test, feature = "producer"))]
use crate::publication::layout::usize_to_u32;
use crate::publication::layout::{
    CTRL_HEADER_LEN, CTRL_MAGIC, ControlState, FORMAT_MAJOR, FORMAT_MINOR,
    HARD_LIMIT_MANIFEST_KEYS, IPC_ERROR_OPCODE, IPC_HEADER_LEN, IPC_MAGIC,
    IPC_MAX_ERROR_DETAIL_LEN, IpcOpcode, LIMITS_RECORD_LEN, Limits, SOURCE_RECORD_LEN,
    WATERMARK_OFFSET, WATERMARK_STRIDE, align4096, u64_to_usize, usize_to_u64,
};

#[cfg(not(all(target_has_atomic = "64", target_endian = "little")))]
compile_error!("lsb-shm-v2.0 control region requires little-endian 64-bit lock-free atomics");

const _: () = {
    assert!(std::mem::size_of::<AtomicU64>() == 8);
    assert!(std::mem::align_of::<AtomicU64>() == 8);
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
///
/// Uses [`MmapRaw`] so no `&[u8]` / `&mut [u8]` slice ever aliases the concurrently mutated
/// atomic slots in the `MAP_SHARED` mapping.
/// Only available behind the non-default `producer` feature (or `#[cfg(test)]`).
#[cfg(any(test, feature = "producer"))]
#[derive(Debug)]
pub struct ControlRegionWriter {
    mmap: MmapRaw,
    path: PathBuf,
    file_identity: FileIdentity,
    source_uuid: [u8; 16],
    os_boot_id: [u8; 16],
    coverage_epoch: u64,
    manifest_digest: [u8; 32],
    keys: Vec<[u8; 32]>,
}

#[cfg(any(test, feature = "producer"))]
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
        let mmap = MmapRaw::map_raw(&file)?;
        if mmap.len() as u64 != total_len {
            return Err(PublicationError::InvalidLength {
                section: "control_mmap",
                expected: total_len,
                actual: mmap.len() as u64,
            });
        }

        let base_ptr = mmap.as_mut_ptr();
        let mmap_len = mmap.len();
        // SAFETY: `file` was just created exclusively via `O_CREAT | O_EXCL | O_NOFOLLOW` with exact
        // length `total_len` and has not yet been published to any other thread or process.
        // Zeroing via `write_bytes` initializes every header, atomic, watermark, and padding byte
        // without creating a `&mut [u8]` reference over the shared mapping.
        unsafe {
            std::ptr::write_bytes(base_ptr, 0, mmap_len);
        }

        // Fixed immutable header fields (never mutated again after construction).
        let sid = schema_id();
        let key_count_u32 = usize_to_u32(keys.len(), "control_key_count")?;
        // SAFETY: Exclusive initialization before publication; all offsets and lengths are statically
        // within `CTRL_HEADER_LEN <= mmap_len` and do not overlap the atomic region `[64..128)`.
        unsafe {
            write_raw_bytes(base_ptr, mmap_len, 0, &CTRL_MAGIC);
            write_raw_bytes(base_ptr, mmap_len, 8, &FORMAT_MAJOR.to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 10, &FORMAT_MINOR.to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 12, &(CTRL_HEADER_LEN as u32).to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 16, &source_uuid);
            write_raw_bytes(base_ptr, mmap_len, 32, &sid);
            write_raw_bytes(base_ptr, mmap_len, 128, &key_count_u32.to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 132, &(WATERMARK_STRIDE as u32).to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 136, &WATERMARK_OFFSET.to_le_bytes());
            write_raw_bytes(base_ptr, mmap_len, 144, &os_boot_id);
            write_raw_bytes(base_ptr, mmap_len, 160, &manifest_digest);
        }

        // Populate immutable sorted watermark keys (`[base..base+32)` per entry).
        for (i, key) in keys.iter().enumerate() {
            let base = CTRL_HEADER_LEN + i * WATERMARK_STRIDE;
            // SAFETY: `i < keys.len()`, so `base + 32 <= mmap_len`, exclusively initialized here.
            unsafe {
                write_raw_bytes(base_ptr, mmap_len, base, key);
            }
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

    /// Monotonically advances a tracked key's observed ingress sequence and global high-water
    /// marks (`AcqRel`).
    ///
    /// Uses `fetch_max` on the per-key watermark before advancing `ingress_high_seq` so
    /// out-of-order concurrent callbacks for the same key can never regress the watermark, and
    /// any reader observing `ingress_high_seq >= ingress_seq` via `Acquire` is guaranteed to
    /// observe `observed_seq >= ingress_seq`.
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
        self.atomic_u64(wm_seq_off).fetch_max(ingress_seq, Ordering::AcqRel);
        self.atomic_u64(CTRL_OFFSET_CALLBACK_SLOT_HIGH_WATER)
            .fetch_max(callback_slot, Ordering::AcqRel);
        self.atomic_u64(CTRL_OFFSET_INGRESS_HIGH_SEQ).fetch_max(ingress_seq, Ordering::AcqRel);
        Ok(())
    }

    /// Reads an `Acquire` snapshot of control-area atomics.
    #[must_use]
    pub fn read_snapshot(&self) -> ControlSnapshot {
        read_control_snapshot_from_raw(self.mmap.as_ptr(), self.mmap.len())
    }

    fn atomic_u64(&self, offset: usize) -> &AtomicU64 {
        // SAFETY: `self.mmap` is a writable `MAP_SHARED` `MmapRaw` (page-aligned, fixed length,
        // never aliased by `&[u8]` / `&mut [u8]`). All callers pass 8-byte aligned atomic slot
        // offsets within `self.mmap.len()`.
        unsafe { atomic_u64_mut_at(self.mmap.as_mut_ptr(), self.mmap.len(), offset) }
    }
}

/// Read-only mmap handle to a coverage epoch's `control.shm`.
///
/// Uses a read-only [`MmapRaw`] so no `&[u8]` slice ever aliases the concurrently updated atomic
/// fields of the `MAP_SHARED` control region.
#[derive(Debug)]
pub struct ControlRegionReader {
    mmap: MmapRaw,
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

        let mmap = MmapOptions::new().map_raw_read_only(&file)?;
        if mmap.len() as u64 != file_identity.len {
            return Err(PublicationError::InvalidLength {
                section: "control_mmap",
                expected: file_identity.len,
                actual: mmap.len() as u64,
            });
        }

        let base_ptr = mmap.as_ptr();
        let mmap_len = mmap.len();

        // Copy only strictly immutable header prefixes/suffixes (`[0..64)` and `[128..192)`),
        // never forming a `&[u8]` over the concurrently updated atomic region `[64..128)`.
        let mut head_prefix = [0u8; 64];
        let mut head_meta = [0u8; 64];
        // SAFETY: `mmap_len >= CTRL_HEADER_LEN (4096)`; ranges `[0..64)` and `[128..192)` are
        // written once before file publication and never mutated afterward.
        unsafe {
            copy_raw_bytes(base_ptr, mmap_len, 0, &mut head_prefix);
            copy_raw_bytes(base_ptr, mmap_len, 128, &mut head_meta);
        }

        let magic = read_array::<8>(&head_prefix, 0)?;
        let major = read_u16(&head_prefix, 8)?;
        let minor = read_u16(&head_prefix, 10)?;
        if magic != CTRL_MAGIC || major != FORMAT_MAJOR || minor != FORMAT_MINOR {
            return Err(PublicationError::UnsupportedFormat { magic, major, minor });
        }

        let header_len = read_u32(&head_prefix, 12)?;
        if header_len != CTRL_HEADER_LEN as u32 {
            return Err(PublicationError::InvalidHeaderField { field: "control_header_len" });
        }
        let source_uuid = read_array::<16>(&head_prefix, 16)?;
        let actual_schema = read_array::<32>(&head_prefix, 32)?;
        let expected_schema = schema_id();
        if actual_schema != expected_schema {
            return Err(PublicationError::UnsupportedSchema {
                expected: expected_schema,
                actual: actual_schema,
            });
        }

        let key_count = read_u32(&head_meta, 0)?;
        let wm_stride = read_u32(&head_meta, 4)?;
        let wm_offset = read_u64(&head_meta, 8)?;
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

        let os_boot_id = read_array::<16>(&head_meta, 16)?;
        let manifest_digest = read_array::<32>(&head_meta, 32)?;
        // SAFETY: `[192..CTRL_HEADER_LEN)` is immutable reserved zero space within `mmap_len`.
        if !unsafe { raw_range_is_all_zero(base_ptr, mmap_len, 192, CTRL_HEADER_LEN - 192) } {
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
        let mut keys = Vec::new();
        keys.try_reserve_exact(count).map_err(|_| PublicationError::ResourceLimit {
            resource: "control_keys_alloc",
            current: count as u64,
            limit: HARD_LIMIT_MANIFEST_KEYS,
        })?;
        for i in 0..count {
            let base = CTRL_HEADER_LEN + i * WATERMARK_STRIDE;
            let mut key = [0u8; 32];
            // SAFETY: `[base..base+32)` and `[base+40..base+64)` are immutable per-watermark
            // fields (skipping the atomic `observed_seq` at `[base+32..base+40)`) within `mmap_len`.
            unsafe {
                copy_raw_bytes(base_ptr, mmap_len, base, &mut key);
                if !raw_range_is_all_zero(base_ptr, mmap_len, base + 40, WATERMARK_STRIDE - 40) {
                    return Err(PublicationError::NonZeroReserved { section: "control_watermark" });
                }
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
        // SAFETY: `[data_end_usize..mmap_len)` is immutable tail zero padding within `mmap_len`.
        if !unsafe {
            raw_range_is_all_zero(base_ptr, mmap_len, data_end_usize, mmap_len - data_end_usize)
        } {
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
        read_control_snapshot_from_raw(self.mmap.as_ptr(), self.mmap.len())
    }

    /// Reads the `Acquire` observed ingress sequence for a manifest key.
    #[must_use]
    pub fn read_key_observed_seq(&self, key: &[u8; 32]) -> Option<u64> {
        let idx = self.keys.binary_search(key).ok()?;
        let off = CTRL_HEADER_LEN + idx * WATERMARK_STRIDE + 32;
        // SAFETY: `self.mmap` is a page-aligned `MAP_SHARED` read-only mapping of validated length;
        // `off` is 8-byte aligned and `< self.mmap.len()` because `idx < self.keys.len()`.
        // Only an `Acquire` atomic load is executed on the `PROT_READ` mapping.
        Some(unsafe { atomic_load_acquire_at(self.mmap.as_ptr(), self.mmap.len(), off) })
    }
}

fn read_control_snapshot_from_raw(base: *const u8, len: usize) -> ControlSnapshot {
    let load_at = |offset: usize| -> u64 {
        // SAFETY: `base` is a page-aligned `MmapRaw` mapping of length >= 4096 and all
        // `CTRL_OFFSET_*` constants are 8-byte aligned within `[64..128)`. Only atomic `Acquire`
        // loads are performed, never writes or `&[u8]` aliasing.
        unsafe { atomic_load_acquire_at(base, len, offset) }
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
/// - `base` must point to a writable, page-aligned `MAP_SHARED` `MmapRaw` mapping of `len` bytes
///   that remains live and un-truncated for the lifetime `'a`.
/// - `offset` must be a multiple of 8 with `offset + 8 <= len`.
/// - The 8 bytes at `base.add(offset)` must be initialized and accessed exclusively via 64-bit
///   atomic operations across all threads and processes (no `&[u8]` / `&mut [u8]` aliasing).
#[cfg(any(test, feature = "producer"))]
unsafe fn atomic_u64_mut_at<'a>(base: *mut u8, len: usize, offset: usize) -> &'a AtomicU64 {
    debug_assert!(offset.is_multiple_of(8));
    debug_assert!(offset.checked_add(8).is_some_and(|end| end <= len));
    debug_assert!((base as usize).is_multiple_of(std::mem::align_of::<AtomicU64>()));
    // SAFETY: Caller upholds alignment, bounds, lifetime, writable provenance (`MmapRaw::as_mut_ptr`),
    // and exclusive atomic access over this slot (`AtomicU64` wraps `UnsafeCell<u64>`).
    // Hardware lock-free 64-bit atomics are statically enforced at crate compile time, making
    // cross-process `MAP_SHARED` synchronization well-defined on little-endian x86_64/AArch64.
    unsafe { AtomicU64::from_ptr(base.add(offset).cast::<u64>()) }
}

/// # Safety
/// - `base` must point to a readable, page-aligned `MAP_SHARED` `MmapRaw` mapping of `len` bytes
///   that remains live and un-truncated during this call.
/// - `offset` must be a multiple of 8 with `offset + 8 <= len`.
/// - The 8 bytes at `base.add(offset)` must be initialized and accessed exclusively via 64-bit
///   atomic operations across all threads and processes (never via `&[u8]`).
/// - Only an atomic `load` is performed, so calling on a `PROT_READ` mapping is sound and will
///   never attempt a write.
unsafe fn atomic_load_acquire_at(base: *const u8, len: usize, offset: usize) -> u64 {
    debug_assert!(offset.is_multiple_of(8));
    debug_assert!(offset.checked_add(8).is_some_and(|end| end <= len));
    debug_assert!((base as usize).is_multiple_of(std::mem::align_of::<AtomicU64>()));
    // SAFETY: `base` originates directly from `MmapRaw::as_ptr()` (never from `&[u8]`), meets
    // `AtomicU64` size/alignment and bounds, and only executes an `Acquire` load.
    unsafe { AtomicU64::from_ptr(base.add(offset).cast::<u64>().cast_mut()) }
        .load(Ordering::Acquire)
}

/// # Safety
/// `base` must point to an exclusively initialized writable mapping of `len` bytes, and
/// `offset + src.len() <= len`.
#[cfg(any(test, feature = "producer"))]
unsafe fn write_raw_bytes(base: *mut u8, len: usize, offset: usize, src: &[u8]) {
    debug_assert!(offset.checked_add(src.len()).is_some_and(|end| end <= len));
    // SAFETY: Bounds checked by caller; exclusive write during `ControlRegionWriter::create_new`.
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(offset), src.len());
    }
}

/// # Safety
/// `base` must point to a readable mapping of `len` bytes, `offset + dst.len() <= len`, and the
/// byte range `[offset..offset+dst.len())` must be immutable (never concurrently written).
unsafe fn copy_raw_bytes(base: *const u8, len: usize, offset: usize, dst: &mut [u8]) {
    debug_assert!(offset.checked_add(dst.len()).is_some_and(|end| end <= len));
    // SAFETY: Bounds and immutability of this static header/key slice guaranteed by caller.
    unsafe {
        std::ptr::copy_nonoverlapping(base.add(offset), dst.as_mut_ptr(), dst.len());
    }
}

/// # Safety
/// `base` must point to a readable mapping of `len` bytes, `offset + count <= len`, and the
/// byte range `[offset..offset+count)` must be immutable (never concurrently written).
unsafe fn raw_range_is_all_zero(base: *const u8, len: usize, offset: usize, count: usize) -> bool {
    debug_assert!(offset.checked_add(count).is_some_and(|end| end <= len));
    let mut i = 0;
    while i < count {
        // SAFETY: `offset + i < len` and the target reserved/padding range is immutable.
        if unsafe { *base.add(offset + i) } != 0 {
            return false;
        }
        i += 1;
    }
    true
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
        if !crate::publication::codec::is_all_zero(&bytes[40..48]) {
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
#[cfg(any(test, feature = "producer"))]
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
        Err(err)
            if err.kind() == ErrorKind::WouldBlock
                || err.kind() == ErrorKind::TimedOut
                || err.kind() == ErrorKind::Interrupted =>
        {
            return Ok(None);
        }
        Err(err) => return Err(PublicationError::Io(err)),
    };
    if first_read < IPC_HEADER_LEN {
        stream.read_exact(&mut hdr_buf[first_read..])?;
    }
    let header = IpcFrameHeader::decode(&hdr_buf, max_frame_bytes)?;
    let payload_len = u64_to_usize(header.payload_len, "ipc_read_payload_len")?;
    let mut payload = Vec::new();
    payload.try_reserve_exact(payload_len).map_err(|_| PublicationError::ResourceLimit {
        resource: "ipc_payload_alloc",
        current: header.payload_len,
        limit: max_frame_bytes,
    })?;
    payload.resize(payload_len, 0);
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
    let mut payload = Vec::new();
    payload.try_reserve_exact(payload_len).map_err(|_| PublicationError::ResourceLimit {
        resource: "ipc_payload_alloc",
        current: header.payload_len,
        limit: max_frame_bytes,
    })?;
    payload.resize(payload_len, 0);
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
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone)]
pub(crate) struct RetainedGeneration {
    pub file_len: u64,
    pub publication_id: [u8; 32],
    pub path: PathBuf,
    pub pin_count: usize,
}

/// Shared state protected by the single publish/pin mutex (§2.1.7).
#[cfg(any(test, feature = "producer"))]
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
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) session_streams: HashMap<u64, UnixStream>,
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) closed_sessions: HashSet<u64>,
}

#[cfg(any(test, feature = "producer"))]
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
            #[cfg(any(test, feature = "test-util"))]
            session_streams: HashMap::new(),
            #[cfg(any(test, feature = "test-util"))]
            closed_sessions: HashSet::new(),
        }
    }

    /// Reclaims old unpinned generations that are not the current `latest_generation`.
    ///
    /// Refunds `retained_shm_bytes` and removes the descriptor only after `remove_file` succeeds
    /// (or reports `NotFound`), so a failed unlink never undercounts retained `/dev/shm` usage.
    pub(crate) fn reclaim_unpinned_old(&mut self) {
        let latest = self.latest_generation;
        let to_remove: Vec<u64> = self
            .retained
            .iter()
            .filter(|&(&gen_id, desc)| gen_id != latest && desc.pin_count == 0)
            .map(|(&gen_id, _)| gen_id)
            .collect();
        for gen_id in to_remove {
            let should_remove = match self.retained.get(&gen_id) {
                Some(desc) => match fs::remove_file(&desc.path) {
                    Ok(()) => true,
                    Err(err) if err.kind() == ErrorKind::NotFound => true,
                    Err(_) => false,
                },
                None => false,
            };
            if should_remove && let Some(desc) = self.retained.remove(&gen_id) {
                self.retained_shm_bytes = self.retained_shm_bytes.saturating_sub(desc.file_len);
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
#[cfg(any(test, feature = "producer"))]
pub(crate) struct PinServer {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

#[cfg(any(test, feature = "producer"))]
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

#[cfg(any(test, feature = "producer"))]
impl Drop for PinServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(any(test, feature = "producer"))]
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

    // Enforce reader count limit and (under test-util) register stream handle for targeted shutdown.
    #[cfg(any(test, feature = "test-util"))]
    let cloned_for_registry = stream.try_clone().ok();
    let admitted_reader = match registry.lock() {
        Ok(mut guard) => {
            if (guard.active_readers as u64) >= guard.limits.readers {
                false
            } else {
                guard.active_readers += 1;
                #[cfg(any(test, feature = "test-util"))]
                if let Some(cloned) = cloned_for_registry {
                    guard.session_streams.insert(session_id, cloned);
                }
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
        #[cfg(any(test, feature = "test-util"))]
        if let Ok(guard) = registry.lock()
            && guard.closed_sessions.contains(&session_id)
        {
            break;
        }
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
                let release_res: Result<(), (IpcErrorCode, &'static str)> = match registry.lock() {
                    Ok(mut guard) => {
                        if hdr.coverage_epoch != guard.coverage_epoch {
                            Err((IpcErrorCode::CoverageChanged, "coverage epoch mismatch"))
                        } else if let Some(&(owner_sid, gen_id)) = guard.active_pins.get(&pin_id) {
                            if owner_sid == session_id {
                                guard.active_pins.remove(&pin_id);
                                if let Some(pos) = session_pins.iter().position(|&p| p == pin_id) {
                                    session_pins.swap_remove(pos);
                                }
                                if let Some(desc) = guard.retained.get_mut(&gen_id) {
                                    desc.pin_count = desc.pin_count.saturating_sub(1);
                                }
                                Ok(())
                            } else {
                                Err((IpcErrorCode::UnknownPin, "unknown or duplicate pin_id"))
                            }
                        } else {
                            Err((IpcErrorCode::UnknownPin, "unknown or duplicate pin_id"))
                        }
                    }
                    Err(_) => break,
                };
                match release_res {
                    Ok(()) => {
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
        #[cfg(any(test, feature = "test-util"))]
        {
            guard.session_streams.remove(&session_id);
            guard.closed_sessions.remove(&session_id);
        }
        guard.active_readers = guard.active_readers.saturating_sub(1);
    }
}

/// Non-blocking socket peer-liveness probe shared by [`PinClient`] and
/// [`SourceHealthHandle`](crate::publication::reader::SourceHealthHandle) (P1-09).
///
/// Owns a duplicated [`UnixStream`] descriptor so liveness checks never suffer fd reuse and
/// never contend on the [`PinClient`] IPC mutex.
#[derive(Debug)]
pub struct PeerHealthProbe {
    stream: UnixStream,
    session_alive: Arc<AtomicBool>,
}

impl PeerHealthProbe {
    /// Probes the underlying Unix socket without consuming queued bytes and updates the shared
    /// `session_alive` flag when peer disconnect, reset, or hangup is observed.
    #[must_use]
    pub fn poll_alive(&self) -> bool {
        poll_socket_peer_alive(&self.stream, &self.session_alive)
    }

    /// Creates an independent handle probing the same underlying Unix socket and liveness flag.
    pub fn try_clone(&self) -> Result<Self, PublicationError> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            session_alive: Arc::clone(&self.session_alive),
        })
    }
}

fn poll_socket_peer_alive(stream: &UnixStream, session_alive: &AtomicBool) -> bool {
    if !session_alive.load(Ordering::Acquire) {
        return false;
    }
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let mut rc;
    let mut attempts = 0u8;
    loop {
        // SAFETY: `pfd` points to a single valid `libc::pollfd` for the live owned `UnixStream` fd.
        rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0
            && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted
            && attempts < 2
        {
            attempts += 1;
            continue;
        }
        break;
    }
    if rc < 0 {
        session_alive.store(false, Ordering::Release);
        return false;
    }
    if rc > 0 {
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            session_alive.store(false, Ordering::Release);
            return false;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut byte = [0u8; 1];
            // SAFETY: `MSG_PEEK | MSG_DONTWAIT` inspects readiness without removing bytes from the stream.
            let peeked = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    byte.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if peeked == 0 {
                session_alive.store(false, Ordering::Release);
                return false;
            }
            if peeked < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != ErrorKind::WouldBlock && err.kind() != ErrorKind::Interrupted {
                    session_alive.store(false, Ordering::Release);
                    return false;
                }
            }
        }
    }
    true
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

    /// Creates a [`PeerHealthProbe`] bound to this client's socket and liveness state.
    pub fn peer_health_probe(&self) -> Result<PeerHealthProbe, PublicationError> {
        Ok(PeerHealthProbe {
            stream: self.stream.try_clone()?,
            session_alive: Arc::clone(&self.session_alive),
        })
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
        poll_socket_peer_alive(&self.stream, &self.session_alive)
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

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    fn make_control_sandbox(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from("target/test-data/ctrl_unit").join(format!(
            "{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("create control test sandbox");
        dir
    }

    #[test]
    fn p1_01_watermark_monotonic_out_of_order_same_key_commits() {
        let dir = make_control_sandbox("wm_mono");
        let ctrl_path = dir.join("control.shm");
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let keys = [k1, k2];

        let writer = Arc::new(
            ControlRegionWriter::create_new(
                &ctrl_path,
                [0x07u8; 16],
                [0x08u8; 16],
                1,
                [0xaa; 32],
                &keys,
                1_000,
            )
            .expect("create control writer"),
        );
        let reader = ControlRegionReader::open(&ctrl_path).expect("open control reader");

        // Deterministic out-of-order same-key commits: higher seq arrives first, lower seq second.
        writer.update_watermark(&k1, 200, 50).expect("commit higher seq");
        writer.update_watermark(&k1, 150, 49).expect("commit lower out-of-order seq");
        assert_eq!(reader.read_key_observed_seq(&k1), Some(200));
        let snap = reader.read_snapshot();
        assert_eq!(snap.ingress_high_seq, 200);
        assert_eq!(snap.callback_slot_high_water, 50);

        // Concurrent out-of-order multi-thread commits for the same key.
        let thread_count = 4;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);
        for tid in 0..thread_count {
            let w = Arc::clone(&writer);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                // Intentionally submit descending sequences interleaved across threads.
                let base = 1_000 + (tid as u64) * 100;
                for offset in (0..100u64).rev() {
                    let seq = base + offset;
                    let slot = 100 + seq;
                    w.update_watermark(&k1, seq, slot).expect("concurrent watermark update");
                }
            }));
        }
        for h in handles {
            h.join().expect("watermark worker joined");
        }

        let expected_max = 1_000 + (thread_count as u64 - 1) * 100 + 99;
        assert_eq!(reader.read_key_observed_seq(&k1), Some(expected_max));
        assert_eq!(reader.read_key_observed_seq(&k2), Some(0));
        let final_snap = reader.read_snapshot();
        assert_eq!(final_snap.ingress_high_seq, expected_max);
        assert_eq!(final_snap.callback_slot_high_water, 100 + expected_max);

        drop(reader);
        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_raw_mmap_atomics_preserve_static_header_and_invalidation_order() {
        let dir = make_control_sandbox("raw_mmap");
        let ctrl_path = dir.join("control.shm");
        let k1 = [0x01u8; 32];
        let writer = ControlRegionWriter::create_new(
            &ctrl_path,
            [0x0au8; 16],
            [0x0bu8; 16],
            3,
            [0x55u8; 32],
            &[k1],
            5_000,
        )
        .expect("create control writer");
        let reader = ControlRegionReader::open(&ctrl_path).expect("open control reader");

        assert_eq!(reader.source_uuid(), [0x0au8; 16]);
        assert_eq!(reader.os_boot_id(), [0x0bu8; 16]);
        assert_eq!(reader.manifest_digest(), [0x55u8; 32]);
        assert_eq!(reader.keys(), &[k1]);

        writer.publish_generation(1, true);
        writer.update_heartbeat(9_999);
        writer.update_watermark(&k1, 42, 77).expect("update watermark");

        let snap = reader.read_snapshot();
        assert_eq!(snap.state, Some(ControlState::Ready));
        assert_eq!(snap.latest_generation, 1);
        assert_eq!(snap.coverage_epoch, 3);
        assert_eq!(snap.revocation_epoch, 1);
        assert_eq!(snap.heartbeat_mono_ns, 9_999);
        assert_eq!(snap.ingress_high_seq, 42);
        assert_eq!(snap.callback_slot_high_water, 77);
        assert_eq!(snap.fatal_code, 0);

        let rev = writer.invalidate(Invalidation::SourceGap);
        assert_eq!(rev, 2);
        // Second invalidation must preserve the first fatal_code.
        let rev2 = writer.invalidate(Invalidation::ResourceLimit);
        assert_eq!(rev2, 3);
        let inv_snap = reader.read_snapshot();
        assert_eq!(inv_snap.state, Some(ControlState::Invalid));
        assert_eq!(inv_snap.revocation_epoch, 3);
        assert_eq!(inv_snap.fatal_code, Invalidation::SourceGap.code());

        drop(reader);
        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }
}
