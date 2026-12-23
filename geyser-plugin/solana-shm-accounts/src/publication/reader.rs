//! Immutable copy-on-acquire publication reader and [`FrozenExecutionSnapshot`] (§2.1.7, §2.3.3).

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::publication::codec::{PublicationCodec, ValidatedPage, compute_manifest_digest};
use crate::publication::control::{
    ControlRegionReader, PinClient, check_fd_identity, format_generation_file_name,
    monotonic_now_ns, open_readonly_regular_file,
};
use crate::publication::error::{Invalidation, PublicationError, SnapshotError};
use crate::publication::identity::{
    AbsenceEvidence, BankRecord, CompletionRecord, CoverageRecord, FreshnessReceipt, FrozenClock,
    ManifestEntry, PublicationIdentity, PublicationRecord, SourceRecord,
};
use crate::publication::layout::{
    ACCOUNT_FLAG_BASELINE_PAIR, ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_RAW_TOMBSTONE,
    ACCOUNT_FLAG_SIGNATURE, ACCOUNT_FLAG_WRITE_VERSION, AccountSourceKind, AccountState,
    ControlState, DEFAULT_COPY_TIMEOUT_NS, DEFAULT_HEARTBEAT_TIMEOUT_NS, DEFAULT_PIN_TIMEOUT_NS,
    DEFAULT_READER_MAX_SNAPSHOT_BYTES, DEFAULT_READER_MAX_SNAPSHOTS, Limits, MANIFEST_ROLES_MASK,
};

/// Validated, strictly sorted manifest used by readers to verify coverage identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsManifest {
    entries: Vec<ManifestEntry>,
    manifest_digest: [u8; 32],
}

impl LsManifest {
    /// Constructs a validated [`LsManifest`], enforcing strict key sort order, uniqueness,
    /// valid role bitmasks, and size bounds.
    pub fn new(entries: Vec<ManifestEntry>, limits: &Limits) -> Result<Self, PublicationError> {
        limits.validate()?;
        if entries.is_empty() || (entries.len() as u64) > limits.manifest_keys {
            return Err(PublicationError::InvalidLength {
                section: "manifest_keys",
                expected: limits.manifest_keys,
                actual: entries.len() as u64,
            });
        }
        for (i, entry) in entries.iter().enumerate() {
            if entry.roles == 0 || (entry.roles & !MANIFEST_ROLES_MASK) != 0 {
                return Err(PublicationError::UnknownFlags {
                    section: "manifest_roles",
                    flags: entry.roles,
                });
            }
            if entry.max_data_len > limits.account_data_bytes {
                return Err(PublicationError::InvalidLength {
                    section: "manifest_max_data_len",
                    expected: limits.account_data_bytes,
                    actual: entry.max_data_len,
                });
            }
            if i > 0 {
                if entries[i - 1].key == entry.key {
                    return Err(PublicationError::DuplicateKey { key: entry.key });
                }
                if entries[i - 1].key > entry.key {
                    return Err(PublicationError::UnsortedKeys { index: i });
                }
            }
        }
        let manifest_digest = compute_manifest_digest(&entries)?;
        Ok(Self { entries, manifest_digest })
    }

    #[must_use]
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }
}

/// Owned, immutable present account view stored inside [`FrozenExecutionSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenAccount {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub rent_epoch: u64,
    pub executable: bool,
    pub data: Vec<u8>,
    pub data_sha256: [u8; 32],
    pub source_kind: AccountSourceKind,
    pub last_write_slot: Option<u64>,
    pub last_write_bank_id: Option<u64>,
    pub write_version: Option<u64>,
    pub baseline_observed_slot: Option<u64>,
    pub baseline_observed_bank_id: Option<u64>,
    pub covered_observed_seq: u64,
    pub signature: Option<[u8; 64]>,
}

/// Borrowed account entry returned by [`FrozenExecutionSnapshot::account`] (§2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenAccountRef<'a> {
    Present(&'a FrozenAccount),
    Absent(&'a AbsenceEvidence),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredFrozenAccount {
    Present(FrozenAccount),
    Absent(AbsenceEvidence),
}

impl StoredFrozenAccount {
    fn key(&self) -> &[u8; 32] {
        match self {
            Self::Present(a) => &a.key,
            Self::Absent(a) => &a.key,
        }
    }

    fn covered_observed_seq(&self) -> u64 {
        match self {
            Self::Present(a) => a.covered_observed_seq,
            Self::Absent(a) => a.covered_observed_seq,
        }
    }

    fn as_ref(&self) -> FrozenAccountRef<'_> {
        match self {
            Self::Present(a) => FrozenAccountRef::Present(a),
            Self::Absent(a) => FrozenAccountRef::Absent(a),
        }
    }
}

/// Separate liveness and watermark handle bound to a control region (never exposes account data).
#[derive(Debug)]
pub struct SourceHealthHandle {
    control: ControlRegionReader,
    expected_source_uuid: [u8; 16],
    expected_os_boot_id: [u8; 16],
    expected_coverage_epoch: u64,
    expected_manifest_digest: [u8; 32],
    session_alive: Arc<AtomicBool>,
    heartbeat_timeout_ns: u64,
    max_snapshot_age_ns: Option<u64>,
}

impl SourceHealthHandle {
    fn check_freshness(
        &self,
        snapshot: &FrozenExecutionSnapshot,
        keys: &[[u8; 32]],
    ) -> Result<FreshnessReceipt, SnapshotError> {
        if !self.session_alive.load(Ordering::Acquire) {
            return Err(SnapshotError::SourceChanged);
        }
        if self.control.source_uuid() != self.expected_source_uuid
            || self.control.os_boot_id() != self.expected_os_boot_id
        {
            return Err(SnapshotError::SourceChanged);
        }
        if self.control.manifest_digest() != self.expected_manifest_digest {
            return Err(SnapshotError::CoverageChanged);
        }
        self.control.verify_path_inode().map_err(|_| SnapshotError::SourceUnhealthy {
            reason: "control file inode or length changed",
        })?;

        // Validate every requested key belongs to this snapshot's manifest before checking watermarks.
        let mut expected_seqs = Vec::with_capacity(keys.len());
        for key in keys {
            let idx = snapshot
                .accounts
                .binary_search_by_key(key, |entry| *entry.key())
                .map_err(|_| SnapshotError::OutsideManifest { key: *key })?;
            expected_seqs.push((*key, snapshot.accounts[idx].covered_observed_seq()));
        }

        // Spec §2.3.5: check control + keys, then re-read ingress_high_seq/revocation;
        // if high-water moved on unrelated keys, allow at most one full re-check pass.
        for attempt in 0..2 {
            let before = self.control.read_snapshot();
            let now_ns = monotonic_now_ns().map_err(|_| SnapshotError::SourceUnhealthy {
                reason: "failed to read CLOCK_MONOTONIC",
            })?;
            self.validate_control_snapshot(snapshot, &before, now_ns)?;

            for &(key, expected_seq) in &expected_seqs {
                let observed_seq = self
                    .control
                    .read_key_observed_seq(&key)
                    .ok_or(SnapshotError::OutsideManifest { key })?;
                if observed_seq != expected_seq {
                    return Err(SnapshotError::SnapshotStale { key, expected_seq, observed_seq });
                }
            }

            let after = self.control.read_snapshot();
            let after_now = monotonic_now_ns().map_err(|_| SnapshotError::SourceUnhealthy {
                reason: "failed to read CLOCK_MONOTONIC",
            })?;
            self.validate_control_snapshot(snapshot, &after, after_now)?;

            if !self.session_alive.load(Ordering::Acquire) {
                return Err(SnapshotError::SourceChanged);
            }

            if before.ingress_high_seq == after.ingress_high_seq || attempt == 1 {
                return Ok(FreshnessReceipt {
                    identity: snapshot.identity,
                    checked_at_mono_ns: after_now,
                    heartbeat_mono_ns: after.heartbeat_mono_ns,
                    revocation_epoch: after.revocation_epoch,
                    ingress_high_seq: after.ingress_high_seq,
                    checked_keys: keys.len(),
                });
            }
        }

        Err(SnapshotError::FreshnessRetryExhausted)
    }

    fn validate_control_snapshot(
        &self,
        snapshot: &FrozenExecutionSnapshot,
        ctrl: &crate::publication::control::ControlSnapshot,
        now_ns: u64,
    ) -> Result<(), SnapshotError> {
        if ctrl.state == Some(ControlState::Invalid) || ctrl.fatal_code != 0 {
            let reason =
                Invalidation::from_code(ctrl.fatal_code).unwrap_or(Invalidation::SourceChanged);
            return Err(SnapshotError::Revoked { reason, revocation_epoch: ctrl.revocation_epoch });
        }
        if ctrl.state != Some(ControlState::Ready) {
            return Err(SnapshotError::SourceUnhealthy { reason: "control state is not Ready" });
        }
        if ctrl.coverage_epoch != self.expected_coverage_epoch {
            return Err(SnapshotError::CoverageChanged);
        }
        if ctrl.revocation_epoch != snapshot.publication.revocation_epoch {
            return Err(SnapshotError::Revoked {
                reason: Invalidation::SourceChanged,
                revocation_epoch: ctrl.revocation_epoch,
            });
        }
        if now_ns.saturating_sub(ctrl.heartbeat_mono_ns) > self.heartbeat_timeout_ns {
            return Err(SnapshotError::SourceUnhealthy { reason: "publisher heartbeat expired" });
        }
        if let Some(max_age) = self.max_snapshot_age_ns {
            let age = now_ns.saturating_sub(snapshot.copied_at_mono_ns);
            if age > max_age {
                return Err(SnapshotError::SnapshotExpired { age_ns: age, max_age_ns: max_age });
            }
        }
        Ok(())
    }
}

/// Immutable, process-local owned snapshot produced by [`PublicationClient::acquire_latest`] (§2.3.3).
///
/// Holds no mmap references and exposes no mutable account accessors.
#[derive(Debug)]
pub struct FrozenExecutionSnapshot {
    identity: PublicationIdentity,
    publication: PublicationRecord,
    source: SourceRecord,
    coverage: CoverageRecord,
    bank: BankRecord,
    completion: CompletionRecord,
    clock: FrozenClock,
    accounts: Vec<StoredFrozenAccount>,
    copied_at_mono_ns: u64,
    file_len: u64,
    health: Option<Arc<SourceHealthHandle>>,
}

impl FrozenExecutionSnapshot {
    pub(crate) fn from_validated(
        page: ValidatedPage,
        copied_at_mono_ns: u64,
        health: Option<Arc<SourceHealthHandle>>,
    ) -> Self {
        let identity = *page.identity();
        let publication = *page.publication();
        let source = *page.source();
        let coverage = *page.coverage();
        let bank = *page.bank();
        let completion = *page.completion();
        let clock = *page.clock();
        let file_len = page.file_len();

        let accounts = page
            .accounts()
            .iter()
            .map(|owned| {
                let r = owned.record;
                let has_lw = (r.flags & ACCOUNT_FLAG_LAST_WRITE_PAIR) != 0;
                let has_wv = (r.flags & ACCOUNT_FLAG_WRITE_VERSION) != 0;
                let has_sig = (r.flags & ACCOUNT_FLAG_SIGNATURE) != 0;
                let has_bl = (r.flags & ACCOUNT_FLAG_BASELINE_PAIR) != 0;
                let is_tombstone = (r.flags & ACCOUNT_FLAG_RAW_TOMBSTONE) != 0;

                match r.state {
                    AccountState::Present => StoredFrozenAccount::Present(FrozenAccount {
                        key: r.key,
                        owner: r.owner,
                        lamports: r.lamports,
                        rent_epoch: r.rent_epoch,
                        executable: r.executable,
                        data: owned.data.clone(),
                        data_sha256: r.data_sha256,
                        source_kind: r.source_kind,
                        last_write_slot: has_lw.then_some(r.last_write_slot),
                        last_write_bank_id: has_lw.then_some(r.last_write_bank_id),
                        write_version: has_wv.then_some(r.write_version),
                        baseline_observed_slot: has_bl.then_some(r.baseline_observed_slot),
                        baseline_observed_bank_id: has_bl.then_some(r.baseline_observed_bank_id),
                        covered_observed_seq: r.covered_observed_seq,
                        signature: has_sig.then_some(r.signature),
                    }),
                    AccountState::Absent => StoredFrozenAccount::Absent(AbsenceEvidence {
                        key: r.key,
                        source_kind: r.source_kind,
                        is_raw_tombstone: is_tombstone,
                        raw_owner: r.owner,
                        raw_rent_epoch: r.rent_epoch,
                        raw_executable: r.executable,
                        raw_data: owned.data.clone(),
                        raw_data_sha256: r.data_sha256,
                        last_write_slot: has_lw.then_some(r.last_write_slot),
                        last_write_bank_id: has_lw.then_some(r.last_write_bank_id),
                        write_version: has_wv.then_some(r.write_version),
                        baseline_observed_slot: has_bl.then_some(r.baseline_observed_slot),
                        baseline_observed_bank_id: has_bl.then_some(r.baseline_observed_bank_id),
                        covered_observed_seq: r.covered_observed_seq,
                        signature: has_sig.then_some(r.signature),
                    }),
                }
            })
            .collect();

        Self {
            identity,
            publication,
            source,
            coverage,
            bank,
            completion,
            clock,
            accounts,
            copied_at_mono_ns,
            file_len,
            health,
        }
    }

    /// Looks up an account in the frozen snapshot; returns [`SnapshotError::OutsideManifest`] for unknown keys.
    pub fn account(&self, key: &[u8; 32]) -> Result<FrozenAccountRef<'_>, SnapshotError> {
        let idx = self
            .accounts
            .binary_search_by_key(key, |entry| *entry.key())
            .map_err(|_| SnapshotError::OutsideManifest { key: *key })?;
        Ok(self.accounts[idx].as_ref())
    }

    /// Returns the full five-field Clock sysvar verified against `bank.slot`.
    #[must_use]
    pub const fn clock(&self) -> &FrozenClock {
        &self.clock
    }

    /// Returns the immutable publication identity tuple.
    #[must_use]
    pub const fn identity(&self) -> &PublicationIdentity {
        &self.identity
    }

    /// Checks live source health, revocation epoch, heartbeat, age, and per-key callback watermarks.
    pub fn check_freshness(&self, keys: &[[u8; 32]]) -> Result<FreshnessReceipt, SnapshotError> {
        let Some(ref health) = self.health else {
            return Err(SnapshotError::MissingHealthHandle);
        };
        health.check_freshness(self, keys)
    }

    #[must_use]
    pub const fn publication(&self) -> &PublicationRecord {
        &self.publication
    }

    #[must_use]
    pub const fn source(&self) -> &SourceRecord {
        &self.source
    }

    #[must_use]
    pub const fn coverage(&self) -> &CoverageRecord {
        &self.coverage
    }

    #[must_use]
    pub const fn bank(&self) -> &BankRecord {
        &self.bank
    }

    #[must_use]
    pub const fn completion(&self) -> &CompletionRecord {
        &self.completion
    }

    #[must_use]
    pub const fn copied_at_mono_ns(&self) -> u64 {
        self.copied_at_mono_ns
    }

    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.file_len
    }
}

/// Configuration for [`PublicationClient`].
#[derive(Debug, Clone)]
pub struct PublicationClientConfig {
    pub coverage_dir: PathBuf,
    pub socket_path: PathBuf,
    pub expected_source_uuid: [u8; 16],
    pub expected_os_boot_id: [u8; 16],
    pub expected_coverage_epoch: u64,
    pub heartbeat_timeout_ns: u64,
    pub pin_timeout_ns: u64,
    pub copy_timeout_ns: u64,
    pub max_snapshot_age_ns: Option<u64>,
    pub max_retained_snapshots: usize,
    pub max_retained_snapshot_bytes: usize,
}

impl PublicationClientConfig {
    /// Creates a config with spec §2.1.6 / §2.3.3 default timeouts and retention caps.
    #[must_use]
    pub fn with_defaults(
        coverage_dir: PathBuf,
        socket_path: PathBuf,
        expected_source_uuid: [u8; 16],
        expected_os_boot_id: [u8; 16],
        expected_coverage_epoch: u64,
    ) -> Self {
        Self {
            coverage_dir,
            socket_path,
            expected_source_uuid,
            expected_os_boot_id,
            expected_coverage_epoch,
            heartbeat_timeout_ns: DEFAULT_HEARTBEAT_TIMEOUT_NS,
            pin_timeout_ns: DEFAULT_PIN_TIMEOUT_NS,
            copy_timeout_ns: DEFAULT_COPY_TIMEOUT_NS,
            max_snapshot_age_ns: None,
            max_retained_snapshots: DEFAULT_READER_MAX_SNAPSHOTS,
            max_retained_snapshot_bytes: DEFAULT_READER_MAX_SNAPSHOT_BYTES,
        }
    }
}

/// Optional synchronization callbacks fired at the four §2.1.7 / G10 acquire boundaries.
///
/// These hooks only observe or pause execution between steps; they cannot weaken or skip
/// any validation, pin, digest, or freshness check.
#[derive(Default)]
pub struct AcquireHooks<'a> {
    pub after_acquire_head: Option<&'a mut dyn FnMut(u64)>,
    pub after_pin: Option<&'a mut dyn FnMut(u64, u64)>,
    pub after_copy: Option<&'a mut dyn FnMut(u64)>,
    pub before_release_pin: Option<&'a mut dyn FnMut(u64, u64)>,
}

/// Reader client combining control-region observation, Pin IPC leasing, and owned-copy decoding.
pub struct PublicationClient {
    config: PublicationClientConfig,
    health: Arc<SourceHealthHandle>,
    pin_client: Mutex<PinClient>,
    retained_views: Mutex<Vec<(Weak<FrozenExecutionSnapshot>, usize)>>,
}

impl PublicationClient {
    /// Opens `control.shm`, connects to the local Pin socket, verifies `Hello` source/limits,
    /// and binds the reader session to `(source_uuid, os_boot_id, coverage_epoch)`.
    pub fn connect(config: PublicationClientConfig) -> Result<Self, PublicationError> {
        let control_path = config.coverage_dir.join("control.shm");
        let control = ControlRegionReader::open(&control_path)?;
        if control.source_uuid() != config.expected_source_uuid
            || control.os_boot_id() != config.expected_os_boot_id
        {
            return Err(PublicationError::SourceMismatch);
        }

        let pin_client =
            PinClient::connect(&config.socket_path, Duration::from_nanos(config.pin_timeout_ns))?;
        if pin_client.source().source_uuid != config.expected_source_uuid
            || pin_client.source().os_boot_id != config.expected_os_boot_id
        {
            return Err(PublicationError::SourceMismatch);
        }

        let session_alive = pin_client.session_alive_handle();
        let expected_manifest_digest = control.manifest_digest();
        let health = Arc::new(SourceHealthHandle {
            control,
            expected_source_uuid: config.expected_source_uuid,
            expected_os_boot_id: config.expected_os_boot_id,
            expected_coverage_epoch: config.expected_coverage_epoch,
            expected_manifest_digest,
            session_alive,
            heartbeat_timeout_ns: config.heartbeat_timeout_ns,
            max_snapshot_age_ns: config.max_snapshot_age_ns,
        });

        Ok(Self {
            config,
            health,
            pin_client: Mutex::new(pin_client),
            retained_views: Mutex::new(Vec::new()),
        })
    }

    /// Acquires, pins, copies, decodes, verifies, and releases the latest immutable generation (§2.1.7, §2.3.3).
    pub fn acquire_latest(
        &self,
        expected: &LsManifest,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        let mut hooks = AcquireHooks::default();
        self.acquire_latest_with_hooks(expected, &mut hooks)
    }

    /// Same as [`Self::acquire_latest`], with optional boundary hooks for deterministic concurrency tests.
    pub fn acquire_latest_with_hooks(
        &self,
        expected: &LsManifest,
        hooks: &mut AcquireHooks<'_>,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        if self.health.control.manifest_digest() != expected.manifest_digest() {
            return Err(PublicationError::ManifestMismatch);
        }
        self.health.control.verify_path_inode()?;

        // Check local snapshot retention bounds before allocating a new owned copy (§2.3.3).
        let (live_count, live_bytes) = self.prune_and_measure_retained()?;
        if live_count >= self.config.max_retained_snapshots {
            return Err(PublicationError::ResourceLimit {
                resource: "reader_retained_snapshots",
                current: (live_count as u64).saturating_add(1),
                limit: self.config.max_retained_snapshots as u64,
            });
        }

        // At most one retry when head advances before Pin and returns PublicationGone (§2.1.7).
        for attempt in 0..2 {
            let ctrl_before = self.health.control.read_snapshot();
            self.validate_control_before_pin(&ctrl_before)?;
            let gen_num = ctrl_before.latest_generation;

            if let Some(cb) = hooks.after_acquire_head.as_mut() {
                cb(gen_num);
            }

            let pin_ack = {
                let mut pc = self.pin_client.lock().map_err(|_| {
                    PublicationError::SourceUnhealthy { reason: "pin client mutex poisoned" }
                })?;
                if !pc.poll_peer_alive() {
                    return Err(PublicationError::Revoked {
                        reason: Invalidation::SourceChanged,
                        revocation_epoch: ctrl_before.revocation_epoch,
                    });
                }
                match pc.pin(self.config.expected_coverage_epoch, gen_num, [0u8; 32]) {
                    Ok(ack) => ack,
                    Err(PublicationError::PublicationGone { .. }) if attempt == 0 => continue,
                    Err(err) => return Err(err),
                }
            };

            if let Some(cb) = hooks.after_pin.as_mut() {
                cb(gen_num, pin_ack.pin_id);
            }

            // Enforce local owned-bytes cap before allocating the copy buffer.
            let needed_bytes = usize::try_from(pin_ack.file_len)
                .map_err(|_| PublicationError::ArithmeticOverflow { context: "reader_copy_len" })?;
            if live_bytes.saturating_add(needed_bytes) > self.config.max_retained_snapshot_bytes {
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(PublicationError::ResourceLimit {
                    resource: "reader_retained_snapshot_bytes",
                    current: (live_bytes.saturating_add(needed_bytes)) as u64,
                    limit: self.config.max_retained_snapshot_bytes as u64,
                });
            }

            // Copy pinned immutable generation into private owned Vec<u8> within copy deadline.
            let copy_res = self.copy_pinned_generation(gen_num, pin_ack.file_len);
            let owned_bytes = match copy_res {
                Ok(b) => b,
                Err(err) => {
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };

            if let Some(cb) = hooks.after_copy.as_mut() {
                cb(gen_num);
            }

            // Decode and strictly validate all headers, records, offsets, and digests.
            let validated = match PublicationCodec::decode(&owned_bytes) {
                Ok(v) => v,
                Err(err) => {
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };

            if let Err(err) =
                self.validate_decoded_bindings(&validated, &ctrl_before, &pin_ack, expected)
            {
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
            }

            let copied_at_mono_ns = match monotonic_now_ns() {
                Ok(ts) => ts,
                Err(err) => {
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };

            let snapshot = Arc::new(FrozenExecutionSnapshot::from_validated(
                validated,
                copied_at_mono_ns,
                Some(Arc::clone(&self.health)),
            ));

            // Re-verify control state, revocation, heartbeat, socket liveness, and per-key watermarks.
            let all_keys: Vec<[u8; 32]> = expected.entries().iter().map(|m| m.key).collect();
            let freshness_check = {
                let pc = self.pin_client.lock().map_err(|_| PublicationError::SourceUnhealthy {
                    reason: "pin client mutex poisoned",
                })?;
                if !pc.poll_peer_alive() {
                    Err(PublicationError::Revoked {
                        reason: Invalidation::SourceChanged,
                        revocation_epoch: ctrl_before.revocation_epoch,
                    })
                } else {
                    snapshot.check_freshness(&all_keys).map_err(map_snapshot_err)
                }
            };
            if let Err(err) = freshness_check {
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
            }

            if let Some(cb) = hooks.before_release_pin.as_mut() {
                cb(gen_num, pin_ack.pin_id);
            }

            // Release the pin lease now that the private owned copy is complete and verified.
            {
                let mut pc = self.pin_client.lock().map_err(|_| {
                    PublicationError::SourceUnhealthy { reason: "pin client mutex poisoned" }
                })?;
                pc.release_pin(self.config.expected_coverage_epoch, pin_ack.pin_id)?;
            }

            if let Ok(mut list) = self.retained_views.lock() {
                list.push((Arc::downgrade(&snapshot), needed_bytes));
            }
            return Ok(snapshot);
        }

        Err(PublicationError::PublicationGone { generation: 0 })
    }

    /// Explicitly disconnects the underlying Pin session, revoking execution eligibility
    /// of this client and every snapshot it previously produced.
    pub fn disconnect(&self) -> Result<(), PublicationError> {
        let mut pc = self.pin_client.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "pin client mutex poisoned",
        })?;
        pc.close(self.config.expected_coverage_epoch)
    }

    /// Probes the socket for peer disconnect and updates shared session liveness.
    pub fn poll_connection_alive(&self) -> bool {
        match self.pin_client.lock() {
            Ok(pc) => pc.poll_peer_alive(),
            Err(_) => false,
        }
    }

    fn validate_control_before_pin(
        &self,
        ctrl: &crate::publication::control::ControlSnapshot,
    ) -> Result<(), PublicationError> {
        if ctrl.state == Some(ControlState::Invalid) || ctrl.fatal_code != 0 {
            let reason =
                Invalidation::from_code(ctrl.fatal_code).unwrap_or(Invalidation::SourceChanged);
            return Err(PublicationError::Revoked {
                reason,
                revocation_epoch: ctrl.revocation_epoch,
            });
        }
        if ctrl.state != Some(ControlState::Ready) {
            return Err(PublicationError::NotReady { state: ctrl.state_raw });
        }
        if ctrl.coverage_epoch != self.config.expected_coverage_epoch {
            return Err(PublicationError::EpochMismatch {
                expected: self.config.expected_coverage_epoch,
                actual: ctrl.coverage_epoch,
            });
        }
        if ctrl.latest_generation == 0 {
            return Err(PublicationError::NotReady { state: ctrl.state_raw });
        }
        let now_ns = monotonic_now_ns()?;
        if now_ns.saturating_sub(ctrl.heartbeat_mono_ns) > self.config.heartbeat_timeout_ns {
            return Err(PublicationError::SourceUnhealthy {
                reason: "publisher heartbeat expired",
            });
        }
        Ok(())
    }

    fn copy_pinned_generation(
        &self,
        generation: u64,
        expected_len: u64,
    ) -> Result<Vec<u8>, PublicationError> {
        let start = Instant::now();
        let deadline = Duration::from_nanos(self.config.copy_timeout_ns);
        let gen_path = self.config.coverage_dir.join(format_generation_file_name(generation));
        let (mut file, file_id) = open_readonly_regular_file(&gen_path, Some(expected_len))?;

        let total_usize = usize::try_from(expected_len).map_err(|_| {
            PublicationError::ArithmeticOverflow { context: "copy_pinned_generation" }
        })?;
        let mut out = vec![0u8; total_usize];
        let mut offset = 0usize;
        const CHUNK_SIZE: usize = 64 * 1024;

        while offset < total_usize {
            if start.elapsed() > deadline {
                return Err(PublicationError::CopyTimeout);
            }
            let end = (offset + CHUNK_SIZE).min(total_usize);
            let n = file.read(&mut out[offset..end])?;
            if n == 0 {
                return Err(PublicationError::TruncatedInput {
                    expected: total_usize,
                    actual: offset,
                });
            }
            offset += n;
        }

        if start.elapsed() > deadline {
            return Err(PublicationError::CopyTimeout);
        }
        // Re-check same fd's (dev, ino, len) before closing.
        check_fd_identity(&file, file_id)?;
        Ok(out)
    }

    fn validate_decoded_bindings(
        &self,
        validated: &ValidatedPage,
        ctrl: &crate::publication::control::ControlSnapshot,
        pin_ack: &crate::publication::control::PinAck,
        expected: &LsManifest,
    ) -> Result<(), PublicationError> {
        let id = validated.identity();
        if id.source_uuid != self.config.expected_source_uuid
            || validated.source().os_boot_id != self.config.expected_os_boot_id
        {
            return Err(PublicationError::SourceMismatch);
        }
        if id.coverage_epoch != self.config.expected_coverage_epoch {
            return Err(PublicationError::EpochMismatch {
                expected: self.config.expected_coverage_epoch,
                actual: id.coverage_epoch,
            });
        }
        if id.generation != pin_ack.generation {
            return Err(PublicationError::GenerationMismatch {
                expected: pin_ack.generation,
                actual: id.generation,
            });
        }
        if id.publication_id != pin_ack.publication_id {
            return Err(PublicationError::PublicationIdMismatch);
        }
        if validated.coverage().manifest_digest != expected.manifest_digest() {
            return Err(PublicationError::ManifestMismatch);
        }
        if validated.publication().revocation_epoch != ctrl.revocation_epoch {
            return Err(PublicationError::Revoked {
                reason: Invalidation::SourceChanged,
                revocation_epoch: ctrl.revocation_epoch,
            });
        }
        Ok(())
    }

    fn release_pin_best_effort(&self, pin_id: u64) {
        if let Ok(mut pc) = self.pin_client.lock() {
            let _ = pc.release_pin(self.config.expected_coverage_epoch, pin_id);
        }
    }

    fn prune_and_measure_retained(&self) -> Result<(usize, usize), PublicationError> {
        let mut list = self.retained_views.lock().map_err(|_| {
            PublicationError::SourceUnhealthy { reason: "retained views mutex poisoned" }
        })?;
        list.retain(|(weak, _)| weak.strong_count() > 0);
        let count = list.len();
        let bytes: usize = list.iter().map(|(_, b)| *b).sum();
        Ok((count, bytes))
    }
}

fn map_snapshot_err(err: SnapshotError) -> PublicationError {
    match err {
        SnapshotError::OutsideManifest { key } => PublicationError::MissingManifestKey { key },
        SnapshotError::SourceChanged => {
            PublicationError::Revoked { reason: Invalidation::SourceChanged, revocation_epoch: 0 }
        }
        SnapshotError::CoverageChanged => {
            PublicationError::Revoked { reason: Invalidation::CoverageChanged, revocation_epoch: 0 }
        }
        SnapshotError::SourceUnhealthy { reason } => PublicationError::SourceUnhealthy { reason },
        SnapshotError::Revoked { reason, revocation_epoch } => {
            PublicationError::Revoked { reason, revocation_epoch }
        }
        SnapshotError::SnapshotStale { key, expected_seq, observed_seq } => {
            PublicationError::SnapshotStale { key, expected_seq, observed_seq }
        }
        SnapshotError::SnapshotExpired { .. } => {
            PublicationError::Revoked { reason: Invalidation::SnapshotExpired, revocation_epoch: 0 }
        }
        SnapshotError::FreshnessRetryExhausted => {
            PublicationError::SourceUnhealthy { reason: "freshness check retry exhausted" }
        }
        SnapshotError::MissingHealthHandle => {
            PublicationError::SourceUnhealthy { reason: "missing health handle" }
        }
    }
}
