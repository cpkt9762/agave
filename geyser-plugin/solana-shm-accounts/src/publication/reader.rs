//! Immutable copy-on-acquire publication reader and [`FrozenExecutionSnapshot`] (§2.1.7, §2.3.3).

use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub use crate::publication::codec::AcquirePhaseTimings;
use crate::publication::codec::{
    PublicationCodec, ReaderDecodeBudget, ValidatedPage, VerifiedReaderBaselines,
    VerifiedSnapshotParts, compute_manifest_digest,
};
use crate::publication::control::{
    ControlRegionReader, PeerHealthProbe, PinClient, check_fd_identity,
    format_generation_file_name, monotonic_now_ns, open_readonly_regular_file,
};
use crate::publication::error::{Invalidation, PublicationError, SnapshotError};
use crate::publication::identity::{
    AbsenceEvidence, BankRecord, CompletionRecord, ControlReceipt, CoverageRecord,
    FreshnessReceipt, FrozenClock, ManifestEntry, OwnedAccountRecord, PublicationIdentity,
    PublicationRecord, SourceRecord,
};
use crate::publication::layout::{
    ACCOUNT_FLAG_BASELINE_PAIR, ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_RAW_TOMBSTONE,
    ACCOUNT_FLAG_SIGNATURE, ACCOUNT_FLAG_WRITE_VERSION, AccountSourceKind, AccountState,
    ControlState, DEFAULT_COPY_TIMEOUT_NS, DEFAULT_HEARTBEAT_TIMEOUT_NS, DEFAULT_PIN_TIMEOUT_NS,
    DEFAULT_READER_MAX_SNAPSHOT_BYTES, DEFAULT_READER_MAX_SNAPSHOTS, Limits, MANIFEST_ROLES_MASK,
    SourceClass, is_per_slot_sysvar_key,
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
struct StoredFrozenAccountEntry {
    source_class: SourceClass,
    account: StoredFrozenAccount,
}

impl StoredFrozenAccountEntry {
    fn key(&self) -> &[u8; 32] {
        self.account.key()
    }

    fn covered_observed_seq(&self) -> u64 {
        self.account.covered_observed_seq()
    }

    fn as_ref(&self) -> FrozenAccountRef<'_> {
        self.account.as_ref()
    }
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
    peer_probe: PeerHealthProbe,
    heartbeat_timeout_ns: u64,
    max_snapshot_age_ns: Option<u64>,
}

impl SourceHealthHandle {
    fn check_control(
        &self,
        snapshot: &FrozenExecutionSnapshot,
    ) -> Result<ControlReceipt, SnapshotError> {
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

        // Check control revocation first so a clean writer invalidation preserves its exact
        // `Revoked { reason, revocation_epoch }` error before socket-close detection, then
        // immediately probe real socket peer liveness (P1-09).
        let ctrl = self.control.read_snapshot();
        let now_ns = monotonic_now_ns().map_err(|_| SnapshotError::SourceUnhealthy {
            reason: "failed to read CLOCK_MONOTONIC",
        })?;
        self.validate_control_snapshot(snapshot, &ctrl, now_ns)?;
        if !self.peer_probe.poll_alive() {
            return Err(SnapshotError::SourceChanged);
        }

        Ok(ControlReceipt {
            identity: snapshot.identity,
            checked_at_mono_ns: now_ns,
            heartbeat_mono_ns: ctrl.heartbeat_mono_ns,
            revocation_epoch: ctrl.revocation_epoch,
            ingress_high_seq: ctrl.ingress_high_seq,
        })
    }

    fn check_freshness(
        &self,
        snapshot: &FrozenExecutionSnapshot,
        keys: &[[u8; 32]],
    ) -> Result<FreshnessReceipt, SnapshotError> {
        self.check_freshness_inner(
            snapshot,
            keys,
            #[cfg(any(test, feature = "test-util"))]
            None,
        )
    }

    fn check_freshness_inner(
        &self,
        snapshot: &FrozenExecutionSnapshot,
        keys: &[[u8; 32]],
        #[cfg(any(test, feature = "test-util"))] mut after_key_scan: Option<&mut dyn FnMut(usize)>,
    ) -> Result<FreshnessReceipt, SnapshotError> {
        let _ = self.check_control(snapshot)?;

        // Validate every requested key belongs to this snapshot's manifest before checking
        // watermarks. The four per-slot sysvars are exempt ONLY when registered under
        // `SourceClass::ProgramAndRuntime`; any other source class is a typed error, never a
        // silent skip.
        let mut expected_seqs = Vec::with_capacity(keys.len());
        let mut exempt_sysvar_keys: usize = 0;
        for key in keys {
            let idx = snapshot
                .accounts
                .binary_search_by_key(key, |entry| *entry.key())
                .map_err(|_| SnapshotError::OutsideManifest { key: *key })?;
            let entry = &snapshot.accounts[idx];
            if is_per_slot_sysvar_key(key) {
                if entry.source_class != SourceClass::ProgramAndRuntime {
                    return Err(SnapshotError::InvalidSysvarSourceClass {
                        key: *key,
                        actual: entry.source_class,
                    });
                }
                exempt_sysvar_keys = exempt_sysvar_keys.saturating_add(1);
                continue;
            }
            expected_seqs.push((*key, entry.covered_observed_seq()));
        }

        // Spec §2.3.5 / P1-01: check control + keys, then re-read ingress_high_seq/revocation;
        // if high-water moved on unrelated keys, allow at most one full re-check pass.
        // If both scans observe a changing ingress_high_seq, fail closed with FreshnessRetryExhausted.
        for _attempt in 0..2 {
            let before = self.control.read_snapshot();
            let now_ns = monotonic_now_ns().map_err(|_| SnapshotError::SourceUnhealthy {
                reason: "failed to read CLOCK_MONOTONIC",
            })?;
            self.validate_control_snapshot(snapshot, &before, now_ns)?;
            if !self.peer_probe.poll_alive() {
                return Err(SnapshotError::SourceChanged);
            }

            for &(key, expected_seq) in &expected_seqs {
                let observed_seq = self
                    .control
                    .read_key_observed_seq(&key)
                    .ok_or(SnapshotError::OutsideManifest { key })?;
                if observed_seq != expected_seq {
                    return Err(SnapshotError::SnapshotStale { key, expected_seq, observed_seq });
                }
            }

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = after_key_scan.as_mut() {
                cb(_attempt);
            }

            let after = self.control.read_snapshot();
            let after_now = monotonic_now_ns().map_err(|_| SnapshotError::SourceUnhealthy {
                reason: "failed to read CLOCK_MONOTONIC",
            })?;
            self.validate_control_snapshot(snapshot, &after, after_now)?;

            if !self.peer_probe.poll_alive() {
                return Err(SnapshotError::SourceChanged);
            }

            if before.ingress_high_seq == after.ingress_high_seq
                && before.revocation_epoch == after.revocation_epoch
            {
                return Ok(FreshnessReceipt {
                    identity: snapshot.identity,
                    checked_at_mono_ns: after_now,
                    heartbeat_mono_ns: after.heartbeat_mono_ns,
                    revocation_epoch: after.revocation_epoch,
                    ingress_high_seq: after.ingress_high_seq,
                    checked_keys: expected_seqs.len(),
                    exempt_sysvar_keys,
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

/// Test-only drop hook placed before `accounts` and `_retention_guard` on
/// [`FrozenExecutionSnapshot`] so concurrency tests can observe the exact window after
/// `Arc::strong_count` reaches zero and before payload destruction completes (N1-07).
#[cfg(any(test, feature = "test-util"))]
struct TestDropHook(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(any(test, feature = "test-util"))]
impl TestDropHook {
    const fn empty() -> Self {
        Self(Mutex::new(None))
    }

    fn set(&self, hook: Box<dyn FnOnce() + Send>) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(hook);
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl std::fmt::Debug for TestDropHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestDropHook(..)")
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Drop for TestDropHook {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock()
            && let Some(cb) = guard.take()
        {
            cb();
        }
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
    #[cfg(any(test, feature = "test-util"))]
    drop_hook_for_test: TestDropHook,
    accounts: Vec<StoredFrozenAccountEntry>,
    copied_at_mono_ns: u64,
    file_len: u64,
    health: Option<Arc<SourceHealthHandle>>,
    // MUST BE THE LAST FIELD (Rust drops struct fields in declaration order: top to bottom).
    // `accounts` and all other snapshot payload fields drop completely BEFORE `_retention_guard`
    // decrements `live_count` and `live_bytes` in `RetainedViewsState` (N1-07 / mem-drop-order).
    _retention_guard: Option<SnapshotRetentionGuard>,
}

impl FrozenExecutionSnapshot {
    #[allow(dead_code)]
    pub(crate) fn from_validated(
        page: ValidatedPage,
        copied_at_mono_ns: u64,
        health: Option<Arc<SourceHealthHandle>>,
    ) -> Self {
        let (
            identity,
            publication,
            source,
            coverage,
            bank,
            completion,
            clock,
            file_len,
            manifest,
            accounts,
        ) = page.into_snapshot_parts();
        Self::from_verified_snapshot_parts(
            VerifiedSnapshotParts {
                identity,
                publication,
                source,
                coverage,
                bank,
                completion,
                clock,
                file_len,
                manifest,
                accounts,
            },
            copied_at_mono_ns,
            health,
        )
    }

    pub(crate) fn from_verified_snapshot_parts(
        parts: VerifiedSnapshotParts,
        copied_at_mono_ns: u64,
        health: Option<Arc<SourceHealthHandle>>,
    ) -> Self {
        let VerifiedSnapshotParts {
            identity,
            publication,
            source,
            coverage,
            bank,
            completion,
            clock,
            file_len,
            manifest,
            accounts: owned_accounts,
        } = parts;

        debug_assert_eq!(manifest.len(), owned_accounts.len());
        let accounts = manifest
            .into_iter()
            .zip(owned_accounts)
            .map(|(man_entry, owned)| {
                let r = owned.record;
                debug_assert_eq!(man_entry.key, r.key);
                let has_lw = (r.flags & ACCOUNT_FLAG_LAST_WRITE_PAIR) != 0;
                let has_wv = (r.flags & ACCOUNT_FLAG_WRITE_VERSION) != 0;
                let has_sig = (r.flags & ACCOUNT_FLAG_SIGNATURE) != 0;
                let has_bl = (r.flags & ACCOUNT_FLAG_BASELINE_PAIR) != 0;
                let is_tombstone = (r.flags & ACCOUNT_FLAG_RAW_TOMBSTONE) != 0;

                let account = match r.state {
                    AccountState::Present => StoredFrozenAccount::Present(FrozenAccount {
                        key: r.key,
                        owner: r.owner,
                        lamports: r.lamports,
                        rent_epoch: r.rent_epoch,
                        executable: r.executable,
                        data: owned.data,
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
                        raw_data: owned.data,
                        raw_data_sha256: r.data_sha256,
                        last_write_slot: has_lw.then_some(r.last_write_slot),
                        last_write_bank_id: has_lw.then_some(r.last_write_bank_id),
                        write_version: has_wv.then_some(r.write_version),
                        baseline_observed_slot: has_bl.then_some(r.baseline_observed_slot),
                        baseline_observed_bank_id: has_bl.then_some(r.baseline_observed_bank_id),
                        covered_observed_seq: r.covered_observed_seq,
                        signature: has_sig.then_some(r.signature),
                    }),
                };
                StoredFrozenAccountEntry { source_class: man_entry.source_class, account }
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
            #[cfg(any(test, feature = "test-util"))]
            drop_hook_for_test: TestDropHook::empty(),
            accounts,
            copied_at_mono_ns,
            file_len,
            health,
            _retention_guard: None,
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

    /// Checks live source identity, control region inode, Ready state, coverage epoch,
    /// revocation epoch, heartbeat, snapshot age, and socket peer health without comparing
    /// per-key watermarks.
    pub fn check_control(&self) -> Result<ControlReceipt, SnapshotError> {
        let Some(ref health) = self.health else {
            return Err(SnapshotError::MissingHealthHandle);
        };
        health.check_control(self)
    }

    /// Checks live source health, revocation epoch, heartbeat, age, and per-key callback watermarks.
    ///
    /// The four per-slot sysvars ([`crate::publication::layout::PER_SLOT_SYSVAR_KEYS`]) are
    /// skipped ONLY when registered under [`SourceClass::ProgramAndRuntime`]; registering one of
    /// them under any other source class fails closed with
    /// [`SnapshotError::InvalidSysvarSourceClass`].
    pub fn check_freshness(&self, keys: &[[u8; 32]]) -> Result<FreshnessReceipt, SnapshotError> {
        let Some(ref health) = self.health else {
            return Err(SnapshotError::MissingHealthHandle);
        };
        health.check_freshness(self, keys)
    }

    /// Checks live source health with a deterministic hook fired after each key watermark scan
    /// (only available behind `test-util` or `#[cfg(test)]`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn check_freshness_with_hook(
        &self,
        keys: &[[u8; 32]],
        after_key_scan: &mut dyn FnMut(usize),
    ) -> Result<FreshnessReceipt, SnapshotError> {
        let Some(ref health) = self.health else {
            return Err(SnapshotError::MissingHealthHandle);
        };
        health.check_freshness_inner(self, keys, Some(after_key_scan))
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

    /// Installs a deterministic test hook invoked during [`FrozenExecutionSnapshot`] destruction
    /// after `Arc::strong_count` reaches zero and before payload deallocation completes (N1-07).
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_drop_hook_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        self.drop_hook_for_test.set(Box::new(hook));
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
/// Only available behind the non-default `test-util` feature (or `#[cfg(test)]`) so test
/// synchronization hooks are absent from production builds.
#[cfg(any(test, feature = "test-util"))]
#[derive(Default)]
pub struct AcquireHooks<'a> {
    pub after_acquire_head: Option<&'a mut dyn FnMut(u64)>,
    pub after_pin: Option<&'a mut dyn FnMut(u64, u64)>,
    pub after_copy: Option<&'a mut dyn FnMut(u64)>,
    pub before_release_pin: Option<&'a mut dyn FnMut(u64, u64)>,
}

/// Weak liveness observer for `RetainedViewsState` used in P1-08 drop-cycle regression tests.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone)]
pub struct RetainedStateObserver {
    weak: Weak<Mutex<RetainedViewsState>>,
}

#[cfg(any(test, feature = "test-util"))]
impl RetainedStateObserver {
    /// Returns `true` while the underlying `RetainedViewsState` is still strongly referenced.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.weak.upgrade().is_some()
    }
}

/// Computes the exact byte reservation required for copying `key_count` account records and
/// `account_data_bytes` of raw payloads during snapshot decode and conversion into
/// [`FrozenExecutionSnapshot`] (P1-08 / sol-review #1: accounts for both `OwnedAccountRecord`
/// and `StoredFrozenAccountEntry` buffers coexisting during conversion).
pub(crate) fn accounts_reservation_bytes(
    key_count: usize,
    account_data_bytes: usize,
) -> Result<usize, PublicationError> {
    let per_key = std::mem::size_of::<OwnedAccountRecord>()
        .saturating_add(std::mem::size_of::<StoredFrozenAccountEntry>());
    let meta = key_count
        .checked_mul(per_key)
        .ok_or(PublicationError::ArithmeticOverflow { context: "reader_accounts_meta_bytes" })?;
    account_data_bytes
        .checked_add(meta)
        .ok_or(PublicationError::ArithmeticOverflow { context: "reader_accounts_total_bytes" })
}

/// Non-cyclic RAII ticket refunding `cache_bytes` in [`RetainedViewsState`] strictly AFTER the
/// cached baseline payloads have been dropped (P1-08 / sol-review #6).
///
/// Holds a [`Weak`] reference so `RetainedViewsState -> baseline_cache -> ticket` cannot form
/// a strong `Arc` cycle when [`PublicationClient`] is dropped without calling `disconnect()`.
#[derive(Debug)]
struct ReaderCacheBudgetTicket {
    state: Weak<Mutex<RetainedViewsState>>,
    bytes: usize,
}

impl ReaderCacheBudgetTicket {
    fn new(state: &Arc<Mutex<RetainedViewsState>>, bytes: usize) -> Self {
        Self { state: Arc::downgrade(state), bytes }
    }
}

impl Drop for ReaderCacheBudgetTicket {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        if let Some(state) = self.state.upgrade()
            && let Ok(mut guard) = state.lock()
        {
            guard.cache_bytes = guard.cache_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
        }
    }
}

/// Shared reader baseline cache with RAII byte accounting.
///
/// Drop order invariant: `inner` drops FIRST (freeing all raw baseline `Vec<u8>` buffers),
/// then `_accounting` drops LAST to refund `cache_bytes`.
#[derive(Debug)]
struct CachedReaderBaselines {
    inner: VerifiedReaderBaselines,
    _accounting: ReaderCacheBudgetTicket,
}

/// Non-cyclic RAII ticket refunding `idle_scratch_bytes` in [`RetainedViewsState`] strictly
/// AFTER the scratch `Vec<u8>` allocation has been dropped (P1-08 / sol-review #1 / #6).
#[derive(Debug)]
struct ScratchBudgetTicket {
    state: Weak<Mutex<RetainedViewsState>>,
    bytes: usize,
}

impl ScratchBudgetTicket {
    fn new(state: &Arc<Mutex<RetainedViewsState>>, bytes: usize) -> Self {
        Self { state: Arc::downgrade(state), bytes }
    }

    fn disarm(mut self) -> usize {
        let bytes = self.bytes;
        self.bytes = 0;
        bytes
    }
}

impl Drop for ScratchBudgetTicket {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        if let Some(state) = self.state.upgrade()
            && let Ok(mut guard) = state.lock()
        {
            guard.idle_scratch_bytes = guard.idle_scratch_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
        }
    }
}

/// Non-cyclic RAII ticket refunding in-flight `reserved_bytes` strictly AFTER the owning buffer
/// (copy scratch, copied accounts, or candidate baseline cache) has been dropped (P1-08).
#[derive(Debug)]
struct ReservedBytesTicket {
    state: Weak<Mutex<RetainedViewsState>>,
    bytes: usize,
}

impl ReservedBytesTicket {
    fn new(state: &Arc<Mutex<RetainedViewsState>>, bytes: usize) -> Self {
        Self { state: Arc::downgrade(state), bytes }
    }

    const fn bytes(&self) -> usize {
        self.bytes
    }

    fn disarm(&mut self) -> usize {
        let bytes = self.bytes;
        self.bytes = 0;
        bytes
    }
}

impl Drop for ReservedBytesTicket {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        if let Some(state) = self.state.upgrade()
            && let Ok(mut guard) = state.lock()
        {
            guard.reserved_bytes = guard.reserved_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
        }
    }
}

/// Owned in-flight copy scratch paired with its reservation ticket.
///
/// Drop order invariant: `buf` drops FIRST, then `ticket` refunds `reserved_bytes`.
struct ReservedScratch {
    buf: Vec<u8>,
    ticket: ReservedBytesTicket,
}

impl ReservedScratch {
    fn grow_if_needed(
        &mut self,
        state: &Arc<Mutex<RetainedViewsState>>,
        max_bytes: usize,
    ) -> Result<(), PublicationError> {
        let actual_capacity = self.buf.capacity();
        if actual_capacity <= self.ticket.bytes {
            return Ok(());
        }
        let extra = actual_capacity - self.ticket.bytes;
        reserve_additional_bytes_with_eviction(state, extra, max_bytes)?;
        self.ticket.bytes = self.ticket.bytes.saturating_add(extra);
        Ok(())
    }
}

/// Owned candidate baseline cache paired with its atomic pre-allocation reservation ticket.
///
/// Drop order invariant: `inner` drops FIRST, then `ticket` refunds `reserved_bytes`.
struct ReservedCandidateBaselines {
    inner: VerifiedReaderBaselines,
    ticket: ReservedBytesTicket,
}

/// Non-cyclic RAII guard stored as the LAST field of [`FrozenExecutionSnapshot`] so that
/// `live_count` and `live_bytes` in [`RetainedViewsState`] are decremented strictly AFTER
/// `accounts` and all other snapshot payload fields finish dropping (N1-07 / mem-drop-order).
///
/// Holds a [`Weak`] reference so dropping [`PublicationClient`] without `disconnect()` still
/// frees [`RetainedViewsState`] immediately with no strong `Arc` cycle.
#[derive(Debug)]
struct SnapshotRetentionGuard {
    state: Weak<Mutex<RetainedViewsState>>,
    bytes: usize,
}

impl SnapshotRetentionGuard {
    fn new(state: &Arc<Mutex<RetainedViewsState>>, bytes: usize) -> Self {
        Self { state: Arc::downgrade(state), bytes }
    }
}

impl Drop for SnapshotRetentionGuard {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade()
            && let Ok(mut guard) = state.lock()
        {
            guard.live_count = guard.live_count.saturating_sub(1);
            guard.live_bytes = guard.live_bytes.saturating_sub(self.bytes);
        }
    }
}

/// Owned decoded snapshot paired with its copied-accounts reservation ticket until commit.
///
/// Drop order invariant: `snapshot` drops FIRST, then `accounts_ticket` refunds `reserved_bytes`.
struct PendingSnapshot {
    snapshot: FrozenExecutionSnapshot,
    accounts_ticket: ReservedBytesTicket,
}

/// Parked reusable copy buffer with RAII byte accounting.
///
/// Drop order invariant: `buf` drops FIRST (freeing the heap allocation), then `accounting`
/// drops LAST to refund `idle_scratch_bytes`.
#[derive(Debug)]
struct ParkedScratch {
    buf: Vec<u8>,
    accounting: ScratchBudgetTicket,
}

/// Atomically tracks active retained snapshots, in-flight acquire reservations (scratch, copied
/// accounts, transient PathProof decode, candidate baseline cache), idle copy scratch capacity,
/// and the verified baseline cache under the single `max_retained_snapshot_bytes` quota
/// (P2-03 / C6 / C7 / P1-08 / N1-07).
#[derive(Debug, Default)]
struct RetainedViewsState {
    live_count: usize,
    live_bytes: usize,
    reserved_count: usize,
    reserved_bytes: usize,
    idle_scratch: Option<ParkedScratch>,
    idle_scratch_bytes: usize,
    baseline_cache: Option<Arc<CachedReaderBaselines>>,
    cache_bytes: usize,
    #[cfg(any(test, feature = "test-util"))]
    peak_accounted_bytes: usize,
}

impl RetainedViewsState {
    const fn live_bytes(&self) -> usize {
        self.live_bytes
    }

    fn total_accounted_bytes(&self) -> usize {
        self.live_bytes()
            .saturating_add(self.reserved_bytes)
            .saturating_add(self.idle_scratch_bytes)
            .saturating_add(self.cache_bytes)
    }

    fn record_peak(&mut self) {
        #[cfg(any(test, feature = "test-util"))]
        {
            let total = self.total_accounted_bytes();
            if total > self.peak_accounted_bytes {
                self.peak_accounted_bytes = total;
            }
        }
    }
}

/// Atomically reserves `extra_bytes` in `RetainedViewsState::reserved_bytes` against `max_bytes`,
/// evicting unborrowed `idle_scratch` and/or `baseline_cache` strictly outside the mutex before
/// rejecting with [`PublicationError::ResourceLimit`].
fn reserve_additional_bytes_with_eviction(
    state: &Arc<Mutex<RetainedViewsState>>,
    extra_bytes: usize,
    max_bytes: usize,
) -> Result<(), PublicationError> {
    if extra_bytes == 0 {
        return Ok(());
    }
    let mut evicted_scratch: Option<ParkedScratch> = None;
    let mut evicted_cache: Option<Arc<CachedReaderBaselines>> = None;

    for pass in 0..2 {
        // Drop evicted payloads strictly outside the mutex so heap memory is freed BEFORE
        // RAII tickets decrement `idle_scratch_bytes` / `cache_bytes`.
        drop(evicted_scratch.take());
        drop(evicted_cache.take());

        let mut guard = state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        let next_total = guard.total_accounted_bytes().checked_add(extra_bytes).ok_or(
            PublicationError::ArithmeticOverflow { context: "reader_retained_snapshot_bytes" },
        )?;
        if next_total <= max_bytes {
            guard.reserved_bytes = guard.reserved_bytes.saturating_add(extra_bytes);
            guard.record_peak();
            return Ok(());
        }
        if pass == 0 {
            let mut freed_any = false;
            if guard.idle_scratch.is_some() {
                evicted_scratch = guard.idle_scratch.take();
                freed_any = true;
            }
            let projected_after_scratch = next_total
                .saturating_sub(evicted_scratch.as_ref().map_or(0, |s| s.accounting.bytes));
            if projected_after_scratch > max_bytes
                && guard.baseline_cache.as_ref().is_some_and(|c| Arc::strong_count(c) == 1)
            {
                evicted_cache = guard.baseline_cache.take();
                freed_any = true;
            }
            if freed_any {
                continue;
            }
        }
        return Err(PublicationError::ResourceLimit {
            resource: "reader_retained_snapshot_bytes",
            current: next_total as u64,
            limit: max_bytes as u64,
        });
    }

    Err(PublicationError::ResourceLimit {
        resource: "reader_retained_snapshot_bytes",
        current: extra_bytes as u64,
        limit: max_bytes as u64,
    })
}

/// Per-acquire atomic reservation controller passed into
/// [`PublicationCodec::decode_for_snapshot_with_budget`] (P1-08 / N1-07).
struct AcquireDecodeBudget<'a> {
    state: &'a Arc<Mutex<RetainedViewsState>>,
    max_bytes: usize,
    accounts_ticket: Option<ReservedBytesTicket>,
    candidate_cache_ticket: Option<ReservedBytesTicket>,
    path_proof_ticket: Option<ReservedBytesTicket>,
    used_warm_cache: bool,
}

impl<'a> AcquireDecodeBudget<'a> {
    fn new(state: &'a Arc<Mutex<RetainedViewsState>>, max_bytes: usize) -> Self {
        Self {
            state,
            max_bytes,
            accounts_ticket: None,
            candidate_cache_ticket: None,
            path_proof_ticket: None,
            used_warm_cache: false,
        }
    }

    fn take_accounts_ticket(&mut self) -> Option<ReservedBytesTicket> {
        self.accounts_ticket.take()
    }

    fn take_candidate_cache_ticket(&mut self) -> Option<ReservedBytesTicket> {
        self.candidate_cache_ticket.take()
    }
}

impl ReaderDecodeBudget for AcquireDecodeBudget<'_> {
    fn reserve_accounts(
        &mut self,
        key_count: usize,
        account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        let needed = accounts_reservation_bytes(key_count, account_data_bytes)?;
        reserve_additional_bytes_with_eviction(self.state, needed, self.max_bytes)?;
        self.accounts_ticket = Some(ReservedBytesTicket::new(self.state, needed));
        Ok(())
    }

    fn try_grow_accounts(
        &mut self,
        key_count: usize,
        account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        let needed = accounts_reservation_bytes(key_count, account_data_bytes)?;
        let cur = self.accounts_ticket.as_ref().map_or(0, ReservedBytesTicket::bytes);
        if needed <= cur {
            return Ok(());
        }
        let extra = needed - cur;
        reserve_additional_bytes_with_eviction(self.state, extra, self.max_bytes)?;
        if let Some(ref mut ticket) = self.accounts_ticket {
            ticket.bytes = ticket.bytes.saturating_add(extra);
        } else {
            self.accounts_ticket = Some(ReservedBytesTicket::new(self.state, extra));
        }
        Ok(())
    }

    fn with_warm_baseline_cache<R>(
        &mut self,
        f: impl FnOnce(Option<&VerifiedReaderBaselines>) -> R,
    ) -> R {
        let cached = match self.state.lock() {
            Ok(guard) => guard.baseline_cache.as_ref().map(Arc::clone),
            Err(_) => None,
        };
        self.used_warm_cache = cached.is_some();
        let res = f(cached.as_ref().map(|c| &c.inner));
        drop(cached);
        res
    }

    fn try_reserve_candidate_cache(&mut self, bytes: usize) -> Result<bool, PublicationError> {
        let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        if guard.baseline_cache.is_some() {
            return Ok(false);
        }
        let next_total = guard.total_accounted_bytes().checked_add(bytes).ok_or(
            PublicationError::ArithmeticOverflow { context: "reader_retained_snapshot_bytes" },
        )?;
        if next_total > self.max_bytes {
            return Ok(false);
        }
        guard.reserved_bytes = guard.reserved_bytes.saturating_add(bytes);
        guard.record_peak();
        self.candidate_cache_ticket = Some(ReservedBytesTicket::new(self.state, bytes));
        Ok(true)
    }

    fn try_grow_candidate_cache(&mut self, actual_bytes: usize) -> Result<bool, PublicationError> {
        let cur = self.candidate_cache_ticket.as_ref().map_or(0, ReservedBytesTicket::bytes);
        if actual_bytes <= cur {
            return Ok(true);
        }
        let extra = actual_bytes - cur;
        let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        let next_total = guard.total_accounted_bytes().checked_add(extra).ok_or(
            PublicationError::ArithmeticOverflow { context: "reader_retained_snapshot_bytes" },
        )?;
        if next_total > self.max_bytes {
            return Ok(false);
        }
        guard.reserved_bytes = guard.reserved_bytes.saturating_add(extra);
        guard.record_peak();
        if let Some(ref mut ticket) = self.candidate_cache_ticket {
            ticket.bytes = ticket.bytes.saturating_add(extra);
        }
        Ok(true)
    }

    fn refund_candidate_cache_after_drop(&mut self) {
        let _ = self.candidate_cache_ticket.take();
    }

    fn reserve_path_proof_bytes(&mut self, extra_bytes: usize) -> Result<(), PublicationError> {
        if extra_bytes == 0 {
            return Ok(());
        }
        reserve_additional_bytes_with_eviction(self.state, extra_bytes, self.max_bytes)?;
        if let Some(ref mut ticket) = self.path_proof_ticket {
            ticket.bytes = ticket.bytes.saturating_add(extra_bytes);
        } else {
            self.path_proof_ticket = Some(ReservedBytesTicket::new(self.state, extra_bytes));
        }
        Ok(())
    }

    fn refund_path_proof_after_drop(&mut self) {
        let _ = self.path_proof_ticket.take();
    }
}

/// RAII reservation guard for reader snapshot count cap (P2-03 / C7 / P1-08).
///
/// Reserves one slot before acquiring; per-allocation byte reservations (`ReservedScratch`,
/// `PendingSnapshot`, `ReservedCandidateBaselines`) own their own RAII [`ReservedBytesTicket`]s
/// so every payload is guaranteed to drop strictly BEFORE its bytes are refunded.
struct RetentionReservation<'a> {
    state: &'a Arc<Mutex<RetainedViewsState>>,
    count_reserved: bool,
}

impl<'a> RetentionReservation<'a> {
    fn reserve_slot(
        state: &'a Arc<Mutex<RetainedViewsState>>,
        max_snapshots: usize,
    ) -> Result<Self, PublicationError> {
        let mut guard = state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        let active_count = guard.live_count.saturating_add(guard.reserved_count);
        if active_count >= max_snapshots {
            return Err(PublicationError::ResourceLimit {
                resource: "reader_retained_snapshots",
                current: (active_count as u64).saturating_add(1),
                limit: max_snapshots as u64,
            });
        }
        guard.reserved_count = guard.reserved_count.saturating_add(1);
        Ok(Self { state, count_reserved: true })
    }

    /// Atomically reserves `needed_bytes` (or borrows a parked idle scratch buffer of sufficient
    /// capacity under the same `max_bytes` quota) before copying a generation file (P2-03 / C7 / P1-08).
    ///
    /// Returns `(borrowed_buf, ticket)` where `ticket` refunds `reserved_bytes` on drop unless
    /// disarmed at commit.
    fn reserve_scratch(
        &self,
        needed_bytes: usize,
        max_bytes: usize,
    ) -> Result<(Option<Vec<u8>>, ReservedBytesTicket), PublicationError> {
        let mut evicted_cache: Option<Arc<CachedReaderBaselines>> = None;
        let mut evicted_scratch: Option<ParkedScratch> = None;

        for pass in 0..2 {
            // Drop any evicted payload strictly outside the mutex so heap memory is freed BEFORE
            // RAII tickets decrement `idle_scratch_bytes` / `cache_bytes`.
            drop(evicted_scratch.take());
            drop(evicted_cache.take());

            let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
                reason: "retained views mutex poisoned",
            })?;

            // Fast path: atomically transfer parked idle scratch buffer if its capacity covers
            // `needed_bytes` (zero gap between idle_scratch_bytes and reserved_bytes).
            if guard.idle_scratch.as_ref().is_some_and(|p| p.buf.capacity() >= needed_bytes)
                && let Some(parked) = guard.idle_scratch.take()
            {
                let cap = parked.accounting.bytes;
                let total_without_idle = guard.total_accounted_bytes().saturating_sub(cap);
                let total = total_without_idle.checked_add(cap).ok_or(
                    PublicationError::ArithmeticOverflow {
                        context: "reader_retained_snapshot_bytes",
                    },
                )?;
                if total <= max_bytes {
                    let disarmed = parked.accounting.disarm();
                    guard.idle_scratch_bytes = guard.idle_scratch_bytes.saturating_sub(disarmed);
                    guard.reserved_bytes = guard.reserved_bytes.saturating_add(disarmed);
                    guard.record_peak();
                    return Ok((Some(parked.buf), ReservedBytesTicket::new(self.state, disarmed)));
                }
                // Parked buffer exceeds max_bytes: drop it outside the lock before retrying.
                evicted_scratch = Some(parked);
                if pass == 0 {
                    continue;
                }
            }

            // If an undersized idle scratch exists, evict and free it outside the lock BEFORE
            // decrementing idle_scratch_bytes or allocating a fresh buffer (sol-review #1).
            if pass == 0 && guard.idle_scratch.is_some() {
                let scratch_cap = guard.idle_scratch_bytes;
                evicted_scratch = guard.idle_scratch.take();
                let projected = guard
                    .total_accounted_bytes()
                    .saturating_sub(scratch_cap)
                    .saturating_add(needed_bytes);
                if projected > max_bytes
                    && guard.baseline_cache.as_ref().is_some_and(|c| Arc::strong_count(c) == 1)
                {
                    evicted_cache = guard.baseline_cache.take();
                }
                continue;
            }

            let next_bytes = guard.total_accounted_bytes().checked_add(needed_bytes).ok_or(
                PublicationError::ArithmeticOverflow { context: "reader_retained_snapshot_bytes" },
            )?;
            if next_bytes > max_bytes {
                // Before rejecting, evict an unborrowed baseline cache if that frees room.
                if pass == 0
                    && guard.baseline_cache.as_ref().is_some_and(|c| Arc::strong_count(c) == 1)
                {
                    evicted_cache = guard.baseline_cache.take();
                    continue;
                }
                return Err(PublicationError::ResourceLimit {
                    resource: "reader_retained_snapshot_bytes",
                    current: next_bytes as u64,
                    limit: max_bytes as u64,
                });
            }

            guard.reserved_bytes = guard.reserved_bytes.saturating_add(needed_bytes);
            guard.record_peak();
            return Ok((None, ReservedBytesTicket::new(self.state, needed_bytes)));
        }

        Err(PublicationError::ResourceLimit {
            resource: "reader_retained_snapshot_bytes",
            current: needed_bytes as u64,
            limit: max_bytes as u64,
        })
    }

    fn commit(
        mut self,
        mut pending: PendingSnapshot,
        mut scratch: ReservedScratch,
        mut candidate_baselines: Option<ReservedCandidateBaselines>,
        max_bytes: usize,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        let file_len_usize = usize::try_from(pending.snapshot.file_len()).map_err(|_| {
            PublicationError::ArithmeticOverflow { context: "reader_retained_snapshot_bytes" }
        })?;
        let accounts_reserved = pending.accounts_ticket.bytes();
        let snapshot_charge = file_len_usize.max(accounts_reserved);
        let scratch_cap = scratch.buf.capacity();
        let scratch_reserved = scratch.ticket.bytes();
        let candidate_reserved = candidate_baselines.as_ref().map_or(0, |c| c.ticket.bytes());

        // Fast path: check under mutex whether `scratch` can be parked alongside `snapshot`
        // (and optional `candidate_baselines`) without exceeding `max_bytes`.
        let mut to_drop_cache: Option<ReservedCandidateBaselines> = None;
        {
            let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
                reason: "retained views mutex poisoned",
            })?;
            let base_other = guard
                .total_accounted_bytes()
                .saturating_sub(scratch_reserved)
                .saturating_sub(accounts_reserved)
                .saturating_sub(candidate_reserved);
            let will_install_cache =
                candidate_baselines.is_some() && guard.baseline_cache.is_none();
            let cache_charge = if will_install_cache {
                candidate_baselines.as_ref().map_or(0, |c| c.inner.capacity_bytes())
            } else {
                0
            };
            let can_park_scratch = scratch_cap > 0
                && guard.idle_scratch.is_none()
                && base_other
                    .saturating_add(snapshot_charge)
                    .saturating_add(scratch_cap)
                    .saturating_add(cache_charge)
                    <= max_bytes;

            if can_park_scratch {
                let disarmed_scratch = scratch.ticket.disarm();
                let disarmed_accounts = pending.accounts_ticket.disarm();
                guard.reserved_bytes = guard
                    .reserved_bytes
                    .saturating_sub(disarmed_scratch)
                    .saturating_sub(disarmed_accounts);
                guard.live_count = guard.live_count.saturating_add(1);
                guard.live_bytes = guard.live_bytes.saturating_add(snapshot_charge);
                pending.snapshot._retention_guard =
                    Some(SnapshotRetentionGuard::new(self.state, snapshot_charge));
                if self.count_reserved {
                    guard.reserved_count = guard.reserved_count.saturating_sub(1);
                    self.count_reserved = false;
                }
                guard.idle_scratch_bytes = guard.idle_scratch_bytes.saturating_add(scratch_cap);
                guard.idle_scratch = Some(ParkedScratch {
                    buf: scratch.buf,
                    accounting: ScratchBudgetTicket::new(self.state, scratch_cap),
                });
                if let Some(mut cb) = candidate_baselines.take() {
                    if will_install_cache {
                        let disarmed_cb = cb.ticket.disarm();
                        let bl_cap = cb.inner.capacity_bytes();
                        guard.reserved_bytes = guard.reserved_bytes.saturating_sub(disarmed_cb);
                        guard.cache_bytes = guard.cache_bytes.saturating_add(bl_cap);
                        guard.baseline_cache = Some(Arc::new(CachedReaderBaselines {
                            inner: cb.inner,
                            _accounting: ReaderCacheBudgetTicket::new(self.state, bl_cap),
                        }));
                    } else {
                        to_drop_cache = Some(cb);
                    }
                }
                guard.record_peak();
                drop(guard);
                drop(to_drop_cache);
                return Ok(Arc::new(pending.snapshot));
            }
        }

        // Tight-budget path: cannot park `scratch` alongside `snapshot`. Free `scratch.buf`
        // strictly OUTSIDE the mutex FIRST while keeping `scratch.ticket` armed so no concurrent
        // acquire can claim those bytes before `snapshot` installs `snapshot_charge` (sol-review #1).
        let ReservedScratch { buf: scratch_buf, ticket: mut scratch_ticket } = scratch;
        drop(scratch_buf);

        {
            let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
                reason: "retained views mutex poisoned",
            })?;
            let disarmed_scratch = scratch_ticket.disarm();
            let disarmed_accounts = pending.accounts_ticket.disarm();
            guard.reserved_bytes = guard
                .reserved_bytes
                .saturating_sub(disarmed_scratch)
                .saturating_sub(disarmed_accounts);
            guard.live_count = guard.live_count.saturating_add(1);
            guard.live_bytes = guard.live_bytes.saturating_add(snapshot_charge);
            pending.snapshot._retention_guard =
                Some(SnapshotRetentionGuard::new(self.state, snapshot_charge));
            if self.count_reserved {
                guard.reserved_count = guard.reserved_count.saturating_sub(1);
                self.count_reserved = false;
            }
            if let Some(mut cb) = candidate_baselines.take() {
                let bl_cap = cb.inner.capacity_bytes();
                let disarmed_preview = cb.ticket.bytes();
                let projected_with_cache = guard
                    .total_accounted_bytes()
                    .saturating_sub(disarmed_preview)
                    .saturating_add(bl_cap);
                if guard.baseline_cache.is_none() && projected_with_cache <= max_bytes {
                    let disarmed_cb = cb.ticket.disarm();
                    guard.reserved_bytes = guard.reserved_bytes.saturating_sub(disarmed_cb);
                    guard.cache_bytes = guard.cache_bytes.saturating_add(bl_cap);
                    guard.baseline_cache = Some(Arc::new(CachedReaderBaselines {
                        inner: cb.inner,
                        _accounting: ReaderCacheBudgetTicket::new(self.state, bl_cap),
                    }));
                } else {
                    to_drop_cache = Some(cb);
                }
            }
            guard.record_peak();
        }
        drop(to_drop_cache);
        Ok(Arc::new(pending.snapshot))
    }
}

impl Drop for RetentionReservation<'_> {
    fn drop(&mut self) {
        if !self.count_reserved {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.reserved_count = guard.reserved_count.saturating_sub(1);
            self.count_reserved = false;
        }
    }
}

/// Reader client combining control-region observation, Pin IPC leasing, and owned-copy decoding.
pub struct PublicationClient {
    config: PublicationClientConfig,
    health: Arc<SourceHealthHandle>,
    pin_client: Mutex<PinClient>,
    retained_views: Arc<Mutex<RetainedViewsState>>,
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

        let peer_probe = pin_client.peer_health_probe()?;
        let expected_manifest_digest = control.manifest_digest();
        let health = Arc::new(SourceHealthHandle {
            control,
            expected_source_uuid: config.expected_source_uuid,
            expected_os_boot_id: config.expected_os_boot_id,
            expected_coverage_epoch: config.expected_coverage_epoch,
            expected_manifest_digest,
            peer_probe,
            heartbeat_timeout_ns: config.heartbeat_timeout_ns,
            max_snapshot_age_ns: config.max_snapshot_age_ns,
        });

        Ok(Self {
            config,
            health,
            pin_client: Mutex::new(pin_client),
            retained_views: Arc::new(Mutex::new(RetainedViewsState::default())),
        })
    }

    fn clear_cached_state(&self, clear_scratch: bool) {
        let (evicted_cache, evicted_scratch) = match self.retained_views.lock() {
            Ok(mut guard) => {
                let cache = guard.baseline_cache.take();
                let scratch = if clear_scratch { guard.idle_scratch.take() } else { None };
                (cache, scratch)
            }
            Err(_) => (None, None),
        };
        // Drop strictly outside the mutex so allocations are freed BEFORE RAII tickets refund bytes.
        drop(evicted_scratch);
        drop(evicted_cache);
    }

    /// Acquires, pins, copies, decodes, verifies, and releases the latest immutable generation (§2.1.7, §2.3.3).
    pub fn acquire_latest(
        &self,
        expected: &LsManifest,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        self.acquire_latest_inner(
            expected,
            None,
            #[cfg(any(test, feature = "test-util"))]
            &mut AcquireHooks::default(),
        )
    }

    /// Same as [`Self::acquire_latest`], populating diagnostic monotonic-ns phase timestamps in
    /// `timings`. Does not log; the default [`Self::acquire_latest`] takes no extra timestamps.
    pub fn acquire_latest_with_timings(
        &self,
        expected: &LsManifest,
        timings: &mut AcquirePhaseTimings,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        self.acquire_latest_inner(
            expected,
            Some(timings),
            #[cfg(any(test, feature = "test-util"))]
            &mut AcquireHooks::default(),
        )
    }

    /// Same as [`Self::acquire_latest`], with optional boundary hooks for deterministic concurrency tests.
    ///
    /// Only available behind the non-default `test-util` feature (or `#[cfg(test)]`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn acquire_latest_with_hooks(
        &self,
        expected: &LsManifest,
        hooks: &mut AcquireHooks<'_>,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        self.acquire_latest_inner(expected, None, hooks)
    }

    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn has_warm_baseline_cache_for_test(&self) -> bool {
        self.retained_views.lock().map(|g| g.baseline_cache.is_some()).unwrap_or(false)
    }

    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn reader_budget_snapshot_for_test(&self) -> (usize, usize, usize, usize) {
        match self.retained_views.lock() {
            Ok(g) => (g.live_bytes(), g.reserved_bytes, g.idle_scratch_bytes, g.cache_bytes),
            Err(_) => (0, 0, 0, 0),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn reader_peak_accounted_bytes_for_test(&self) -> usize {
        self.retained_views.lock().map(|g| g.peak_accounted_bytes).unwrap_or(0)
    }

    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn retained_state_observer_for_test(&self) -> RetainedStateObserver {
        RetainedStateObserver { weak: Arc::downgrade(&self.retained_views) }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_baseline_cache_request_for_test(&self, batch_idx: usize, byte_idx: usize) {
        if let Ok(mut g) = self.retained_views.lock()
            && let Some(ref mut arc) = g.baseline_cache
            && let Some(cached) = Arc::get_mut(arc)
        {
            cached.inner.corrupt_request_byte_for_test(batch_idx, byte_idx);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_baseline_cache_record_for_test(&self, batch_idx: usize, byte_idx: usize) {
        if let Ok(mut g) = self.retained_views.lock()
            && let Some(ref mut arc) = g.baseline_cache
            && let Some(cached) = Arc::get_mut(arc)
        {
            cached.inner.corrupt_record_hint_for_test(batch_idx, byte_idx);
        }
    }

    fn acquire_latest_inner(
        &self,
        expected: &LsManifest,
        mut timings: Option<&mut AcquirePhaseTimings>,
        #[cfg(any(test, feature = "test-util"))] hooks: &mut AcquireHooks<'_>,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        if let Some(t) = timings.as_deref_mut() {
            *t = AcquirePhaseTimings::default();
        }
        if self.health.control.manifest_digest() != expected.manifest_digest() {
            self.clear_cached_state(false);
            return Err(PublicationError::ManifestMismatch);
        }
        if let Err(err) = self.health.control.verify_path_inode() {
            self.clear_cached_state(false);
            return Err(err);
        }

        // Atomically reserve a snapshot retention slot before pinning or copying (P2-03).
        // Automatically refunded on any error return.
        let reservation = RetentionReservation::reserve_slot(
            &self.retained_views,
            self.config.max_retained_snapshots,
        )?;

        // At most one retry when head advances before Pin and returns PublicationGone (§2.1.7).
        for attempt in 0..2 {
            if let Some(t) = timings.as_deref_mut() {
                *t = AcquirePhaseTimings::default();
                t.acquire_start_mono_ns = monotonic_now_ns().ok();
            }
            let ctrl_before = self.health.control.read_snapshot();
            if let Err(err) = self.validate_control_before_pin(&ctrl_before) {
                if matches!(
                    err,
                    PublicationError::Revoked { .. } | PublicationError::EpochMismatch { .. }
                ) {
                    self.clear_cached_state(false);
                }
                return Err(err);
            }
            let gen_num = ctrl_before.latest_generation;

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = hooks.after_acquire_head.as_mut() {
                cb(gen_num);
            }

            let pin_ack = {
                let mut pc = self.pin_client.lock().map_err(|_| {
                    PublicationError::SourceUnhealthy { reason: "pin client mutex poisoned" }
                })?;
                if !pc.poll_peer_alive() {
                    drop(pc);
                    self.clear_cached_state(true);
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
            if let Some(t) = timings.as_deref_mut() {
                t.pin_ack_mono_ns = monotonic_now_ns().ok();
            }

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = hooks.after_pin.as_mut() {
                cb(gen_num, pin_ack.pin_id);
            }

            // Atomically reserve copy scratch bytes and borrow any parked scratch buffer (P2-03 / C7 / P1-08).
            let needed_bytes = usize::try_from(pin_ack.file_len)
                .map_err(|_| PublicationError::ArithmeticOverflow { context: "reader_copy_len" })?;
            let (borrowed_scratch, scratch_ticket) = match reservation
                .reserve_scratch(needed_bytes, self.config.max_retained_snapshot_bytes)
            {
                Ok(v) => v,
                Err(err) => {
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };

            // Copy pinned immutable generation into private owned Vec<u8> within copy deadline.
            let copy_res =
                self.copy_pinned_generation_into(gen_num, pin_ack.file_len, borrowed_scratch);
            let mut scratch = match copy_res {
                Ok(buf) => ReservedScratch { buf, ticket: scratch_ticket },
                Err(err) => {
                    // `borrowed_scratch` was already dropped inside `copy_pinned_generation_into`
                    // before `scratch_ticket` refunds `reserved_bytes` here.
                    drop(scratch_ticket);
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };
            if let Err(err) = scratch
                .grow_if_needed(&self.retained_views, self.config.max_retained_snapshot_bytes)
            {
                drop(scratch);
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
            }
            if let Some(t) = timings.as_deref_mut() {
                t.copy_done_mono_ns = monotonic_now_ns().ok();
            }

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = hooks.after_copy.as_mut() {
                cb(gen_num);
            }

            // Decode and strictly validate all headers, records, offsets, and digests while
            // atomically reserving copied accounts and any cold-miss candidate baseline cache
            // BEFORE allocation (C6/C7/P1-08).
            let mut decode_budget = AcquireDecodeBudget::new(
                &self.retained_views,
                self.config.max_retained_snapshot_bytes,
            );
            let (parts, raw_candidate_baselines) =
                match PublicationCodec::decode_for_snapshot_with_budget(
                    &scratch.buf,
                    &mut decode_budget,
                    timings.as_deref_mut(),
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        let had_cache = decode_budget.used_warm_cache;
                        // Decoded accounts / candidate baselines were dropped before returning Err;
                        // dropping `decode_budget` and `scratch` frees `scratch.buf` and refunds
                        // all in-flight reservations cleanly.
                        drop(decode_budget);
                        drop(scratch);
                        if had_cache {
                            self.clear_cached_state(false);
                        }
                        self.release_pin_best_effort(pin_ack.pin_id);
                        return Err(err);
                    }
                };
            let accounts_ticket = decode_budget
                .take_accounts_ticket()
                .unwrap_or_else(|| ReservedBytesTicket::new(&self.retained_views, 0));
            let candidate_baselines =
                match (raw_candidate_baselines, decode_budget.take_candidate_cache_ticket()) {
                    (Some(inner), Some(ticket)) => {
                        Some(ReservedCandidateBaselines { inner, ticket })
                    }
                    (Some(inner), None) => {
                        drop(inner);
                        None
                    }
                    (None, Some(ticket)) => {
                        drop(ticket);
                        None
                    }
                    (None, None) => None,
                };

            if let Err(err) =
                self.validate_decoded_parts_bindings(&parts, &ctrl_before, &pin_ack, expected)
            {
                drop(candidate_baselines);
                drop(parts);
                drop(accounts_ticket);
                drop(scratch);
                self.clear_cached_state(false);
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
            }

            let copied_at_mono_ns = match monotonic_now_ns() {
                Ok(ts) => ts,
                Err(err) => {
                    drop(candidate_baselines);
                    drop(parts);
                    drop(accounts_ticket);
                    drop(scratch);
                    self.release_pin_best_effort(pin_ack.pin_id);
                    return Err(err);
                }
            };

            let pending = PendingSnapshot {
                snapshot: FrozenExecutionSnapshot::from_verified_snapshot_parts(
                    parts,
                    copied_at_mono_ns,
                    Some(Arc::clone(&self.health)),
                ),
                accounts_ticket,
            };

            // Re-verify control state, source/epoch/revocation, heartbeat, age, and real socket
            // health (P1-09) without comparing per-key watermarks (LS-B U4-F).
            if let Err(err) = pending.snapshot.check_control().map_err(map_snapshot_err) {
                drop(candidate_baselines);
                drop(pending);
                drop(scratch);
                self.clear_cached_state(false);
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
            }
            if let Some(t) = timings.as_deref_mut() {
                t.snapshot_built_mono_ns = monotonic_now_ns().ok();
            }

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = hooks.before_release_pin.as_mut() {
                cb(gen_num, pin_ack.pin_id);
            }

            // Release the pin lease now that the private owned copy is complete and verified.
            {
                let mut pc = self.pin_client.lock().map_err(|_| {
                    PublicationError::SourceUnhealthy { reason: "pin client mutex poisoned" }
                })?;
                if let Err(err) =
                    pc.release_pin(self.config.expected_coverage_epoch, pin_ack.pin_id)
                {
                    drop(pc);
                    drop(candidate_baselines);
                    drop(pending);
                    drop(scratch);
                    return Err(err);
                }
            }
            if let Some(t) = timings.as_deref_mut() {
                t.release_pin_done_mono_ns = monotonic_now_ns().ok();
            }

            // Atomically commit the snapshot, return the reusable scratch buffer to the bounded
            // pool (or free it outside the mutex before promoting the snapshot), and install any
            // reserved baseline cache (P1-08).
            return reservation.commit(
                pending,
                scratch,
                candidate_baselines,
                self.config.max_retained_snapshot_bytes,
            );
        }

        Err(PublicationError::PublicationGone { generation: 0 })
    }

    /// Explicitly disconnects the underlying Pin session, revoking execution eligibility
    /// of this client and every snapshot it previously produced, and clears cached buffers.
    pub fn disconnect(&self) -> Result<(), PublicationError> {
        self.clear_cached_state(true);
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

    fn copy_pinned_generation_into(
        &self,
        generation: u64,
        expected_len: u64,
        scratch: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, PublicationError> {
        let start = Instant::now();
        let deadline = Duration::from_nanos(self.config.copy_timeout_ns);
        let gen_path = self.config.coverage_dir.join(format_generation_file_name(generation));
        let (mut file, file_id) = open_readonly_regular_file(&gen_path, Some(expected_len))?;

        let total_usize = usize::try_from(expected_len).map_err(|_| {
            PublicationError::ArithmeticOverflow { context: "copy_pinned_generation" }
        })?;
        let mut out = match scratch {
            Some(mut buf) if buf.capacity() >= total_usize => {
                // C7: reuse already-initialized scratch memory; only zero any newly exposed tail
                // if the file grew relative to the previous truncated length.
                if buf.len() >= total_usize {
                    buf.truncate(total_usize);
                } else {
                    buf.resize(total_usize, 0);
                }
                buf
            }
            other => {
                drop(other);
                let mut fresh = Vec::new();
                fresh.try_reserve_exact(total_usize).map_err(|_| {
                    PublicationError::ResourceLimit {
                        resource: "reader_copy_alloc",
                        current: expected_len,
                        limit: self.config.max_retained_snapshot_bytes as u64,
                    }
                })?;
                fresh.resize(total_usize, 0);
                fresh
            }
        };
        let mut offset = 0usize;
        const CHUNK_SIZE: usize = 64 * 1024;

        while offset < total_usize {
            if start.elapsed() > deadline {
                return Err(PublicationError::CopyTimeout);
            }
            let end = (offset + CHUNK_SIZE).min(total_usize);
            match file.read(&mut out[offset..end]) {
                Ok(0) => {
                    return Err(PublicationError::TruncatedInput {
                        expected: total_usize,
                        actual: offset,
                    });
                }
                Ok(n) => {
                    offset += n;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(PublicationError::Io(err)),
            }
        }

        if start.elapsed() > deadline {
            return Err(PublicationError::CopyTimeout);
        }
        // Re-check same fd's (dev, ino, len) before closing.
        check_fd_identity(&file, file_id)?;
        Ok(out)
    }

    fn validate_decoded_parts_bindings(
        &self,
        parts: &VerifiedSnapshotParts,
        ctrl: &crate::publication::control::ControlSnapshot,
        pin_ack: &crate::publication::control::PinAck,
        expected: &LsManifest,
    ) -> Result<(), PublicationError> {
        let id = &parts.identity;
        if id.source_uuid != self.config.expected_source_uuid
            || parts.source.os_boot_id != self.config.expected_os_boot_id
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
        if parts.coverage.manifest_digest != expected.manifest_digest() {
            return Err(PublicationError::ManifestMismatch);
        }
        if parts.publication.revocation_epoch != ctrl.revocation_epoch {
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
        SnapshotError::InvalidSysvarSourceClass { key, .. } => {
            PublicationError::InvalidAccountRecord {
                key,
                reason: "per-slot sysvar key must use SourceClass::ProgramAndRuntime",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    use rstest::rstest;

    use crate::publication::codec::{
        CompletionFacts, PublicationCodec, PublicationInputs, VerifiedCompletion,
        VerifiedParentBinding, VerifiedPublication, compute_account_events_digest,
        compute_delta_digest, compute_key_counts_digest,
    };
    use crate::publication::control::{
        current_euid, format_generation_file_name, monotonic_now_ns,
    };
    use crate::publication::error::{Invalidation, PublicationError, SnapshotError};
    use crate::publication::identity::{
        AccountRecord, BankRecord, BaselineBatchRecord, CompletionRecord, EMPTY_DATA_SHA256,
        KeyCountRecord, ManifestEntry, OwnedAccountRecord, OwnedBaselineBatch, PathProof,
        PathProofNode, SourceRecord, hash_blockmeta, hash_entries, hash_processed,
        hash_transactions, raw_sha256,
    };
    use crate::publication::layout::{
        ACCOUNT_FLAG_BASELINE_PAIR, ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_WRITE_VERSION,
        AccountSourceKind, AccountState, BANK_FLAG_PARENT_ID_PRESENT, CLOCK_SYSVAR_KEY,
        COMPLETION_CHECKS_FULL, COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
        COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP, CompletionKind, ControlState,
        DEFAULT_READER_MAX_SNAPSHOT_BYTES, FORMAT_MAJOR, FORMAT_MINOR, Limits,
        PER_SLOT_SYSVAR_KEYS, PresencePolicy, RECENT_BLOCKHASHES_SYSVAR_KEY,
        SLOT_HASHES_SYSVAR_KEY, SLOT_HISTORY_SYSVAR_KEY, SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
        SYSVAR_OWNER, SourceClass, is_per_slot_sysvar_key,
    };
    use crate::publication::reader::accounts_reservation_bytes;
    use crate::publication::reader::{
        AcquireHooks, FrozenAccountRef, LsManifest, PublicationClient, PublicationClientConfig,
    };
    use crate::publication::writer::{PublicationWriter, PublicationWriterConfig};

    struct ReaderSandbox {
        dir: PathBuf,
    }

    impl ReaderSandbox {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let short: String = tag.chars().take(8).collect();
            let dir = PathBuf::from("target/test-data/r").join(format!(
                "{short}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&dir).expect("create reader test sandbox");
            Self { dir }
        }

        fn path(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for ReaderSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn make_clock_raw(slot: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&0i64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&(slot as i64).to_le_bytes());
        out
    }

    fn make_bank(slot: u64) -> BankRecord {
        let created_seq = slot * 10 + 1;
        let blockmeta_seq = slot * 10 + 3;
        let processed_seq = slot * 10 + 4;
        BankRecord {
            slot,
            bank_id: slot,
            parent_slot: slot - 1,
            parent_bank_id: slot - 1,
            flags: BANK_FLAG_PARENT_ID_PRESENT,
            last_blockhash: [(slot & 0xff) as u8; 32],
            parent_last_blockhash: [((slot - 1) & 0xff) as u8; 32],
            bank_hash: [0u8; 32],
            footer_digest: [0u8; 32],
            created_seq,
            processed_seq,
            blockmeta_seq,
            created_mono_ns: created_seq * 1000,
            processed_mono_ns: processed_seq * 1000,
            blockmeta_mono_ns: blockmeta_seq * 1000,
        }
    }

    fn make_clock_acc(slot: u64) -> OwnedAccountRecord {
        let data = make_clock_raw(slot);
        let seq = slot * 10 + 2;
        OwnedAccountRecord {
            record: AccountRecord {
                key: CLOCK_SYSVAR_KEY,
                owner: SYSVAR_OWNER,
                lamports: 1,
                rent_epoch: 0,
                data_offset: 0,
                data_len: 40,
                last_write_slot: slot,
                last_write_bank_id: slot,
                write_version: slot,
                baseline_observed_slot: 0,
                baseline_observed_bank_id: 0,
                covered_observed_seq: seq,
                signature: [0u8; 64],
                data_sha256: raw_sha256(&data),
                state: AccountState::Present,
                source_kind: AccountSourceKind::CommittedStore,
                executable: false,
                flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
            },
            data,
        }
    }

    fn make_bootstrap_inputs(limits: Limits) -> PublicationInputs {
        let g1_key = [0x01u8; 32];
        let g2_key = [0x04u8; 32];
        let source = SourceRecord {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            flags: SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
            source_uuid: [0x07u8; 16],
            os_boot_id: [0x08u8; 16],
            genesis_hash: [0x09u8; 32],
            validator_identity: [0x0au8; 32],
            validator_git: [0x0bu8; 20],
            plugin_git: [0x0cu8; 20],
            build_manifest_hash: [0x0du8; 32],
            runtime_profile_hash: [0x0eu8; 32],
            deployment_binding_hash: [0x0fu8; 32],
            source_start_mono_ns: 1,
        };
        let manifest = vec![
            ManifestEntry {
                key: g1_key,
                roles: 1,
                max_data_len: 3,
                presence_policy: PresencePolicy::MustPresent,
                source_class: SourceClass::AmmState,
            },
            ManifestEntry {
                key: g2_key,
                roles: 32,
                max_data_len: 0,
                presence_policy: PresencePolicy::AllowProvenAbsent,
                source_class: SourceClass::ExternalDependency,
            },
            ManifestEntry {
                key: CLOCK_SYSVAR_KEY,
                roles: 8192,
                max_data_len: 40,
                presence_policy: PresencePolicy::MustPresent,
                source_class: SourceClass::ProgramAndRuntime,
            },
        ];
        let g1_data = vec![0x00u8, 0x01, 0xfe];
        let g1_acc = OwnedAccountRecord {
            record: AccountRecord {
                key: g1_key,
                owner: [0x02u8; 32],
                lamports: 42,
                rent_epoch: 9,
                data_offset: 0,
                data_len: 3,
                last_write_slot: 99,
                last_write_bank_id: 99,
                write_version: 11,
                baseline_observed_slot: 0,
                baseline_observed_bank_id: 0,
                covered_observed_seq: 990,
                signature: [0u8; 64],
                data_sha256: raw_sha256(&g1_data),
                state: AccountState::Present,
                source_kind: AccountSourceKind::CommittedStore,
                executable: true,
                flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
            },
            data: g1_data,
        };
        let g2_acc = OwnedAccountRecord {
            record: AccountRecord {
                key: g2_key,
                owner: [0u8; 32],
                lamports: 0,
                rent_epoch: 0,
                data_offset: 0,
                data_len: 0,
                last_write_slot: 0,
                last_write_bank_id: 0,
                write_version: 0,
                baseline_observed_slot: 99,
                baseline_observed_bank_id: 99,
                covered_observed_seq: 0,
                signature: [0u8; 64],
                data_sha256: EMPTY_DATA_SHA256,
                state: AccountState::Absent,
                source_kind: AccountSourceKind::FinalizedRpc,
                executable: false,
                flags: ACCOUNT_FLAG_BASELINE_PAIR,
            },
            data: Vec::new(),
        };
        let clock_100 = make_clock_acc(100);
        let bank_100 = make_bank(100);
        let kc_100 = vec![
            KeyCountRecord {
                key: g1_key,
                admitted: 0,
                retained: 0,
                last_ingress_seq: 0,
                selected_write_version: 0,
            },
            KeyCountRecord {
                key: g2_key,
                admitted: 0,
                retained: 0,
                last_ingress_seq: 0,
                selected_write_version: 0,
            },
            KeyCountRecord {
                key: CLOCK_SYSVAR_KEY,
                admitted: 1,
                retained: 1,
                last_ingress_seq: 1002,
                selected_write_version: 100,
            },
        ];
        let delta_100 = vec![clock_100.clone()];
        let events_100 = compute_account_events_digest(&[(1002, 1_002_000, clock_100.clone())])
            .expect("events_100 digest");
        let delta_100_digest = compute_delta_digest(&delta_100).expect("delta_100 digest");
        let tx_empty = hash_transactions(&[]).expect("empty tx digest");
        let ent_empty = hash_entries(&[]).expect("empty entries digest");
        let comp_100 = CompletionRecord {
            kind: CompletionKind::DeltaProof,
            checks: COMPLETION_CHECKS_FULL,
            account_fence_seq: 1003,
            admitted_account_callbacks: 1,
            retained_account_callbacks: 1,
            signed_callbacks: 0,
            null_callbacks: 1,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            distinct_changed_keys: 1,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            baseline_root_digest: [0u8; 32],
            key_counts_digest: compute_key_counts_digest(&kc_100).expect("kc_100 digest"),
            account_events_digest: events_100,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            delta_digest: delta_100_digest,
            blockmeta_digest: hash_blockmeta(&bank_100, 0, 0),
            processed_digest: hash_processed(&bank_100),
            footer_digest: [0u8; 32],
            normalization_path_digest: [0u8; 32],
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
            error_code: 0,
            flags: COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
        };

        let req = b"{}".to_vec();
        let resp = b"{}".to_vec();
        let baselines = vec![OwnedBaselineBatch {
            record: BaselineBatchRecord {
                batch_id: 0,
                context_slot: 99,
                resolved_bank_id: 99,
                first_key_index: 0,
                key_count: 3,
                request_offset: 0,
                request_len: req.len() as u64,
                response_offset: 0,
                response_len: resp.len() as u64,
                request_sha256: raw_sha256(&req),
                response_sha256: raw_sha256(&resp),
            },
            raw_request: req,
            raw_response: resp,
        }];

        let facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: 1003,
            signed_callbacks: 0,
            null_callbacks: 1,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            account_events_digest: events_100,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
        };
        let verified_completion =
            VerifiedCompletion::verify(&facts, &bank_100, &manifest, &kc_100, &delta_100, &limits)
                .expect("verify bootstrap completion");

        PublicationInputs {
            generation: 1,
            source,
            coverage_epoch: 1,
            activation_slot_exclusive: 97,
            activation_seq: 1,
            registration_request_id: 1,
            coverage_flags: COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP,
            anchor_slot: 100,
            anchor_bank_id: 100,
            anchor_last_blockhash: [0x64u8; 32],
            limits,
            bank: bank_100,
            completion: verified_completion,
            manifest,
            accounts: vec![g1_acc, g2_acc, clock_100],
            key_counts: kc_100.clone(),
            baselines,
            path_proof: Some(PathProof {
                nodes: vec![PathProofNode {
                    bank: bank_100,
                    completion: comp_100,
                    key_counts: kc_100,
                    delta_accounts: delta_100,
                }],
            }),
            parent: None,
            published_mono_ns: 1_004_002,
            publish_ingress_high_seq: 1004,
            revocation_epoch: 1,
        }
    }

    fn sync_watermarks(writer: &PublicationWriter, ev: &PublicationInputs) {
        for acc in &ev.accounts {
            writer
                .update_watermark(&acc.record.key, acc.record.covered_observed_seq, ev.bank.slot)
                .expect("update watermark");
        }
        writer.update_heartbeat(monotonic_now_ns().expect("monotonic clock"));
    }

    fn prepare_inputs(inputs: PublicationInputs) -> crate::publication::writer::PreparedGeneration {
        let verified = VerifiedPublication::verify(inputs).expect("verify publication");
        PublicationWriter::verify_and_prepare(verified).expect("prepare generation")
    }

    fn wait_for_marker(path: &Path, timeout: Duration) {
        let start = std::time::Instant::now();
        while !path.exists() {
            assert!(start.elapsed() < timeout, "timed out waiting for {}", path.display());
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn p1_01_freshness_rejects_when_both_scans_observe_high_water_change() {
        let sandbox = ReaderSandbox::new("p101");
        let ev = make_bootstrap_inputs(Limits::hard_limits());
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: ev.source,
            limits: ev.limits,
            coverage_epoch: ev.coverage_epoch,
            manifest: ev.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &ev);
        let manifest = LsManifest::new(ev.manifest.clone(), &ev.limits).expect("manifest");
        let source = ev.source;
        let epoch = ev.coverage_epoch;
        let prep = prepare_inputs(ev);
        writer.publish(prep).expect("publish gen 1");

        let client = PublicationClient::connect(PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        ))
        .expect("connect reader");

        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");
        let target_keys = [[0x01u8; 32], CLOCK_SYSVAR_KEY];
        let unrelated_key = [0x04u8; 32];

        // Case 1: unrelated key moves during scan 0 AND scan 1 -> FreshnessRetryExhausted.
        let mut scan_calls = 0usize;
        let mut seq_step = 2_000u64;
        let err = snap
            .check_freshness_with_hook(&target_keys, &mut |attempt| {
                assert_eq!(attempt, scan_calls);
                scan_calls += 1;
                seq_step += 1;
                writer
                    .update_watermark(&unrelated_key, seq_step, 101)
                    .expect("advance unrelated watermark");
            })
            .expect_err("both scans observing high-water change must fail");
        assert_eq!(err, SnapshotError::FreshnessRetryExhausted);
        assert_eq!(scan_calls, 2);

        // Case 2: unrelated key moves ONLY during scan 0, stable during scan 1 -> Ok.
        let mut scan_calls_2 = 0usize;
        let receipt = snap
            .check_freshness_with_hook(&target_keys, &mut |attempt| {
                scan_calls_2 += 1;
                if attempt == 0 {
                    seq_step += 1;
                    writer
                        .update_watermark(&unrelated_key, seq_step, 101)
                        .expect("advance unrelated watermark once");
                }
            })
            .expect("single unrelated move followed by stable second scan must pass");
        assert_eq!(scan_calls_2, 2);
        assert_eq!(receipt.ingress_high_seq, seq_step);

        // Case 3: critical key moves -> immediate SnapshotStale.
        writer.update_watermark(&[0x01u8; 32], seq_step + 1, 101).expect("advance critical key");
        let stale_err = snap
            .check_freshness(&target_keys)
            .expect_err("critical key update must fail with SnapshotStale");
        assert!(matches!(
            stale_err,
            SnapshotError::SnapshotStale { key, expected_seq: 990, .. } if key == [0x01u8; 32]
        ));
    }

    #[test]
    fn p1_09_freshness_detects_server_closing_only_this_reader() {
        let sandbox = ReaderSandbox::new("p109srv");
        let ev = make_bootstrap_inputs(Limits::hard_limits());
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: ev.source,
            limits: ev.limits,
            coverage_epoch: ev.coverage_epoch,
            manifest: ev.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &ev);
        let manifest = LsManifest::new(ev.manifest.clone(), &ev.limits).expect("manifest");
        let source = ev.source;
        let epoch = ev.coverage_epoch;
        let prep = prepare_inputs(ev);
        writer.publish(prep).expect("publish gen 1");

        let client_a = PublicationClient::connect(PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path.clone(),
            source.source_uuid,
            source.os_boot_id,
            epoch,
        ))
        .expect("connect reader A");
        let ids_after_a = writer.active_reader_session_ids_for_test().expect("session ids after A");
        assert_eq!(ids_after_a.len(), 1);
        let session_a = ids_after_a[0];

        let client_b = PublicationClient::connect(PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        ))
        .expect("connect reader B");

        let snap_a = client_a.acquire_latest(&manifest).expect("reader A acquire");
        let snap_b = client_b.acquire_latest(&manifest).expect("reader B acquire");
        let keys: Vec<[u8; 32]> = manifest.entries().iter().map(|m| m.key).collect();
        snap_a.check_freshness(&keys).expect("snap_a fresh before server close");
        snap_b.check_freshness(&keys).expect("snap_b fresh before server close");

        // Server closes ONLY reader A's socket; epoch remains Ready and heartbeat keeps updating.
        assert!(writer.close_reader_session_for_test(session_a).expect("close session A"));
        writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
        assert_eq!(writer.control_snapshot().state, Some(ControlState::Ready));

        // Wait briefly for kernel EOF propagation on local Unix socket.
        let mut a_revoked = false;
        for _ in 0..50 {
            writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
            match snap_a.check_freshness(&keys) {
                Err(SnapshotError::SourceChanged) => {
                    a_revoked = true;
                    break;
                }
                Ok(_) => thread::sleep(Duration::from_millis(5)),
                Err(other) => panic!("unexpected error on reader A freshness: {other:?}"),
            }
        }
        assert!(a_revoked, "reader A snapshot freshness must detect server-side close");

        // Reader B must remain healthy and pass freshness while epoch is still Ready.
        writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
        snap_b
            .check_freshness(&keys)
            .expect("reader B must remain unaffected when only reader A was closed");
    }

    #[test]
    fn p1_09_freshness_detects_abnormal_writer_exit_before_heartbeat_timeout() {
        const CHILD_ENV: &str = "LSB_P109_WRITER_CHILD";
        const DIR_ENV: &str = "LSB_P109_SANDBOX_DIR";

        if env::var(CHILD_ENV).is_ok() {
            let root = PathBuf::from(env::var(DIR_ENV).expect("sandbox dir env"));
            let ev = make_bootstrap_inputs(Limits::hard_limits());
            let writer = PublicationWriter::create(PublicationWriterConfig {
                data_root: root.join("d"),
                socket_path: root.join("c.sock"),
                source: ev.source,
                limits: ev.limits,
                coverage_epoch: ev.coverage_epoch,
                manifest: ev.manifest.clone(),
                consumer_uid: current_euid(),
                initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
            })
            .expect("child create writer");
            sync_watermarks(&writer, &ev);
            let prep = prepare_inputs(ev);
            writer.publish(prep).expect("child publish");
            fs::write(root.join("cov_dir"), writer.coverage_dir().to_string_lossy().as_bytes())
                .expect("write coverage dir path");
            fs::write(root.join("ready"), b"ok").expect("write ready marker");

            // Keep alive and refresh heartbeat until parent kills us with SIGKILL.
            loop {
                writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
                thread::sleep(Duration::from_millis(10));
            }
        }

        let sandbox = ReaderSandbox::new("p109kill");
        let exe = env::current_exe().expect("current test executable");
        let mut child = Command::new(exe)
            .arg("--exact")
            .arg("publication::reader::tests::p1_09_freshness_detects_abnormal_writer_exit_before_heartbeat_timeout")
            .env(CHILD_ENV, "1")
            .env(DIR_ENV, sandbox.path())
            .spawn()
            .expect("spawn abnormal-exit writer child");

        wait_for_marker(&sandbox.path().join("ready"), Duration::from_secs(10));
        let cov_dir = PathBuf::from(
            fs::read_to_string(sandbox.path().join("cov_dir")).expect("read coverage dir path"),
        );
        let ev = make_bootstrap_inputs(Limits::hard_limits());
        let manifest = LsManifest::new(ev.manifest.clone(), &ev.limits).expect("manifest");
        let mut cfg = PublicationClientConfig::with_defaults(
            cov_dir,
            sandbox.path().join("c.sock"),
            ev.source.source_uuid,
            ev.source.os_boot_id,
            ev.coverage_epoch,
        );
        // Set a generous 5s heartbeat timeout so heartbeat CANNOT expire during this test.
        cfg.heartbeat_timeout_ns = 5_000_000_000;
        let client = PublicationClient::connect(cfg).expect("connect to child writer");
        let snap = client.acquire_latest(&manifest).expect("acquire snapshot from child writer");
        let keys: Vec<[u8; 32]> = manifest.entries().iter().map(|m| m.key).collect();
        snap.check_freshness(&keys).expect("freshness passes while child writer is alive");

        // Abruptly terminate writer with SIGKILL (no Drop, control.shm stays Ready with fresh heartbeat).
        child.kill().expect("SIGKILL child writer");
        let _ = child.wait();

        // Control region still reads Ready because SIGKILL bypassed Drop.
        let ctrl_snap = client.health.control.read_snapshot();
        assert_eq!(ctrl_snap.state, Some(ControlState::Ready));
        let now_ns = monotonic_now_ns().expect("monotonic clock");
        assert!(
            now_ns.saturating_sub(ctrl_snap.heartbeat_mono_ns) < 2_000_000_000,
            "heartbeat must still be well within timeout"
        );

        // Freshness check MUST reject immediately via real socket peer liveness probe.
        let err = snap
            .check_freshness(&keys)
            .expect_err("freshness must detect abnormal writer exit before heartbeat timeout");
        assert_eq!(err, SnapshotError::SourceChanged);
    }

    #[test]
    fn p2_03_three_concurrent_acquires_enforce_snapshot_count_cap() {
        let sandbox = ReaderSandbox::new("p203cnt");
        let limits = Limits::hard_limits();
        let ev = make_bootstrap_inputs(limits);
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: ev.source,
            limits,
            coverage_epoch: ev.coverage_epoch,
            manifest: ev.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &ev);
        let manifest = Arc::new(LsManifest::new(ev.manifest.clone(), &limits).expect("manifest"));
        let source = ev.source;
        let epoch = ev.coverage_epoch;
        let prep = prepare_inputs(ev);
        writer.publish(prep).expect("publish gen 1");

        let mut cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        );
        cfg.max_retained_snapshots = 2;
        let client = Arc::new(PublicationClient::connect(cfg).expect("connect client"));

        // Barrier forces 3 concurrent acquires to race simultaneously while holding results alive.
        // Slot reservation happens atomically before Pin, so at most 2 ever enter Pin (<= pins_per_reader=2).
        let start_barrier = Arc::new(Barrier::new(3));
        let done_barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::with_capacity(3);
        for _ in 0..3 {
            let c = Arc::clone(&client);
            let m = Arc::clone(&manifest);
            let sb = Arc::clone(&start_barrier);
            let db = Arc::clone(&done_barrier);
            handles.push(thread::spawn(move || {
                sb.wait();
                let res = c.acquire_latest(&m);
                // Keep returned Arc alive until all 3 threads finish their acquire call.
                db.wait();
                res
            }));
        }

        let mut oks = Vec::new();
        let mut resource_limit_errs = 0usize;
        for h in handles {
            match h.join().expect("acquire thread joined") {
                Ok(snap) => oks.push(snap),
                Err(PublicationError::ResourceLimit {
                    resource: "reader_retained_snapshots",
                    limit: 2,
                    ..
                }) => {
                    resource_limit_errs += 1;
                }
                Err(other) => panic!("unexpected error in 3-way count cap race: {other:?}"),
            }
        }
        assert_eq!(oks.len(), 2, "exactly 2 concurrent acquires may succeed under cap=2");
        assert_eq!(resource_limit_errs, 1, "3rd concurrent acquire must fail with ResourceLimit");

        // Drop one retained snapshot and verify another acquire succeeds (slot refunded/pruned).
        oks.pop();
        writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
        let third = client
            .acquire_latest(&manifest)
            .expect("acquire must succeed after dropping one retained snapshot");
        assert_eq!(third.identity().generation, 1);
    }

    fn path_proof_reservation_bytes_for_test(path: Option<&PathProof>) -> usize {
        let Some(p) = path else {
            return 0;
        };
        let mut total = p.nodes.len() * std::mem::size_of::<PathProofNode>();
        for node in &p.nodes {
            total += node.key_counts.len() * std::mem::size_of::<KeyCountRecord>();
            total += node.delta_accounts.len() * std::mem::size_of::<OwnedAccountRecord>();
            for delta in &node.delta_accounts {
                total += delta.data.len();
            }
        }
        total
    }

    #[test]
    fn p2_03_three_concurrent_acquires_enforce_bytes_cap_and_refund_on_failure() {
        let sandbox = ReaderSandbox::new("p203byt");
        let limits = Limits::hard_limits();
        let ev = make_bootstrap_inputs(limits);
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: ev.source,
            limits,
            coverage_epoch: ev.coverage_epoch,
            manifest: ev.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &ev);
        let manifest = Arc::new(LsManifest::new(ev.manifest.clone(), &limits).expect("manifest"));
        let source = ev.source;
        let epoch = ev.coverage_epoch;
        let prep = prepare_inputs(ev);
        let single_file_len = prep.file_len() as usize;
        let single_accounts_reserve = accounts_reservation_bytes(
            prep.validated().manifest().len(),
            prep.validated().header().total_account_data_len as usize,
        )
        .expect("single accounts reserve");
        let single_path_proof_reserve =
            path_proof_reservation_bytes_for_test(prep.validated().path_proof());
        writer.publish(prep).expect("publish gen 1");

        let mut cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        );
        // Allow 4 snapshot slots so threads pass slot reservation and contend strictly on bytes
        // cap: enough for 1 retained snapshot (file_len) + 1 concurrent acquire's scratch
        // (file_len) + copied accounts (single_accounts_reserve) + transient PathProof decode
        // (single_path_proof_reserve), strictly < 3x file_len (P1-08 / N1-07).
        cfg.max_retained_snapshots = 4;
        cfg.max_retained_snapshot_bytes =
            single_file_len * 2 + single_accounts_reserve + single_path_proof_reserve;
        assert!(cfg.max_retained_snapshot_bytes < single_file_len * 3);
        let client = Arc::new(PublicationClient::connect(cfg).expect("connect client"));

        // Hold 1 retained snapshot (1x file_len, pin already released), then race 2 concurrent
        // acquires (<= hard pins_per_reader=2) for the single remaining file_len byte budget
        // (3 total snapshots competing for 2x file_len bytes).
        let snap_1 = client.acquire_latest(&manifest).expect("initial acquire fills 1x file_len");
        let start_barrier = Arc::new(Barrier::new(2));
        let done_barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::with_capacity(2);
        for _ in 0..2 {
            let c = Arc::clone(&client);
            let m = Arc::clone(&manifest);
            let sb = Arc::clone(&start_barrier);
            let db = Arc::clone(&done_barrier);
            handles.push(thread::spawn(move || {
                sb.wait();
                let res = c.acquire_latest(&m);
                db.wait();
                res
            }));
        }

        let mut oks = vec![snap_1];
        let mut byte_limit_errs = 0usize;
        for h in handles {
            match h.join().expect("acquire thread joined") {
                Ok(snap) => oks.push(snap),
                Err(PublicationError::ResourceLimit {
                    resource: "reader_retained_snapshot_bytes",
                    ..
                }) => {
                    byte_limit_errs += 1;
                }
                Err(other) => panic!("unexpected error in bytes cap race: {other:?}"),
            }
        }
        assert_eq!(oks.len(), 2, "exactly 2 acquires may fit within 2x file_len bytes cap");
        assert_eq!(byte_limit_errs, 1, "3rd acquire must fail with bytes ResourceLimit");

        // Verify failure mid-acquire refunds both count and bytes reservations cleanly.
        // Acquire is control-only (LS-B U4-F), so trigger mid-acquire control revocation.
        oks.clear();
        let mut revoke_hook_ran = false;
        let mut on_after_copy = |_gen_id: u64| {
            revoke_hook_ran = true;
            writer.invalidate(Invalidation::DeadFork).expect("force Revoked mid-acquire");
        };
        let mut hooks =
            AcquireHooks { after_copy: Some(&mut on_after_copy), ..AcquireHooks::default() };
        let err = client
            .acquire_latest_with_hooks(&manifest, &mut hooks)
            .expect_err("mid-acquire control revocation must fail");
        assert!(revoke_hook_ran);
        assert!(matches!(err, PublicationError::Revoked { reason: Invalidation::DeadFork, .. }));

        let guard = client.retained_views.lock().expect("lock retained_views");
        assert_eq!(guard.reserved_count, 0, "failed acquire must refund reserved_count");
        assert_eq!(guard.reserved_bytes, 0, "failed acquire must refund reserved_bytes");
    }

    fn decode_base58_32(input: &str) -> [u8; 32] {
        const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut out = [0u8; 32];
        for &byte in input.as_bytes() {
            let val = ALPHABET.iter().position(|&c| c == byte).expect("valid base58 char") as u32;
            let mut carry = val;
            for slot in out.iter_mut().rev() {
                let acc = u32::from(*slot) * 58 + carry;
                *slot = (acc & 0xff) as u8;
                carry = acc >> 8;
            }
            assert_eq!(carry, 0, "base58 value overflowed 32 bytes for {input}");
        }
        let leading_ones = input.bytes().take_while(|&b| b == b'1').count();
        for &b in out.iter().take(leading_ones) {
            assert_eq!(b, 0, "leading zero mismatch for {input}");
        }
        out
    }

    fn make_all_sysvar_inputs(
        limits: Limits,
        override_sysvar_class: Option<([u8; 32], SourceClass)>,
    ) -> PublicationInputs {
        let g1_key = [0x01u8; 32];
        let g2_key = [0x04u8; 32];
        let source = SourceRecord {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            flags: SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
            source_uuid: [0x17u8; 16],
            os_boot_id: [0x18u8; 16],
            genesis_hash: [0x19u8; 32],
            validator_identity: [0x1au8; 32],
            validator_git: [0x1bu8; 20],
            plugin_git: [0x1cu8; 20],
            build_manifest_hash: [0x1du8; 32],
            runtime_profile_hash: [0x1eu8; 32],
            deployment_binding_hash: [0x1fu8; 32],
            source_start_mono_ns: 1,
        };
        let class_for = |key: [u8; 32]| match override_sysvar_class {
            Some((k, c)) if k == key => c,
            _ => SourceClass::ProgramAndRuntime,
        };

        let mut manifest = vec![
            ManifestEntry {
                key: g1_key,
                roles: 1,
                max_data_len: 16,
                presence_policy: PresencePolicy::MustPresent,
                source_class: SourceClass::AmmState,
            },
            ManifestEntry {
                key: g2_key,
                roles: 1,
                max_data_len: 16,
                presence_policy: PresencePolicy::MustPresent,
                source_class: SourceClass::AmmState,
            },
            ManifestEntry {
                key: CLOCK_SYSVAR_KEY,
                roles: 8192,
                max_data_len: 40,
                presence_policy: PresencePolicy::MustPresent,
                source_class: class_for(CLOCK_SYSVAR_KEY),
            },
            ManifestEntry {
                key: SLOT_HASHES_SYSVAR_KEY,
                roles: 8192,
                max_data_len: 64,
                presence_policy: PresencePolicy::MustPresent,
                source_class: class_for(SLOT_HASHES_SYSVAR_KEY),
            },
            ManifestEntry {
                key: SLOT_HISTORY_SYSVAR_KEY,
                roles: 8192,
                max_data_len: 64,
                presence_policy: PresencePolicy::MustPresent,
                source_class: class_for(SLOT_HISTORY_SYSVAR_KEY),
            },
            ManifestEntry {
                key: RECENT_BLOCKHASHES_SYSVAR_KEY,
                roles: 8192,
                max_data_len: 64,
                presence_policy: PresencePolicy::MustPresent,
                source_class: class_for(RECENT_BLOCKHASHES_SYSVAR_KEY),
            },
        ];
        manifest.sort_by_key(|m| m.key);

        let make_present_acc =
            |key: [u8; 32], owner: [u8; 32], data: Vec<u8>, seq: u64| OwnedAccountRecord {
                record: AccountRecord {
                    key,
                    owner,
                    lamports: 42,
                    rent_epoch: 0,
                    data_offset: 0,
                    data_len: data.len() as u64,
                    last_write_slot: 99,
                    last_write_bank_id: 99,
                    write_version: 11,
                    baseline_observed_slot: 0,
                    baseline_observed_bank_id: 0,
                    covered_observed_seq: seq,
                    signature: [0u8; 64],
                    data_sha256: raw_sha256(&data),
                    state: AccountState::Present,
                    source_kind: AccountSourceKind::CommittedStore,
                    executable: false,
                    flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
                },
                data,
            };

        let clock_100 = make_clock_acc(100);
        let mut accounts = vec![
            make_present_acc(g1_key, [0x02u8; 32], vec![1, 2, 3], 990),
            make_present_acc(g2_key, [0x02u8; 32], vec![4, 5, 6], 991),
            clock_100.clone(),
            make_present_acc(SLOT_HASHES_SYSVAR_KEY, SYSVAR_OWNER, vec![0xaa; 8], 992),
            make_present_acc(SLOT_HISTORY_SYSVAR_KEY, SYSVAR_OWNER, vec![0xbb; 8], 993),
            make_present_acc(RECENT_BLOCKHASHES_SYSVAR_KEY, SYSVAR_OWNER, vec![0xcc; 8], 994),
        ];
        accounts.sort_by_key(|a| a.record.key);

        let bank_100 = make_bank(100);
        let kc_100: Vec<KeyCountRecord> = manifest
            .iter()
            .map(|m| {
                if m.key == CLOCK_SYSVAR_KEY {
                    KeyCountRecord {
                        key: m.key,
                        admitted: 1,
                        retained: 1,
                        last_ingress_seq: 1002,
                        selected_write_version: 100,
                    }
                } else {
                    KeyCountRecord {
                        key: m.key,
                        admitted: 0,
                        retained: 0,
                        last_ingress_seq: 0,
                        selected_write_version: 0,
                    }
                }
            })
            .collect();
        let delta_100 = vec![clock_100.clone()];
        let events_100 = compute_account_events_digest(&[(1002, 1_002_000, clock_100)])
            .expect("events_100 digest");
        let delta_100_digest = compute_delta_digest(&delta_100).expect("delta_100 digest");
        let tx_empty = hash_transactions(&[]).expect("empty tx digest");
        let ent_empty = hash_entries(&[]).expect("empty entries digest");
        let comp_100 = CompletionRecord {
            kind: CompletionKind::DeltaProof,
            checks: COMPLETION_CHECKS_FULL,
            account_fence_seq: 1003,
            admitted_account_callbacks: 1,
            retained_account_callbacks: 1,
            signed_callbacks: 0,
            null_callbacks: 1,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            distinct_changed_keys: 1,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            baseline_root_digest: [0u8; 32],
            key_counts_digest: compute_key_counts_digest(&kc_100).expect("kc_100 digest"),
            account_events_digest: events_100,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            delta_digest: delta_100_digest,
            blockmeta_digest: hash_blockmeta(&bank_100, 0, 0),
            processed_digest: hash_processed(&bank_100),
            footer_digest: [0u8; 32],
            normalization_path_digest: [0u8; 32],
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
            error_code: 0,
            flags: COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
        };

        let req = b"{}".to_vec();
        let resp = b"{}".to_vec();
        let baselines = vec![OwnedBaselineBatch {
            record: BaselineBatchRecord {
                batch_id: 0,
                context_slot: 99,
                resolved_bank_id: 99,
                first_key_index: 0,
                key_count: manifest.len() as u32,
                request_offset: 0,
                request_len: req.len() as u64,
                response_offset: 0,
                response_len: resp.len() as u64,
                request_sha256: raw_sha256(&req),
                response_sha256: raw_sha256(&resp),
            },
            raw_request: req,
            raw_response: resp,
        }];

        let facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: 1003,
            signed_callbacks: 0,
            null_callbacks: 1,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            account_events_digest: events_100,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
        };
        let verified_completion =
            VerifiedCompletion::verify(&facts, &bank_100, &manifest, &kc_100, &delta_100, &limits)
                .expect("verify all-sysvar bootstrap completion");

        PublicationInputs {
            generation: 1,
            source,
            coverage_epoch: 1,
            activation_slot_exclusive: 97,
            activation_seq: 1,
            registration_request_id: 1,
            coverage_flags: COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP,
            anchor_slot: 100,
            anchor_bank_id: 100,
            anchor_last_blockhash: [0x64u8; 32],
            limits,
            bank: bank_100,
            completion: verified_completion,
            manifest,
            accounts,
            key_counts: kc_100.clone(),
            baselines,
            path_proof: Some(PathProof {
                nodes: vec![PathProofNode {
                    bank: bank_100,
                    completion: comp_100,
                    key_counts: kc_100,
                    delta_accounts: delta_100,
                }],
            }),
            parent: None,
            published_mono_ns: 1_004_002,
            publish_ingress_high_seq: 1004,
            revocation_epoch: 1,
        }
    }

    fn setup_writer_and_client(
        tag: &str,
        ev: PublicationInputs,
    ) -> (ReaderSandbox, PublicationWriter, PublicationClient, LsManifest) {
        let sandbox = ReaderSandbox::new(tag);
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: ev.source,
            limits: ev.limits,
            coverage_epoch: ev.coverage_epoch,
            manifest: ev.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &ev);
        let manifest = LsManifest::new(ev.manifest.clone(), &ev.limits).expect("manifest");
        let source = ev.source;
        let epoch = ev.coverage_epoch;
        let prep = prepare_inputs(ev);
        writer.publish(prep).expect("publish gen 1");
        let client = PublicationClient::connect(PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        ))
        .expect("connect reader");
        (sandbox, writer, client, manifest)
    }

    #[rstest]
    fn sysvar_constants_decode_from_plugin_strings() {
        // Exact base58 literals copied from plugin `MUST_HAVE_SYSVAR_ACCOUNTS` in
        // `yellowstone-grpc-geyser/src/block_reconstruction_v2.rs:35-40`.
        let expected: [(&str, [u8; 32]); 4] = [
            ("SysvarC1ock11111111111111111111111111111111", CLOCK_SYSVAR_KEY),
            ("SysvarS1otHashes111111111111111111111111111", SLOT_HASHES_SYSVAR_KEY),
            ("SysvarS1otHistory11111111111111111111111111", SLOT_HISTORY_SYSVAR_KEY),
            ("SysvarRecentB1ockHashes11111111111111111111", RECENT_BLOCKHASHES_SYSVAR_KEY),
        ];
        for (idx, (b58, constant)) in expected.iter().enumerate() {
            let decoded = decode_base58_32(b58);
            assert_eq!(decoded, *constant, "sysvar constant mismatch for {b58}");
            assert_eq!(PER_SLOT_SYSVAR_KEYS[idx], decoded);
            assert!(is_per_slot_sysvar_key(&decoded));
        }
        assert!(!is_per_slot_sysvar_key(&[0x01u8; 32]));
        assert!(!is_per_slot_sysvar_key(&SYSVAR_OWNER));
    }

    #[rstest]
    fn acquire_succeeds_when_an_unrelated_manifest_key_moved() {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), None);
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4facq", ev);

        // Advance watermarks on an unrelated manifest pool key and Clock BEFORE acquire_latest.
        writer.update_watermark(&[0x04u8; 32], 5_001, 101).expect("move unrelated pool key");
        writer.update_watermark(&CLOCK_SYSVAR_KEY, 5_002, 101).expect("move Clock");

        // Acquire must succeed (control + structure + digests only) without per-key staleness rejection.
        let snap = client
            .acquire_latest(&manifest)
            .expect("acquire_latest must succeed when unrelated manifest keys moved");
        assert_eq!(snap.identity().generation, 1);
        assert_eq!(snap.bank().slot, 100);
        let ctrl_receipt = snap.check_control().expect("control-only check must pass");
        assert_eq!(ctrl_receipt.identity, *snap.identity());
        assert_eq!(ctrl_receipt.ingress_high_seq, 5_002);

        // Critical unmoved pool key + Clock remain fresh, whereas the moved unrelated key is stale.
        let fresh = snap
            .check_freshness(&[[0x01u8; 32], CLOCK_SYSVAR_KEY])
            .expect("unmoved critical key + exempt Clock must stay fresh");
        assert_eq!(fresh.checked_keys, 1);
        assert_eq!(fresh.exempt_sysvar_keys, 1);

        let stale = snap
            .check_freshness(&[[0x04u8; 32]])
            .expect_err("moved key must still fail check_freshness");
        assert_eq!(
            stale,
            SnapshotError::SnapshotStale {
                key: [0x04u8; 32],
                expected_seq: 991,
                observed_seq: 5_001,
            }
        );
    }

    #[rstest]
    #[case::clock(CLOCK_SYSVAR_KEY)]
    #[case::slot_hashes(SLOT_HASHES_SYSVAR_KEY)]
    #[case::slot_history(SLOT_HISTORY_SYSVAR_KEY)]
    #[case::recent_blockhashes(RECENT_BLOCKHASHES_SYSVAR_KEY)]
    fn check_freshness_ignores_per_slot_sysvar_moves(#[case] sysvar_key: [u8; 32]) {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), None);
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4fsys", ev);
        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");

        writer.update_watermark(&sysvar_key, 9_001, 101).expect("advance sysvar watermark");

        let receipt = snap
            .check_freshness(&[[0x01u8; 32], sysvar_key])
            .expect("moving an exempt ProgramAndRuntime per-slot sysvar must not stale snapshot");
        assert_eq!(receipt.checked_keys, 1);
        assert_eq!(receipt.exempt_sysvar_keys, 1);
        assert_eq!(receipt.ingress_high_seq, 9_001);
    }

    #[rstest]
    fn check_freshness_still_rejects_a_moved_critical_pool_key() {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), None);
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4fcrit", ev);
        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");

        // Move both Clock and a critical pool key.
        writer.update_watermark(&CLOCK_SYSVAR_KEY, 8_001, 101).expect("advance Clock");
        writer.update_watermark(&[0x01u8; 32], 8_002, 101).expect("advance critical pool key");

        let err = snap
            .check_freshness(&[[0x01u8; 32], CLOCK_SYSVAR_KEY])
            .expect_err("moved critical pool key must still be rejected");
        assert_eq!(
            err,
            SnapshotError::SnapshotStale {
                key: [0x01u8; 32],
                expected_seq: 990,
                observed_seq: 8_002,
            }
        );
    }

    #[rstest]
    #[case::clock_amm(CLOCK_SYSVAR_KEY, SourceClass::AmmState)]
    #[case::slot_hashes_wallet(SLOT_HASHES_SYSVAR_KEY, SourceClass::WalletAndNonce)]
    #[case::slot_history_external(SLOT_HISTORY_SYSVAR_KEY, SourceClass::ExternalDependency)]
    #[case::recent_blockhashes_amm(RECENT_BLOCKHASHES_SYSVAR_KEY, SourceClass::AmmState)]
    fn sysvar_key_with_wrong_source_class_is_rejected_not_skipped(
        #[case] sysvar_key: [u8; 32],
        #[case] wrong_class: SourceClass,
    ) {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), Some((sysvar_key, wrong_class)));
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4fcls", ev);
        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");

        // Rejects even before any watermark move (never silently skips).
        let err_unmoved = snap
            .check_freshness(&[[0x01u8; 32], sysvar_key])
            .expect_err("sysvar with non-ProgramAndRuntime class must return typed error");
        assert_eq!(
            err_unmoved,
            SnapshotError::InvalidSysvarSourceClass { key: sysvar_key, actual: wrong_class }
        );

        // Still returns the typed class error after a watermark move.
        writer.update_watermark(&sysvar_key, 9_500, 101).expect("move sysvar watermark");
        let err_moved = snap
            .check_freshness(&[sysvar_key])
            .expect_err("moved sysvar with wrong class must still return typed class error");
        assert_eq!(
            err_moved,
            SnapshotError::InvalidSysvarSourceClass { key: sysvar_key, actual: wrong_class }
        );
    }

    #[rstest]
    fn freshness_receipt_counts_exempt_sysvars() {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), None);
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4fcnt", ev);
        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");

        // Advance all four per-slot sysvars to prove exemption works across all four at once.
        for (i, sysvar_key) in PER_SLOT_SYSVAR_KEYS.iter().enumerate() {
            writer
                .update_watermark(sysvar_key, 7_000 + i as u64, 101)
                .expect("advance per-slot sysvar");
        }

        let r0 = snap.check_freshness(&[[0x01u8; 32]]).expect("0 exempt sysvars");
        assert_eq!(r0.checked_keys, 1);
        assert_eq!(r0.exempt_sysvar_keys, 0);

        let r1 = snap.check_freshness(&[[0x01u8; 32], CLOCK_SYSVAR_KEY]).expect("1 exempt sysvar");
        assert_eq!(r1.checked_keys, 1);
        assert_eq!(r1.exempt_sysvar_keys, 1);

        let r4 = snap
            .check_freshness(&[
                [0x01u8; 32],
                [0x04u8; 32],
                CLOCK_SYSVAR_KEY,
                SLOT_HASHES_SYSVAR_KEY,
                SLOT_HISTORY_SYSVAR_KEY,
                RECENT_BLOCKHASHES_SYSVAR_KEY,
            ])
            .expect("4 exempt sysvars");
        assert_eq!(r4.checked_keys, 2);
        assert_eq!(r4.exempt_sysvar_keys, 4);

        let r_only_sysvars = snap
            .check_freshness(&[CLOCK_SYSVAR_KEY, SLOT_HASHES_SYSVAR_KEY])
            .expect("only exempt sysvars");
        assert_eq!(r_only_sysvars.checked_keys, 0);
        assert_eq!(r_only_sysvars.exempt_sysvar_keys, 2);
    }

    #[rstest]
    fn snapshot_keeps_bank_n_clock_after_newer_clock_write() {
        let ev = make_all_sysvar_inputs(Limits::hard_limits(), None);
        let expected_clock_raw = make_clock_raw(100);
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("u4fclk", ev);

        // Simulate bank N+1 writing Clock before acquire_latest runs.
        writer.update_watermark(&CLOCK_SYSVAR_KEY, 6_001, 101).expect("bank 101 Clock write");

        let snap = client
            .acquire_latest(&manifest)
            .expect("acquire bank 100 snapshot after newer Clock write");

        // Simulate bank N+2 writing Clock after acquire_latest returned.
        writer.update_watermark(&CLOCK_SYSVAR_KEY, 6_002, 102).expect("bank 102 Clock write");

        assert_eq!(snap.bank().slot, 100);
        assert_eq!(snap.clock().slot, 100);
        assert_eq!(snap.clock().raw_bytes.as_slice(), expected_clock_raw.as_slice());
        match snap.account(&CLOCK_SYSVAR_KEY).expect("Clock in snapshot") {
            FrozenAccountRef::Present(acc) => {
                assert_eq!(acc.data, expected_clock_raw);
                assert_eq!(acc.last_write_slot, Some(100));
            }
            FrozenAccountRef::Absent(_) => panic!("Clock sysvar must be Present"),
        }

        let receipt = snap
            .check_freshness(&[[0x01u8; 32], CLOCK_SYSVAR_KEY])
            .expect("bank 100 snapshot remains fresh after newer Clock writes");
        assert_eq!(receipt.checked_keys, 1);
        assert_eq!(receipt.exempt_sysvar_keys, 1);
    }

    fn make_c6_c7_bootstrap_inputs(limits: Limits, g1_data: Vec<u8>) -> PublicationInputs {
        let mut ev = make_bootstrap_inputs(limits);
        ev.manifest[0].max_data_len = 16384;
        ev.accounts[0].record.data_len = g1_data.len() as u64;
        ev.accounts[0].record.data_sha256 = raw_sha256(&g1_data);
        ev.accounts[0].data = g1_data;

        // Use 2 non-trivial baseline batches so batch-index, record, and payload checks are exercised.
        let req0 =
            br#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","params":[["k0","k1"]]}"#
                .to_vec();
        let resp0 =
            br#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":99},"value":[null,null]}}"#
                .to_vec();
        let req1 =
            br#"{"jsonrpc":"2.0","id":2,"method":"getMultipleAccounts","params":[["clock"]]}"#
                .to_vec();
        let resp1 =
            br#"{"jsonrpc":"2.0","id":2,"result":{"context":{"slot":99},"value":[{}]}}"#.to_vec();
        ev.baselines = vec![
            OwnedBaselineBatch {
                record: BaselineBatchRecord {
                    batch_id: 0,
                    context_slot: 99,
                    resolved_bank_id: 99,
                    first_key_index: 0,
                    key_count: 2,
                    request_offset: 0,
                    request_len: req0.len() as u64,
                    response_offset: 0,
                    response_len: resp0.len() as u64,
                    request_sha256: raw_sha256(&req0),
                    response_sha256: raw_sha256(&resp0),
                },
                raw_request: req0,
                raw_response: resp0,
            },
            OwnedBaselineBatch {
                record: BaselineBatchRecord {
                    batch_id: 1,
                    context_slot: 99,
                    resolved_bank_id: 99,
                    first_key_index: 2,
                    key_count: 1,
                    request_offset: 0,
                    request_len: req1.len() as u64,
                    response_offset: 0,
                    response_len: resp1.len() as u64,
                    request_sha256: raw_sha256(&req1),
                    response_sha256: raw_sha256(&resp1),
                },
                raw_request: req1,
                raw_response: resp1,
            },
        ];

        let bank_100 = ev.bank;
        let clock_100 = ev.accounts[2].clone();
        let delta_100 = vec![clock_100.clone()];
        let events_100 = compute_account_events_digest(&[(1002, 1_002_000, clock_100)])
            .expect("events_100 digest");
        let tx_empty = hash_transactions(&[]).expect("empty tx digest");
        let ent_empty = hash_entries(&[]).expect("empty entries digest");
        let facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: 1003,
            signed_callbacks: 0,
            null_callbacks: 1,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            account_events_digest: events_100,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
        };
        ev.completion = VerifiedCompletion::verify(
            &facts,
            &bank_100,
            &ev.manifest,
            &ev.key_counts,
            &delta_100,
            &ev.limits,
        )
        .expect("reverify bootstrap completion with 8192 max_data_len");
        ev
    }

    fn make_c6_c7_descendant_inputs(
        boot: &PublicationInputs,
        generation: u64,
        slot: u64,
        parent: VerifiedParentBinding,
        g1_data: Vec<u8>,
    ) -> PublicationInputs {
        let parent_publication_id = parent.publication_id();
        let bank = make_bank(slot);
        let g1_seq = slot * 10 + 2;
        let clock_seq = slot * 10 + 3;
        let mut g1_acc = boot.accounts[0].clone();
        g1_acc.record.data_len = g1_data.len() as u64;
        g1_acc.record.data_sha256 = raw_sha256(&g1_data);
        g1_acc.record.last_write_slot = slot;
        g1_acc.record.last_write_bank_id = slot;
        g1_acc.record.write_version = slot;
        g1_acc.record.covered_observed_seq = g1_seq;
        g1_acc.data = g1_data;

        let g2_acc = boot.accounts[1].clone();
        let mut clock_acc = make_clock_acc(slot);
        clock_acc.record.covered_observed_seq = clock_seq;

        let kc = vec![
            KeyCountRecord {
                key: g1_acc.record.key,
                admitted: 1,
                retained: 1,
                last_ingress_seq: g1_seq,
                selected_write_version: slot,
            },
            KeyCountRecord {
                key: g2_acc.record.key,
                admitted: 0,
                retained: 0,
                last_ingress_seq: 0,
                selected_write_version: 0,
            },
            KeyCountRecord {
                key: CLOCK_SYSVAR_KEY,
                admitted: 1,
                retained: 1,
                last_ingress_seq: clock_seq,
                selected_write_version: slot,
            },
        ];
        let delta = vec![g1_acc.clone(), clock_acc.clone()];
        let events_digest = compute_account_events_digest(&[
            (g1_seq, g1_seq * 1000, g1_acc.clone()),
            (clock_seq, clock_seq * 1000, clock_acc.clone()),
        ])
        .expect("descendant events digest");
        let tx_empty = hash_transactions(&[]).expect("empty tx digest");
        let ent_empty = hash_entries(&[]).expect("empty entries digest");
        let facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: clock_seq + 1,
            signed_callbacks: 0,
            null_callbacks: 2,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: g1_seq,
            last_account_seq: clock_seq,
            duplicate_account_callbacks: 0,
            parent_publication_id,
            account_events_digest: events_digest,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: g1_seq * 1000,
            last_account_mono_ns: clock_seq * 1000,
            seal_mono_ns: (clock_seq + 2) * 1000,
        };
        let verified_completion =
            VerifiedCompletion::verify(&facts, &bank, &boot.manifest, &kc, &delta, &boot.limits)
                .expect("verify descendant completion");

        PublicationInputs {
            generation,
            source: boot.source,
            coverage_epoch: boot.coverage_epoch,
            activation_slot_exclusive: boot.activation_slot_exclusive,
            activation_seq: boot.activation_seq,
            registration_request_id: boot.registration_request_id,
            coverage_flags: boot.coverage_flags,
            anchor_slot: boot.anchor_slot,
            anchor_bank_id: boot.anchor_bank_id,
            anchor_last_blockhash: boot.anchor_last_blockhash,
            limits: boot.limits,
            bank,
            completion: verified_completion,
            manifest: boot.manifest.clone(),
            accounts: vec![g1_acc, g2_acc, clock_acc],
            key_counts: kc,
            baselines: boot.baselines.clone(),
            path_proof: None,
            parent: Some(parent),
            published_mono_ns: (clock_seq + 3) * 1000,
            publish_ingress_high_seq: clock_seq + 2,
            revocation_epoch: boot.revocation_epoch,
        }
    }

    fn reseal_body_and_header_sha(buf: &mut [u8]) {
        use crate::publication::codec::compute_header_sha256;
        use crate::publication::layout::GEN_HEADER_LEN;
        let body_sha = raw_sha256(&buf[GEN_HEADER_LEN..]);
        buf[160..192].copy_from_slice(&body_sha);
        let hdr_sha = compute_header_sha256(&buf[..GEN_HEADER_LEN]);
        buf[192..224].copy_from_slice(&hdr_sha);
    }

    #[rstest]
    fn c6_reader_baseline_cache_requires_exact_bytes() {
        use crate::publication::codec::PublicationCodec;
        use crate::publication::layout::BASELINE_STRIDE;

        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let gen1_parent = boot_pub.parent_binding().expect("gen 1 parent binding");
        let (gen1_bytes, boot_page) = boot_pub.into_parts();
        let gen1_bl0_req_off = boot_page.baselines()[0].record.request_offset;

        let gen2_inputs =
            make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x22; 4096]);
        let gen2_pub = VerifiedPublication::verify(gen2_inputs.clone()).expect("verify gen 2");
        let gen2_parent = gen2_pub.parent_binding().expect("gen 2 parent binding");
        let (gen2_bytes, gen2_page) = gen2_pub.into_parts();
        let gen2_bl_table_off = gen2_page.header().baseline_offset as usize;
        let gen2_bl0_req_off = gen2_page.baselines()[0].record.request_offset;
        let gen2_bl1_resp_off = gen2_page.baselines()[1].record.response_offset;
        assert_ne!(
            gen1_bl0_req_off, gen2_bl0_req_off,
            "growing account 0 must relocate baseline offsets between gen 1 and gen 2"
        );

        // 1. Direct codec warm-cache verification + resealed tamper rejection:
        // Cold decode gen 1 -> builds VerifiedReaderBaselines.
        let (_parts1, opt_cache) =
            PublicationCodec::decode_for_snapshot(&gen1_bytes, None, usize::MAX)
                .expect("cold decode gen 1");
        let warm_cache = opt_cache.expect("cold decode must produce reader baseline cache");

        // Warm decode gen 2 (relocated baseline offsets) -> succeeds without rebuilding cache.
        let (parts2, opt_cache2) =
            PublicationCodec::decode_for_snapshot(&gen2_bytes, Some(&warm_cache), 0)
                .expect("warm decode gen 2 with relocated offsets must succeed");
        assert!(opt_cache2.is_none());
        assert_eq!(parts2.identity.generation, 2);

        // Case 1a: tamper batch 0 raw_request byte AND reseal body/header SHA -> rejected!
        let mut tampered_req = gen2_bytes.clone();
        tampered_req[gen2_bl0_req_off as usize] ^= 0xff;
        reseal_body_and_header_sha(&mut tampered_req);
        let err = PublicationCodec::decode_for_snapshot(&tampered_req, Some(&warm_cache), 0)
            .expect_err("tampered baseline request must be rejected with warm cache");
        assert!(matches!(err, PublicationError::DigestMismatch { section: "baseline_request" }));

        // Case 1b: tamper batch 1 raw_response byte AND reseal body/header SHA -> rejected!
        let mut tampered_resp = gen2_bytes.clone();
        tampered_resp[gen2_bl1_resp_off as usize] ^= 0xff;
        reseal_body_and_header_sha(&mut tampered_resp);
        let err = PublicationCodec::decode_for_snapshot(&tampered_resp, Some(&warm_cache), 0)
            .expect_err("tampered baseline response must be rejected with warm cache");
        assert!(matches!(err, PublicationError::DigestMismatch { section: "baseline_response" }));

        // Case 1c: tamper Baseline128 resolved_bank_id (offset 16..24 in entry 0) + reseal -> rejected!
        let mut tampered_rec = gen2_bytes.clone();
        tampered_rec[gen2_bl_table_off + 16] ^= 0x01;
        reseal_body_and_header_sha(&mut tampered_rec);
        let err = PublicationCodec::decode_for_snapshot(&tampered_rec, Some(&warm_cache), 0)
            .expect_err("tampered Baseline128 record field must be rejected with warm cache");
        assert!(matches!(err, PublicationError::DigestMismatch { section: "baselines" }));

        // Case 1d: tamper Baseline128 request_offset (offset 32..40 in entry 0) + reseal -> rejected!
        let mut tampered_off = gen2_bytes.clone();
        let bad_off = (gen2_bl0_req_off + 8).to_le_bytes();
        tampered_off[gen2_bl_table_off + 32..gen2_bl_table_off + 40].copy_from_slice(&bad_off);
        reseal_body_and_header_sha(&mut tampered_off);
        let err = PublicationCodec::decode_for_snapshot(&tampered_off, Some(&warm_cache), 0)
            .expect_err("tampered Baseline128 offset must be rejected with warm cache");
        assert!(matches!(err, PublicationError::InvalidOffset { section: "baseline_request", .. }));

        // Case 1e: tamper non-zero alignment padding byte right before batch 1 request + reseal -> rejected!
        let gen2_bl0_resp_end = (gen2_page.baselines()[0].record.response_offset
            + gen2_page.baselines()[0].record.response_len)
            as usize;
        let gen2_bl1_req_off = gen2_page.baselines()[1].record.request_offset as usize;
        assert!(
            gen2_bl1_req_off > gen2_bl0_resp_end,
            "must have alignment gap between batch 0 and 1"
        );
        let mut tampered_pad = gen2_bytes.clone();
        tampered_pad[gen2_bl0_resp_end] = 0x5a;
        reseal_body_and_header_sha(&mut tampered_pad);
        let err = PublicationCodec::decode_for_snapshot(&tampered_pad, Some(&warm_cache), 0)
            .expect_err("non-zero padding before baseline slice must be rejected with warm cache");
        assert!(matches!(err, PublicationError::NonZeroPadding { .. }));
        let _ = BASELINE_STRIDE;

        // 2. End-to-end PublicationClient warm cache + fault injection + disconnect cleanup:
        let (_sandbox, writer, client, manifest) = setup_writer_and_client("c6warm", boot.clone());
        let snap1 = client.acquire_latest(&manifest).expect("cold acquire gen 1");
        assert_eq!(snap1.identity().generation, 1);
        assert!(client.has_warm_baseline_cache_for_test(), "gen 1 must warm reader baseline cache");
        let (_, _, _, cache_bytes_1) = client.reader_budget_snapshot_for_test();
        assert!(cache_bytes_1 > 0);

        // Publish gen 2 (relocated offsets) and acquire on warm cache.
        sync_watermarks(&writer, &gen2_inputs);
        writer.publish(prepare_inputs(gen2_inputs)).expect("publish gen 2");
        let snap2 = client.acquire_latest(&manifest).expect("warm acquire gen 2");
        assert_eq!(snap2.identity().generation, 2);
        assert!(client.has_warm_baseline_cache_for_test());
        drop(snap1);
        drop(snap2);

        // Publish gen 3, corrupt cached raw_request byte -> must fail closed (never silently pass).
        let gen3_inputs = make_c6_c7_descendant_inputs(&boot, 3, 102, gen2_parent, vec![0x33; 64]);
        sync_watermarks(&writer, &gen3_inputs);
        writer.publish(prepare_inputs(gen3_inputs)).expect("publish gen 3");
        client.corrupt_baseline_cache_request_for_test(0, 0);
        let err = client
            .acquire_latest(&manifest)
            .expect_err("corrupted cached baseline request must fail closed");
        // N2-03: the file's own request matches its local request_sha256, so canonical order
        // reports the epoch baseline cache consistency mismatch as DigestMismatch("baselines")
        // at the end-of-loop position (never silently accepting the drift) and clears the cache.
        assert!(
            matches!(err, PublicationError::DigestMismatch { section: "baselines" }),
            "unexpected error for corrupted cached request: {err:?}"
        );
        assert!(
            !client.has_warm_baseline_cache_for_test(),
            "decode failure must clear suspect baseline cache"
        );
        let (_, reserved_after_err, _, cache_after_err) = client.reader_budget_snapshot_for_test();
        assert_eq!(reserved_after_err, 0);
        assert_eq!(cache_after_err, 0);

        // Re-acquiring valid gen 3 rebuilds the warm cache; corrupting cached Baseline128 header
        // must also fail closed.
        let snap3 = client.acquire_latest(&manifest).expect("cold re-acquire gen 3");
        assert_eq!(snap3.identity().generation, 3);
        assert!(client.has_warm_baseline_cache_for_test());
        drop(snap3);

        client.corrupt_baseline_cache_record_for_test(0, 16);
        let err = client
            .acquire_latest(&manifest)
            .expect_err("corrupted cached Baseline128 record must fail closed");
        assert!(
            matches!(err, PublicationError::DigestMismatch { section: "baselines" }),
            "unexpected error for corrupted cached record: {err:?}"
        );
        assert!(!client.has_warm_baseline_cache_for_test());

        // Disconnect clears all cached state and refunds cache + scratch bytes to 0.
        let snap3_again =
            client.acquire_latest(&manifest).expect("re-warm cache before disconnect");
        assert!(client.has_warm_baseline_cache_for_test());
        drop(snap3_again);
        client.disconnect().expect("disconnect client");
        assert!(!client.has_warm_baseline_cache_for_test());
        let (_, reserved_disc, idle_disc, cache_disc) = client.reader_budget_snapshot_for_test();
        assert_eq!(reserved_disc, 0);
        assert_eq!(idle_disc, 0);
        assert_eq!(cache_disc, 0);
    }

    #[rstest]
    fn c7_reader_reuses_unborrowed_scratch_and_enforces_budget() {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let gen1_parent = boot_pub.parent_binding().expect("gen 1 parent binding");
        let gen1_file_len = boot_pub.validated().file_len() as usize;

        let gen2_inputs =
            make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x22; 12288]);
        let gen2_pub = VerifiedPublication::verify(gen2_inputs.clone()).expect("verify gen 2");
        let gen2_parent = gen2_pub.parent_binding().expect("gen 2 parent binding");
        let gen2_file_len = gen2_pub.validated().file_len() as usize;
        assert!(gen2_file_len > gen1_file_len, "gen 2 must be larger than gen 1");

        let gen3_inputs = make_c6_c7_descendant_inputs(&boot, 3, 102, gen2_parent, vec![0x33; 32]);
        let gen3_pub = VerifiedPublication::verify(gen3_inputs.clone()).expect("verify gen 3");
        let gen3_file_len = gen3_pub.validated().file_len() as usize;
        assert!(gen3_file_len < gen2_file_len, "gen 3 must be smaller than gen 2");

        let sandbox = ReaderSandbox::new("c7reuse");
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest = LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest");
        writer.publish(prepare_inputs(boot.clone())).expect("publish gen 1");

        let mut cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        cfg.max_retained_snapshots = 4;
        let client = PublicationClient::connect(cfg).expect("connect client");
        let max_bytes = client.config.max_retained_snapshot_bytes;

        // Gen 1: parks idle scratch and warms baseline cache.
        let snap1 = client.acquire_latest(&manifest).expect("acquire gen 1");
        let (live1, res1, idle1, cache1) = client.reader_budget_snapshot_for_test();
        assert_eq!(live1, gen1_file_len);
        assert_eq!(res1, 0);
        assert!(idle1 >= gen1_file_len, "gen 1 must park reusable scratch buffer");
        assert!(cache1 > 0);
        assert!(live1 + res1 + idle1 + cache1 <= max_bytes);

        // Gen 2 (larger): replaces undersized scratch cleanly; snap1 account data remains intact.
        sync_watermarks(&writer, &gen2_inputs);
        writer.publish(prepare_inputs(gen2_inputs)).expect("publish gen 2");
        let snap2 = client.acquire_latest(&manifest).expect("acquire gen 2");
        let (live2, res2, idle2, cache2) = client.reader_budget_snapshot_for_test();
        assert_eq!(live2, gen1_file_len + gen2_file_len);
        assert_eq!(res2, 0);
        assert!(idle2 >= gen2_file_len, "gen 2 must grow parked scratch capacity");
        assert_eq!(cache2, cache1, "baseline cache remains warm across gen 2");
        assert!(live2 + res2 + idle2 + cache2 <= max_bytes);

        // Gen 3 (smaller): reuses gen 2 parked scratch capacity without reallocating or aliasing snap2.
        sync_watermarks(&writer, &gen3_inputs);
        writer.publish(prepare_inputs(gen3_inputs)).expect("publish gen 3");
        let snap3 = client.acquire_latest(&manifest).expect("acquire gen 3");
        let (live3, res3, idle3, cache3) = client.reader_budget_snapshot_for_test();
        assert_eq!(live3, gen1_file_len + gen2_file_len + gen3_file_len);
        assert_eq!(res3, 0);
        assert_eq!(idle3, idle2, "smaller gen 3 must reuse existing parked scratch capacity");
        assert_eq!(cache3, cache1);
        assert!(live3 + res3 + idle3 + cache3 <= max_bytes);

        // Verify zero cross-generation aliasing in retained snapshots.
        match snap1.account(&[0x01u8; 32]).expect("snap1 g1") {
            FrozenAccountRef::Present(acc) => assert_eq!(acc.data, vec![0x11; 16].as_slice()),
            FrozenAccountRef::Absent(_) => panic!("snap1 g1 must be Present"),
        }
        match snap2.account(&[0x01u8; 32]).expect("snap2 g1") {
            FrozenAccountRef::Present(acc) => assert_eq!(acc.data, vec![0x22; 12288].as_slice()),
            FrozenAccountRef::Absent(_) => panic!("snap2 g1 must be Present"),
        }
        match snap3.account(&[0x01u8; 32]).expect("snap3 g1") {
            FrozenAccountRef::Present(acc) => assert_eq!(acc.data, vec![0x33; 32].as_slice()),
            FrozenAccountRef::Absent(_) => panic!("snap3 g1 must be Present"),
        }

        // Dropping all snapshots leaves live == 0 and reserved == 0 while bounded cache/scratch stay within cap.
        drop(snap1);
        drop(snap2);
        drop(snap3);
        let (live_after, res_after, idle_after, cache_after) =
            client.reader_budget_snapshot_for_test();
        assert_eq!(live_after, 0);
        assert_eq!(res_after, 0);
        assert_eq!(idle_after, idle2);
        assert_eq!(cache_after, cache1);

        // Tight-budget eviction: allow 1 retained snapshot (gen3_file_len) + 1 in-flight acquire's
        // scratch (gen3_file_len) + copied accounts (gen3_accounts_reserve), strictly < 3x
        // gen3_file_len so gen3 #1 and #2 succeed while gen3 #3 fails with ResourceLimit (P1-08).
        let gen3_accounts_reserve = accounts_reservation_bytes(
            gen3_pub.validated().manifest().len(),
            gen3_pub.validated().header().total_account_data_len as usize,
        )
        .expect("gen3 accounts reserve");
        let tight_cap = gen3_file_len * 2 + gen3_accounts_reserve;
        assert!(tight_cap < gen3_file_len * 3);
        let mut tight_cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            client.config.socket_path.clone(),
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        tight_cfg.max_retained_snapshots = 4;
        tight_cfg.max_retained_snapshot_bytes = tight_cap;
        let tight_client = PublicationClient::connect(tight_cfg).expect("connect tight client");
        let t1 = tight_client.acquire_latest(&manifest).expect("tight acquire #1");
        let t2 = tight_client.acquire_latest(&manifest).expect("tight acquire #2");
        let (tl, tr, ti, tc) = tight_client.reader_budget_snapshot_for_test();
        assert_eq!(tl, gen3_file_len * 2);
        assert_eq!(tr, 0);
        assert!(tl + tr + ti + tc <= tight_cap, "tight client must never exceed max_bytes");
        assert!(
            tight_client.reader_peak_accounted_bytes_for_test() <= tight_cap,
            "peak accounted bytes must never exceed tight_cap"
        );
        let t3_err = tight_client
            .acquire_latest(&manifest)
            .expect_err("3rd tight snapshot must fail with ResourceLimit");
        assert!(matches!(
            t3_err,
            PublicationError::ResourceLimit { resource: "reader_retained_snapshot_bytes", .. }
        ));
        let (_, tr_err, _, _) = tight_client.reader_budget_snapshot_for_test();
        assert_eq!(tr_err, 0, "rejected acquire must refund reserved_bytes");
        drop(t1);
        drop(t2);
    }

    #[test]
    fn p1_08_direct_drop_without_disconnect_frees_state_and_caches() {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 64]);
        let (_sandbox, _writer, client, manifest) = setup_writer_and_client("p108drp", boot);

        let snap = client.acquire_latest(&manifest).expect("acquire gen 1");
        let (_, _, idle, cache) = client.reader_budget_snapshot_for_test();
        assert!(idle > 0, "gen 1 must park idle scratch");
        assert!(cache > 0, "gen 1 must warm baseline cache");
        let observer = client.retained_state_observer_for_test();
        assert!(observer.is_alive(), "state must stay alive while client exists");

        drop(snap);
        // Drop client directly WITHOUT calling disconnect(): Weak observer must fail to upgrade.
        drop(client);
        assert!(
            !observer.is_alive(),
            "direct drop(client) without disconnect must break all cycles and free RetainedViewsState"
        );
    }

    #[test]
    fn p1_08_concurrent_cold_cache_acquires_at_barrier_respect_quota() {
        let limits = Limits::hard_limits();
        let mut boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 64]);
        // Pad batch 0 baseline response so `cache_bytes > 2 * path_proof_reserve` while keeping
        // `file_len` modest, letting Part A and Part B contend strictly on baseline cache quota
        // after N1-07 budgets transient PathProof decoding.
        let padded_resp = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"context\":{{\"slot\":99}},\"value\":[null,null],\"pad\":\"{}\"}}}}",
            "x".repeat(3072)
        )
        .into_bytes();
        boot.baselines[0].record.response_len = padded_resp.len() as u64;
        boot.baselines[0].record.response_sha256 = raw_sha256(&padded_resp);
        boot.baselines[0].raw_response = padded_resp;

        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let file_len = boot_pub.validated().file_len() as usize;
        let accounts_reserve = accounts_reservation_bytes(
            boot_pub.validated().manifest().len(),
            boot_pub.validated().header().total_account_data_len as usize,
        )
        .expect("accounts reserve");
        let path_proof_reserve =
            path_proof_reservation_bytes_for_test(boot_pub.validated().path_proof());
        let (_, warm_cache) =
            PublicationCodec::decode_for_snapshot(&boot_pub.into_parts().0, None, usize::MAX)
                .expect("probe cache size");
        let cache_bytes = warm_cache.expect("warm cache").capacity_bytes();
        assert!(cache_bytes > 2 * path_proof_reserve);

        let sandbox = ReaderSandbox::new("p108bar");
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest =
            Arc::new(LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest"));
        writer.publish(prepare_inputs(boot.clone())).expect("publish gen 1");

        // Part A: quota sized for exactly ONE cold-cache acquire (scratch + accounts +
        // max(path_proof, cache) == scratch + accounts + cache). Two cold-cache acquires released
        // simultaneously from a barrier must never exceed quota; the second fails with ResourceLimit.
        let quota_for_one = file_len + accounts_reserve + cache_bytes;
        assert!(quota_for_one < 2 * (file_len + accounts_reserve));
        let mut cfg_one = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path.clone(),
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        cfg_one.max_retained_snapshots = 4;
        cfg_one.max_retained_snapshot_bytes = quota_for_one;
        let client_one = Arc::new(PublicationClient::connect(cfg_one).expect("connect client_one"));

        let barrier_a = Arc::new(Barrier::new(2));
        let mut handles_a = Vec::with_capacity(2);
        for _ in 0..2 {
            let c = Arc::clone(&client_one);
            let m = Arc::clone(&manifest);
            let b = Arc::clone(&barrier_a);
            handles_a.push(thread::spawn(move || {
                b.wait();
                c.acquire_latest(&m)
            }));
        }
        let mut ok_snaps = Vec::new();
        let mut quota_errs = 0usize;
        for h in handles_a {
            match h.join().expect("thread joined") {
                Ok(s) => ok_snaps.push(s),
                Err(PublicationError::ResourceLimit {
                    resource: "reader_retained_snapshot_bytes",
                    ..
                }) => quota_errs += 1,
                Err(other) => panic!("unexpected error in cold-cache barrier race: {other:?}"),
            }
        }
        assert_eq!(ok_snaps.len(), 1, "exactly one cold-cache acquire fits in quota_for_one");
        assert_eq!(quota_errs, 1, "second cold-cache acquire must fail with ResourceLimit");
        assert!(
            client_one.reader_peak_accounted_bytes_for_test() <= quota_for_one,
            "peak accounted bytes {} exceeded quota_for_one {}",
            client_one.reader_peak_accounted_bytes_for_test(),
            quota_for_one
        );
        drop(ok_snaps);
        let (live_a, res_a, idle_a, cache_a) = client_one.reader_budget_snapshot_for_test();
        assert_eq!(live_a, 0);
        assert_eq!(res_a, 0);
        assert!(idle_a + cache_a <= quota_for_one);
        client_one.disconnect().expect("disconnect client_one");

        // Part B: quota sized for TWO concurrent acquires (2x scratch + 2x accounts) + ONLY ONE
        // candidate baseline cache + ONE concurrent transient PathProof (since thread 1 may reserve
        // the candidate baseline cache while thread 2 is still decoding PathProof; cache_bytes >
        // 2 * path_proof_reserve keeps quota strictly below 2x candidate caches). Both threads
        // pause at a barrier right before decode so both see a cold cache at once; atomic
        // reservation ensures at most one allocates the candidate cache and peak accounted bytes
        // never exceed the quota under any thread interleaving.
        let quota_two_one_cache =
            2 * (file_len + accounts_reserve) + path_proof_reserve + cache_bytes;
        assert!(quota_two_one_cache < 2 * (file_len + accounts_reserve) + 2 * cache_bytes);
        let mut cfg_two = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        cfg_two.max_retained_snapshots = 4;
        cfg_two.max_retained_snapshot_bytes = quota_two_one_cache;
        let client_two = Arc::new(PublicationClient::connect(cfg_two).expect("connect client_two"));

        let decode_barrier = Arc::new(Barrier::new(2));
        let mut handles_b = Vec::with_capacity(2);
        for _ in 0..2 {
            let c = Arc::clone(&client_two);
            let m = Arc::clone(&manifest);
            let b = Arc::clone(&decode_barrier);
            handles_b.push(thread::spawn(move || {
                let mut wait_before_decode = |_gen: u64| {
                    b.wait();
                };
                let mut hooks = AcquireHooks {
                    after_copy: Some(&mut wait_before_decode),
                    ..AcquireHooks::default()
                };
                c.acquire_latest_with_hooks(&m, &mut hooks)
            }));
        }
        let mut ok_b = Vec::new();
        for h in handles_b {
            ok_b.push(h.join().expect("thread b joined").expect("acquire b must succeed"));
        }
        assert_eq!(ok_b.len(), 2);
        assert!(
            client_two.reader_peak_accounted_bytes_for_test() <= quota_two_one_cache,
            "concurrent cold-cache decode peak {} exceeded quota {}",
            client_two.reader_peak_accounted_bytes_for_test(),
            quota_two_one_cache
        );
        drop(ok_b);
        let (live_b, res_b, idle_b, cache_b) = client_two.reader_budget_snapshot_for_test();
        assert_eq!(live_b, 0);
        assert_eq!(res_b, 0);
        assert!(idle_b + cache_b <= quota_two_one_cache);
    }

    #[rstest]
    #[case::success_no_parking("success_no_parking")]
    #[case::success_warm_reuse("success_warm_reuse")]
    #[case::decode_failure("decode_failure")]
    #[case::quota_failure_scratch("quota_failure_scratch")]
    #[case::quota_failure_accounts("quota_failure_accounts")]
    fn p1_08_used_bytes_return_to_pre_acquire_value_on_all_paths(#[case] path: &str) {
        let limits = Limits::hard_limits();
        let mut boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 64]);
        let padded_resp = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"context\":{{\"slot\":99}},\"value\":[null,null],\"pad\":\"{}\"}}}}",
            "y".repeat(2048)
        )
        .into_bytes();
        boot.baselines[0].record.response_len = padded_resp.len() as u64;
        boot.baselines[0].record.response_sha256 = raw_sha256(&padded_resp);
        boot.baselines[0].raw_response = padded_resp;
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let file_len = boot_pub.validated().file_len() as usize;
        let accounts_reserve = accounts_reservation_bytes(
            boot_pub.validated().manifest().len(),
            boot_pub.validated().header().total_account_data_len as usize,
        )
        .expect("accounts reserve");
        let path_proof_reserve =
            path_proof_reservation_bytes_for_test(boot_pub.validated().path_proof());
        let accounts_tbl_off = boot_pub.validated().header().accounts_offset as usize;
        let clock_off = boot_pub.validated().accounts()[2].record.data_offset as usize;
        let (_, warm_cache) =
            PublicationCodec::decode_for_snapshot(&boot_pub.into_parts().0, None, usize::MAX)
                .expect("probe cache");
        let cache_bytes = warm_cache.expect("cache").capacity_bytes();

        let sandbox = ReaderSandbox::new("p108ret");
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest = LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest");
        writer.publish(prepare_inputs(boot.clone())).expect("publish gen 1");

        let make_client = |max_bytes: usize| {
            let mut cfg = PublicationClientConfig::with_defaults(
                writer.coverage_dir().to_path_buf(),
                socket_path.clone(),
                boot.source.source_uuid,
                boot.source.os_boot_id,
                boot.coverage_epoch,
            );
            cfg.max_retained_snapshots = 4;
            cfg.max_retained_snapshot_bytes = max_bytes;
            PublicationClient::connect(cfg).expect("connect")
        };

        let total_used = |c: &PublicationClient| {
            let (l, r, i, ca) = c.reader_budget_snapshot_for_test();
            (l + r + i + ca, r)
        };

        match path {
            "success_no_parking" => {
                // Quota fits scratch + accounts + transient PathProof, NOT scratch + accounts +
                // cache and NOT live + parked scratch (N1-07).
                let cap = file_len + accounts_reserve + path_proof_reserve;
                assert!(cap < file_len * 2);
                assert!(cap < file_len + accounts_reserve + cache_bytes);
                let client = make_client(cap);
                let (pre_total, pre_res) = total_used(&client);
                assert_eq!((pre_total, pre_res), (0, 0));
                let snap = client.acquire_latest(&manifest).expect("acquire must succeed");
                drop(snap);
                let (post_total, post_res) = total_used(&client);
                assert_eq!(post_res, 0);
                assert_eq!(post_total, pre_total);
                assert!(client.reader_peak_accounted_bytes_for_test() <= cap);
            }
            "success_warm_reuse" => {
                let client = make_client(DEFAULT_READER_MAX_SNAPSHOT_BYTES);
                let warmup = client.acquire_latest(&manifest).expect("warmup");
                drop(warmup);
                let (pre_total, pre_res) = total_used(&client);
                assert_eq!(pre_res, 0);
                assert!(pre_total > 0);
                let snap = client.acquire_latest(&manifest).expect("warm acquire");
                drop(snap);
                let (post_total, post_res) = total_used(&client);
                assert_eq!(post_res, 0);
                assert_eq!(post_total, pre_total);
            }
            "decode_failure" => {
                // Corrupt Clock slot bytes in gen 1 file AND reseal outer body/header SHA so both
                // scratch AND copied accounts are reserved & allocated before decode fails on
                // Clock slot validation.
                let gen_path = writer.coverage_dir().join(format_generation_file_name(1));
                let mut raw = std::fs::read(&gen_path).expect("read gen 1");
                raw[clock_off] ^= 0xff;
                // Recompute Clock Account256 data_sha256 in place so account decode completes and
                // validate_clock_account fails AFTER all accounts were allocated.
                let acc2_sha_off =
                    accounts_tbl_off + 2 * crate::publication::layout::ACCOUNT_STRIDE + 208;
                let new_clock_sha = raw_sha256(&raw[clock_off..clock_off + 40]);
                raw[acc2_sha_off..acc2_sha_off + 32].copy_from_slice(&new_clock_sha);
                reseal_body_and_header_sha(&mut raw);
                std::fs::write(&gen_path, &raw).expect("overwrite corrupted gen 1");

                let client = make_client(DEFAULT_READER_MAX_SNAPSHOT_BYTES);
                let (pre_total, pre_res) = total_used(&client);
                assert_eq!((pre_total, pre_res), (0, 0));
                let err = client
                    .acquire_latest(&manifest)
                    .expect_err("corrupted clock slot must fail decode");
                assert!(
                    matches!(err, PublicationError::MissingOrInvalidClock { .. }),
                    "expected MissingOrInvalidClock, got {err:?}"
                );
                let (post_total, post_res) = total_used(&client);
                assert_eq!(post_res, 0);
                assert_eq!(post_total, pre_total);
            }
            "quota_failure_scratch" => {
                let client = make_client(file_len - 1);
                let (pre_total, pre_res) = total_used(&client);
                assert_eq!((pre_total, pre_res), (0, 0));
                let err = client
                    .acquire_latest(&manifest)
                    .expect_err("quota below file_len must fail scratch reservation");
                assert!(matches!(
                    err,
                    PublicationError::ResourceLimit {
                        resource: "reader_retained_snapshot_bytes",
                        ..
                    }
                ));
                let (post_total, post_res) = total_used(&client);
                assert_eq!(post_res, 0);
                assert_eq!(post_total, pre_total);
            }
            "quota_failure_accounts" => {
                // Quota fits scratch (file_len) but NOT scratch + copied accounts!
                let cap = file_len + accounts_reserve - 1;
                let client = make_client(cap);
                let (pre_total, pre_res) = total_used(&client);
                assert_eq!((pre_total, pre_res), (0, 0));
                let err = client.acquire_latest(&manifest).expect_err(
                    "quota below file_len + accounts_reserve must fail accounts reservation",
                );
                assert!(matches!(
                    err,
                    PublicationError::ResourceLimit {
                        resource: "reader_retained_snapshot_bytes",
                        ..
                    }
                ));
                let (post_total, post_res) = total_used(&client);
                assert_eq!(post_res, 0);
                assert_eq!(post_total, pre_total);
                assert!(client.reader_peak_accounted_bytes_for_test() <= cap);
            }
            other => panic!("unknown path: {other}"),
        }
    }

    #[rstest]
    #[case::full_page("full_page")]
    #[case::cold_cache("cold_cache")]
    #[case::warm_cache("warm_cache")]
    fn p2_03_combined_baseline_fault_reports_request_digest_before_response_offset(
        #[case] mode: &str,
    ) {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let gen1_parent = boot_pub.parent_binding().expect("gen 1 parent binding");
        let (gen1_bytes, _boot_page) = boot_pub.into_parts();

        let gen2_inputs = make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x22; 128]);
        let gen2_pub = VerifiedPublication::verify(gen2_inputs).expect("verify gen 2");
        let (gen2_bytes, gen2_page) = gen2_pub.into_parts();
        let bl_table_off = gen2_page.header().baseline_offset as usize;
        let bl0_req_off = gen2_page.baselines()[0].record.request_offset as usize;
        let bl0_resp_off = gen2_page.baselines()[0].record.response_offset;

        let (_parts1, opt_cache) =
            PublicationCodec::decode_for_snapshot(&gen1_bytes, None, usize::MAX)
                .expect("cold decode gen 1");
        let warm_cache = opt_cache.expect("warm cache built from gen 1");

        // Combined fault #1: corrupt batch 0 raw request bytes AND make batch 0 response_offset
        // non-canonical (+8), then recompute outer body_sha256 and header_sha256.
        // Pre-C6 order checks request slice -> request SHA BEFORE response slice/offset, so
        // DigestMismatch("baseline_request") must be reported first across all three modes.
        let mut combined_req_and_resp_off = gen2_bytes.clone();
        combined_req_and_resp_off[bl0_req_off] ^= 0xff;
        let bad_resp_off = (bl0_resp_off + 8).to_le_bytes();
        combined_req_and_resp_off[bl_table_off + 48..bl_table_off + 56]
            .copy_from_slice(&bad_resp_off);
        reseal_body_and_header_sha(&mut combined_req_and_resp_off);

        let err = match mode {
            "full_page" => PublicationCodec::decode(&combined_req_and_resp_off)
                .expect_err("full_page must reject combined fault"),
            "cold_cache" => {
                PublicationCodec::decode_for_snapshot(&combined_req_and_resp_off, None, usize::MAX)
                    .expect_err("cold_cache must reject combined fault")
            }
            "warm_cache" => PublicationCodec::decode_for_snapshot(
                &combined_req_and_resp_off,
                Some(&warm_cache),
                0,
            )
            .expect_err("warm_cache must reject combined fault"),
            other => panic!("unknown mode: {other}"),
        };
        assert!(
            matches!(err, PublicationError::DigestMismatch { section: "baseline_request" }),
            "mode={mode}: expected DigestMismatch(baseline_request) before InvalidOffset(baseline_response), got {err:?}"
        );

        // Combined fault #2: corrupt batch 0 resolved_bank_id AND batch 0 raw request bytes,
        // with outer digests recomputed. Warm cache must NOT fail early with
        // DigestMismatch("baselines") before reporting DigestMismatch("baseline_request").
        let mut combined_rec_and_req = gen2_bytes;
        combined_rec_and_req[bl_table_off + 16] ^= 0x01;
        combined_rec_and_req[bl0_req_off] ^= 0xff;
        reseal_body_and_header_sha(&mut combined_rec_and_req);

        let err2 = match mode {
            "full_page" => PublicationCodec::decode(&combined_rec_and_req)
                .expect_err("full_page must reject combined rec+req fault"),
            "cold_cache" => {
                PublicationCodec::decode_for_snapshot(&combined_rec_and_req, None, usize::MAX)
                    .expect_err("cold_cache must reject combined rec+req fault")
            }
            "warm_cache" => {
                PublicationCodec::decode_for_snapshot(&combined_rec_and_req, Some(&warm_cache), 0)
                    .expect_err("warm_cache must reject combined rec+req fault")
            }
            other => panic!("unknown mode: {other}"),
        };
        assert!(
            matches!(err2, PublicationError::DigestMismatch { section: "baseline_request" }),
            "mode={mode}: expected DigestMismatch(baseline_request) before DigestMismatch(baselines), got {err2:?}"
        );
    }

    #[rstest]
    fn rw3_a0_acquire_latest_with_timings_populates_monotonic_phases() {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x33; 64]);
        let sandbox = ReaderSandbox::new("rw3a0tm");
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest = LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest");
        let prep1 = prepare_inputs(boot.clone());
        let gen1_parent = prep1.parent_binding().expect("gen 1 parent binding");
        let _gen1_pub = writer.publish(prep1).expect("publish gen 1");
        let gen2 = make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x44; 128]);

        let cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        let client = PublicationClient::connect(cfg).expect("connect");

        let assert_all_populated_and_ordered = |t: &super::AcquirePhaseTimings, label: &str| {
            let start = t.acquire_start_mono_ns.expect("acquire_start_mono_ns");
            let pin = t.pin_ack_mono_ns.expect("pin_ack_mono_ns");
            let copy = t.copy_done_mono_ns.expect("copy_done_mono_ns");
            let hb = t.header_body_digest_done_mono_ns.expect("header_body_digest_done_mono_ns");
            let rec_start = t.records_start_mono_ns.expect("records_start_mono_ns");
            let rec = t.records_accounts_done_mono_ns.expect("records_accounts_done_mono_ns");
            let base = t.baselines_done_mono_ns.expect("baselines_done_mono_ns");
            let map = t.account_map_digest_done_mono_ns.expect("account_map_digest_done_mono_ns");
            let built = t.snapshot_built_mono_ns.expect("snapshot_built_mono_ns");
            let rel = t.release_pin_done_mono_ns.expect("release_pin_done_mono_ns");

            assert!(start > 0, "{label}: start must be > 0");
            assert!(start <= pin, "{label}: start <= pin");
            assert!(pin <= copy, "{label}: pin <= copy");
            assert!(copy <= hb, "{label}: copy <= header_body_digest");
            assert!(copy <= rec_start, "{label}: copy <= records_start");
            assert!(rec_start <= rec, "{label}: records_start <= records_accounts");
            assert!(rec <= base, "{label}: records_accounts <= baselines");
            assert!(base <= map, "{label}: baselines <= account_map_digest");
            assert!(hb <= built, "{label}: header_body_digest <= snapshot_built");
            assert!(map <= built, "{label}: account_map_digest <= snapshot_built");
            assert!(built <= rel, "{label}: snapshot_built <= release_pin");
        };

        // Cold acquire populates all phase timings.
        let mut timings = super::AcquirePhaseTimings::default();
        let snap1 =
            client.acquire_latest_with_timings(&manifest, &mut timings).expect("cold acquire");
        assert_all_populated_and_ordered(&timings, "cold");
        assert!(client.has_warm_baseline_cache_for_test());
        drop(snap1);

        // Warm acquire on Descendant populates fresh phase timings.
        writer.publish(prepare_inputs(gen2)).expect("publish gen 2");
        let prev_rel = timings.release_pin_done_mono_ns.expect("prev release");
        let snap2 =
            client.acquire_latest_with_timings(&manifest, &mut timings).expect("warm acquire");
        assert_all_populated_and_ordered(&timings, "warm");
        assert!(timings.acquire_start_mono_ns.expect("warm start") >= prev_rel);
        drop(snap2);

        // Reusing timings on an early manifest mismatch resets stale values to None.
        let mut wrong_entries = boot.manifest.clone();
        wrong_entries[0].max_data_len += 64;
        let wrong_manifest = LsManifest::new(wrong_entries, &boot.limits).expect("wrong manifest");
        let err = client
            .acquire_latest_with_timings(&wrong_manifest, &mut timings)
            .expect_err("wrong manifest must fail");
        assert!(matches!(err, PublicationError::ManifestMismatch));
        assert_eq!(timings, super::AcquirePhaseTimings::default());

        client.disconnect().expect("disconnect");
    }

    #[rstest]
    #[case::full_page("full_page")]
    #[case::cold_cache("cold_cache")]
    #[case::warm_cache("warm_cache")]
    fn rw3_a1_combined_body_and_record_fault_reports_body_first(#[case] mode: &str) {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let gen1_parent = boot_pub.parent_binding().expect("gen 1 parent binding");
        let (gen1_bytes, _boot_page) = boot_pub.into_parts();

        let gen2_inputs = make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x22; 128]);
        let gen2_pub = VerifiedPublication::verify(gen2_inputs).expect("verify gen 2");
        let (gen2_bytes, gen2_page) = gen2_pub.into_parts();

        let acc0_off = gen2_page.header().accounts_offset as usize;
        let bl_table_off = gen2_page.header().baseline_offset as usize;
        let bl0_req_off = gen2_page.baselines()[0].record.request_offset as usize;
        let bl0_resp_off = gen2_page.baselines()[0].record.response_offset as usize;

        let (_parts1, opt_cache) =
            PublicationCodec::decode_for_snapshot(&gen1_bytes, None, usize::MAX)
                .expect("cold decode gen 1");
        let warm_cache = opt_cache.expect("warm cache built from gen 1");

        // Each mutation corrupts a body record WITHOUT resealing header.body_sha256 so BOTH
        // body SHA and record/baseline validation fail. Body DigestMismatch must win in both
        // serial and parallel paths across full_page, cold_cache, and warm_cache.
        let mut faults: Vec<(&str, Vec<u8>)> = Vec::new();
        {
            let mut b = gen2_bytes.clone();
            b[acc0_off + 208] ^= 0x01; // account_data_sha256 mismatch + body mismatch
            faults.push(("account_data_sha", b));
        }
        {
            let mut b = gen2_bytes.clone();
            b[bl0_req_off] ^= 0xff; // baseline_request mismatch + body mismatch
            faults.push(("baseline_request", b));
        }
        {
            let mut b = gen2_bytes.clone();
            b[bl0_resp_off] ^= 0xff; // baseline_response mismatch + body mismatch
            faults.push(("baseline_response", b));
        }
        {
            let mut b = gen2_bytes.clone();
            b[bl_table_off + 16] ^= 0x01; // baseline resolved_bank_id mismatch + body mismatch
            faults.push(("baseline_record", b));
        }

        for (label, buf) in &faults {
            let (s_err, p_err) = match mode {
                "full_page" => (
                    PublicationCodec::decode_serial(buf).expect_err("serial full_page"),
                    PublicationCodec::decode(buf).expect_err("parallel full_page"),
                ),
                "cold_cache" => (
                    PublicationCodec::decode_for_snapshot_serial(buf, None, usize::MAX)
                        .expect_err("serial cold"),
                    PublicationCodec::decode_for_snapshot(buf, None, usize::MAX)
                        .expect_err("parallel cold"),
                ),
                "warm_cache" => (
                    PublicationCodec::decode_for_snapshot_serial(buf, Some(&warm_cache), 0)
                        .expect_err("serial warm"),
                    PublicationCodec::decode_for_snapshot(buf, Some(&warm_cache), 0)
                        .expect_err("parallel warm"),
                ),
                other => panic!("unknown mode: {other}"),
            };
            assert!(
                matches!(s_err, PublicationError::DigestMismatch { section: "body" }),
                "mode={mode} fault={label}: serial expected body DigestMismatch, got {s_err:?}"
            );
            assert!(
                matches!(p_err, PublicationError::DigestMismatch { section: "body" }),
                "mode={mode} fault={label}: parallel expected body DigestMismatch, got {p_err:?}"
            );
            assert_eq!(format!("{s_err:?}"), format!("{p_err:?}"));
        }

        // Combined body corruption + tight AcquireDecodeBudget (ResourceLimit on reserve_accounts):
        // body DigestMismatch must still win AND reserved_bytes must return cleanly to 0.
        if mode != "full_page" {
            use super::{
                AcquireDecodeBudget, CachedReaderBaselines, ReaderCacheBudgetTicket,
                RetainedViewsState,
            };
            use std::sync::Mutex;

            let mut b = gen2_bytes;
            b[bl0_req_off] ^= 0xff;
            let state = Arc::new(Mutex::new(RetainedViewsState::default()));
            if mode == "warm_cache" {
                let mut g = state.lock().expect("lock");
                let cap = warm_cache.capacity_bytes();
                g.cache_bytes = cap;
                g.baseline_cache = Some(Arc::new(CachedReaderBaselines {
                    inner: warm_cache,
                    _accounting: ReaderCacheBudgetTicket::new(&state, cap),
                }));
            }
            // Cap = 1 byte forces reserve_accounts to return ResourceLimit.
            let mut budget = AcquireDecodeBudget::new(&state, 1);
            let err = PublicationCodec::decode_for_snapshot_with_budget(&b, &mut budget, None)
                .expect_err("tight budget + body corruption must fail");
            drop(budget);
            assert!(
                matches!(err, PublicationError::DigestMismatch { section: "body" }),
                "mode={mode}: body DigestMismatch must beat ResourceLimit, got {err:?}"
            );
            let g = state.lock().expect("lock");
            assert_eq!(g.reserved_bytes, 0, "mode={mode}: reserved_bytes must be 0 after drop");
        }
    }

    #[test]
    fn rw3_a1_serial_vs_parallel_full_scale_measurement() {
        use crate::publication::codec::compute_account_events_digest;
        use crate::publication::identity::{hash_entries, hash_transactions};
        use crate::publication::layout::{
            ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_WRITE_VERSION, BANK_FLAG_PARENT_ID_PRESENT,
            COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP, SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
        };
        use std::hint::black_box;
        use std::time::Instant;

        // Matches TSW full-scale proportions from LSB-ACQ-ANALYSIS.md:
        // 3466 keys, 315 baseline batches, 1600 tick/bin-sized 10,240 B accounts,
        // ~16.75 MiB account data, ~23.05 MiB baseline raw data, ~41.24 MiB file.
        const KEYS: usize = 3466;
        const BATCHES: usize = 315;
        const ARRAYS: usize = 1600;
        const DATA_BYTES: usize = 16_750_000;
        const BASELINE_BYTES: usize = 23_047_411;

        let make_scale_inputs = |generation: u64,
                                 parent: Option<VerifiedParentBinding>|
         -> PublicationInputs {
            let slot = 99 + generation;
            let seq = slot * 10 + 2;
            let bank = BankRecord {
                slot,
                bank_id: slot,
                parent_slot: slot - 1,
                parent_bank_id: slot - 1,
                flags: BANK_FLAG_PARENT_ID_PRESENT,
                last_blockhash: [slot as u8; 32],
                parent_last_blockhash: [(slot - 1) as u8; 32],
                bank_hash: [0; 32],
                footer_digest: [0; 32],
                created_seq: seq - 1,
                processed_seq: seq + 2,
                blockmeta_seq: seq + 1,
                created_mono_ns: (seq - 1) * 1000,
                processed_mono_ns: (seq + 2) * 1000,
                blockmeta_mono_ns: (seq + 1) * 1000,
            };
            let source = SourceRecord {
                major: FORMAT_MAJOR,
                minor: FORMAT_MINOR,
                flags: SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
                source_uuid: [0x21; 16],
                os_boot_id: [0x22; 16],
                genesis_hash: [0x23; 32],
                validator_identity: [0x24; 32],
                validator_git: [0x25; 20],
                plugin_git: [0x26; 20],
                build_manifest_hash: [0x27; 32],
                runtime_profile_hash: [0x28; 32],
                deployment_binding_hash: [0x29; 32],
                source_start_mono_ns: 1,
            };
            let regular_small = KEYS - 1 - ARRAYS;
            let initial_total = 40 + ARRAYS * 10_240 + regular_small * 165;
            let extra = DATA_BYTES - initial_total;
            let mut accounts = Vec::with_capacity(KEYS);
            for i in 0..KEYS {
                let mut key = [0u8; 32];
                key[0] = 0x30;
                key[1..5].copy_from_slice(&(i as u32).to_be_bytes());
                let is_clock = i == 0;
                if is_clock {
                    key = CLOCK_SYSVAR_KEY;
                }
                let len = if is_clock {
                    40
                } else if i <= ARRAYS {
                    10_240
                } else {
                    165 + if i == KEYS - 1 { extra } else { 0 }
                };
                let mut data: Vec<u8> =
                    (0..len).map(|p| (p.wrapping_mul(7) + i * 13) as u8).collect();
                if is_clock {
                    data.clear();
                    for x in [slot, 0, 1, 1, slot] {
                        data.extend_from_slice(&x.to_le_bytes());
                    }
                }
                let record = AccountRecord {
                    key,
                    owner: SYSVAR_OWNER,
                    lamports: 1,
                    rent_epoch: 0,
                    data_offset: 0,
                    data_len: len as u64,
                    last_write_slot: if is_clock { slot } else { 99 },
                    last_write_bank_id: if is_clock { slot } else { 99 },
                    write_version: if is_clock { slot } else { 1 },
                    baseline_observed_slot: 0,
                    baseline_observed_bank_id: 0,
                    covered_observed_seq: if is_clock { seq } else { 1 },
                    signature: [0; 64],
                    data_sha256: raw_sha256(&data),
                    state: AccountState::Present,
                    source_kind: AccountSourceKind::CommittedStore,
                    executable: false,
                    flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
                };
                accounts.push(OwnedAccountRecord { record, data });
            }
            accounts.sort_by_key(|a| a.record.key);
            let manifest: Vec<_> = accounts
                .iter()
                .map(|a| ManifestEntry {
                    key: a.record.key,
                    roles: if a.record.key == CLOCK_SYSVAR_KEY { 8192 } else { 1 },
                    max_data_len: a.data.len() as u64,
                    presence_policy: PresencePolicy::MustPresent,
                    source_class: if a.record.key == CLOCK_SYSVAR_KEY {
                        SourceClass::ProgramAndRuntime
                    } else {
                        SourceClass::AmmState
                    },
                })
                .collect();
            let key_counts: Vec<_> = accounts
                .iter()
                .map(|a| {
                    let is_clock = a.record.key == CLOCK_SYSVAR_KEY;
                    KeyCountRecord {
                        key: a.record.key,
                        admitted: u64::from(is_clock),
                        retained: u64::from(is_clock),
                        last_ingress_seq: if is_clock { seq } else { 0 },
                        selected_write_version: if is_clock { slot } else { 0 },
                    }
                })
                .collect();
            let delta: Vec<_> =
                accounts.iter().filter(|a| a.record.key == CLOCK_SYSVAR_KEY).cloned().collect();
            let events: Vec<_> = delta.iter().cloned().map(|a| (seq, seq * 1000, a)).collect();
            let limits = Limits::hard_limits();
            let facts = CompletionFacts {
                kind: if generation == 1 {
                    CompletionKind::BootstrapRoot
                } else {
                    CompletionKind::Descendant
                },
                account_fence_seq: seq + 3,
                signed_callbacks: 0,
                null_callbacks: 1,
                expected_transactions: 0,
                observed_transactions: 0,
                expected_entries: 0,
                observed_entries: 0,
                first_account_seq: seq,
                last_account_seq: seq,
                duplicate_account_callbacks: 0,
                parent_publication_id: parent
                    .as_ref()
                    .map_or([0u8; 32], VerifiedParentBinding::publication_id),
                account_events_digest: compute_account_events_digest(&events).expect("events"),
                transactions_digest: hash_transactions(&[]).expect("txs"),
                entries_digest: hash_entries(&[]).expect("entries"),
                first_account_mono_ns: seq * 1000,
                last_account_mono_ns: seq * 1000,
                seal_mono_ns: bank.processed_mono_ns + 1,
            };
            let completion =
                VerifiedCompletion::verify(&facts, &bank, &manifest, &key_counts, &delta, &limits)
                    .expect("verify completion");
            let mut baselines = Vec::with_capacity(BATCHES);
            let mut first_key = 0u32;
            for b in 0..BATCHES {
                let count = KEYS / BATCHES + usize::from(b < KEYS % BATCHES);
                let size = BASELINE_BYTES / BATCHES + usize::from(b < BASELINE_BYTES % BATCHES);
                let req = format!("{{\"id\":{b},\"synthetic_keys\":{count}}}").into_bytes();
                let mut resp = vec![b'a'; size - req.len()];
                resp[0] = b'"';
                let last = resp.len() - 1;
                resp[last] = b'"';
                let record = BaselineBatchRecord {
                    batch_id: b as u64,
                    context_slot: 100,
                    resolved_bank_id: 100,
                    first_key_index: first_key,
                    key_count: count as u32,
                    request_offset: 0,
                    request_len: req.len() as u64,
                    response_offset: 0,
                    response_len: resp.len() as u64,
                    request_sha256: raw_sha256(&req),
                    response_sha256: raw_sha256(&resp),
                };
                baselines.push(OwnedBaselineBatch { record, raw_request: req, raw_response: resp });
                first_key += count as u32;
            }
            PublicationInputs {
                generation,
                source,
                coverage_epoch: 1,
                activation_slot_exclusive: 97,
                activation_seq: 1,
                registration_request_id: 1,
                coverage_flags: COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP,
                anchor_slot: 100,
                anchor_bank_id: 100,
                anchor_last_blockhash: [100; 32],
                limits,
                bank,
                completion,
                manifest,
                accounts,
                key_counts,
                baselines,
                path_proof: if generation == 1 {
                    Some(PathProof { nodes: Vec::new() })
                } else {
                    None
                },
                parent,
                published_mono_ns: monotonic_now_ns().expect("mono clock"),
                publish_ingress_high_seq: seq + 3,
                revocation_epoch: 1,
            }
        };

        let gen1_pub =
            VerifiedPublication::verify(make_scale_inputs(1, None)).expect("verify gen 1");
        let gen1_parent = gen1_pub.parent_binding().expect("gen 1 parent binding");
        let (gen1_bytes, _gen1_page) = gen1_pub.into_parts();
        let gen2_pub = VerifiedPublication::verify(make_scale_inputs(2, Some(gen1_parent)))
            .expect("verify gen 2");
        let (gen2_bytes, _) = gen2_pub.into_parts();
        let file_len = gen2_bytes.len();
        assert!(file_len > 38 * 1024 * 1024, "expected ~40 MiB file, got {file_len}");

        let (_, warm_opt) = PublicationCodec::decode_for_snapshot(&gen1_bytes, None, usize::MAX)
            .expect("cold decode gen 1");
        let warm_cache = warm_opt.expect("warm cache");

        // Verify exact output equivalence on gen 2 (warm cache).
        let (s_parts, s_cand) =
            PublicationCodec::decode_for_snapshot_serial(&gen2_bytes, Some(&warm_cache), 0)
                .expect("serial warm decode");
        let (p_parts, p_cand) =
            PublicationCodec::decode_for_snapshot(&gen2_bytes, Some(&warm_cache), 0)
                .expect("parallel warm decode");
        assert!(s_cand.is_none() && p_cand.is_none());
        assert_eq!(s_parts.identity, p_parts.identity);
        assert_eq!(s_parts.publication, p_parts.publication);
        assert_eq!(s_parts.file_len, p_parts.file_len);
        assert_eq!(s_parts.accounts.len(), KEYS);
        assert_eq!(s_parts.accounts, p_parts.accounts);
        drop((s_parts, p_parts));

        let warmup = if cfg!(debug_assertions) { 1usize } else { 5usize };
        let runs = if cfg!(debug_assertions) { 2usize } else { 25usize };

        let mut serial_ns = Vec::with_capacity(runs);
        let mut parallel_ns = Vec::with_capacity(runs);

        for i in 0..(warmup + runs) {
            let t0 = Instant::now();
            let res = PublicationCodec::decode_for_snapshot_serial(
                black_box(&gen2_bytes),
                Some(&warm_cache),
                0,
            )
            .expect("serial decode");
            let dt = t0.elapsed().as_nanos() as u64;
            drop(black_box(res));
            if i >= warmup {
                serial_ns.push(dt);
            }

            let t1 = Instant::now();
            let res =
                PublicationCodec::decode_for_snapshot(black_box(&gen2_bytes), Some(&warm_cache), 0)
                    .expect("parallel decode");
            let dt = t1.elapsed().as_nanos() as u64;
            drop(black_box(res));
            if i >= warmup {
                parallel_ns.push(dt);
            }
        }

        let summarize = |mut v: Vec<u64>| -> (f64, f64, f64, f64) {
            v.sort_unstable();
            let n = v.len();
            let p50 = if n % 2 == 1 {
                v[n / 2] as f64
            } else {
                (v[n / 2 - 1] as f64 + v[n / 2] as f64) / 2.0
            };
            let p95 = v[(95 * n).div_ceil(100).saturating_sub(1).min(n - 1)] as f64;
            (p50 / 1e6, p95 / 1e6, v[0] as f64 / 1e6, v[n - 1] as f64 / 1e6)
        };

        let (s_p50, s_p95, s_min, s_max) = summarize(serial_ns);
        let (p_p50, p_p95, p_min, p_max) = summarize(parallel_ns);
        let speedup_pct = (s_p50 - p_p50) / s_p50 * 100.0;
        println!(
            "RW3-A1 full-scale decode ({KEYS} keys, {BATCHES} batches, {file_len} bytes, runs={runs}):\n  serial   p50={s_p50:.3} ms  p95={s_p95:.3} ms  min={s_min:.3} ms  max={s_max:.3} ms\n  parallel p50={p_p50:.3} ms  p95={p_p95:.3} ms  min={p_min:.3} ms  max={p_max:.3} ms\n  delta    {:.3} ms ({speedup_pct:.2}%)",
            s_p50 - p_p50
        );
    }

    #[rstest]
    fn rev_rw3_path_decode_and_last_drop_quota_rejects_long_path_without_over_allocation() {
        let limits = Limits::hard_limits();
        let mut boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16 * 1024]);
        // Build a 6-node normalization path (slots 95..=100) where each node overwrites g1 with a
        // 16 KiB payload (~96 KiB total path delta payloads vs 16 KiB final account table).
        boot.activation_slot_exclusive = 94;
        boot.manifest[0].max_data_len = 32 * 1024;
        for bl in &mut boot.baselines {
            bl.record.context_slot = 95;
            bl.record.resolved_bank_id = 95;
        }
        let g1_key = boot.manifest[0].key;
        let g2_key = boot.manifest[1].key;
        let tx_empty = hash_transactions(&[]).expect("tx empty");
        let ent_empty = hash_entries(&[]).expect("ent empty");

        let mut nodes = Vec::new();
        let mut final_g1 = boot.accounts[0].clone();
        let mut final_clock = boot.accounts[2].clone();
        let mut final_kc = Vec::new();
        let mut final_delta = Vec::new();
        let mut final_events_digest = [0u8; 32];
        let mut final_g1_seq = 0u64;
        let mut final_clk_seq = 0u64;

        for (step, slot) in (95u64..=100u64).enumerate() {
            let mut bank = make_bank(slot);
            if step == 0 {
                bank.flags = 0;
                bank.parent_bank_id = 0;
            }
            let g1_seq = slot * 10 + 1;
            let clk_seq = slot * 10 + 2;
            let data = vec![(0x20 + step) as u8; 16 * 1024];
            let g1_acc = OwnedAccountRecord {
                record: AccountRecord {
                    key: g1_key,
                    owner: [0x11u8; 32],
                    lamports: 1_000 + step as u64,
                    rent_epoch: 1,
                    data_offset: 0,
                    data_len: data.len() as u64,
                    last_write_slot: slot,
                    last_write_bank_id: slot,
                    write_version: slot,
                    baseline_observed_slot: 0,
                    baseline_observed_bank_id: 0,
                    covered_observed_seq: g1_seq,
                    signature: [0u8; 64],
                    data_sha256: raw_sha256(&data),
                    state: AccountState::Present,
                    source_kind: AccountSourceKind::CommittedStore,
                    executable: false,
                    flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
                },
                data,
            };
            let mut clk_acc = make_clock_acc(slot);
            clk_acc.record.covered_observed_seq = clk_seq;

            let kc = vec![
                KeyCountRecord {
                    key: g1_key,
                    admitted: 1,
                    retained: 1,
                    last_ingress_seq: g1_seq,
                    selected_write_version: slot,
                },
                KeyCountRecord {
                    key: g2_key,
                    admitted: 0,
                    retained: 0,
                    last_ingress_seq: 0,
                    selected_write_version: 0,
                },
                KeyCountRecord {
                    key: CLOCK_SYSVAR_KEY,
                    admitted: 1,
                    retained: 1,
                    last_ingress_seq: clk_seq,
                    selected_write_version: slot,
                },
            ];
            let delta = vec![g1_acc.clone(), clk_acc.clone()];
            let events_digest = compute_account_events_digest(&[
                (g1_seq, g1_seq * 1000, g1_acc.clone()),
                (clk_seq, clk_seq * 1000, clk_acc.clone()),
            ])
            .expect("node events digest");
            let comp = CompletionRecord {
                kind: CompletionKind::DeltaProof,
                checks: COMPLETION_CHECKS_FULL,
                account_fence_seq: clk_seq + 1,
                admitted_account_callbacks: 2,
                retained_account_callbacks: 2,
                signed_callbacks: 0,
                null_callbacks: 2,
                expected_transactions: 0,
                observed_transactions: 0,
                expected_entries: 0,
                observed_entries: 0,
                first_account_seq: g1_seq,
                last_account_seq: clk_seq,
                distinct_changed_keys: 2,
                duplicate_account_callbacks: 0,
                parent_publication_id: [0u8; 32],
                baseline_root_digest: [0u8; 32],
                key_counts_digest: compute_key_counts_digest(&kc).expect("kc digest"),
                account_events_digest: events_digest,
                transactions_digest: tx_empty,
                entries_digest: ent_empty,
                delta_digest: compute_delta_digest(&delta).expect("delta digest"),
                blockmeta_digest: hash_blockmeta(&bank, 0, 0),
                processed_digest: hash_processed(&bank),
                footer_digest: [0u8; 32],
                normalization_path_digest: [0u8; 32],
                first_account_mono_ns: g1_seq * 1000,
                last_account_mono_ns: clk_seq * 1000,
                seal_mono_ns: (clk_seq + 2) * 1000,
                error_code: 0,
                flags: COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
            };
            if slot == 100 {
                final_g1 = g1_acc;
                final_clock = clk_acc;
                final_kc = kc.clone();
                final_delta = delta.clone();
                final_events_digest = events_digest;
                final_g1_seq = g1_seq;
                final_clk_seq = clk_seq;
            }
            nodes.push(PathProofNode {
                bank,
                completion: comp,
                key_counts: kc,
                delta_accounts: delta,
            });
        }

        let bank_100 = make_bank(100);
        boot.bank = bank_100;
        boot.accounts[0] = final_g1;
        boot.accounts[2] = final_clock;
        boot.key_counts = final_kc.clone();
        boot.path_proof = Some(PathProof { nodes });
        let top_facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: final_clk_seq + 1,
            signed_callbacks: 0,
            null_callbacks: 2,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: final_g1_seq,
            last_account_seq: final_clk_seq,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            account_events_digest: final_events_digest,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: final_g1_seq * 1000,
            last_account_mono_ns: final_clk_seq * 1000,
            seal_mono_ns: (final_clk_seq + 2) * 1000,
        };
        boot.completion = VerifiedCompletion::verify(
            &top_facts,
            &boot.bank,
            &boot.manifest,
            &boot.key_counts,
            &final_delta,
            &boot.limits,
        )
        .expect("verify long-path bootstrap completion");

        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify long-path boot");
        let file_len = boot_pub.file_len() as usize;
        let acc_data_bytes = boot_pub.validated().header().total_account_data_len as usize;
        let acc_res = accounts_reservation_bytes(boot.manifest.len(), acc_data_bytes)
            .expect("accounts reservation");

        let sandbox = ReaderSandbox::new("n107path");
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest = LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest");
        writer
            .publish(PublicationWriter::verify_and_prepare(boot_pub).expect("prepare"))
            .expect("publish long-path boot");

        // Tight budget: covers copy scratch + accounts + 8 KiB slack, but NOT the ~96 KiB of
        // materialized PathProof nodes/deltas. Must reject with typed ResourceLimit and NEVER
        // exceed tight_quota in peak accounted bytes.
        let tight_quota = file_len + acc_res + 8 * 1024;
        let mut tight_cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path.clone(),
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        tight_cfg.max_retained_snapshot_bytes = tight_quota;
        let tight_client = PublicationClient::connect(tight_cfg).expect("connect tight client");
        let err = tight_client
            .acquire_latest(&manifest)
            .expect_err("long-path BootstrapRoot under tight budget must fail with ResourceLimit");
        assert!(
            matches!(
                err,
                PublicationError::ResourceLimit { resource: "reader_retained_snapshot_bytes", .. }
            ),
            "expected reader_retained_snapshot_bytes ResourceLimit, got {err:?}"
        );
        let peak_tight = tight_client.reader_peak_accounted_bytes_for_test();
        assert!(
            peak_tight <= tight_quota,
            "peak accounted bytes {peak_tight} exceeded tight quota {tight_quota}"
        );
        let (live_after, res_after, _, _) = tight_client.reader_budget_snapshot_for_test();
        assert_eq!(live_after, 0);
        assert_eq!(res_after, 0, "failed path-proof acquire must refund all reserved bytes");
        tight_client.disconnect().expect("disconnect tight");

        // Ample budget: covers scratch + accounts + full PathProof + baseline cache -> succeeds,
        // peak accounted <= ample_quota, and transient PathProof bytes are fully refunded.
        let ample_quota = file_len + acc_res + 256 * 1024;
        let mut ample_cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        ample_cfg.max_retained_snapshot_bytes = ample_quota;
        let ample_client = PublicationClient::connect(ample_cfg).expect("connect ample client");
        let snap = ample_client
            .acquire_latest(&manifest)
            .expect("long-path BootstrapRoot under ample budget must succeed");
        assert_eq!(snap.identity().generation, 1);
        let peak_ample = ample_client.reader_peak_accounted_bytes_for_test();
        assert!(
            peak_ample > tight_quota && peak_ample <= ample_quota,
            "ample peak {peak_ample} must reflect budgeted path decode (> {tight_quota}) and stay <= {ample_quota}"
        );
        let (_, res_ok, _, _) = ample_client.reader_budget_snapshot_for_test();
        assert_eq!(res_ok, 0, "transient path-proof bytes must be refunded after decode");
        drop(snap);
        ample_client.disconnect().expect("disconnect ample");
    }

    #[rstest]
    #[case::snapshot_count_cap(true)]
    #[case::snapshot_bytes_cap(false)]
    fn rev_rw3_path_decode_and_last_drop_quota_blocks_concurrent_reservation_until_payload_drops(
        #[case] test_count_cap: bool,
    ) {
        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x55; 6 * 1024]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let file_len = boot_pub.file_len() as usize;
        let acc_data_bytes = boot_pub.validated().header().total_account_data_len as usize;
        let acc_res = accounts_reservation_bytes(boot.manifest.len(), acc_data_bytes)
            .expect("accounts reservation");

        let sandbox = ReaderSandbox::new(if test_count_cap { "n107cnt" } else { "n107byt" });
        let socket_path = sandbox.path().join("c.sock");
        let writer = PublicationWriter::create(PublicationWriterConfig {
            data_root: sandbox.path().join("d"),
            socket_path: socket_path.clone(),
            source: boot.source,
            limits: boot.limits,
            coverage_epoch: boot.coverage_epoch,
            manifest: boot.manifest.clone(),
            consumer_uid: current_euid(),
            initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
        })
        .expect("create writer");
        sync_watermarks(&writer, &boot);
        let manifest = LsManifest::new(boot.manifest.clone(), &boot.limits).expect("manifest");
        writer
            .publish(PublicationWriter::verify_and_prepare(boot_pub).expect("prepare"))
            .expect("publish gen 1");

        // Size bytes cap for single-acquire peak (file_len + acc_res + 4 KiB path slack) when
        // testing the byte cap: fits one acquire (~22 KiB), but cannot fit a second concurrent
        // acquire (~32 KiB) while the first snapshot's 12 KiB live charge is still dropping.
        let one_acquire_quota = file_len + acc_res + 4 * 1024;
        let mut cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            boot.source.source_uuid,
            boot.source.os_boot_id,
            boot.coverage_epoch,
        );
        if test_count_cap {
            cfg.max_retained_snapshots = 1;
            cfg.max_retained_snapshot_bytes = one_acquire_quota * 4;
        } else {
            cfg.max_retained_snapshots = 2;
            cfg.max_retained_snapshot_bytes = one_acquire_quota;
        }

        let client = PublicationClient::connect(cfg).expect("connect client");
        let observer = client.retained_state_observer_for_test();
        let snap = client.acquire_latest(&manifest).expect("initial acquire");
        let weak = Arc::downgrade(&snap);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        snap.set_drop_hook_for_test(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        });

        let dropper = std::thread::spawn(move || {
            drop(snap);
        });
        entered_rx.recv().expect("dropper must enter FrozenExecutionSnapshot destructor");

        // At this exact barrier point, Arc::strong_count has ALREADY dropped to 0, while the
        // snapshot's payload (`accounts`) has NOT yet finished dropping.
        assert_eq!(weak.strong_count(), 0, "Weak::strong_count must already be 0 at drop barrier");
        let (live_during_drop, _, _, _) = client.reader_budget_snapshot_for_test();
        assert!(
            live_during_drop >= file_len,
            "live_bytes must remain charged ({live_during_drop} >= {file_len}) while payload destructor is still running"
        );

        let err = client
            .acquire_latest(&manifest)
            .expect_err("concurrent acquire must be rejected before payload drop completes");
        if test_count_cap {
            assert!(
                matches!(
                    err,
                    PublicationError::ResourceLimit { resource: "reader_retained_snapshots", .. }
                ),
                "expected reader_retained_snapshots ResourceLimit during drop barrier, got {err:?}"
            );
        } else {
            assert!(
                matches!(
                    err,
                    PublicationError::ResourceLimit {
                        resource: "reader_retained_snapshot_bytes",
                        ..
                    }
                ),
                "expected reader_retained_snapshot_bytes ResourceLimit during drop barrier, got {err:?}"
            );
        }

        // Release the drop barrier and wait for payload destruction + retention guard drop.
        release_tx.send(()).expect("release drop barrier");
        dropper.join().expect("join dropper");

        let (live_after_drop, res_after_drop, _, _) = client.reader_budget_snapshot_for_test();
        assert_eq!(live_after_drop, 0, "live_bytes must refund once payload drop finishes");
        assert_eq!(res_after_drop, 0);

        let snap2 = client
            .acquire_latest(&manifest)
            .expect("acquire must succeed after payload destructor finishes");
        assert_eq!(snap2.identity().generation, 1);

        // Verify no strong Arc cycle: dropping client without disconnect frees RetainedViewsState
        // even while snap2 is still held (SnapshotRetentionGuard holds Weak).
        drop(client);
        assert!(
            !observer.is_alive(),
            "RetainedViewsState must drop immediately when client is dropped (no strong cycle)"
        );
        drop(snap2);
    }

    #[rstest]
    #[case::rehashed_req_plus_bad_resp_offset("rehashed_req_plus_bad_resp_offset")]
    #[case::rehashed_req_plus_batch1_format_err("rehashed_req_plus_batch1_format_err")]
    #[case::rehashed_req_plus_batch1_offset_err("rehashed_req_plus_batch1_offset_err")]
    #[case::rehashed_resp_plus_batch1_format_err("rehashed_resp_plus_batch1_format_err")]
    #[case::rehashed_req_only("rehashed_req_only")]
    fn rev_rw3_warm_rehashed_request_error_order(#[case] scenario: &str) {
        use crate::publication::layout::BASELINE_STRIDE;

        let limits = Limits::hard_limits();
        let boot = make_c6_c7_bootstrap_inputs(limits, vec![0x11; 16]);
        let boot_pub = VerifiedPublication::verify(boot.clone()).expect("verify gen 1");
        let gen1_parent = boot_pub.parent_binding().expect("gen 1 parent binding");
        let (gen1_bytes, _boot_page) = boot_pub.into_parts();

        let gen2_inputs = make_c6_c7_descendant_inputs(&boot, 2, 101, gen1_parent, vec![0x22; 128]);
        let gen2_pub = VerifiedPublication::verify(gen2_inputs).expect("verify gen 2");
        let (gen2_bytes, gen2_page) = gen2_pub.into_parts();
        assert_eq!(gen2_page.baselines().len(), 2, "test requires 2 baseline batches");

        let bl_table_off = gen2_page.header().baseline_offset as usize;
        let bl0 = &gen2_page.baselines()[0].record;
        let bl1 = &gen2_page.baselines()[1].record;
        let bl0_req_off = bl0.request_offset as usize;
        let bl0_req_len = bl0.request_len as usize;
        let bl0_resp_off = bl0.response_offset as usize;
        let bl0_resp_len = bl0.response_len as usize;

        let (_parts1, opt_cache) =
            PublicationCodec::decode_for_snapshot(&gen1_bytes, None, usize::MAX)
                .expect("cold decode gen 1");
        let warm_cache = opt_cache.expect("warm cache built from gen 1");

        let mut mutated = gen2_bytes;
        match scenario {
            "rehashed_req_plus_bad_resp_offset" => {
                // Replace batch 0 request content AND update its local request_sha256,
                // then corrupt batch 0 response_offset (+8).
                mutated[bl0_req_off] ^= 0x55;
                let new_req_sha = raw_sha256(&mutated[bl0_req_off..bl0_req_off + bl0_req_len]);
                mutated[bl_table_off + 64..bl_table_off + 96].copy_from_slice(&new_req_sha);
                let bad_resp_off = (bl0.response_offset + 8).to_le_bytes();
                mutated[bl_table_off + 48..bl_table_off + 56].copy_from_slice(&bad_resp_off);
            }
            "rehashed_req_plus_batch1_format_err" => {
                // Replace batch 0 request content + local request_sha256,
                // then corrupt batch 1 batch_id (bytes 0..8 of entry 1).
                mutated[bl0_req_off] ^= 0x55;
                let new_req_sha = raw_sha256(&mutated[bl0_req_off..bl0_req_off + bl0_req_len]);
                mutated[bl_table_off + 64..bl_table_off + 96].copy_from_slice(&new_req_sha);
                let bl1_off = bl_table_off + BASELINE_STRIDE;
                mutated[bl1_off..bl1_off + 8].copy_from_slice(&99u64.to_le_bytes());
            }
            "rehashed_req_plus_batch1_offset_err" => {
                // Replace batch 0 request content + local request_sha256,
                // then make batch 1 request_offset non-canonical (+8).
                mutated[bl0_req_off] ^= 0x55;
                let new_req_sha = raw_sha256(&mutated[bl0_req_off..bl0_req_off + bl0_req_len]);
                mutated[bl_table_off + 64..bl_table_off + 96].copy_from_slice(&new_req_sha);
                let bl1_off = bl_table_off + BASELINE_STRIDE;
                let bad_bl1_req_off = (bl1.request_offset + 8).to_le_bytes();
                mutated[bl1_off + 32..bl1_off + 40].copy_from_slice(&bad_bl1_req_off);
            }
            "rehashed_resp_plus_batch1_format_err" => {
                // Replace batch 0 response content + local response_sha256,
                // then corrupt batch 1 batch_id.
                mutated[bl0_resp_off] ^= 0x55;
                let new_resp_sha = raw_sha256(&mutated[bl0_resp_off..bl0_resp_off + bl0_resp_len]);
                mutated[bl_table_off + 96..bl_table_off + 128].copy_from_slice(&new_resp_sha);
                let bl1_off = bl_table_off + BASELINE_STRIDE;
                mutated[bl1_off..bl1_off + 8].copy_from_slice(&99u64.to_le_bytes());
            }
            "rehashed_req_only" => {
                // Replace batch 0 request content + local request_sha256, no other error.
                // Must report DigestMismatch("baselines") across full, cold, and warm paths.
                mutated[bl0_req_off] ^= 0x55;
                let new_req_sha = raw_sha256(&mutated[bl0_req_off..bl0_req_off + bl0_req_len]);
                mutated[bl_table_off + 64..bl_table_off + 96].copy_from_slice(&new_req_sha);
            }
            other => panic!("unknown scenario: {other}"),
        }
        reseal_body_and_header_sha(&mut mutated);

        let full_err = PublicationCodec::decode(&mutated)
            .expect_err("full_page must reject self-consistent baseline tamper");
        let cold_err = PublicationCodec::decode_for_snapshot(&mutated, None, usize::MAX)
            .expect_err("cold_cache must reject self-consistent baseline tamper");
        let warm_err = PublicationCodec::decode_for_snapshot(&mutated, Some(&warm_cache), 0)
            .expect_err("warm_cache must reject self-consistent baseline tamper");

        assert_eq!(
            format!("{warm_err:?}"),
            format!("{cold_err:?}"),
            "scenario={scenario}: warm error must match cold error"
        );
        assert_eq!(
            format!("{warm_err:?}"),
            format!("{full_err:?}"),
            "scenario={scenario}: warm error must match full_page error"
        );
        match scenario {
            "rehashed_req_plus_bad_resp_offset" => {
                assert!(matches!(
                    warm_err,
                    PublicationError::InvalidOffset { section: "baseline_response", .. }
                ));
            }
            "rehashed_req_plus_batch1_format_err" | "rehashed_resp_plus_batch1_format_err" => {
                assert!(matches!(warm_err, PublicationError::InvalidBaselineRecord { .. }));
            }
            "rehashed_req_plus_batch1_offset_err" => {
                assert!(matches!(
                    warm_err,
                    PublicationError::InvalidOffset { section: "baseline_request", .. }
                ));
            }
            "rehashed_req_only" => {
                assert!(matches!(
                    warm_err,
                    PublicationError::DigestMismatch { section: "baselines" }
                ));
            }
            _ => unreachable!(),
        }
    }
}
