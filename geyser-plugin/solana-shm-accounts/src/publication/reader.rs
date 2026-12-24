//! Immutable copy-on-acquire publication reader and [`FrozenExecutionSnapshot`] (§2.1.7, §2.3.3).

use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::publication::codec::{PublicationCodec, ValidatedPage, compute_manifest_digest};
use crate::publication::control::{
    ControlRegionReader, PeerHealthProbe, PinClient, check_fd_identity,
    format_generation_file_name, monotonic_now_ns, open_readonly_regular_file,
};
use crate::publication::error::{Invalidation, PublicationError, SnapshotError};
use crate::publication::identity::{
    AbsenceEvidence, BankRecord, CompletionRecord, ControlReceipt, CoverageRecord,
    FreshnessReceipt, FrozenClock, ManifestEntry, PublicationIdentity, PublicationRecord,
    SourceRecord,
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
    accounts: Vec<StoredFrozenAccountEntry>,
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
            owned_accounts,
        ) = page.into_snapshot_parts();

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

/// Atomically tracks active retained snapshots and in-flight acquire reservations (P2-03).
#[derive(Debug, Default)]
struct RetainedViewsState {
    views: Vec<(Weak<FrozenExecutionSnapshot>, usize)>,
    reserved_count: usize,
    reserved_bytes: usize,
}

impl RetainedViewsState {
    fn prune(&mut self) {
        self.views.retain(|(weak, _)| weak.strong_count() > 0);
    }

    fn live_bytes(&self) -> usize {
        self.views.iter().fold(0usize, |acc, &(_, b)| acc.saturating_add(b))
    }
}

/// RAII reservation guard for reader snapshot count and byte caps (P2-03).
///
/// Reserves count before acquiring and bytes before allocating the owned copy buffer;
/// automatically refunds both on any early error or drop unless committed.
struct RetentionReservation<'a> {
    state: &'a Mutex<RetainedViewsState>,
    count_reserved: bool,
    bytes_reserved: usize,
}

impl<'a> RetentionReservation<'a> {
    fn reserve_slot(
        state: &'a Mutex<RetainedViewsState>,
        max_snapshots: usize,
    ) -> Result<Self, PublicationError> {
        let mut guard = state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        guard.prune();
        let active_count = guard.views.len().saturating_add(guard.reserved_count);
        if active_count >= max_snapshots {
            return Err(PublicationError::ResourceLimit {
                resource: "reader_retained_snapshots",
                current: (active_count as u64).saturating_add(1),
                limit: max_snapshots as u64,
            });
        }
        guard.reserved_count = guard.reserved_count.saturating_add(1);
        Ok(Self { state, count_reserved: true, bytes_reserved: 0 })
    }

    fn reserve_bytes(&mut self, bytes: usize, max_bytes: usize) -> Result<(), PublicationError> {
        let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        guard.prune();
        let current_bytes = guard.live_bytes().saturating_add(guard.reserved_bytes);
        let next_bytes =
            current_bytes.checked_add(bytes).ok_or(PublicationError::ArithmeticOverflow {
                context: "reader_retained_snapshot_bytes",
            })?;
        if next_bytes > max_bytes {
            return Err(PublicationError::ResourceLimit {
                resource: "reader_retained_snapshot_bytes",
                current: next_bytes as u64,
                limit: max_bytes as u64,
            });
        }
        guard.reserved_bytes = guard.reserved_bytes.saturating_add(bytes);
        self.bytes_reserved = self.bytes_reserved.saturating_add(bytes);
        Ok(())
    }

    fn commit(mut self, snapshot: &Arc<FrozenExecutionSnapshot>) -> Result<(), PublicationError> {
        let mut guard = self.state.lock().map_err(|_| PublicationError::SourceUnhealthy {
            reason: "retained views mutex poisoned",
        })?;
        guard.prune();
        guard.views.push((Arc::downgrade(snapshot), self.bytes_reserved));
        if self.count_reserved {
            guard.reserved_count = guard.reserved_count.saturating_sub(1);
            self.count_reserved = false;
        }
        if self.bytes_reserved > 0 {
            guard.reserved_bytes = guard.reserved_bytes.saturating_sub(self.bytes_reserved);
            self.bytes_reserved = 0;
        }
        Ok(())
    }
}

impl Drop for RetentionReservation<'_> {
    fn drop(&mut self) {
        if !self.count_reserved && self.bytes_reserved == 0 {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            if self.count_reserved {
                guard.reserved_count = guard.reserved_count.saturating_sub(1);
                self.count_reserved = false;
            }
            if self.bytes_reserved > 0 {
                guard.reserved_bytes = guard.reserved_bytes.saturating_sub(self.bytes_reserved);
                self.bytes_reserved = 0;
            }
        }
    }
}

/// Reader client combining control-region observation, Pin IPC leasing, and owned-copy decoding.
pub struct PublicationClient {
    config: PublicationClientConfig,
    health: Arc<SourceHealthHandle>,
    pin_client: Mutex<PinClient>,
    retained_views: Mutex<RetainedViewsState>,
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
            retained_views: Mutex::new(RetainedViewsState::default()),
        })
    }

    /// Acquires, pins, copies, decodes, verifies, and releases the latest immutable generation (§2.1.7, §2.3.3).
    pub fn acquire_latest(
        &self,
        expected: &LsManifest,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        self.acquire_latest_inner(
            expected,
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
        self.acquire_latest_inner(expected, hooks)
    }

    fn acquire_latest_inner(
        &self,
        expected: &LsManifest,
        #[cfg(any(test, feature = "test-util"))] hooks: &mut AcquireHooks<'_>,
    ) -> Result<Arc<FrozenExecutionSnapshot>, PublicationError> {
        if self.health.control.manifest_digest() != expected.manifest_digest() {
            return Err(PublicationError::ManifestMismatch);
        }
        self.health.control.verify_path_inode()?;

        // Atomically reserve a snapshot retention slot before pinning or copying (P2-03).
        // Automatically refunded on any error return.
        let mut reservation = RetentionReservation::reserve_slot(
            &self.retained_views,
            self.config.max_retained_snapshots,
        )?;

        // At most one retry when head advances before Pin and returns PublicationGone (§2.1.7).
        for attempt in 0..2 {
            let ctrl_before = self.health.control.read_snapshot();
            self.validate_control_before_pin(&ctrl_before)?;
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

            #[cfg(any(test, feature = "test-util"))]
            if let Some(cb) = hooks.after_pin.as_mut() {
                cb(gen_num, pin_ack.pin_id);
            }

            // Atomically reserve owned-bytes budget before allocating the copy buffer (P2-03).
            let needed_bytes = usize::try_from(pin_ack.file_len)
                .map_err(|_| PublicationError::ArithmeticOverflow { context: "reader_copy_len" })?;
            if let Err(err) =
                reservation.reserve_bytes(needed_bytes, self.config.max_retained_snapshot_bytes)
            {
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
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

            #[cfg(any(test, feature = "test-util"))]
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
            drop(owned_bytes);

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

            // Re-verify control state, source/epoch/revocation, heartbeat, age, and real socket
            // health (P1-09) without comparing per-key watermarks (LS-B U4-F).
            if let Err(err) = snapshot.check_control().map_err(map_snapshot_err) {
                self.release_pin_best_effort(pin_ack.pin_id);
                return Err(err);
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
                pc.release_pin(self.config.expected_coverage_epoch, pin_ack.pin_id)?;
            }

            // Atomically transfer the reservation into the retained views list.
            reservation.commit(&snapshot)?;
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
        let mut out = Vec::new();
        out.try_reserve_exact(total_usize).map_err(|_| PublicationError::ResourceLimit {
            resource: "reader_copy_alloc",
            current: expected_len,
            limit: self.config.max_retained_snapshot_bytes as u64,
        })?;
        out.resize(total_usize, 0);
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
        CompletionFacts, PublicationInputs, VerifiedCompletion, VerifiedPublication,
        compute_account_events_digest, compute_delta_digest, compute_key_counts_digest,
    };
    use crate::publication::control::{current_euid, monotonic_now_ns};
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
        COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP, CompletionKind, ControlState, FORMAT_MAJOR,
        FORMAT_MINOR, Limits, PER_SLOT_SYSVAR_KEYS, PresencePolicy, RECENT_BLOCKHASHES_SYSVAR_KEY,
        SLOT_HASHES_SYSVAR_KEY, SLOT_HISTORY_SYSVAR_KEY, SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
        SYSVAR_OWNER, SourceClass, is_per_slot_sysvar_key,
    };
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
        writer.publish(prep).expect("publish gen 1");

        let mut cfg = PublicationClientConfig::with_defaults(
            writer.coverage_dir().to_path_buf(),
            socket_path,
            source.source_uuid,
            source.os_boot_id,
            epoch,
        );
        // Allow 4 snapshot slots so threads pass slot reservation and contend strictly on bytes cap (2x file_len).
        cfg.max_retained_snapshots = 4;
        cfg.max_retained_snapshot_bytes = single_file_len * 2;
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
}
