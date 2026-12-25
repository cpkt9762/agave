//! Pure, allocation-bounded, zero-I/O codec for `lsb-shm-v2.0` (§2.1).
//!
//! Performs explicit little-endian field-by-field encoding and decoding with
//! checked arithmetic, canonical blob layout verification, and full digest validation.

use std::collections::HashSet;

use crate::publication::control::monotonic_now_ns;
use crate::publication::error::PublicationError;
use crate::publication::identity::{
    AccountRecord, BankRecord, BaselineBatchRecord, CompletionRecord, CoverageRecord, DomainHasher,
    EMPTY_DATA_SHA256, FrozenClock, GenerationHeader, KeyCountRecord, ManifestEntry,
    OwnedAccountRecord, OwnedBaselineBatch, PathProof, PathProofNode, PublicationIdentity,
    PublicationRecord, SourceRecord, domain_hash, encode_limits_bytes, hash_baseline_root,
    hash_blockmeta, hash_limits, hash_processed, raw_sha256, schema_id,
};
#[cfg(any(test, feature = "producer"))]
use crate::publication::identity::{hash_entries, hash_transactions};
#[cfg(any(test, feature = "producer"))]
use crate::publication::layout::usize_to_u32;
use crate::publication::layout::{
    ACCOUNT_FLAG_BASELINE_PAIR, ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_RAW_TOMBSTONE,
    ACCOUNT_FLAG_SIGNATURE, ACCOUNT_FLAG_WRITE_VERSION, ACCOUNT_FLAGS_MASK, ACCOUNT_STRIDE,
    AccountSourceKind, AccountState, BANK_FLAG_BANK_HASH_PRESENT, BANK_FLAG_FOOTER_PRESENT,
    BANK_FLAG_FOOTER_REQUIRED, BANK_FLAG_PARENT_ID_PRESENT, BANK_FLAGS_MASK, BANK_OFFSET,
    BANK_RECORD_LEN, BASELINE_STRIDE, CLOCK_ACCOUNT_DATA_LEN, CLOCK_SYSVAR_KEY,
    COMPLETION_CHECKS_FULL, COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS, COMPLETION_FLAGS_MASK,
    COMPLETION_OFFSET, COMPLETION_RECORD_LEN, COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP,
    COVERAGE_OFFSET, COVERAGE_RECORD_LEN, CompletionKind, FORMAT_MAJOR, FORMAT_MINOR,
    GEN_HEADER_LEN, HARD_LIMIT_MANIFEST_KEYS, HARD_LIMIT_PUBLICATION_FILE_BYTES, KEY_COUNT_STRIDE,
    LIMITS_OFFSET, LIMITS_RECORD_LEN, Limits, MANIFEST_OFFSET, MANIFEST_ROLES_MASK,
    MANIFEST_STRIDE, PAGE_GRANULARITY, PAGE_MAGIC, PUBLICATION_OFFSET, PUBLICATION_RECORD_LEN,
    PresencePolicy, SOURCE_FLAG_RUNTIME_PROFILE_PRESENT, SOURCE_FLAGS_MASK, SOURCE_OFFSET,
    SOURCE_RECORD_LEN, SYSVAR_OWNER, SourceClass, align64, align4096, u64_to_usize, usize_to_u64,
};

/// Raw source-side bank completion facts supplied to [`VerifiedCompletion::verify`] (§2.1.5 / §4.1).
///
/// Only available behind the non-default `producer` feature (or `#[cfg(test)]`).
/// Intentionally contains no caller-supplied `complete` boolean, `checks` bitmask,
/// per-key totals, or derived digests (`delta_digest`, `key_counts_digest`, `blockmeta_digest`,
/// `processed_digest`, `footer_digest`): [`VerifiedCompletion::verify`] independently recomputes
/// and cross-checks them before constructing [`VerifiedCompletion`].
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionFacts {
    pub kind: CompletionKind,
    pub account_fence_seq: u64,
    pub signed_callbacks: u64,
    pub null_callbacks: u64,
    pub expected_transactions: u64,
    pub observed_transactions: u64,
    pub expected_entries: u64,
    pub observed_entries: u64,
    pub first_account_seq: u64,
    pub last_account_seq: u64,
    pub duplicate_account_callbacks: u64,
    pub parent_publication_id: [u8; 32],
    pub account_events_digest: [u8; 32],
    pub transactions_digest: [u8; 32],
    pub entries_digest: [u8; 32],
    pub first_account_mono_ns: u64,
    pub last_account_mono_ns: u64,
    pub seal_mono_ns: u64,
}

/// Privately constructed, library-verified bank completion proof (P1-14 / §2.1.5).
///
/// All fields are private so callers cannot assemble a [`COMPLETION_CHECKS_FULL`] completion
/// via struct literals. Production construction requires the non-default `producer` feature
/// and full recomputation through [`VerifiedCompletion::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCompletion {
    kind: CompletionKind,
    checks: u32,
    account_fence_seq: u64,
    admitted_account_callbacks: u64,
    retained_account_callbacks: u64,
    signed_callbacks: u64,
    null_callbacks: u64,
    expected_transactions: u64,
    observed_transactions: u64,
    expected_entries: u64,
    observed_entries: u64,
    first_account_seq: u64,
    last_account_seq: u64,
    distinct_changed_keys: u64,
    duplicate_account_callbacks: u64,
    parent_publication_id: [u8; 32],
    key_counts_digest: [u8; 32],
    account_events_digest: [u8; 32],
    transactions_digest: [u8; 32],
    entries_digest: [u8; 32],
    delta_digest: [u8; 32],
    blockmeta_digest: [u8; 32],
    processed_digest: [u8; 32],
    footer_digest: [u8; 32],
    first_account_mono_ns: u64,
    last_account_mono_ns: u64,
    seal_mono_ns: u64,
    flags: u32,
    // Bind this verified completion strictly to the exact bank, manifest, and changed-key delta
    // records it was verified against (P1-02).
    // Each entry is `(manifest_index, H("changed-account", encode_account_record(bound_rec)))`,
    // where `bound_rec` is the bank's selected delta record (highest write_version; highest
    // ingress seq on ties) with `data_offset = 0` and `covered_observed_seq = kc.last_ingress_seq`.
    bound_bank_digest: [u8; 32],
    bound_manifest_digest: [u8; 32],
    bound_changed_accounts: Vec<(usize, [u8; 32])>,
}

impl VerifiedCompletion {
    #[must_use]
    pub const fn kind(&self) -> CompletionKind {
        self.kind
    }

    #[must_use]
    pub const fn checks(&self) -> u32 {
        self.checks
    }

    #[must_use]
    pub const fn admitted_account_callbacks(&self) -> u64 {
        self.admitted_account_callbacks
    }

    #[must_use]
    pub const fn distinct_changed_keys(&self) -> u64 {
        self.distinct_changed_keys
    }

    #[must_use]
    pub const fn key_counts_digest(&self) -> [u8; 32] {
        self.key_counts_digest
    }

    #[must_use]
    pub const fn delta_digest(&self) -> [u8; 32] {
        self.delta_digest
    }
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedCompletion {
    /// Independently verifies raw source completion facts against `bank`, `manifest`,
    /// `key_counts`, `delta_accounts`, and `limits`, recomputing all totals and derived digests
    /// before privately constructing [`VerifiedCompletion`] with [`COMPLETION_CHECKS_FULL`].
    pub fn verify(
        facts: &CompletionFacts,
        bank: &BankRecord,
        manifest: &[ManifestEntry],
        key_counts: &[KeyCountRecord],
        delta_accounts: &[OwnedAccountRecord],
        limits: &Limits,
    ) -> Result<Self, PublicationError> {
        limits.validate()?;
        validate_bank_record(bank, true)?;

        match facts.kind {
            CompletionKind::BootstrapRoot => {
                if facts.parent_publication_id != [0u8; 32] {
                    return Err(PublicationError::NonZeroUnsetOptional {
                        section: "completion",
                        field: "parent_publication_id",
                    });
                }
            }
            CompletionKind::Descendant => {
                if facts.parent_publication_id == [0u8; 32] {
                    return Err(PublicationError::InvalidCompletionRecord {
                        reason: "Descendant must have non-zero parent_publication_id",
                    });
                }
            }
            CompletionKind::DeltaProof => {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "DeltaProof cannot be published standalone",
                });
            }
        }

        let n = manifest.len();
        if n == 0 || (n as u64) > limits.manifest_keys {
            return Err(PublicationError::InvalidLength {
                section: "manifest_keys",
                expected: limits.manifest_keys,
                actual: n as u64,
            });
        }
        validate_manifest_entries(manifest, limits)?;
        if key_counts.len() != n {
            return Err(PublicationError::InvalidLength {
                section: "key_counts",
                expected: n as u64,
                actual: key_counts.len() as u64,
            });
        }

        let mut admitted_total: u64 = 0;
        let mut retained_total: u64 = 0;
        let mut distinct_changed: u64 = 0;
        for (i, kc) in key_counts.iter().enumerate() {
            if kc.key != manifest[i].key {
                return Err(PublicationError::KeyMismatch { section: "key_counts", index: i });
            }
            validate_key_count_record(kc)?;
            admitted_total = admitted_total
                .checked_add(kc.admitted)
                .ok_or(PublicationError::ArithmeticOverflow { context: "admitted_total" })?;
            retained_total = retained_total
                .checked_add(kc.retained)
                .ok_or(PublicationError::ArithmeticOverflow { context: "retained_total" })?;
            if kc.admitted > 0 {
                distinct_changed = distinct_changed
                    .checked_add(1)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "distinct_changed" })?;
            }
        }

        if admitted_total > limits.bank_account_callbacks {
            return Err(PublicationError::InvalidLength {
                section: "bank_account_callbacks",
                expected: limits.bank_account_callbacks,
                actual: admitted_total,
            });
        }
        let signed_plus_null = facts
            .signed_callbacks
            .checked_add(facts.null_callbacks)
            .ok_or(PublicationError::ArithmeticOverflow { context: "signed_plus_null" })?;
        if signed_plus_null != admitted_total {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "signed_callbacks + null_callbacks must equal admitted_account_callbacks",
            });
        }

        // Verify delta_accounts match exact changed keys in strict sorted order, bind each
        // changed key's selected delta record to key_counts + bank, and recompute delta_digest.
        // Legal case: within a bank, the highest write_version callback may arrive at an earlier
        // ingress_seq than a subsequent lower write_version callback for the same key. The delta
        // record retains the selected write_version's payload/metadata (with covered_observed_seq
        // <= kc.last_ingress_seq), while the published account stamps covered_observed_seq =
        // kc.last_ingress_seq (matching producer.rs / baseline.rs).
        if (delta_accounts.len() as u64) != distinct_changed {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "delta_accounts length must equal distinct_changed_keys",
            });
        }
        let mut bound_changed_accounts = Vec::new();
        bound_changed_accounts.try_reserve_exact(delta_accounts.len()).map_err(|_| {
            PublicationError::ResourceLimit {
                resource: "bound_changed_accounts_alloc",
                current: delta_accounts.len() as u64,
                limit: limits.manifest_keys,
            }
        })?;
        for (di, da) in delta_accounts.iter().enumerate() {
            if di > 0 && delta_accounts[di - 1].record.key >= da.record.key {
                return Err(PublicationError::UnsortedKeys { index: di });
            }
            let man_idx = manifest
                .binary_search_by_key(&da.record.key, |m| m.key)
                .map_err(|_| PublicationError::MissingManifestKey { key: da.record.key })?;
            let kc = &key_counts[man_idx];
            if kc.admitted == 0 {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "delta_accounts contains key with zero admitted callbacks",
                });
            }
            if da.record.data_offset != 0 {
                return Err(PublicationError::InvalidOffset {
                    section: "delta_account",
                    expected: 0,
                    actual: da.record.data_offset,
                });
            }
            let dlen = usize_to_u64(da.data.len(), "delta_account_data_len")?;
            if da.record.data_len != dlen {
                return Err(PublicationError::InvalidLength {
                    section: "delta_account_data",
                    expected: da.record.data_len,
                    actual: dlen,
                });
            }
            if raw_sha256(&da.data) != da.record.data_sha256 {
                return Err(PublicationError::DigestMismatch { section: "delta_account_data" });
            }
            validate_account_semantics(&da.record, &manifest[man_idx], limits)?;
            if da.record.source_kind != AccountSourceKind::CommittedStore {
                return Err(PublicationError::InvalidAccountRecord {
                    key: da.record.key,
                    reason: "delta account must come from CommittedStore",
                });
            }
            if da.record.last_write_slot != bank.slot
                || da.record.last_write_bank_id != bank.bank_id
            {
                return Err(PublicationError::InvalidAccountRecord {
                    key: da.record.key,
                    reason: "delta account last_write_slot/bank_id must match bank",
                });
            }
            if da.record.write_version != kc.selected_write_version {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "delta account write_version must match key_counts selected_write_version",
                });
            }
            if kc.last_ingress_seq == 0
                || da.record.covered_observed_seq == 0
                || da.record.covered_observed_seq > kc.last_ingress_seq
            {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "delta account covered_observed_seq must be in 1..=key_counts.last_ingress_seq",
                });
            }
            let mut bound_rec = da.record;
            bound_rec.data_offset = 0;
            bound_rec.covered_observed_seq = kc.last_ingress_seq;
            let bound_digest = domain_hash("changed-account", &encode_account_record(&bound_rec));
            bound_changed_accounts.push((man_idx, bound_digest));
        }

        // Verify zero-write vs non-zero-write callback bounds and empty-sequence digests.
        let empty_events_digest = compute_account_events_digest(&[])?;
        let flags = if admitted_total == 0 {
            if facts.first_account_seq != 0
                || facts.last_account_seq != 0
                || facts.duplicate_account_callbacks != 0
                || facts.first_account_mono_ns != 0
                || facts.last_account_mono_ns != 0
            {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "zero-write completion must have zero account callback metadata",
                });
            }
            if facts.account_events_digest != empty_events_digest {
                return Err(PublicationError::DigestMismatch { section: "account_events" });
            }
            0
        } else {
            if facts.first_account_seq == 0
                || facts.first_account_seq > facts.last_account_seq
                || facts.last_account_seq > facts.account_fence_seq
                || facts.first_account_mono_ns > facts.last_account_mono_ns
                || facts.duplicate_account_callbacks >= admitted_total
            {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "non-zero callback sequence, fence, duplicate, or timestamp invariant violated",
                });
            }
            if facts.account_events_digest == [0u8; 32]
                || facts.account_events_digest == empty_events_digest
            {
                return Err(PublicationError::DigestMismatch { section: "account_events" });
            }
            for &(man_idx, _) in &bound_changed_accounts {
                let kc_seq = key_counts[man_idx].last_ingress_seq;
                if kc_seq < facts.first_account_seq || kc_seq > facts.last_account_seq {
                    return Err(PublicationError::InvalidCompletionRecord {
                        reason: "changed key last_ingress_seq outside completion callback seq range",
                    });
                }
            }
            COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS
        };

        // Verify exact transaction and entry counts and empty-sequence digests.
        if facts.expected_transactions != facts.observed_transactions
            || facts.observed_transactions > limits.bank_transactions
        {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "transaction counts must match and fit within limits",
            });
        }
        let empty_tx_digest = hash_transactions(&[])?;
        if facts.observed_transactions == 0 {
            if facts.transactions_digest != empty_tx_digest {
                return Err(PublicationError::DigestMismatch { section: "transactions" });
            }
        } else if facts.transactions_digest == [0u8; 32]
            || facts.transactions_digest == empty_tx_digest
        {
            return Err(PublicationError::DigestMismatch { section: "transactions" });
        }

        if facts.expected_entries != facts.observed_entries
            || facts.observed_entries > limits.bank_entries
        {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "entry counts must match and fit within limits",
            });
        }
        let empty_entries_digest = hash_entries(&[])?;
        if facts.observed_entries == 0 {
            if facts.entries_digest != empty_entries_digest {
                return Err(PublicationError::DigestMismatch { section: "entries" });
            }
        } else if facts.entries_digest == [0u8; 32] || facts.entries_digest == empty_entries_digest
        {
            return Err(PublicationError::DigestMismatch { section: "entries" });
        }

        if facts.seal_mono_ns < bank.processed_mono_ns {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "seal_mono_ns cannot precede bank.processed_mono_ns",
            });
        }

        let key_counts_digest = compute_key_counts_digest(key_counts)?;
        let delta_digest = compute_delta_digest(delta_accounts)?;
        let blockmeta_digest =
            hash_blockmeta(bank, facts.expected_transactions, facts.expected_entries);
        let processed_digest = hash_processed(bank);
        let bound_bank_digest = domain_hash("bank", &encode_bank(bank));
        let bound_manifest_digest = compute_manifest_digest(manifest)?;

        Ok(Self {
            kind: facts.kind,
            checks: COMPLETION_CHECKS_FULL,
            account_fence_seq: facts.account_fence_seq,
            admitted_account_callbacks: admitted_total,
            retained_account_callbacks: retained_total,
            signed_callbacks: facts.signed_callbacks,
            null_callbacks: facts.null_callbacks,
            expected_transactions: facts.expected_transactions,
            observed_transactions: facts.observed_transactions,
            expected_entries: facts.expected_entries,
            observed_entries: facts.observed_entries,
            first_account_seq: facts.first_account_seq,
            last_account_seq: facts.last_account_seq,
            distinct_changed_keys: distinct_changed,
            duplicate_account_callbacks: facts.duplicate_account_callbacks,
            parent_publication_id: facts.parent_publication_id,
            key_counts_digest,
            account_events_digest: facts.account_events_digest,
            transactions_digest: facts.transactions_digest,
            entries_digest: facts.entries_digest,
            delta_digest,
            blockmeta_digest,
            processed_digest,
            footer_digest: bank.footer_digest,
            first_account_mono_ns: facts.first_account_mono_ns,
            last_account_mono_ns: facts.last_account_mono_ns,
            seal_mono_ns: facts.seal_mono_ns,
            flags,
            bound_bank_digest,
            bound_manifest_digest,
            bound_changed_accounts,
        })
    }
}

/// Frozen per-epoch identity binding used to key verified epoch caches (C2/C3/C6).
///
/// Runtime `revocation_epoch` is intentionally excluded and must always be verified live on
/// every publication and acquire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EpochKey {
    pub schema_id: [u8; 32],
    pub source_digest: [u8; 32],
    pub coverage_epoch: u64,
    pub manifest_digest: [u8; 32],
    pub limits_digest: [u8; 32],
    pub activation_slot_exclusive: u64,
    pub activation_seq: u64,
    pub registration_request_id: u64,
    pub anchor_slot: u64,
    pub anchor_bank_id: u64,
    pub anchor_last_blockhash: [u8; 32],
}

impl EpochKey {
    /// Derives an [`EpochKey`] from validated `SourceRecord`, `Limits`, and `CoverageRecord`.
    #[must_use]
    pub fn from_records(source: &SourceRecord, limits: &Limits, coverage: &CoverageRecord) -> Self {
        Self {
            schema_id: coverage.schema_id,
            source_digest: domain_hash("source", &encode_source(source)),
            coverage_epoch: coverage.coverage_epoch,
            manifest_digest: coverage.manifest_digest,
            limits_digest: hash_limits(limits),
            activation_slot_exclusive: coverage.activation_slot_exclusive,
            activation_seq: coverage.activation_seq,
            registration_request_id: coverage.registration_request_id,
            anchor_slot: coverage.anchor_slot,
            anchor_bank_id: coverage.anchor_bank_id,
            anchor_last_blockhash: coverage.anchor_last_blockhash,
        }
    }

    /// Verifies that `self` matches `expected`, returning a typed mismatch error otherwise.
    pub fn check_matches(&self, expected: &Self) -> Result<(), PublicationError> {
        if self.schema_id != expected.schema_id {
            return Err(PublicationError::UnsupportedSchema {
                expected: expected.schema_id,
                actual: self.schema_id,
            });
        }
        if self.source_digest != expected.source_digest {
            return Err(PublicationError::SourceMismatch);
        }
        if self.coverage_epoch != expected.coverage_epoch {
            return Err(PublicationError::EpochMismatch {
                expected: expected.coverage_epoch,
                actual: self.coverage_epoch,
            });
        }
        if self.manifest_digest != expected.manifest_digest {
            return Err(PublicationError::ManifestMismatch);
        }
        if self.limits_digest != expected.limits_digest {
            return Err(PublicationError::DigestMismatch { section: "limits" });
        }
        if self.activation_slot_exclusive != expected.activation_slot_exclusive
            || self.activation_seq != expected.activation_seq
            || self.registration_request_id != expected.registration_request_id
            || self.anchor_slot != expected.anchor_slot
            || self.anchor_bank_id != expected.anchor_bank_id
            || self.anchor_last_blockhash != expected.anchor_last_blockhash
        {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "epoch key coverage binding mismatch",
            });
        }
        Ok(())
    }
}

/// Library-verified, immutable canonical account encoding certificate (C3).
///
/// All fields are private and no mutable accessors exist. Can only be constructed via
/// [`VerifiedAccountEncoding::verify`] behind `feature = "producer"` (or `#[cfg(test)]`).
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccountEncoding {
    epoch_key: EpochKey,
    manifest_entry: ManifestEntry,
    record: AccountRecord,
    canonical_header: [u8; ACCOUNT_STRIDE],
    data: Vec<u8>,
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedAccountEncoding {
    /// Normalizes `data_len`, `data_sha256`, and `data_offset = 0`, validates all account and
    /// manifest semantics, and freezes the immutable canonical header plus raw payload owner.
    pub fn verify(
        epoch_key: EpochKey,
        manifest_entry: &ManifestEntry,
        limits: &Limits,
        record: AccountRecord,
        data: Vec<u8>,
    ) -> Result<Self, PublicationError> {
        limits.validate()?;
        if epoch_key.schema_id != schema_id() {
            return Err(PublicationError::UnsupportedSchema {
                expected: schema_id(),
                actual: epoch_key.schema_id,
            });
        }
        if epoch_key.limits_digest != hash_limits(limits) {
            return Err(PublicationError::DigestMismatch { section: "limits" });
        }
        if epoch_key.coverage_epoch == 0 {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage_epoch must be >= 1",
            });
        }
        if record.key != manifest_entry.key {
            return Err(PublicationError::KeyMismatch { section: "account", index: 0 });
        }
        let mut normalized = record;
        normalized.data_len = usize_to_u64(data.len(), "account_data_len")?;
        normalized.data_sha256 = raw_sha256(&data);
        normalized.data_offset = 0;
        validate_account_semantics(&normalized, manifest_entry, limits)?;
        let canonical_header = encode_account_record(&normalized);
        Ok(Self {
            epoch_key,
            manifest_entry: *manifest_entry,
            record: normalized,
            canonical_header,
            data,
        })
    }

    #[must_use]
    pub const fn epoch_key(&self) -> &EpochKey {
        &self.epoch_key
    }

    #[must_use]
    pub const fn manifest_entry(&self) -> &ManifestEntry {
        &self.manifest_entry
    }

    #[must_use]
    pub const fn record(&self) -> &AccountRecord {
        &self.record
    }

    #[must_use]
    pub const fn canonical_header(&self) -> &[u8; ACCOUNT_STRIDE] {
        &self.canonical_header
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    #[must_use]
    pub fn data_capacity(&self) -> usize {
        self.data.capacity()
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_data_sha256_for_test(&mut self, bad: [u8; 32]) {
        self.record.data_sha256 = bad;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_canonical_header_for_test(&mut self, byte_idx: usize) {
        if byte_idx < ACCOUNT_STRIDE {
            self.canonical_header[byte_idx] ^= 0xff;
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_epoch_key_for_test(&mut self, bad: EpochKey) {
        self.epoch_key = bad;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_manifest_entry_for_test(&mut self, bad: ManifestEntry) {
        self.manifest_entry = bad;
    }
}

#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedBaselineBatchEntry {
    record_zero_offsets: BaselineBatchRecord,
    encoded_zero_offsets: [u8; BASELINE_STRIDE],
    rel_request_offset: u64,
    rel_response_offset: u64,
    raw_request: Vec<u8>,
    raw_response: Vec<u8>,
}

/// Library-verified, epoch-frozen baseline batches with precomputed digests and relative blob
/// layout (C2).
///
/// Absolute file offsets are intentionally NOT frozen here; they are relocated per generation
/// from `align64(accounts_blob_end)`. All fields are private and immutable.
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEpochBaselines {
    epoch_key: EpochKey,
    manifest_key_count: u32,
    baseline_digest: [u8; 32],
    total_raw_bytes: u64,
    total_rel_blob_len: u64,
    batches: Vec<VerifiedBaselineBatchEntry>,
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedEpochBaselines {
    /// Normalizes and verifies all baseline batches for one coverage epoch, computing raw
    /// request/response SHA-256 digests, relative 64-byte-aligned blob offsets, and the
    /// aggregate `H("baselines", ...)` digest once.
    pub fn verify(
        epoch_key: EpochKey,
        manifest_key_count: u32,
        limits: &Limits,
        batches: Vec<OwnedBaselineBatch>,
    ) -> Result<Self, PublicationError> {
        limits.validate()?;
        if epoch_key.schema_id != schema_id() {
            return Err(PublicationError::UnsupportedSchema {
                expected: schema_id(),
                actual: epoch_key.schema_id,
            });
        }
        if epoch_key.limits_digest != hash_limits(limits) {
            return Err(PublicationError::DigestMismatch { section: "limits" });
        }
        if epoch_key.coverage_epoch == 0 {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage_epoch must be >= 1",
            });
        }
        if epoch_key.anchor_slot <= epoch_key.activation_slot_exclusive {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "anchor_slot must be strictly greater than activation_slot_exclusive",
            });
        }
        if manifest_key_count == 0 || u64::from(manifest_key_count) > limits.manifest_keys {
            return Err(PublicationError::InvalidLength {
                section: "manifest_keys",
                expected: limits.manifest_keys,
                actual: u64::from(manifest_key_count),
            });
        }
        if batches.is_empty() || batches.len() > manifest_key_count as usize {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline_count must be in 1..=key_count",
            });
        }

        let mut verified = Vec::new();
        verified.try_reserve_exact(batches.len()).map_err(|_| PublicationError::ResourceLimit {
            resource: "verified_baselines_alloc",
            current: batches.len() as u64,
            limit: u64::from(manifest_key_count),
        })?;

        let mut expected_first: u32 = 0;
        let mut total_raw_bytes: u64 = 0;
        let mut rel_cursor: u64 = 0;

        for (i, bl) in batches.into_iter().enumerate() {
            let mut rec = bl.record;
            rec.batch_id = i as u64;
            rec.request_offset = 0;
            rec.response_offset = 0;
            rec.request_len = usize_to_u64(bl.raw_request.len(), "baseline_req_len")?;
            rec.response_len = usize_to_u64(bl.raw_response.len(), "baseline_resp_len")?;
            if rec.first_key_index != expected_first || rec.key_count == 0 {
                return Err(PublicationError::InvalidBaselineRecord {
                    reason: "baseline batch key range must be contiguous and non-empty",
                });
            }
            expected_first = expected_first
                .checked_add(rec.key_count)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
            if rec.context_slot <= epoch_key.activation_slot_exclusive
                || rec.context_slot > epoch_key.anchor_slot
            {
                return Err(PublicationError::InvalidBaselineRecord {
                    reason: "baseline context_slot outside (activation_slot_exclusive, anchor_slot]",
                });
            }
            if rec.request_len == 0 || rec.response_len == 0 {
                return Err(PublicationError::InvalidBaselineRecord {
                    reason: "baseline raw request and response must be non-empty",
                });
            }
            let batch_raw = rec
                .request_len
                .checked_add(rec.response_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
            total_raw_bytes = total_raw_bytes
                .checked_add(batch_raw)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
            if total_raw_bytes > limits.baseline_raw_bytes {
                return Err(PublicationError::InvalidLength {
                    section: "baseline_raw_bytes",
                    expected: limits.baseline_raw_bytes,
                    actual: total_raw_bytes,
                });
            }
            rec.request_sha256 = raw_sha256(&bl.raw_request);
            rec.response_sha256 = raw_sha256(&bl.raw_response);
            let encoded_zero_offsets = encode_baseline_record(&rec);

            let rel_request_offset = align64(rel_cursor)?;
            rel_cursor = rel_request_offset
                .checked_add(rec.request_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_rel_req_end" })?;
            let rel_response_offset = align64(rel_cursor)?;
            rel_cursor = rel_response_offset
                .checked_add(rec.response_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_rel_resp_end" })?;

            verified.push(VerifiedBaselineBatchEntry {
                record_zero_offsets: rec,
                encoded_zero_offsets,
                rel_request_offset,
                rel_response_offset,
                raw_request: bl.raw_request,
                raw_response: bl.raw_response,
            });
        }

        if expected_first != manifest_key_count {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline batches do not cover exact manifest key set",
            });
        }

        let baseline_digest = compute_baselines_digest_stream(verified.iter().map(|e| {
            (&e.record_zero_offsets, e.raw_request.as_slice(), e.raw_response.as_slice())
        }))?;

        Ok(Self {
            epoch_key,
            manifest_key_count,
            baseline_digest,
            total_raw_bytes,
            total_rel_blob_len: rel_cursor,
            batches: verified,
        })
    }

    #[must_use]
    pub const fn epoch_key(&self) -> &EpochKey {
        &self.epoch_key
    }

    #[must_use]
    pub const fn manifest_key_count(&self) -> u32 {
        self.manifest_key_count
    }

    #[must_use]
    pub const fn baseline_digest(&self) -> [u8; 32] {
        self.baseline_digest
    }

    #[must_use]
    pub fn batch_count(&self) -> usize {
        self.batches.len()
    }

    #[must_use]
    pub const fn total_raw_bytes(&self) -> u64 {
        self.total_raw_bytes
    }

    #[must_use]
    pub const fn total_rel_blob_len(&self) -> u64 {
        self.total_rel_blob_len
    }

    /// Exact metadata byte cost (excluding raw request/response heap buffers already owned by
    /// the caller's raw baseline budget tickets).
    #[must_use]
    pub fn metadata_bytes_charge(&self) -> u64 {
        let entry_size = std::mem::size_of::<VerifiedBaselineBatchEntry>() as u64;
        (self.batches.capacity() as u64)
            .saturating_mul(entry_size)
            .saturating_add(std::mem::size_of::<Self>() as u64)
    }

    /// Exact raw request/response heap capacities held by this epoch baseline owner.
    #[must_use]
    pub fn raw_capacity_bytes(&self) -> u64 {
        self.batches.iter().fold(0u64, |acc, b| {
            acc.saturating_add(b.raw_request.capacity() as u64)
                .saturating_add(b.raw_response.capacity() as u64)
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_baseline_digest_for_test(&mut self, bad: [u8; 32]) {
        self.baseline_digest = bad;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_batch_record_for_test(&mut self, idx: usize) {
        if let Some(entry) = self.batches.get_mut(idx) {
            entry.record_zero_offsets.context_slot =
                entry.record_zero_offsets.context_slot.wrapping_add(1);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_batch_encoded_hint_for_test(&mut self, idx: usize, byte_idx: usize) {
        if let Some(entry) = self.batches.get_mut(idx)
            && byte_idx < BASELINE_STRIDE
        {
            entry.encoded_zero_offsets[byte_idx] ^= 0xff;
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_batch_rel_offset_for_test(&mut self, idx: usize) {
        if let Some(entry) = self.batches.get_mut(idx) {
            entry.rel_request_offset = entry.rel_request_offset.wrapping_add(64);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn corrupt_epoch_key_for_test(&mut self, bad: EpochKey) {
        self.epoch_key = bad;
    }
}

/// Privately constructed, immutable direct-parent publication certificate used to bind
/// unchanged accounts in a [`CompletionKind::Descendant`] publication to the exact direct parent
/// head (N1-01).
///
/// All fields are private and no mutable accessors exist. Can only be obtained from a
/// library-verified [`VerifiedPublication`], [`ValidatedPage`], or [`PreparedGeneration`] behind
/// `feature = "producer"` (or `#[cfg(test)]`).
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedParentBinding {
    epoch_key: EpochKey,
    generation: u64,
    publication_id: [u8; 32],
    bank_slot: u64,
    bank_id: u64,
    bank_last_blockhash: [u8; 32],
    canonical_account_headers: std::sync::Arc<[[u8; ACCOUNT_STRIDE]]>,
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedParentBinding {
    fn from_validated_page(page: &ValidatedPage) -> Result<Self, PublicationError> {
        let n = page.accounts.len();
        let mut headers = Vec::new();
        headers.try_reserve_exact(n).map_err(|_| PublicationError::ResourceLimit {
            resource: "parent_binding_headers_alloc",
            current: n as u64,
            limit: page.limits.manifest_keys,
        })?;
        for acc in &page.accounts {
            let mut rec = acc.record;
            rec.data_offset = 0;
            headers.push(encode_account_record(&rec));
        }
        let epoch_key = EpochKey::from_records(&page.source, &page.limits, &page.coverage);
        Ok(Self {
            epoch_key,
            generation: page.identity.generation,
            publication_id: page.identity.publication_id,
            bank_slot: page.bank.slot,
            bank_id: page.bank.bank_id,
            bank_last_blockhash: page.bank.last_blockhash,
            canonical_account_headers: std::sync::Arc::from(headers),
        })
    }

    #[must_use]
    pub const fn epoch_key(&self) -> &EpochKey {
        &self.epoch_key
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn publication_id(&self) -> [u8; 32] {
        self.publication_id
    }

    #[must_use]
    pub const fn bank_slot(&self) -> u64 {
        self.bank_slot
    }

    #[must_use]
    pub const fn bank_id(&self) -> u64 {
        self.bank_id
    }

    #[must_use]
    pub const fn bank_last_blockhash(&self) -> [u8; 32] {
        self.bank_last_blockhash
    }

    #[must_use]
    pub fn key_count(&self) -> usize {
        self.canonical_account_headers.len()
    }

    /// Exact metadata byte cost for retaining this parent binding alongside `PublishedHeadState`.
    #[must_use]
    pub fn metadata_bytes_charge(&self) -> u64 {
        (self.canonical_account_headers.len() as u64)
            .saturating_mul(ACCOUNT_STRIDE as u64)
            .saturating_add(std::mem::size_of::<Self>() as u64)
    }
}

/// Borrowed producer inputs backed by library-verified epoch baseline and per-account
/// certificates (C2/C3/C4/C5).
#[cfg(any(test, feature = "producer"))]
#[derive(Debug)]
pub struct SharedPublicationInputs<'a> {
    pub generation: u64,
    pub source: &'a SourceRecord,
    pub coverage_epoch: u64,
    pub activation_slot_exclusive: u64,
    pub activation_seq: u64,
    pub registration_request_id: u64,
    pub coverage_flags: u64,
    pub anchor_slot: u64,
    pub anchor_bank_id: u64,
    pub anchor_last_blockhash: [u8; 32],
    pub limits: &'a Limits,
    pub bank: &'a BankRecord,
    pub completion: &'a VerifiedCompletion,
    pub manifest: &'a [ManifestEntry],
    pub accounts: &'a [&'a VerifiedAccountEncoding],
    pub key_counts: &'a [KeyCountRecord],
    pub baselines: &'a VerifiedEpochBaselines,
    pub expected_baseline_digest: [u8; 32],
    pub path_proof: Option<&'a PathProof>,
    /// Verified direct parent publication binding (required for `Descendant`, must be `None` for
    /// `BootstrapRoot`) (N1-01).
    pub parent: Option<&'a VerifiedParentBinding>,
    pub published_mono_ns: u64,
    pub publish_ingress_high_seq: u64,
    pub revocation_epoch: u64,
}

/// Complete inputs supplied to [`VerifiedPublication::verify`] behind the non-default `producer`
/// feature (or `#[cfg(test)]`). Requires a privately constructed [`VerifiedCompletion`].
#[cfg(any(test, feature = "producer"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationInputs {
    pub generation: u64,
    pub source: SourceRecord,
    pub coverage_epoch: u64,
    pub activation_slot_exclusive: u64,
    pub activation_seq: u64,
    pub registration_request_id: u64,
    pub coverage_flags: u64,
    pub anchor_slot: u64,
    pub anchor_bank_id: u64,
    pub anchor_last_blockhash: [u8; 32],
    pub limits: Limits,
    pub bank: BankRecord,
    pub completion: VerifiedCompletion,
    pub manifest: Vec<ManifestEntry>,
    pub accounts: Vec<OwnedAccountRecord>,
    pub key_counts: Vec<KeyCountRecord>,
    pub baselines: Vec<OwnedBaselineBatch>,
    pub path_proof: Option<PathProof>,
    /// Verified direct parent publication binding (required for `Descendant`, must be `None` for
    /// `BootstrapRoot`) (N1-01).
    pub parent: Option<VerifiedParentBinding>,
    pub published_mono_ns: u64,
    pub publish_ingress_high_seq: u64,
    pub revocation_epoch: u64,
}

/// Privately constructed, single-use verified publication ready to prepare for SHM publication
/// (P1-14 / §4.1).
///
/// All fields are private and `Clone`/`Copy` are intentionally NOT implemented. Can only be
/// created by [`VerifiedPublication::verify`] or [`VerifiedPublication::verify_shared`] behind
/// the non-default `producer` feature (or `#[cfg(test)]`), which recomputes every count,
/// binding, offset, and digest and verifies the actual encoded output buffer before sealing.
#[derive(Debug)]
pub struct VerifiedPublication {
    #[cfg_attr(not(any(test, feature = "producer")), allow(dead_code))]
    bytes: Vec<u8>,
    validated: ValidatedPage,
}

impl VerifiedPublication {
    #[must_use]
    pub const fn identity(&self) -> &PublicationIdentity {
        self.validated.identity()
    }

    #[must_use]
    pub const fn validated(&self) -> &ValidatedPage {
        &self.validated
    }

    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.validated.file_len()
    }

    /// Extracts an unforgeable [`VerifiedParentBinding`] for binding direct `Descendant`
    /// children to this verified publication's bank and canonical account set (N1-01).
    #[cfg(any(test, feature = "producer"))]
    pub fn parent_binding(&self) -> Result<VerifiedParentBinding, PublicationError> {
        self.validated.parent_binding()
    }

    #[cfg(any(test, feature = "producer"))]
    pub(crate) fn into_parts(self) -> (Vec<u8>, ValidatedPage) {
        (self.bytes, self.validated)
    }
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedPublication {
    /// Recomputes every binding, offset, count, and digest from owned [`PublicationInputs`],
    /// encodes the canonical 4096-aligned generation file via the append-only writer, verifies
    /// the actual output buffer against the encoding plan, and privately constructs
    /// [`VerifiedPublication`].
    pub fn verify(inputs: PublicationInputs) -> Result<Self, PublicationError> {
        let (bytes, validated) = encode_from_owned_inputs(
            inputs,
            #[cfg(any(test, feature = "test-util"))]
            None,
        )?;
        Ok(Self { bytes, validated })
    }

    /// Encodes and proves a generation page from epoch-frozen [`VerifiedEpochBaselines`] and
    /// shared [`VerifiedAccountEncoding`] certificates without cloning unchanged inputs or
    /// re-hashing unchanged account/baseline raw bytes (C2/C3/C4/C5).
    pub fn verify_shared(inputs: SharedPublicationInputs<'_>) -> Result<Self, PublicationError> {
        let (bytes, validated) = encode_from_shared_inputs(
            &inputs,
            #[cfg(any(test, feature = "test-util"))]
            None,
        )?;
        Ok(Self { bytes, validated })
    }

    /// Test-only entry that invokes `mutate_body` on the encoded body buffer immediately before
    /// the final C4 verification and body/header sealing (for fault-injection regression tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn verify_with_mutation_hook_for_test(
        inputs: PublicationInputs,
        mutate_body: &mut dyn FnMut(&mut Vec<u8>),
    ) -> Result<Self, PublicationError> {
        let (bytes, validated) = encode_from_owned_inputs(inputs, Some(mutate_body))?;
        Ok(Self { bytes, validated })
    }

    /// Test-only entry for [`Self::verify_shared`] that mutates the encoded body buffer
    /// immediately before final C4 verification and body/header sealing.
    #[cfg(any(test, feature = "test-util"))]
    pub fn verify_shared_with_mutation_hook_for_test(
        inputs: SharedPublicationInputs<'_>,
        mutate_body: &mut dyn FnMut(&mut Vec<u8>),
    ) -> Result<Self, PublicationError> {
        let (bytes, validated) = encode_from_shared_inputs(&inputs, Some(mutate_body))?;
        Ok(Self { bytes, validated })
    }
}

/// Fully validated, immutable decoded generation page.
///
/// All fields are private so callers cannot forge a [`ValidatedPage`] without passing
/// full validation in [`PublicationCodec::decode`] or [`VerifiedPublication::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPage {
    header: GenerationHeader,
    identity: PublicationIdentity,
    publication: PublicationRecord,
    source: SourceRecord,
    coverage: CoverageRecord,
    bank: BankRecord,
    completion: CompletionRecord,
    limits: Limits,
    manifest: Vec<ManifestEntry>,
    accounts: Vec<OwnedAccountRecord>,
    key_counts: Vec<KeyCountRecord>,
    baselines: Vec<OwnedBaselineBatch>,
    path_proof: Option<PathProof>,
    clock: FrozenClock,
}

impl ValidatedPage {
    #[must_use]
    pub const fn header(&self) -> &GenerationHeader {
        &self.header
    }

    #[must_use]
    pub const fn identity(&self) -> &PublicationIdentity {
        &self.identity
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
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    #[must_use]
    pub fn manifest(&self) -> &[ManifestEntry] {
        &self.manifest
    }

    #[must_use]
    pub fn accounts(&self) -> &[OwnedAccountRecord] {
        &self.accounts
    }

    #[must_use]
    pub fn key_counts(&self) -> &[KeyCountRecord] {
        &self.key_counts
    }

    #[must_use]
    pub fn baselines(&self) -> &[OwnedBaselineBatch] {
        &self.baselines
    }

    #[must_use]
    pub fn path_proof(&self) -> Option<&PathProof> {
        self.path_proof.as_ref()
    }

    #[must_use]
    pub const fn clock(&self) -> &FrozenClock {
        &self.clock
    }

    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.header.file_len
    }

    /// Extracts an unforgeable [`VerifiedParentBinding`] for binding direct `Descendant`
    /// children to this validated page's bank and canonical account set (N1-01).
    #[cfg(any(test, feature = "producer"))]
    pub fn parent_binding(&self) -> Result<VerifiedParentBinding, PublicationError> {
        VerifiedParentBinding::from_validated_page(self)
    }

    /// Moves validated fields out without cloning account byte buffers.
    #[allow(clippy::type_complexity)]
    pub(crate) fn into_snapshot_parts(
        self,
    ) -> (
        PublicationIdentity,
        PublicationRecord,
        SourceRecord,
        CoverageRecord,
        BankRecord,
        CompletionRecord,
        FrozenClock,
        u64,
        Vec<ManifestEntry>,
        Vec<OwnedAccountRecord>,
    ) {
        (
            self.identity,
            self.publication,
            self.source,
            self.coverage,
            self.bank,
            self.completion,
            self.clock,
            self.header.file_len,
            self.manifest,
            self.accounts,
        )
    }
}

/// Reader-owned verified baseline cache for one `(source, coverage_epoch)` (C6).
///
/// Built exclusively inside [`PublicationCodec::decode_for_snapshot`] after full baseline
/// verification on a cold acquire, and installed into `PublicationClient` only after pin ACK
/// and live control verification succeed. Every subsequent generation proves exact byte
/// equality of all zero-offset `Baseline128` records and raw request/response payloads against
/// this cache while still verifying every absolute offset, padding gap, and full page body SHA.
#[derive(Debug)]
pub(crate) struct VerifiedReaderBaselines {
    epoch_key: EpochKey,
    coverage: CoverageRecord,
    total_raw_bytes: u64,
    batches: Vec<VerifiedReaderBaselineEntry>,
    capacity_bytes: usize,
}

#[derive(Debug)]
struct VerifiedReaderBaselineEntry {
    encoded_zero_offsets: [u8; BASELINE_STRIDE],
    raw_request: Vec<u8>,
    raw_response: Vec<u8>,
}

impl VerifiedReaderBaselines {
    #[must_use]
    pub(crate) const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn corrupt_request_byte_for_test(&mut self, batch_idx: usize, byte_idx: usize) {
        if let Some(entry) = self.batches.get_mut(batch_idx)
            && byte_idx < entry.raw_request.len()
        {
            entry.raw_request[byte_idx] ^= 0xff;
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn corrupt_record_hint_for_test(&mut self, batch_idx: usize, byte_idx: usize) {
        if let Some(entry) = self.batches.get_mut(batch_idx)
            && byte_idx < BASELINE_STRIDE
        {
            entry.encoded_zero_offsets[byte_idx] ^= 0xff;
        }
    }
}

/// Snapshot-only validated parts produced by [`PublicationCodec::decode_for_snapshot_with_budget`] (C7).
#[derive(Debug)]
pub(crate) struct VerifiedSnapshotParts {
    pub(crate) identity: PublicationIdentity,
    pub(crate) publication: PublicationRecord,
    pub(crate) source: SourceRecord,
    pub(crate) coverage: CoverageRecord,
    pub(crate) bank: BankRecord,
    pub(crate) completion: CompletionRecord,
    pub(crate) clock: FrozenClock,
    pub(crate) file_len: u64,
    pub(crate) manifest: Vec<ManifestEntry>,
    pub(crate) accounts: Vec<OwnedAccountRecord>,
}

/// Atomic quota-reservation interface supplied by `PublicationClient` during snapshot decode (P1-08).
///
/// Every heap allocation materialized inside `decode_for_snapshot_with_budget` (copied account
/// table/payloads and cold-miss candidate baseline cache) reserves from the single reader byte
/// quota BEFORE allocating, and refunds strictly AFTER its heap memory is dropped.
pub(crate) trait ReaderDecodeBudget {
    /// Atomically reserves quota for `key_count` account records and `account_data_bytes` of raw
    /// account payloads before allocating `accounts`.
    fn reserve_accounts(
        &mut self,
        key_count: usize,
        account_data_bytes: usize,
    ) -> Result<(), PublicationError>;

    /// Atomically grows the accounts reservation if actual decoded payload bytes or `Vec`
    /// capacities exceed the initial header-declared estimate.
    fn try_grow_accounts(
        &mut self,
        key_count: usize,
        account_data_bytes: usize,
    ) -> Result<(), PublicationError>;

    /// Borrows any currently installed warm baseline cache (already accounted under `cache_bytes`)
    /// for the duration of `f`, dropping the temporary `Arc` handle outside any lock afterwards.
    fn with_warm_baseline_cache<R>(
        &mut self,
        f: impl FnOnce(Option<&VerifiedReaderBaselines>) -> R,
    ) -> R;

    /// Atomically reserves `bytes` for a cold-miss candidate `VerifiedReaderBaselines` BEFORE
    /// allocating it. Returns `Ok(true)` if reserved, or `Ok(false)` if insufficient quota remains.
    fn try_reserve_candidate_cache(&mut self, bytes: usize) -> Result<bool, PublicationError>;

    /// Attempts to grow the candidate baseline cache reservation to `actual_bytes` if actual
    /// `Vec::capacity()` exceeded the pre-allocation estimate.
    fn try_grow_candidate_cache(&mut self, actual_bytes: usize) -> Result<bool, PublicationError>;

    /// Refunds the candidate baseline cache reservation strictly AFTER the caller has dropped the
    /// rejected `VerifiedReaderBaselines` allocation.
    fn refund_candidate_cache_after_drop(&mut self);

    /// Atomically reserves additional transient bytes for PathProof decoding BEFORE allocating
    /// `nodes`, per-node `key_counts`, `delta_accounts`, or raw delta payload buffers (N1-07).
    fn reserve_path_proof_bytes(&mut self, extra_bytes: usize) -> Result<(), PublicationError>;

    /// Refunds all transient PathProof bytes strictly AFTER every PathProof allocation has been
    /// dropped (N1-07 / sol-review #1).
    fn refund_path_proof_after_drop(&mut self);
}

#[cfg(test)]
struct TestFixedDecodeBudget<'a> {
    cached: Option<&'a VerifiedReaderBaselines>,
    max_cache_bytes: usize,
    reserved_cache: usize,
}

#[cfg(test)]
impl ReaderDecodeBudget for TestFixedDecodeBudget<'_> {
    fn reserve_accounts(
        &mut self,
        _key_count: usize,
        _account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        Ok(())
    }

    fn try_grow_accounts(
        &mut self,
        _key_count: usize,
        _account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        Ok(())
    }

    fn with_warm_baseline_cache<R>(
        &mut self,
        f: impl FnOnce(Option<&VerifiedReaderBaselines>) -> R,
    ) -> R {
        f(self.cached)
    }

    fn try_reserve_candidate_cache(&mut self, bytes: usize) -> Result<bool, PublicationError> {
        if bytes <= self.max_cache_bytes {
            self.reserved_cache = bytes;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn try_grow_candidate_cache(&mut self, actual_bytes: usize) -> Result<bool, PublicationError> {
        if actual_bytes <= self.max_cache_bytes {
            self.reserved_cache = actual_bytes;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn refund_candidate_cache_after_drop(&mut self) {
        self.reserved_cache = 0;
    }

    fn reserve_path_proof_bytes(&mut self, _extra_bytes: usize) -> Result<(), PublicationError> {
        Ok(())
    }

    fn refund_path_proof_after_drop(&mut self) {}
}

enum DecodeTarget<'a, B: ReaderDecodeBudget> {
    FullPage,
    Snapshot { budget: &'a mut B },
}

struct NoopDecodeBudget;

impl ReaderDecodeBudget for NoopDecodeBudget {
    fn reserve_accounts(
        &mut self,
        _key_count: usize,
        _account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        Ok(())
    }

    fn try_grow_accounts(
        &mut self,
        _key_count: usize,
        _account_data_bytes: usize,
    ) -> Result<(), PublicationError> {
        Ok(())
    }

    fn with_warm_baseline_cache<R>(
        &mut self,
        f: impl FnOnce(Option<&VerifiedReaderBaselines>) -> R,
    ) -> R {
        f(None)
    }

    fn try_reserve_candidate_cache(&mut self, _bytes: usize) -> Result<bool, PublicationError> {
        Ok(false)
    }

    fn try_grow_candidate_cache(&mut self, _actual_bytes: usize) -> Result<bool, PublicationError> {
        Ok(false)
    }

    fn refund_candidate_cache_after_drop(&mut self) {}

    fn reserve_path_proof_bytes(&mut self, _extra_bytes: usize) -> Result<(), PublicationError> {
        Ok(())
    }

    fn refund_path_proof_after_drop(&mut self) {}
}

enum DecodeResult {
    FullPage(ValidatedPage),
    Snapshot { parts: VerifiedSnapshotParts, candidate_baselines: Option<VerifiedReaderBaselines> },
}

/// Optional monotonic-nanosecond (`CLOCK_MONOTONIC`) phase timestamps populated by
/// [`crate::publication::reader::PublicationClient::acquire_latest_with_timings`].
///
/// Every field is `None` when the phase was not reached (for example on early error) or if the
/// diagnostic clock read failed. The default [`crate::publication::reader::PublicationClient::acquire_latest`]
/// path does not populate this struct and takes no extra timestamps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcquirePhaseTimings {
    /// Start of the winning acquire attempt (before control check and Pin IPC).
    pub acquire_start_mono_ns: Option<u64>,
    /// Immediately after Pin ACK is received from the producer.
    pub pin_ack_mono_ns: Option<u64>,
    /// Immediately after copying the pinned generation file into private scratch memory.
    pub copy_done_mono_ns: Option<u64>,
    /// Immediately after header and body SHA-256 verification completes.
    pub header_body_digest_done_mono_ns: Option<u64>,
    /// Start of fixed-record, manifest, and account decoding.
    pub records_start_mono_ns: Option<u64>,
    /// Immediately after accounts table, data SHA-256, Clock, and key-counts verification completes.
    pub records_accounts_done_mono_ns: Option<u64>,
    /// Immediately after baseline (warm cache or cold SHA-256) verification completes.
    pub baselines_done_mono_ns: Option<u64>,
    /// Immediately after canonical account-map and Clock account digests complete.
    pub account_map_digest_done_mono_ns: Option<u64>,
    /// Immediately after remaining decode checks, binding validation, `FrozenExecutionSnapshot`
    /// construction, and post-copy control re-verification complete (before `ReleasePin`).
    pub snapshot_built_mono_ns: Option<u64>,
    /// Immediately after `ReleasePin` ACK completes.
    pub release_pin_done_mono_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyVerifyMode {
    #[cfg(any(test, feature = "test-util"))]
    Serial,
    Parallel,
}

/// Stateless, zero-I/O codec for `lsb-shm-v2.0` binary records and full generation pages.
pub struct PublicationCodec;

impl PublicationCodec {
    /// Strictly decodes and validates a full `lsb-shm-v2.0` generation page.
    ///
    /// After serial header and physical-length preflight, verifies the full body SHA-256 on one
    /// scoped helper thread in parallel with record decoding, joining before returning and
    /// preserving the exact header -> body -> record error precedence.
    pub fn decode(bytes: &[u8]) -> Result<ValidatedPage, PublicationError> {
        Self::decode_with_mode(bytes, BodyVerifyMode::Parallel)
    }

    /// Serial reference implementation of [`Self::decode`] kept for equivalence testing and
    /// timing comparison.
    #[cfg(any(test, feature = "test-util"))]
    pub fn decode_serial(bytes: &[u8]) -> Result<ValidatedPage, PublicationError> {
        Self::decode_with_mode(bytes, BodyVerifyMode::Serial)
    }

    fn decode_with_mode(
        bytes: &[u8],
        mode: BodyVerifyMode,
    ) -> Result<ValidatedPage, PublicationError> {
        match Self::decode_inner(bytes, DecodeTarget::<NoopDecodeBudget>::FullPage, None, mode)? {
            DecodeResult::FullPage(page) => Ok(page),
            DecodeResult::Snapshot { .. } => {
                Err(PublicationError::InvalidHeaderField { field: "decode_mode" })
            }
        }
    }

    /// Strictly validates a generation page for [`crate::publication::reader::PublicationClient`]
    /// without materializing unused baseline `Vec`s on warm cache hits, reserving copied-account
    /// and candidate-baseline allocations atomically against `budget` before allocating (C6/C7/P1-08).
    ///
    /// Runs the full body SHA-256 on one scoped helper thread in parallel with record decoding.
    /// When `timings` is `Some`, records diagnostic monotonic-ns phase timestamps; when `None`,
    /// takes no extra timestamps.
    pub(crate) fn decode_for_snapshot_with_budget<B: ReaderDecodeBudget>(
        bytes: &[u8],
        budget: &mut B,
        timings: Option<&mut AcquirePhaseTimings>,
    ) -> Result<(VerifiedSnapshotParts, Option<VerifiedReaderBaselines>), PublicationError> {
        Self::decode_for_snapshot_with_budget_mode(bytes, budget, timings, BodyVerifyMode::Parallel)
    }

    /// Serial reference implementation of [`Self::decode_for_snapshot_with_budget`] kept for
    /// equivalence testing and timing comparison.
    #[cfg(test)]
    pub(crate) fn decode_for_snapshot_with_budget_serial<B: ReaderDecodeBudget>(
        bytes: &[u8],
        budget: &mut B,
        timings: Option<&mut AcquirePhaseTimings>,
    ) -> Result<(VerifiedSnapshotParts, Option<VerifiedReaderBaselines>), PublicationError> {
        Self::decode_for_snapshot_with_budget_mode(bytes, budget, timings, BodyVerifyMode::Serial)
    }

    fn decode_for_snapshot_with_budget_mode<B: ReaderDecodeBudget>(
        bytes: &[u8],
        budget: &mut B,
        timings: Option<&mut AcquirePhaseTimings>,
        mode: BodyVerifyMode,
    ) -> Result<(VerifiedSnapshotParts, Option<VerifiedReaderBaselines>), PublicationError> {
        match Self::decode_inner(bytes, DecodeTarget::Snapshot { budget }, timings, mode)? {
            DecodeResult::Snapshot { parts, candidate_baselines } => {
                Ok((parts, candidate_baselines))
            }
            DecodeResult::FullPage(_) => {
                Err(PublicationError::InvalidHeaderField { field: "decode_mode" })
            }
        }
    }

    /// Test-only convenience wrapper around [`Self::decode_for_snapshot_with_budget`].
    #[cfg(test)]
    pub(crate) fn decode_for_snapshot(
        bytes: &[u8],
        cached_baselines: Option<&VerifiedReaderBaselines>,
        max_cache_bytes: usize,
    ) -> Result<(VerifiedSnapshotParts, Option<VerifiedReaderBaselines>), PublicationError> {
        let mut budget =
            TestFixedDecodeBudget { cached: cached_baselines, max_cache_bytes, reserved_cache: 0 };
        Self::decode_for_snapshot_with_budget(bytes, &mut budget, None)
    }

    /// Test-only serial reference wrapper around [`Self::decode_for_snapshot_with_budget_serial`].
    #[cfg(test)]
    pub(crate) fn decode_for_snapshot_serial(
        bytes: &[u8],
        cached_baselines: Option<&VerifiedReaderBaselines>,
        max_cache_bytes: usize,
    ) -> Result<(VerifiedSnapshotParts, Option<VerifiedReaderBaselines>), PublicationError> {
        let mut budget =
            TestFixedDecodeBudget { cached: cached_baselines, max_cache_bytes, reserved_cache: 0 };
        Self::decode_for_snapshot_with_budget_serial(bytes, &mut budget, None)
    }

    fn decode_inner<B: ReaderDecodeBudget>(
        bytes: &[u8],
        target: DecodeTarget<'_, B>,
        mut timings: Option<&mut AcquirePhaseTimings>,
        mode: BodyVerifyMode,
    ) -> Result<DecodeResult, PublicationError> {
        if bytes.len() < GEN_HEADER_LEN {
            return Err(PublicationError::TruncatedInput {
                expected: GEN_HEADER_LEN,
                actual: bytes.len(),
            });
        }

        let header = decode_header(&bytes[..GEN_HEADER_LEN])?;
        validate_header_layout(&header, bytes.len())?;

        // Verify header digest serially BEFORE spawning any helper or decoding body records.
        let expected_header_sha = compute_header_sha256(&bytes[..GEN_HEADER_LEN]);
        if header.header_sha256 != expected_header_sha {
            return Err(PublicationError::DigestMismatch { section: "header" });
        }

        match mode {
            #[cfg(any(test, feature = "test-util"))]
            BodyVerifyMode::Serial => {
                let expected_body_sha = raw_sha256(&bytes[GEN_HEADER_LEN..]);
                if header.body_sha256 != expected_body_sha {
                    return Err(PublicationError::DigestMismatch { section: "body" });
                }
                if let Some(t) = timings.as_deref_mut() {
                    let now = monotonic_now_ns().ok();
                    t.header_body_digest_done_mono_ns = now;
                    t.records_start_mono_ns = now;
                }
                Self::decode_records_after_header(bytes, header, target, timings)
            }
            BodyVerifyMode::Parallel => {
                let record_body_timing = timings.is_some();
                let body_slice = &bytes[GEN_HEADER_LEN..];
                let expected_body_sha = header.body_sha256;
                let (body_res, body_done_ns, records_res) =
                    std::thread::scope(|scope| -> Result<_, PublicationError> {
                        let handle = std::thread::Builder::new()
                            .name("lsb-body-sha".to_string())
                            .spawn_scoped(scope, move || {
                                let actual = raw_sha256(body_slice);
                                let done_ns =
                                    if record_body_timing { monotonic_now_ns().ok() } else { None };
                                let res = if actual == expected_body_sha {
                                    Ok(())
                                } else {
                                    Err(PublicationError::DigestMismatch { section: "body" })
                                };
                                (res, done_ns)
                            })
                            .map_err(PublicationError::Io)?;

                        if let Some(t) = timings.as_deref_mut() {
                            t.records_start_mono_ns = monotonic_now_ns().ok();
                        }
                        let records_res = Self::decode_records_after_header(
                            bytes,
                            header,
                            target,
                            timings.as_deref_mut(),
                        );

                        let (body_res, body_done_ns) = match handle.join() {
                            Ok(v) => v,
                            Err(_) => {
                                // Drop decoded buffers strictly before returning Err so caller
                                // budget tickets refund only after heap memory is freed (P1-08).
                                drop(records_res);
                                return Err(PublicationError::SourceUnhealthy {
                                    reason: "body digest helper thread panicked",
                                });
                            }
                        };
                        Ok((body_res, body_done_ns, records_res))
                    })?;

                if let Some(t) = timings {
                    t.header_body_digest_done_mono_ns = body_done_ns;
                }
                if let Err(body_err) = body_res {
                    // Body digest failure takes precedence over any record error, and decoded
                    // buffers are dropped before returning Err (P1-08).
                    drop(records_res);
                    return Err(body_err);
                }
                records_res
            }
        }
    }

    fn decode_records_after_header<B: ReaderDecodeBudget>(
        bytes: &[u8],
        header: GenerationHeader,
        mut target: DecodeTarget<'_, B>,
        mut timings: Option<&mut AcquirePhaseTimings>,
    ) -> Result<DecodeResult, PublicationError> {
        // Fixed records.
        let pub_slice =
            slice_range(bytes, PUBLICATION_OFFSET, PUBLICATION_RECORD_LEN as u64, "publication")?;
        let src_slice = slice_range(bytes, SOURCE_OFFSET, SOURCE_RECORD_LEN as u64, "source")?;
        let cov_slice =
            slice_range(bytes, COVERAGE_OFFSET, COVERAGE_RECORD_LEN as u64, "coverage")?;
        let bank_slice = slice_range(bytes, BANK_OFFSET, BANK_RECORD_LEN as u64, "bank")?;
        let comp_slice =
            slice_range(bytes, COMPLETION_OFFSET, COMPLETION_RECORD_LEN as u64, "completion")?;
        let lim_slice = slice_range(bytes, LIMITS_OFFSET, LIMITS_RECORD_LEN as u64, "limits")?;

        let limits = decode_limits(lim_slice)?;
        limits.validate()?;

        if header.file_len > limits.publication_file_bytes {
            return Err(PublicationError::InvalidLength {
                section: "file_len",
                expected: limits.publication_file_bytes,
                actual: header.file_len,
            });
        }
        if u64::from(header.key_count) > limits.manifest_keys {
            return Err(PublicationError::InvalidLength {
                section: "key_count",
                expected: limits.manifest_keys,
                actual: u64::from(header.key_count),
            });
        }

        let source = decode_source(src_slice)?;
        let coverage = decode_coverage(cov_slice)?;
        let bank = decode_bank(bank_slice, true)?;
        let completion = decode_completion(comp_slice, false)?;
        let publication = decode_publication(pub_slice)?;

        if publication.generation != header.generation || header.generation == 0 {
            return Err(PublicationError::GenerationMismatch {
                expected: header.generation,
                actual: publication.generation,
            });
        }

        let expected_schema = schema_id();
        if coverage.schema_id != expected_schema {
            return Err(PublicationError::UnsupportedSchema {
                expected: expected_schema,
                actual: coverage.schema_id,
            });
        }
        if coverage.coverage_epoch == 0 {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage_epoch must be >= 1",
            });
        }
        if coverage.key_count != header.key_count {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage key_count mismatch with header",
            });
        }
        if coverage.baseline_count != header.baseline_count {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "coverage baseline_count mismatch with header",
            });
        }
        if coverage.flags != COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP {
            return Err(PublicationError::UnknownFlags {
                section: "coverage",
                flags: coverage.flags,
            });
        }
        if coverage.anchor_slot <= coverage.activation_slot_exclusive {
            return Err(PublicationError::InvalidCoverageRecord {
                reason: "anchor_slot must be strictly greater than activation_slot_exclusive",
            });
        }

        let key_count = header.key_count as usize;
        let baseline_count = header.baseline_count as usize;
        if baseline_count == 0 || baseline_count > key_count {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline_count must be in 1..=key_count",
            });
        }

        // Decode Manifest64 table and check strict sort + uniqueness.
        let man_len = (key_count as u64)
            .checked_mul(MANIFEST_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "manifest_table_len" })?;
        let man_slice = slice_range(bytes, header.manifest_offset, man_len, "manifest")?;
        let manifest = decode_manifest_table(man_slice, key_count, &limits)?;

        // Verify manifest_digest, limits_digest, and ack_digest on Coverage.
        let calc_manifest_digest = compute_manifest_digest(&manifest)?;
        if coverage.manifest_digest != calc_manifest_digest {
            return Err(PublicationError::DigestMismatch { section: "manifest" });
        }
        let calc_limits_digest = domain_hash("limits", lim_slice);
        if coverage.limits_digest != calc_limits_digest {
            return Err(PublicationError::DigestMismatch { section: "limits" });
        }
        let calc_ack_digest = compute_ack_digest(&source, &limits, &coverage);
        if coverage.ack_digest != calc_ack_digest {
            return Err(PublicationError::DigestMismatch { section: "ack" });
        }

        // Decode Account256 table and verify blob allocation in strict canonical order.
        let acc_len = (key_count as u64)
            .checked_mul(ACCOUNT_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_table_len" })?;
        let acc_slice = slice_range(bytes, header.accounts_offset, acc_len, "accounts")?;

        let blob_start = header.blob_offset;
        let blob_end = blob_start
            .checked_add(header.blob_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "blob_end" })?;
        if blob_end > header.file_len {
            return Err(PublicationError::InvalidLength {
                section: "blob_len",
                expected: header.file_len.saturating_sub(blob_start),
                actual: header.blob_len,
            });
        }

        // P1-08: atomically reserve copied-accounts memory (entries + declared raw payloads)
        // BEFORE allocating `accounts` or copying any per-account `Vec<u8>`.
        let declared_account_data_bytes =
            u64_to_usize(header.total_account_data_len, "header_total_account_data_len")?;
        if let DecodeTarget::Snapshot { ref mut budget } = target {
            budget.reserve_accounts(key_count, declared_account_data_bytes)?;
        }

        let mut cursor = blob_start;
        let mut accounts = Vec::new();
        accounts.try_reserve_exact(key_count).map_err(|_| PublicationError::ResourceLimit {
            resource: "accounts_alloc",
            current: key_count as u64,
            limit: limits.manifest_keys,
        })?;
        let mut total_account_data_len: u64 = 0;
        let mut total_account_data_cap: usize = 0;
        let mut clock_index: Option<usize> = None;

        for i in 0..key_count {
            let entry_slice = &acc_slice[i * ACCOUNT_STRIDE..(i + 1) * ACCOUNT_STRIDE];
            let record = decode_account_record(entry_slice)?;

            if record.key != manifest[i].key {
                return Err(PublicationError::KeyMismatch { section: "account", index: i });
            }
            validate_account_semantics(&record, &manifest[i], &limits)?;

            let data = if record.data_len == 0 {
                if record.data_offset != 0 {
                    return Err(PublicationError::InvalidOffset {
                        section: "account_data",
                        expected: 0,
                        actual: record.data_offset,
                    });
                }
                if record.data_sha256 != EMPTY_DATA_SHA256 {
                    return Err(PublicationError::DigestMismatch { section: "account_data" });
                }
                Vec::new()
            } else {
                let raw = take_canonical_blob_slice(
                    bytes,
                    &mut cursor,
                    blob_start,
                    blob_end,
                    record.data_offset,
                    record.data_len,
                    "account_data",
                )?;
                if raw_sha256(raw) != record.data_sha256 {
                    return Err(PublicationError::DigestMismatch { section: "account_data" });
                }
                let next_cap_est = total_account_data_cap.checked_add(raw.len()).ok_or(
                    PublicationError::ArithmeticOverflow { context: "total_account_data_cap" },
                )?;
                if next_cap_est > declared_account_data_bytes
                    && let DecodeTarget::Snapshot { ref mut budget } = target
                {
                    budget.try_grow_accounts(key_count, next_cap_est)?;
                }
                let mut data_vec = Vec::new();
                data_vec.try_reserve_exact(raw.len()).map_err(|_| {
                    PublicationError::ResourceLimit {
                        resource: "account_data_alloc",
                        current: raw.len() as u64,
                        limit: limits.account_data_bytes,
                    }
                })?;
                data_vec.extend_from_slice(raw);
                total_account_data_cap = total_account_data_cap.saturating_add(data_vec.capacity());
                if total_account_data_cap > declared_account_data_bytes
                    && let DecodeTarget::Snapshot { ref mut budget } = target
                {
                    budget.try_grow_accounts(key_count, total_account_data_cap)?;
                }
                data_vec
            };

            total_account_data_len = total_account_data_len.checked_add(record.data_len).ok_or(
                PublicationError::ArithmeticOverflow { context: "total_account_data_len" },
            )?;

            if record.key == CLOCK_SYSVAR_KEY {
                clock_index = Some(i);
            }
            accounts.push(OwnedAccountRecord { record, data });
        }

        if total_account_data_len != header.total_account_data_len {
            return Err(PublicationError::InvalidLength {
                section: "total_account_data_len",
                expected: total_account_data_len,
                actual: header.total_account_data_len,
            });
        }

        // Validate Clock sysvar presence, owner, 40-byte payload, and bank slot match.
        let clock_idx = clock_index.ok_or(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar key is missing from manifest/accounts",
        })?;
        let clock_acc = &accounts[clock_idx];
        let clock = validate_clock_account(clock_acc, bank.slot)?;

        // Decode KeyCount64 table and verify counts against Completion512.
        let kc_len = (key_count as u64)
            .checked_mul(KEY_COUNT_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_table_len" })?;
        let kc_slice = slice_range(bytes, header.key_counts_offset, kc_len, "key_counts")?;
        let key_counts = decode_key_counts_table(kc_slice, &manifest)?;
        validate_completion_counts(&completion, &key_counts, &limits)?;

        let calc_kc_digest = compute_key_counts_digest(&key_counts)?;
        if completion.key_counts_digest != calc_kc_digest {
            return Err(PublicationError::DigestMismatch { section: "key_counts" });
        }
        if let Some(t) = timings.as_deref_mut() {
            t.records_accounts_done_mono_ns = monotonic_now_ns().ok();
        }

        // Decode Baseline128 table and verify canonical blob slices + baseline_digest.
        let base_len = (baseline_count as u64)
            .checked_mul(BASELINE_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_table_len" })?;
        let base_slice = slice_range(bytes, header.baseline_offset, base_len, "baselines")?;
        let mut expected_first_key: u32 = 0;
        let mut total_baseline_raw: u64 = 0;

        let mut full_baselines: Vec<OwnedBaselineBatch> = Vec::new();
        type ColdBaselineSlices<'a> = (Vec<BaselineBatchRecord>, Vec<(&'a [u8], &'a [u8])>);
        let mut cold_baseline_slices: Option<ColdBaselineSlices<'_>> = None;

        match target {
            DecodeTarget::FullPage => {
                full_baselines.try_reserve_exact(baseline_count).map_err(|_| {
                    PublicationError::ResourceLimit {
                        resource: "baselines_alloc",
                        current: baseline_count as u64,
                        limit: key_count as u64,
                    }
                })?;
                for i in 0..baseline_count {
                    let entry_slice = &base_slice[i * BASELINE_STRIDE..(i + 1) * BASELINE_STRIDE];
                    let record = decode_baseline_record(entry_slice)?;
                    validate_baseline_record_meta(i, &record, &coverage, &mut expected_first_key)?;

                    let raw_req = take_canonical_blob_slice(
                        bytes,
                        &mut cursor,
                        blob_start,
                        blob_end,
                        record.request_offset,
                        record.request_len,
                        "baseline_request",
                    )?;
                    if raw_sha256(raw_req) != record.request_sha256 {
                        return Err(PublicationError::DigestMismatch {
                            section: "baseline_request",
                        });
                    }

                    let raw_resp = take_canonical_blob_slice(
                        bytes,
                        &mut cursor,
                        blob_start,
                        blob_end,
                        record.response_offset,
                        record.response_len,
                        "baseline_response",
                    )?;
                    if raw_sha256(raw_resp) != record.response_sha256 {
                        return Err(PublicationError::DigestMismatch {
                            section: "baseline_response",
                        });
                    }

                    accumulate_baseline_raw_bytes(&record, &limits, &mut total_baseline_raw)?;
                    full_baselines.push(OwnedBaselineBatch {
                        record,
                        raw_request: raw_req.to_vec(),
                        raw_response: raw_resp.to_vec(),
                    });
                }
                if expected_first_key != header.key_count {
                    return Err(PublicationError::InvalidBaselineRecord {
                        reason: "baseline batches do not cover exact manifest key set",
                    });
                }
                let calc_baseline_digest = compute_baselines_digest(&full_baselines)?;
                if coverage.baseline_digest != calc_baseline_digest {
                    return Err(PublicationError::DigestMismatch { section: "baselines" });
                }
            }
            DecodeTarget::Snapshot { ref mut budget } => {
                // Borrow any installed warm baseline cache (already accounted under `cache_bytes`);
                // if absent, run cold validation over borrowed slices here and defer optional
                // candidate-cache reservation/materialization until AFTER PathProof decode drops
                // and refunds so an optional cache never starves mandatory PathProof decode (N1-07).
                // Both warm and cold paths preserve the pre-C6 first-error order (P2-03):
                // record metadata -> request slice -> request digest/content -> response slice ->
                // response digest/content -> total baseline length -> coverage / aggregate check.
                let cold_result: Result<Option<ColdBaselineSlices<'_>>, PublicationError> = budget
                    .with_warm_baseline_cache(|cached_opt| {
                        if let Some(cache) = cached_opt {
                            // C6 warm cache: prove frozen EpochKey, CoverageRecord, and exact byte
                            // equality of every Baseline128_zero_offsets + raw request + raw
                            // response. Never silently accepts a baseline drift; when any item
                            // differs from the warm cache, validate that item via the canonical
                            // cold-path SHA check and defer the epoch baseline consistency error
                            // (`DigestMismatch("baselines")`) to the end-of-loop position where
                            // the cold path checks `coverage.baseline_digest` (N2-03).
                            let cur_epoch_key = EpochKey::from_records(&source, &limits, &coverage);
                            cur_epoch_key.check_matches(&cache.epoch_key)?;
                            let mut cache_mismatch =
                                coverage != cache.coverage || baseline_count != cache.batches.len();
                            for i in 0..baseline_count {
                                let entry_slice =
                                    &base_slice[i * BASELINE_STRIDE..(i + 1) * BASELINE_STRIDE];
                                let record = decode_baseline_record(entry_slice)?;
                                validate_baseline_record_meta(
                                    i,
                                    &record,
                                    &coverage,
                                    &mut expected_first_key,
                                )?;

                                let cached_entry = cache.batches.get(i);
                                let raw_req = take_canonical_blob_slice(
                                    bytes,
                                    &mut cursor,
                                    blob_start,
                                    blob_end,
                                    record.request_offset,
                                    record.request_len,
                                    "baseline_request",
                                )?;
                                let req_matches_cache = cached_entry.is_some_and(|ce| {
                                    raw_req == ce.raw_request.as_slice()
                                        && record.request_sha256 == ce.encoded_zero_offsets[64..96]
                                });
                                if !req_matches_cache {
                                    if raw_sha256(raw_req) != record.request_sha256 {
                                        return Err(PublicationError::DigestMismatch {
                                            section: "baseline_request",
                                        });
                                    }
                                    cache_mismatch = true;
                                }

                                let raw_resp = take_canonical_blob_slice(
                                    bytes,
                                    &mut cursor,
                                    blob_start,
                                    blob_end,
                                    record.response_offset,
                                    record.response_len,
                                    "baseline_response",
                                )?;
                                let resp_matches_cache = cached_entry.is_some_and(|ce| {
                                    raw_resp == ce.raw_response.as_slice()
                                        && record.response_sha256
                                            == ce.encoded_zero_offsets[96..128]
                                });
                                if !resp_matches_cache {
                                    if raw_sha256(raw_resp) != record.response_sha256 {
                                        return Err(PublicationError::DigestMismatch {
                                            section: "baseline_response",
                                        });
                                    }
                                    cache_mismatch = true;
                                }

                                accumulate_baseline_raw_bytes(
                                    &record,
                                    &limits,
                                    &mut total_baseline_raw,
                                )?;

                                let mut zeroed = record;
                                zeroed.request_offset = 0;
                                zeroed.response_offset = 0;
                                if !cached_entry.is_some_and(|ce| {
                                    encode_baseline_record(&zeroed) == ce.encoded_zero_offsets
                                }) {
                                    cache_mismatch = true;
                                }
                            }
                            if expected_first_key != header.key_count {
                                return Err(PublicationError::InvalidBaselineRecord {
                                    reason: "baseline batches do not cover exact manifest key set",
                                });
                            }
                            if cache_mismatch || total_baseline_raw != cache.total_raw_bytes {
                                return Err(PublicationError::DigestMismatch {
                                    section: "baselines",
                                });
                            }
                            Ok(None)
                        } else {
                            // C6/C7 cold acquire: full baseline validation over borrowed slices.
                            let mut records = Vec::new();
                            records.try_reserve_exact(baseline_count).map_err(|_| {
                                PublicationError::ResourceLimit {
                                    resource: "baselines_alloc",
                                    current: baseline_count as u64,
                                    limit: key_count as u64,
                                }
                            })?;
                            let mut slice_pairs: Vec<(&[u8], &[u8])> = Vec::new();
                            slice_pairs.try_reserve_exact(baseline_count).map_err(|_| {
                                PublicationError::ResourceLimit {
                                    resource: "baselines_alloc",
                                    current: baseline_count as u64,
                                    limit: key_count as u64,
                                }
                            })?;

                            for i in 0..baseline_count {
                                let entry_slice =
                                    &base_slice[i * BASELINE_STRIDE..(i + 1) * BASELINE_STRIDE];
                                let record = decode_baseline_record(entry_slice)?;
                                validate_baseline_record_meta(
                                    i,
                                    &record,
                                    &coverage,
                                    &mut expected_first_key,
                                )?;

                                let raw_req = take_canonical_blob_slice(
                                    bytes,
                                    &mut cursor,
                                    blob_start,
                                    blob_end,
                                    record.request_offset,
                                    record.request_len,
                                    "baseline_request",
                                )?;
                                if raw_sha256(raw_req) != record.request_sha256 {
                                    return Err(PublicationError::DigestMismatch {
                                        section: "baseline_request",
                                    });
                                }

                                let raw_resp = take_canonical_blob_slice(
                                    bytes,
                                    &mut cursor,
                                    blob_start,
                                    blob_end,
                                    record.response_offset,
                                    record.response_len,
                                    "baseline_response",
                                )?;
                                if raw_sha256(raw_resp) != record.response_sha256 {
                                    return Err(PublicationError::DigestMismatch {
                                        section: "baseline_response",
                                    });
                                }

                                accumulate_baseline_raw_bytes(
                                    &record,
                                    &limits,
                                    &mut total_baseline_raw,
                                )?;

                                let mut zeroed = record;
                                zeroed.request_offset = 0;
                                zeroed.response_offset = 0;
                                records.push(zeroed);
                                slice_pairs.push((raw_req, raw_resp));
                            }
                            if expected_first_key != header.key_count {
                                return Err(PublicationError::InvalidBaselineRecord {
                                    reason: "baseline batches do not cover exact manifest key set",
                                });
                            }
                            let calc_baseline_digest = compute_baselines_digest_stream(
                                records
                                    .iter()
                                    .zip(slice_pairs.iter())
                                    .map(|(r, &(rq, rs))| (r, rq, rs)),
                            )?;
                            if coverage.baseline_digest != calc_baseline_digest {
                                return Err(PublicationError::DigestMismatch {
                                    section: "baselines",
                                });
                            }
                            Ok(Some((records, slice_pairs)))
                        }
                    });

                cold_baseline_slices = cold_result?;
            }
        }

        if let Some(t) = timings.as_deref_mut() {
            t.baselines_done_mono_ns = monotonic_now_ns().ok();
        }

        // Compute account_map_digest and clock_account_digest.
        let calc_account_map_digest = compute_account_map_digest(&accounts)?;
        let calc_clock_digest = compute_canonical_account_digest(clock_acc)?;
        if let Some(t) = timings {
            t.account_map_digest_done_mono_ns = monotonic_now_ns().ok();
        }

        // Decode and verify PathProof for BootstrapRoot or zero fields for Descendant.
        let path_proof = match completion.kind {
            CompletionKind::BootstrapRoot => {
                if bank.slot != coverage.anchor_slot
                    || bank.bank_id != coverage.anchor_bank_id
                    || bank.last_blockhash != coverage.anchor_last_blockhash
                {
                    return Err(PublicationError::InvalidCoverageRecord {
                        reason: "BootstrapRoot bank must match coverage anchor",
                    });
                }
                if header.normalization_path_len < 8 {
                    return Err(PublicationError::InvalidPathProof {
                        reason: "BootstrapRoot must include PathProof bytes",
                    });
                }
                let path_raw = take_canonical_blob_slice(
                    bytes,
                    &mut cursor,
                    blob_start,
                    blob_end,
                    header.normalization_path_offset,
                    header.normalization_path_len,
                    "normalization_path",
                )?;
                let decoded_path = match target {
                    DecodeTarget::FullPage => Some(decode_and_validate_path_proof(
                        path_raw,
                        header.normalization_node_count,
                        &manifest,
                        &limits,
                        &bank,
                        &completion,
                    )?),
                    DecodeTarget::Snapshot { ref mut budget } => {
                        let res = decode_and_validate_path_proof_budgeted(
                            path_raw,
                            header.normalization_node_count,
                            &manifest,
                            &limits,
                            &bank,
                            &completion,
                            Some(*budget),
                        );
                        // Drop materialized PathProof allocations strictly BEFORE refunding
                        // transient path-proof quota (N1-07 / sol-review #1).
                        match res {
                            Ok(decoded) => {
                                drop(decoded);
                                budget.refund_path_proof_after_drop();
                                None
                            }
                            Err(err) => {
                                budget.refund_path_proof_after_drop();
                                return Err(err);
                            }
                        }
                    }
                };

                let calc_path_digest = domain_hash("path", path_raw);
                if completion.normalization_path_digest != calc_path_digest {
                    return Err(PublicationError::DigestMismatch { section: "normalization_path" });
                }
                let calc_baseline_root = hash_baseline_root(
                    &coverage.baseline_digest,
                    &calc_path_digest,
                    &calc_account_map_digest,
                );
                if completion.baseline_root_digest != calc_baseline_root {
                    return Err(PublicationError::DigestMismatch { section: "baseline_root" });
                }
                decoded_path
            }
            CompletionKind::Descendant => {
                if header.normalization_path_offset != 0
                    || header.normalization_path_len != 0
                    || header.normalization_node_count != 0
                {
                    return Err(PublicationError::InvalidPathProof {
                        reason: "Descendant must have zero normalization path header fields",
                    });
                }
                if bank.slot <= coverage.anchor_slot {
                    return Err(PublicationError::InvalidBankRecord {
                        reason: "Descendant bank.slot must be > coverage.anchor_slot",
                    });
                }
                None
            }
            CompletionKind::DeltaProof => {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "DeltaProof cannot be published standalone",
                });
            }
        };

        // Ensure no unreferenced trailing blob bytes and zero trailing file padding.
        if cursor != blob_end {
            return Err(PublicationError::InvalidLength {
                section: "blob_len",
                expected: cursor.saturating_sub(blob_start),
                actual: header.blob_len,
            });
        }
        let blob_end_usize = u64_to_usize(blob_end, "blob_end")?;
        if !is_all_zero(&bytes[blob_end_usize..]) {
            return Err(PublicationError::NonZeroPadding { section: "file_tail" });
        }

        // Verify remaining completion digests against bank record.
        let calc_blockmeta_digest =
            hash_blockmeta(&bank, completion.expected_transactions, completion.expected_entries);
        if completion.blockmeta_digest != calc_blockmeta_digest {
            return Err(PublicationError::DigestMismatch { section: "blockmeta" });
        }
        let calc_processed_digest = hash_processed(&bank);
        if completion.processed_digest != calc_processed_digest {
            return Err(PublicationError::DigestMismatch { section: "processed" });
        }
        if completion.footer_digest != bank.footer_digest {
            return Err(PublicationError::DigestMismatch { section: "footer" });
        }

        // Verify all Publication256 digests and publication_id.
        let calc_source_digest = domain_hash("source", src_slice);
        if publication.source_digest != calc_source_digest {
            return Err(PublicationError::DigestMismatch { section: "source" });
        }
        let calc_coverage_digest = domain_hash("coverage", cov_slice);
        if publication.coverage_digest != calc_coverage_digest {
            return Err(PublicationError::DigestMismatch { section: "coverage" });
        }
        let calc_bank_digest = domain_hash("bank", bank_slice);
        if publication.bank_record_digest != calc_bank_digest {
            return Err(PublicationError::DigestMismatch { section: "bank" });
        }
        let calc_completion_digest = domain_hash("completion", comp_slice);
        if publication.completion_digest != calc_completion_digest {
            return Err(PublicationError::DigestMismatch { section: "completion" });
        }
        if publication.account_map_digest != calc_account_map_digest {
            return Err(PublicationError::DigestMismatch { section: "account_map" });
        }
        if publication.clock_account_digest != calc_clock_digest {
            return Err(PublicationError::DigestMismatch { section: "clock_account" });
        }
        let calc_pub_id = domain_hash("publication", &pub_slice[0..224]);
        if publication.publication_id != calc_pub_id {
            return Err(PublicationError::DigestMismatch { section: "publication_id" });
        }

        let identity = PublicationIdentity {
            schema_id: coverage.schema_id,
            source_uuid: source.source_uuid,
            coverage_epoch: coverage.coverage_epoch,
            generation: publication.generation,
            publication_id: publication.publication_id,
        };

        match target {
            DecodeTarget::FullPage => Ok(DecodeResult::FullPage(ValidatedPage {
                header,
                identity,
                publication,
                source,
                coverage,
                bank,
                completion,
                limits,
                manifest,
                accounts,
                key_counts,
                baselines: full_baselines,
                path_proof,
                clock,
            })),
            DecodeTarget::Snapshot { budget } => {
                // Materialize optional cold-miss candidate baseline cache strictly AFTER PathProof
                // allocations have been dropped and refunded and all page checks have succeeded
                // (P1-08 / N1-07).
                let mut candidate_baselines: Option<VerifiedReaderBaselines> = None;
                if let Some((records, slice_pairs)) = cold_baseline_slices {
                    let estimated_meta = baseline_count
                        .saturating_mul(std::mem::size_of::<VerifiedReaderBaselineEntry>())
                        .saturating_add(std::mem::size_of::<VerifiedReaderBaselines>());
                    let estimated_total = usize::try_from(total_baseline_raw)
                        .ok()
                        .and_then(|raw| raw.checked_add(estimated_meta));
                    if let Some(est) = estimated_total
                        && budget.try_reserve_candidate_cache(est)?
                    {
                        let mut entries = Vec::new();
                        entries.try_reserve_exact(baseline_count).map_err(|_| {
                            PublicationError::ResourceLimit {
                                resource: "reader_baseline_cache_alloc",
                                current: baseline_count as u64,
                                limit: key_count as u64,
                            }
                        })?;
                        let mut raw_cap_bytes: usize = 0;
                        for (zeroed, (raw_req, raw_resp)) in records.iter().zip(slice_pairs) {
                            let mut req_vec = Vec::new();
                            req_vec.try_reserve_exact(raw_req.len()).map_err(|_| {
                                PublicationError::ResourceLimit {
                                    resource: "reader_baseline_cache_alloc",
                                    current: raw_req.len() as u64,
                                    limit: limits.baseline_raw_bytes,
                                }
                            })?;
                            req_vec.extend_from_slice(raw_req);

                            let mut resp_vec = Vec::new();
                            resp_vec.try_reserve_exact(raw_resp.len()).map_err(|_| {
                                PublicationError::ResourceLimit {
                                    resource: "reader_baseline_cache_alloc",
                                    current: raw_resp.len() as u64,
                                    limit: limits.baseline_raw_bytes,
                                }
                            })?;
                            resp_vec.extend_from_slice(raw_resp);

                            raw_cap_bytes = raw_cap_bytes
                                .saturating_add(req_vec.capacity())
                                .saturating_add(resp_vec.capacity());
                            entries.push(VerifiedReaderBaselineEntry {
                                encoded_zero_offsets: encode_baseline_record(zeroed),
                                raw_request: req_vec,
                                raw_response: resp_vec,
                            });
                        }
                        let meta_cap = entries
                            .capacity()
                            .saturating_mul(std::mem::size_of::<VerifiedReaderBaselineEntry>())
                            .saturating_add(std::mem::size_of::<VerifiedReaderBaselines>());
                        let capacity_bytes = raw_cap_bytes.saturating_add(meta_cap);
                        if capacity_bytes > est
                            && !budget.try_grow_candidate_cache(capacity_bytes)?
                        {
                            // Free heap allocations strictly BEFORE refunding reservation.
                            drop(entries);
                            budget.refund_candidate_cache_after_drop();
                        } else {
                            let epoch_key = EpochKey::from_records(&source, &limits, &coverage);
                            candidate_baselines = Some(VerifiedReaderBaselines {
                                epoch_key,
                                coverage,
                                total_raw_bytes: total_baseline_raw,
                                batches: entries,
                                capacity_bytes,
                            });
                        }
                    }
                }
                Ok(DecodeResult::Snapshot {
                    parts: VerifiedSnapshotParts {
                        identity,
                        publication,
                        source,
                        coverage,
                        bank,
                        completion,
                        clock,
                        file_len: header.file_len,
                        manifest,
                        accounts,
                    },
                    candidate_baselines,
                })
            }
        }
    }
}

fn validate_baseline_record_meta(
    index: usize,
    record: &BaselineBatchRecord,
    coverage: &CoverageRecord,
    expected_first_key: &mut u32,
) -> Result<(), PublicationError> {
    if record.batch_id != index as u64 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "batch_id must be contiguous starting at 0",
        });
    }
    if record.first_key_index != *expected_first_key || record.key_count == 0 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline batch key range must be contiguous and non-empty",
        });
    }
    *expected_first_key = expected_first_key
        .checked_add(record.key_count)
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
    if record.context_slot <= coverage.activation_slot_exclusive
        || record.context_slot > coverage.anchor_slot
    {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline context_slot outside (activation_slot_exclusive, anchor_slot]",
        });
    }
    if record.request_len == 0 || record.response_len == 0 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline raw request and response must be non-empty",
        });
    }
    Ok(())
}

fn accumulate_baseline_raw_bytes(
    record: &BaselineBatchRecord,
    limits: &Limits,
    total_baseline_raw: &mut u64,
) -> Result<(), PublicationError> {
    let batch_raw = record
        .request_len
        .checked_add(record.response_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
    *total_baseline_raw = total_baseline_raw
        .checked_add(batch_raw)
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
    if *total_baseline_raw > limits.baseline_raw_bytes {
        return Err(PublicationError::InvalidLength {
            section: "baseline_raw_bytes",
            expected: limits.baseline_raw_bytes,
            actual: *total_baseline_raw,
        });
    }
    Ok(())
}

#[cfg(any(test, feature = "producer"))]
enum AccountInputSource<'a> {
    Owned(Vec<OwnedAccountRecord>),
    Shared(&'a [&'a VerifiedAccountEncoding]),
}

#[cfg(any(test, feature = "producer"))]
impl<'a> AccountInputSource<'a> {
    fn record_and_data(&self, idx: usize) -> (&AccountRecord, &[u8]) {
        match self {
            Self::Owned(v) => (&v[idx].record, v[idx].data.as_slice()),
            Self::Shared(s) => (s[idx].record(), s[idx].data()),
        }
    }

    fn into_validated_accounts(
        self,
        relocated_offsets: &[u64],
    ) -> Result<Vec<OwnedAccountRecord>, PublicationError> {
        match self {
            Self::Owned(mut v) => {
                for (acc, &off) in v.iter_mut().zip(relocated_offsets) {
                    acc.record.data_offset = off;
                }
                Ok(v)
            }
            Self::Shared(s) => {
                let mut out = Vec::new();
                out.try_reserve_exact(s.len()).map_err(|_| PublicationError::ResourceLimit {
                    resource: "validated_accounts_alloc",
                    current: s.len() as u64,
                    limit: s.len() as u64,
                })?;
                for (enc, &off) in s.iter().zip(relocated_offsets) {
                    let mut rec = *enc.record();
                    rec.data_offset = off;
                    out.push(OwnedAccountRecord { record: rec, data: enc.data().to_vec() });
                }
                Ok(out)
            }
        }
    }
}

#[cfg(any(test, feature = "producer"))]
enum BaselineInputSource<'a> {
    Owned(Vec<OwnedBaselineBatch>),
    Shared(&'a VerifiedEpochBaselines),
}

#[cfg(any(test, feature = "producer"))]
impl<'a> BaselineInputSource<'a> {
    fn len(&self) -> usize {
        match self {
            Self::Owned(v) => v.len(),
            Self::Shared(b) => b.batches.len(),
        }
    }

    fn record_and_raw(&self, idx: usize) -> (&BaselineBatchRecord, &[u8], &[u8]) {
        match self {
            Self::Owned(v) => {
                (&v[idx].record, v[idx].raw_request.as_slice(), v[idx].raw_response.as_slice())
            }
            Self::Shared(b) => (
                &b.batches[idx].record_zero_offsets,
                b.batches[idx].raw_request.as_slice(),
                b.batches[idx].raw_response.as_slice(),
            ),
        }
    }

    fn into_validated_baselines(
        self,
        relocated_offsets: &[(u64, u64)],
    ) -> Result<Vec<OwnedBaselineBatch>, PublicationError> {
        match self {
            Self::Owned(mut v) => {
                for (bl, &(req_off, resp_off)) in v.iter_mut().zip(relocated_offsets) {
                    bl.record.request_offset = req_off;
                    bl.record.response_offset = resp_off;
                }
                Ok(v)
            }
            Self::Shared(b) => {
                let mut out = Vec::new();
                out.try_reserve_exact(b.batches.len()).map_err(|_| {
                    PublicationError::ResourceLimit {
                        resource: "validated_baselines_alloc",
                        current: b.batches.len() as u64,
                        limit: b.batches.len() as u64,
                    }
                })?;
                for (entry, &(req_off, resp_off)) in b.batches.iter().zip(relocated_offsets) {
                    let mut rec = entry.record_zero_offsets;
                    rec.request_offset = req_off;
                    rec.response_offset = resp_off;
                    out.push(OwnedBaselineBatch {
                        record: rec,
                        raw_request: entry.raw_request.clone(),
                        raw_response: entry.raw_response.clone(),
                    });
                }
                Ok(out)
            }
        }
    }
}

#[cfg(any(test, feature = "producer"))]
struct EncodeCommonParams<'a> {
    generation: u64,
    source: &'a SourceRecord,
    coverage_epoch: u64,
    activation_slot_exclusive: u64,
    activation_seq: u64,
    registration_request_id: u64,
    coverage_flags: u64,
    anchor_slot: u64,
    anchor_bank_id: u64,
    anchor_last_blockhash: [u8; 32],
    limits: &'a Limits,
    bank: &'a BankRecord,
    completion: &'a VerifiedCompletion,
    manifest: &'a [ManifestEntry],
    key_counts: &'a [KeyCountRecord],
    path_proof: Option<&'a PathProof>,
    parent: Option<&'a VerifiedParentBinding>,
    published_mono_ns: u64,
    publish_ingress_high_seq: u64,
    revocation_epoch: u64,
}

/// Appends exact zero padding up to `target_offset` without pre-zeroing the entire output buffer (C5).
#[cfg(any(test, feature = "producer"))]
fn find_baseline_batch_slot(
    baselines: &BaselineInputSource<'_>,
    man_idx: usize,
) -> Result<u64, PublicationError> {
    let target = usize_to_u32(man_idx, "baseline_batch_lookup_key_index")?;
    let mut lo = 0usize;
    let mut hi = baselines.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (rec, _, _) = baselines.record_and_raw(mid);
        let end = rec
            .first_key_index
            .checked_add(rec.key_count)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
        if target < rec.first_key_index {
            hi = mid;
        } else if target >= end {
            lo = mid + 1;
        } else {
            return Ok(rec.context_slot);
        }
    }
    Err(PublicationError::InvalidBaselineRecord {
        reason: "baseline batches do not cover exact manifest key set",
    })
}

#[cfg(any(test, feature = "producer"))]
fn append_zero_padding(
    buf: &mut Vec<u8>,
    target_offset: u64,
    section: &'static str,
) -> Result<(), PublicationError> {
    static ZEROS: [u8; PAGE_GRANULARITY as usize] = [0u8; PAGE_GRANULARITY as usize];
    let target = u64_to_usize(target_offset, section)?;
    let cur = buf.len();
    if target < cur {
        return Err(PublicationError::InvalidOffset {
            section,
            expected: cur as u64,
            actual: target_offset,
        });
    }
    let mut remaining = target - cur;
    while remaining > 0 {
        let step = remaining.min(ZEROS.len());
        buf.extend_from_slice(&ZEROS[..step]);
        remaining -= step;
    }
    Ok(())
}

#[cfg(any(test, feature = "test-util"))]
type BodyMutationHook<'a> = &'a mut dyn FnMut(&mut Vec<u8>);

/// Internal canonical encoder for owned [`PublicationInputs`] called by [`VerifiedPublication::verify`].
#[cfg(any(test, feature = "producer"))]
fn encode_from_owned_inputs(
    evidence: PublicationInputs,
    #[cfg(any(test, feature = "test-util"))] mutate_body: Option<BodyMutationHook<'_>>,
) -> Result<(Vec<u8>, ValidatedPage), PublicationError> {
    evidence.limits.validate()?;
    validate_source_record(&evidence.source)?;
    validate_bank_record(&evidence.bank, true)?;

    let n = evidence.manifest.len();
    if n == 0 || (n as u64) > evidence.limits.manifest_keys {
        return Err(PublicationError::InvalidLength {
            section: "manifest_keys",
            expected: evidence.limits.manifest_keys,
            actual: n as u64,
        });
    }
    if evidence.accounts.len() != n {
        return Err(PublicationError::InvalidLength {
            section: "accounts",
            expected: n as u64,
            actual: evidence.accounts.len() as u64,
        });
    }
    if evidence.baselines.is_empty() {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline_count must be >= 1",
        });
    }
    validate_manifest_entries(&evidence.manifest, &evidence.limits)?;

    // Normalize owned account records in place (moves raw Vec<u8> with zero extra clones).
    let mut normalized_accounts = evidence.accounts;
    let mut account_headers = Vec::new();
    account_headers.try_reserve_exact(n).map_err(|_| PublicationError::ResourceLimit {
        resource: "account_headers_alloc",
        current: n as u64,
        limit: evidence.limits.manifest_keys,
    })?;
    let mut total_account_data_len: u64 = 0;
    let mut clock_index: Option<usize> = None;

    for (i, acc) in normalized_accounts.iter_mut().enumerate() {
        if acc.record.key != evidence.manifest[i].key {
            return Err(PublicationError::KeyMismatch { section: "account", index: i });
        }
        let dlen = usize_to_u64(acc.data.len(), "account_data_len")?;
        acc.record.data_len = dlen;
        acc.record.data_sha256 = raw_sha256(&acc.data);
        acc.record.data_offset = 0;
        validate_account_semantics(&acc.record, &evidence.manifest[i], &evidence.limits)?;
        account_headers.push(encode_account_record(&acc.record));
        total_account_data_len = total_account_data_len
            .checked_add(dlen)
            .ok_or(PublicationError::ArithmeticOverflow { context: "total_account_data_len" })?;
        if acc.record.key == CLOCK_SYSVAR_KEY {
            clock_index = Some(i);
        }
    }

    let clock_idx = clock_index.ok_or(PublicationError::MissingOrInvalidClock {
        reason: "Clock sysvar key is missing from manifest/accounts",
    })?;
    let _clock = validate_clock_account(&normalized_accounts[clock_idx], evidence.bank.slot)?;

    // Normalize owned baselines in place (moves raw JSON Vec<u8> with zero extra clones).
    let mut normalized_baselines = evidence.baselines;
    let b_len = normalized_baselines.len();
    let mut baseline_headers = Vec::new();
    baseline_headers.try_reserve_exact(b_len).map_err(|_| PublicationError::ResourceLimit {
        resource: "baseline_headers_alloc",
        current: b_len as u64,
        limit: evidence.limits.manifest_keys,
    })?;
    let mut expected_first: u32 = 0;
    let mut total_baseline_raw: u64 = 0;
    for (i, bl) in normalized_baselines.iter_mut().enumerate() {
        bl.record.batch_id = i as u64;
        bl.record.request_offset = 0;
        bl.record.response_offset = 0;
        bl.record.request_len = usize_to_u64(bl.raw_request.len(), "baseline_req_len")?;
        bl.record.response_len = usize_to_u64(bl.raw_response.len(), "baseline_resp_len")?;
        bl.record.request_sha256 = raw_sha256(&bl.raw_request);
        bl.record.response_sha256 = raw_sha256(&bl.raw_response);
        if bl.record.first_key_index != expected_first || bl.record.key_count == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline batch key range must be contiguous and non-empty",
            });
        }
        expected_first = expected_first
            .checked_add(bl.record.key_count)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
        if bl.record.request_len == 0 || bl.record.response_len == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline raw request and response must be non-empty",
            });
        }
        let batch_raw = bl
            .record
            .request_len
            .checked_add(bl.record.response_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        total_baseline_raw = total_baseline_raw
            .checked_add(batch_raw)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        if total_baseline_raw > evidence.limits.baseline_raw_bytes {
            return Err(PublicationError::InvalidLength {
                section: "baseline_raw_bytes",
                expected: evidence.limits.baseline_raw_bytes,
                actual: total_baseline_raw,
            });
        }
        baseline_headers.push(encode_baseline_record(&bl.record));
    }
    let n_u32 = usize_to_u32(n, "key_count")?;
    if expected_first != n_u32 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline batches do not cover exact manifest key set",
        });
    }
    let baseline_digest = compute_baselines_digest(&normalized_baselines)?;

    let params = EncodeCommonParams {
        generation: evidence.generation,
        source: &evidence.source,
        coverage_epoch: evidence.coverage_epoch,
        activation_slot_exclusive: evidence.activation_slot_exclusive,
        activation_seq: evidence.activation_seq,
        registration_request_id: evidence.registration_request_id,
        coverage_flags: evidence.coverage_flags,
        anchor_slot: evidence.anchor_slot,
        anchor_bank_id: evidence.anchor_bank_id,
        anchor_last_blockhash: evidence.anchor_last_blockhash,
        limits: &evidence.limits,
        bank: &evidence.bank,
        completion: &evidence.completion,
        manifest: &evidence.manifest,
        key_counts: &evidence.key_counts,
        path_proof: evidence.path_proof.as_ref(),
        parent: evidence.parent.as_ref(),
        published_mono_ns: evidence.published_mono_ns,
        publish_ingress_high_seq: evidence.publish_ingress_high_seq,
        revocation_epoch: evidence.revocation_epoch,
    };

    encode_append_and_prove(
        &params,
        AccountInputSource::Owned(normalized_accounts),
        &account_headers,
        total_account_data_len,
        clock_idx,
        BaselineInputSource::Owned(normalized_baselines),
        &baseline_headers,
        baseline_digest,
        #[cfg(any(test, feature = "test-util"))]
        mutate_body,
    )
}

/// Internal canonical encoder for shared epoch-frozen baselines and verified account certificates (C2-C5).
#[cfg(any(test, feature = "producer"))]
fn encode_from_shared_inputs(
    evidence: &SharedPublicationInputs<'_>,
    #[cfg(any(test, feature = "test-util"))] mutate_body: Option<BodyMutationHook<'_>>,
) -> Result<(Vec<u8>, ValidatedPage), PublicationError> {
    evidence.limits.validate()?;
    validate_source_record(evidence.source)?;
    validate_bank_record(evidence.bank, true)?;

    let n = evidence.manifest.len();
    if n == 0 || (n as u64) > evidence.limits.manifest_keys {
        return Err(PublicationError::InvalidLength {
            section: "manifest_keys",
            expected: evidence.limits.manifest_keys,
            actual: n as u64,
        });
    }
    if evidence.accounts.len() != n {
        return Err(PublicationError::InvalidLength {
            section: "accounts",
            expected: n as u64,
            actual: evidence.accounts.len() as u64,
        });
    }
    validate_manifest_entries(evidence.manifest, evidence.limits)?;

    let manifest_digest = compute_manifest_digest(evidence.manifest)?;
    let expected_epoch_key = EpochKey {
        schema_id: schema_id(),
        source_digest: domain_hash("source", &encode_source(evidence.source)),
        coverage_epoch: evidence.coverage_epoch,
        manifest_digest,
        limits_digest: hash_limits(evidence.limits),
        activation_slot_exclusive: evidence.activation_slot_exclusive,
        activation_seq: evidence.activation_seq,
        registration_request_id: evidence.registration_request_id,
        anchor_slot: evidence.anchor_slot,
        anchor_bank_id: evidence.anchor_bank_id,
        anchor_last_blockhash: evidence.anchor_last_blockhash,
    };

    // Verify every account certificate against the active epoch key, exact manifest entry,
    // length, semantics, and canonical header hint (catches any single-field/index/hint fault).
    let mut account_headers = Vec::new();
    account_headers.try_reserve_exact(n).map_err(|_| PublicationError::ResourceLimit {
        resource: "account_headers_alloc",
        current: n as u64,
        limit: evidence.limits.manifest_keys,
    })?;
    let mut total_account_data_len: u64 = 0;
    let mut clock_index: Option<usize> = None;

    for (i, &enc) in evidence.accounts.iter().enumerate() {
        enc.epoch_key.check_matches(&expected_epoch_key)?;
        if enc.record.key != evidence.manifest[i].key {
            return Err(PublicationError::KeyMismatch { section: "account", index: i });
        }
        if enc.manifest_entry != evidence.manifest[i] {
            return Err(PublicationError::ManifestMismatch);
        }
        if enc.record.data_offset != 0 {
            return Err(PublicationError::InvalidOffset {
                section: "account_data",
                expected: 0,
                actual: enc.record.data_offset,
            });
        }
        let dlen = usize_to_u64(enc.data.len(), "account_data_len")?;
        if enc.record.data_len != dlen {
            return Err(PublicationError::InvalidLength {
                section: "account_data",
                expected: enc.record.data_len,
                actual: dlen,
            });
        }
        let expected_hdr = encode_account_record(&enc.record);
        if enc.canonical_header != expected_hdr {
            return Err(PublicationError::DigestMismatch { section: "account_cache" });
        }
        validate_account_semantics(&enc.record, &evidence.manifest[i], evidence.limits)?;
        account_headers.push(enc.canonical_header);
        total_account_data_len = total_account_data_len
            .checked_add(dlen)
            .ok_or(PublicationError::ArithmeticOverflow { context: "total_account_data_len" })?;
        if enc.record.key == CLOCK_SYSVAR_KEY {
            clock_index = Some(i);
        }
    }

    let clock_idx = clock_index.ok_or(PublicationError::MissingOrInvalidClock {
        reason: "Clock sysvar key is missing from manifest/accounts",
    })?;
    let _clock = validate_clock_account_parts(
        evidence.accounts[clock_idx].record(),
        evidence.accounts[clock_idx].data(),
        evidence.bank.slot,
    )?;

    // Verify frozen epoch baselines certificate against active epoch key, manifest key count,
    // independent expected_baseline_digest, per-batch metadata/hint consistency, and relative
    // 64-byte alignment (zero re-hashing of raw JSON).
    let bl = evidence.baselines;
    bl.epoch_key.check_matches(&expected_epoch_key)?;
    let n_u32 = usize_to_u32(n, "key_count")?;
    if bl.manifest_key_count != n_u32 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "cached baselines manifest key count mismatch",
        });
    }
    if bl.batches.is_empty() || bl.batches.len() > n {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline_count must be in 1..=key_count",
        });
    }
    if bl.baseline_digest != evidence.expected_baseline_digest {
        return Err(PublicationError::DigestMismatch { section: "baselines" });
    }

    let mut baseline_headers = Vec::new();
    baseline_headers.try_reserve_exact(bl.batches.len()).map_err(|_| {
        PublicationError::ResourceLimit {
            resource: "baseline_headers_alloc",
            current: bl.batches.len() as u64,
            limit: evidence.limits.manifest_keys,
        }
    })?;
    let mut expected_first: u32 = 0;
    let mut total_raw: u64 = 0;
    let mut rel_cursor: u64 = 0;
    for (i, entry) in bl.batches.iter().enumerate() {
        let rec = &entry.record_zero_offsets;
        if rec.batch_id != i as u64 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "batch_id must be contiguous starting at 0",
            });
        }
        if rec.request_offset != 0 || rec.response_offset != 0 {
            return Err(PublicationError::InvalidOffset {
                section: "baseline_cache",
                expected: 0,
                actual: rec.request_offset.max(rec.response_offset),
            });
        }
        if rec.first_key_index != expected_first || rec.key_count == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline batch key range must be contiguous and non-empty",
            });
        }
        expected_first = expected_first
            .checked_add(rec.key_count)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
        if rec.context_slot <= evidence.activation_slot_exclusive
            || rec.context_slot > evidence.anchor_slot
        {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline context_slot outside (activation_slot_exclusive, anchor_slot]",
            });
        }
        let req_len = usize_to_u64(entry.raw_request.len(), "baseline_req_len")?;
        let resp_len = usize_to_u64(entry.raw_response.len(), "baseline_resp_len")?;
        if req_len == 0
            || resp_len == 0
            || rec.request_len != req_len
            || rec.response_len != resp_len
        {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline raw request and response length mismatch or empty",
            });
        }
        if entry.encoded_zero_offsets != encode_baseline_record(rec) {
            return Err(PublicationError::DigestMismatch { section: "baseline_cache" });
        }
        let exp_rel_req = align64(rel_cursor)?;
        if entry.rel_request_offset != exp_rel_req {
            return Err(PublicationError::InvalidOffset {
                section: "baseline_cache_request",
                expected: exp_rel_req,
                actual: entry.rel_request_offset,
            });
        }
        rel_cursor = exp_rel_req
            .checked_add(req_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_rel_req_end" })?;
        let exp_rel_resp = align64(rel_cursor)?;
        if entry.rel_response_offset != exp_rel_resp {
            return Err(PublicationError::InvalidOffset {
                section: "baseline_cache_response",
                expected: exp_rel_resp,
                actual: entry.rel_response_offset,
            });
        }
        rel_cursor = exp_rel_resp
            .checked_add(resp_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_rel_resp_end" })?;

        let batch_raw = req_len
            .checked_add(resp_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        total_raw = total_raw
            .checked_add(batch_raw)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        if total_raw > evidence.limits.baseline_raw_bytes {
            return Err(PublicationError::InvalidLength {
                section: "baseline_raw_bytes",
                expected: evidence.limits.baseline_raw_bytes,
                actual: total_raw,
            });
        }
        baseline_headers.push(entry.encoded_zero_offsets);
    }
    if expected_first != n_u32
        || total_raw != bl.total_raw_bytes
        || rel_cursor != bl.total_rel_blob_len
    {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "cached baselines coverage or relative length mismatch",
        });
    }

    let params = EncodeCommonParams {
        generation: evidence.generation,
        source: evidence.source,
        coverage_epoch: evidence.coverage_epoch,
        activation_slot_exclusive: evidence.activation_slot_exclusive,
        activation_seq: evidence.activation_seq,
        registration_request_id: evidence.registration_request_id,
        coverage_flags: evidence.coverage_flags,
        anchor_slot: evidence.anchor_slot,
        anchor_bank_id: evidence.anchor_bank_id,
        anchor_last_blockhash: evidence.anchor_last_blockhash,
        limits: evidence.limits,
        bank: evidence.bank,
        completion: evidence.completion,
        manifest: evidence.manifest,
        key_counts: evidence.key_counts,
        path_proof: evidence.path_proof,
        parent: evidence.parent,
        published_mono_ns: evidence.published_mono_ns,
        publish_ingress_high_seq: evidence.publish_ingress_high_seq,
        revocation_epoch: evidence.revocation_epoch,
    };

    encode_append_and_prove(
        &params,
        AccountInputSource::Shared(evidence.accounts),
        &account_headers,
        total_account_data_len,
        clock_idx,
        BaselineInputSource::Shared(bl),
        &baseline_headers,
        bl.baseline_digest,
        #[cfg(any(test, feature = "test-util"))]
        mutate_body,
    )
}

/// Unified C4/C5 append-only encoder and actual-buffer equivalence verifier.
///
/// Replaces full self-`PublicationCodec::decode(&buf)` with an explicit proof over the actual
/// encoded buffer: every small record, offset, alignment gap, trailing pad, Clock, KeyCount,
/// PathProof, and Publication binding is decoded and validated directly from `buf`, while
/// account and baseline payload bytes in `buf` are proven byte-for-byte equal to the verified
/// immutable inputs whose digests were computed. Finally, `body_sha256` is computed once over
/// the verified immutable body, written into `GenerationHeader`, and header integrity is
/// re-verified before sealing `buf` into [`VerifiedPublication`].
#[cfg(any(test, feature = "producer"))]
#[allow(clippy::too_many_arguments)]
fn encode_append_and_prove<'a>(
    params: &EncodeCommonParams<'a>,
    accounts: AccountInputSource<'a>,
    planned_account_headers: &[[u8; ACCOUNT_STRIDE]],
    total_account_data_len: u64,
    clock_idx: usize,
    baselines: BaselineInputSource<'a>,
    planned_baseline_headers: &[[u8; BASELINE_STRIDE]],
    baseline_digest: [u8; 32],
    #[cfg(any(test, feature = "test-util"))] mutate_body: Option<BodyMutationHook<'_>>,
) -> Result<(Vec<u8>, ValidatedPage), PublicationError> {
    if params.generation == 0 {
        return Err(PublicationError::GenerationMismatch { expected: 1, actual: 0 });
    }
    if params.coverage_epoch == 0 {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "coverage_epoch must be >= 1",
        });
    }
    if params.coverage_flags != COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP {
        return Err(PublicationError::UnknownFlags {
            section: "coverage",
            flags: params.coverage_flags,
        });
    }
    if params.anchor_slot <= params.activation_slot_exclusive {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "anchor_slot must be strictly greater than activation_slot_exclusive",
        });
    }

    let n = params.manifest.len();
    let b = baselines.len();
    if params.key_counts.len() != n {
        return Err(PublicationError::InvalidLength {
            section: "key_counts",
            expected: n as u64,
            actual: params.key_counts.len() as u64,
        });
    }

    // Verify VerifiedCompletion is bound to this exact bank, manifest, and key_counts.
    let bank_bytes = encode_bank(params.bank);
    if domain_hash("bank", &bank_bytes) != params.completion.bound_bank_digest {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_bank" });
    }
    let manifest_digest = compute_manifest_digest(params.manifest)?;
    if manifest_digest != params.completion.bound_manifest_digest {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_manifest" });
    }

    let mut admitted_total: u64 = 0;
    let mut retained_total: u64 = 0;
    let mut distinct_changed: u64 = 0;
    for (i, kc) in params.key_counts.iter().enumerate() {
        if kc.key != params.manifest[i].key {
            return Err(PublicationError::KeyMismatch { section: "key_counts", index: i });
        }
        validate_key_count_record(kc)?;
        admitted_total = admitted_total
            .checked_add(kc.admitted)
            .ok_or(PublicationError::ArithmeticOverflow { context: "admitted_total" })?;
        retained_total = retained_total
            .checked_add(kc.retained)
            .ok_or(PublicationError::ArithmeticOverflow { context: "retained_total" })?;
        if kc.admitted > 0 {
            distinct_changed = distinct_changed
                .checked_add(1)
                .ok_or(PublicationError::ArithmeticOverflow { context: "distinct_changed" })?;
        }
    }
    let key_counts_digest = compute_key_counts_digest(params.key_counts)?;
    if key_counts_digest != params.completion.key_counts_digest
        || admitted_total != params.completion.admitted_account_callbacks
        || retained_total != params.completion.retained_account_callbacks
        || distinct_changed != params.completion.distinct_changed_keys
    {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_key_counts" });
    }

    // P1-02: verify every changed key's published account record matches the bound delta record
    // verified in VerifiedCompletion (all Account256 fields including data_sha256, lamports,
    // owner, executable, rent_epoch, write_version, signature, flags, and covered_observed_seq =
    // key_counts[i].last_ingress_seq).
    if (params.completion.bound_changed_accounts.len() as u64) != distinct_changed {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "verified completion changed-account binding count mismatch",
        });
    }
    for &(man_idx, expected_digest) in &params.completion.bound_changed_accounts {
        if man_idx >= n || params.key_counts[man_idx].admitted == 0 {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "verified completion changed-account binding index invalid",
            });
        }
        let actual_digest = domain_hash("changed-account", &planned_account_headers[man_idx]);
        match params.completion.kind {
            CompletionKind::Descendant => {
                if actual_digest != expected_digest {
                    return Err(PublicationError::InvalidAccountRecord {
                        key: params.manifest[man_idx].key,
                        reason: "changed account record does not match verified completion delta",
                    });
                }
            }
            CompletionKind::BootstrapRoot => {
                // For BootstrapRoot, any key whose baseline context_slot < anchor_slot must fold
                // anchor F's delta over the RPC baseline and therefore match expected_digest.
                // A key whose baseline batch was fetched directly at context_slot == anchor_slot
                // may retain its FinalizedRpc record observed at anchor_slot with
                // covered_observed_seq == key_counts[man_idx].last_ingress_seq.
                let batch_slot = find_baseline_batch_slot(&baselines, man_idx)?;
                if batch_slot < params.anchor_slot {
                    if actual_digest != expected_digest {
                        return Err(PublicationError::InvalidAccountRecord {
                            key: params.manifest[man_idx].key,
                            reason: "changed account record does not match verified completion delta",
                        });
                    }
                } else if actual_digest != expected_digest {
                    let (rec, _) = accounts.record_and_data(man_idx);
                    if rec.source_kind != AccountSourceKind::FinalizedRpc
                        || rec.baseline_observed_slot != params.anchor_slot
                        || rec.baseline_observed_bank_id != params.anchor_bank_id
                        || rec.covered_observed_seq != params.key_counts[man_idx].last_ingress_seq
                    {
                        return Err(PublicationError::InvalidAccountRecord {
                            key: params.manifest[man_idx].key,
                            reason: "changed account record does not match verified completion delta",
                        });
                    }
                }
            }
            CompletionKind::DeltaProof => {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "DeltaProof cannot be published standalone",
                });
            }
        }
    }

    // N1-01: bind Descendant unchanged accounts strictly to the direct parent publication's
    // verified account certificates, and narrow the synthetic zero-write Clock exemption to
    // `last_write_slot == bank.slot && last_write_bank_id == bank.bank_id`.
    match params.completion.kind {
        CompletionKind::BootstrapRoot => {
            if params.parent.is_some() {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "BootstrapRoot must not supply parent publication binding",
                });
            }
        }
        CompletionKind::Descendant => {
            let Some(parent) = params.parent else {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "Descendant requires verified parent publication binding",
                });
            };
            let expected_epoch_key = EpochKey {
                schema_id: schema_id(),
                source_digest: domain_hash("source", &encode_source(params.source)),
                coverage_epoch: params.coverage_epoch,
                manifest_digest,
                limits_digest: hash_limits(params.limits),
                activation_slot_exclusive: params.activation_slot_exclusive,
                activation_seq: params.activation_seq,
                registration_request_id: params.registration_request_id,
                anchor_slot: params.anchor_slot,
                anchor_bank_id: params.anchor_bank_id,
                anchor_last_blockhash: params.anchor_last_blockhash,
            };
            parent.epoch_key.check_matches(&expected_epoch_key)?;
            let expected_gen = parent
                .generation
                .checked_add(1)
                .ok_or(PublicationError::ArithmeticOverflow { context: "parent_generation" })?;
            if params.generation != expected_gen {
                return Err(PublicationError::GenerationMismatch {
                    expected: expected_gen,
                    actual: params.generation,
                });
            }
            if parent.publication_id != params.completion.parent_publication_id {
                return Err(PublicationError::PublicationIdMismatch);
            }
            if parent.bank_slot != params.bank.parent_slot
                || parent.bank_id != params.bank.parent_bank_id
                || parent.bank_last_blockhash != params.bank.parent_last_blockhash
            {
                return Err(PublicationError::InvalidBankRecord {
                    reason: "Descendant parent bank identity does not match verified parent publication",
                });
            }
            if parent.canonical_account_headers.len() != n {
                return Err(PublicationError::InvalidLength {
                    section: "parent_accounts",
                    expected: n as u64,
                    actual: parent.canonical_account_headers.len() as u64,
                });
            }

            for (i, kc) in params.key_counts.iter().enumerate() {
                if kc.admitted == 0 {
                    let (rec, _) = accounts.record_and_data(i);
                    if rec.key == CLOCK_SYSVAR_KEY {
                        // In real Solana banks Clock is written every bank and bound via
                        // `bound_changed_accounts`. Narrow the synthetic zero-write exemption to
                        // exactly `CommittedStore` at `last_write_slot == bank.slot` and
                        // `last_write_bank_id == bank.bank_id` (N1-01).
                        if rec.source_kind != AccountSourceKind::CommittedStore
                            || rec.last_write_slot != params.bank.slot
                            || rec.last_write_bank_id != params.bank.bank_id
                        {
                            return Err(PublicationError::InvalidAccountRecord {
                                key: rec.key,
                                reason: "unchanged Clock account in Descendant must have last_write_slot == bank.slot and last_write_bank_id == bank.bank_id",
                            });
                        }
                    } else {
                        // Unchanged non-Clock key must match the direct parent publication's
                        // canonical Account256 header byte-for-byte (which includes data_len,
                        // data_sha256, covered_observed_seq, and all provenance/metadata fields).
                        if planned_account_headers[i] != parent.canonical_account_headers[i] {
                            return Err(PublicationError::InvalidAccountRecord {
                                key: rec.key,
                                reason: "unchanged Descendant account does not match direct parent publication",
                            });
                        }
                        match rec.source_kind {
                            AccountSourceKind::CommittedStore => {
                                if rec.last_write_slot > params.bank.parent_slot
                                    || rec.last_write_slot >= params.bank.slot
                                {
                                    return Err(PublicationError::InvalidAccountRecord {
                                        key: rec.key,
                                        reason: "unchanged Descendant account has last_write_slot after parent_slot",
                                    });
                                }
                            }
                            AccountSourceKind::FinalizedRpc => {
                                if rec.baseline_observed_slot > params.anchor_slot {
                                    return Err(PublicationError::InvalidAccountRecord {
                                        key: rec.key,
                                        reason: "unchanged Descendant FinalizedRpc account observed after anchor_slot",
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        CompletionKind::DeltaProof => {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "DeltaProof cannot be published standalone",
            });
        }
    }

    let n_u32 = usize_to_u32(n, "key_count")?;
    let b_u32 = usize_to_u32(b, "baseline_count")?;

    // Compute section offsets.
    let accounts_offset = MANIFEST_OFFSET
        .checked_add(
            (n as u64)
                .checked_mul(MANIFEST_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_offset" })?;
    let key_counts_offset = accounts_offset
        .checked_add(
            (n as u64)
                .checked_mul(ACCOUNT_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_offset" })?;
    let baseline_offset = key_counts_offset
        .checked_add(
            (n as u64)
                .checked_mul(KEY_COUNT_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_offset" })?;
    let baseline_end = baseline_offset
        .checked_add(
            (b as u64)
                .checked_mul(BASELINE_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?;
    let blob_offset = align64(baseline_end)?;

    // Encode PathProof if BootstrapRoot.
    let (path_bytes, norm_node_count) = match params.completion.kind {
        CompletionKind::BootstrapRoot => {
            let Some(path) = params.path_proof else {
                return Err(PublicationError::InvalidPathProof {
                    reason: "BootstrapRoot requires PathProof",
                });
            };
            let encoded = encode_path_proof(path)?;
            let node_count = usize_to_u32(path.nodes.len(), "normalization_node_count")?;
            (Some(encoded), node_count)
        }
        CompletionKind::Descendant => {
            if params.path_proof.is_some() {
                return Err(PublicationError::InvalidPathProof {
                    reason: "Descendant must not include PathProof",
                });
            }
            (None, 0)
        }
        CompletionKind::DeltaProof => {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "DeltaProof cannot be published standalone",
            });
        }
    };

    // Plan canonical blob offsets (relocating baselines from align64(after_accounts_cursor)).
    let mut planned_account_offsets = Vec::new();
    planned_account_offsets.try_reserve_exact(n).map_err(|_| PublicationError::ResourceLimit {
        resource: "planned_account_offsets_alloc",
        current: n as u64,
        limit: params.limits.manifest_keys,
    })?;
    let mut cursor = blob_offset;
    for i in 0..n {
        let (rec, _) = accounts.record_and_data(i);
        if rec.data_len == 0 {
            planned_account_offsets.push(0);
        } else {
            let off = align64(cursor)?;
            planned_account_offsets.push(off);
            cursor = off
                .checked_add(rec.data_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_account_end" })?;
        }
    }

    let mut planned_baseline_offsets = Vec::new();
    planned_baseline_offsets.try_reserve_exact(b).map_err(|_| PublicationError::ResourceLimit {
        resource: "planned_baseline_offsets_alloc",
        current: b as u64,
        limit: params.limits.manifest_keys,
    })?;
    match &baselines {
        BaselineInputSource::Shared(frozen) => {
            let base = align64(cursor)?;
            for entry in &frozen.batches {
                let req_off = base
                    .checked_add(entry.rel_request_offset)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "blob_req_reloc" })?;
                let resp_off = base
                    .checked_add(entry.rel_response_offset)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "blob_resp_reloc" })?;
                planned_baseline_offsets.push((req_off, resp_off));
            }
            cursor = base
                .checked_add(frozen.total_rel_blob_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_baseline_end" })?;
        }
        BaselineInputSource::Owned(owned) => {
            for bl in owned {
                let req_off = align64(cursor)?;
                cursor = req_off
                    .checked_add(bl.record.request_len)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "blob_req_end" })?;
                let resp_off = align64(cursor)?;
                cursor = resp_off
                    .checked_add(bl.record.response_len)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "blob_resp_end" })?;
                planned_baseline_offsets.push((req_off, resp_off));
            }
        }
    }

    let (norm_path_offset, norm_path_len) = if let Some(ref pb) = path_bytes {
        let off = align64(cursor)?;
        let len = usize_to_u64(pb.len(), "norm_path_len")?;
        cursor = off
            .checked_add(len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "blob_path_end" })?;
        (off, len)
    } else {
        (0, 0)
    };

    let blob_len = cursor
        .checked_sub(blob_offset)
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_len" })?;
    let file_len = align4096(cursor)?;
    if file_len > params.limits.publication_file_bytes {
        return Err(PublicationError::ResourceLimit {
            resource: "publication_file_bytes",
            current: file_len,
            limit: params.limits.publication_file_bytes,
        });
    }

    // Stream account_map_digest directly from pre-encoded zero-offset canonical headers + data.
    let account_map_digest = {
        let mut total_map_len: u64 = 8;
        for i in 0..n {
            let (_, data) = accounts.record_and_data(i);
            let data_len = usize_to_u64(data.len(), "account_map_data_len")?;
            let framed_len = (8u64 + ACCOUNT_STRIDE as u64).checked_add(data_len).ok_or(
                PublicationError::ArithmeticOverflow { context: "account_map_framed_len" },
            )?;
            total_map_len = total_map_len
                .checked_add(framed_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "account_map_total_len" })?;
        }
        let mut hasher = DomainHasher::new("account-map", total_map_len);
        let n_u64 = usize_to_u64(n, "account_map_len")?;
        hasher.update(&n_u64.to_le_bytes())?;
        for (i, hdr) in planned_account_headers.iter().enumerate() {
            let (_, data) = accounts.record_and_data(i);
            hasher.update_framed_parts(&[hdr.as_slice(), data])?;
        }
        hasher.finalize()?
    };

    let (clock_rec, clock_data) = accounts.record_and_data(clock_idx);
    let clock_account_digest = compute_canonical_account_digest_parts(clock_rec, clock_data)?;

    let limits_bytes = encode_limits_bytes(params.limits);
    let limits_digest = domain_hash("limits", &limits_bytes);

    let mut coverage = CoverageRecord {
        coverage_epoch: params.coverage_epoch,
        activation_slot_exclusive: params.activation_slot_exclusive,
        activation_seq: params.activation_seq,
        registration_request_id: params.registration_request_id,
        manifest_digest,
        ack_digest: [0u8; 32],
        limits_digest,
        baseline_digest,
        schema_id: schema_id(),
        key_count: n_u32,
        baseline_count: b_u32,
        flags: params.coverage_flags,
        anchor_slot: params.anchor_slot,
        anchor_bank_id: params.anchor_bank_id,
        anchor_last_blockhash: params.anchor_last_blockhash,
    };
    coverage.ack_digest = compute_ack_digest(params.source, params.limits, &coverage);

    let (normalization_path_digest, baseline_root_digest, parent_publication_id) =
        match params.completion.kind {
            CompletionKind::BootstrapRoot => {
                let pb = path_bytes.as_deref().unwrap_or(&[]);
                let path_digest = domain_hash("path", pb);
                let br_digest =
                    hash_baseline_root(&baseline_digest, &path_digest, &account_map_digest);
                (path_digest, br_digest, [0u8; 32])
            }
            CompletionKind::Descendant => {
                ([0u8; 32], [0u8; 32], params.completion.parent_publication_id)
            }
            CompletionKind::DeltaProof => {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "DeltaProof cannot be published standalone",
                });
            }
        };

    let vc = params.completion;
    let completion = CompletionRecord {
        kind: vc.kind,
        checks: vc.checks,
        account_fence_seq: vc.account_fence_seq,
        admitted_account_callbacks: vc.admitted_account_callbacks,
        retained_account_callbacks: vc.retained_account_callbacks,
        signed_callbacks: vc.signed_callbacks,
        null_callbacks: vc.null_callbacks,
        expected_transactions: vc.expected_transactions,
        observed_transactions: vc.observed_transactions,
        expected_entries: vc.expected_entries,
        observed_entries: vc.observed_entries,
        first_account_seq: vc.first_account_seq,
        last_account_seq: vc.last_account_seq,
        distinct_changed_keys: vc.distinct_changed_keys,
        duplicate_account_callbacks: vc.duplicate_account_callbacks,
        parent_publication_id,
        baseline_root_digest,
        key_counts_digest: vc.key_counts_digest,
        account_events_digest: vc.account_events_digest,
        transactions_digest: vc.transactions_digest,
        entries_digest: vc.entries_digest,
        delta_digest: vc.delta_digest,
        blockmeta_digest: vc.blockmeta_digest,
        processed_digest: vc.processed_digest,
        footer_digest: vc.footer_digest,
        normalization_path_digest,
        first_account_mono_ns: vc.first_account_mono_ns,
        last_account_mono_ns: vc.last_account_mono_ns,
        seal_mono_ns: vc.seal_mono_ns,
        error_code: 0,
        flags: vc.flags,
    };

    let source_bytes = encode_source(params.source);
    let coverage_bytes = encode_coverage(&coverage);
    let completion_bytes = encode_completion(&completion);

    let mut publication = PublicationRecord {
        generation: params.generation,
        source_digest: domain_hash("source", &source_bytes),
        coverage_digest: domain_hash("coverage", &coverage_bytes),
        bank_record_digest: domain_hash("bank", &bank_bytes),
        completion_digest: domain_hash("completion", &completion_bytes),
        account_map_digest,
        clock_account_digest,
        published_mono_ns: params.published_mono_ns,
        publish_ingress_high_seq: params.publish_ingress_high_seq,
        revocation_epoch: params.revocation_epoch,
        publication_id: [0u8; 32],
    };
    let mut pub_bytes = encode_publication(&publication);
    publication.publication_id = domain_hash("publication", &pub_bytes[0..224]);
    pub_bytes[224..256].copy_from_slice(&publication.publication_id);

    // C5 append-only writer: reserve exact 4096-aligned capacity and zero ONLY alignment gaps
    // and trailing page padding, never pre-zeroing the entire payload buffer.
    let file_len_usize = u64_to_usize(file_len, "file_len")?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(file_len_usize).map_err(|_| PublicationError::ResourceLimit {
        resource: "publication_encode_alloc",
        current: file_len,
        limit: params.limits.publication_file_bytes,
    })?;

    // Header placeholder (256 bytes); written once after body verification and body_sha256.
    buf.extend_from_slice(&[0u8; GEN_HEADER_LEN]);
    buf.extend_from_slice(&pub_bytes);
    buf.extend_from_slice(&source_bytes);
    buf.extend_from_slice(&coverage_bytes);
    buf.extend_from_slice(&bank_bytes);
    buf.extend_from_slice(&completion_bytes);
    buf.extend_from_slice(&limits_bytes);

    for entry in params.manifest {
        buf.extend_from_slice(&encode_manifest_entry(entry));
    }
    for i in 0..n {
        let mut hdr = planned_account_headers[i];
        hdr[80..88].copy_from_slice(&planned_account_offsets[i].to_le_bytes());
        buf.extend_from_slice(&hdr);
    }
    for kc in params.key_counts {
        buf.extend_from_slice(&encode_key_count_record(kc));
    }
    for i in 0..b {
        let mut hdr = planned_baseline_headers[i];
        let (req_off, resp_off) = planned_baseline_offsets[i];
        hdr[32..40].copy_from_slice(&req_off.to_le_bytes());
        hdr[48..56].copy_from_slice(&resp_off.to_le_bytes());
        buf.extend_from_slice(&hdr);
    }

    append_zero_padding(&mut buf, blob_offset, "blob_offset")?;
    for (i, &acc_off) in planned_account_offsets.iter().enumerate() {
        let (_, data) = accounts.record_and_data(i);
        if !data.is_empty() {
            append_zero_padding(&mut buf, acc_off, "account_data")?;
            buf.extend_from_slice(data);
        }
    }
    for (i, &(req_off, resp_off)) in planned_baseline_offsets.iter().enumerate() {
        let (_, raw_req, raw_resp) = baselines.record_and_raw(i);
        append_zero_padding(&mut buf, req_off, "baseline_request")?;
        buf.extend_from_slice(raw_req);
        append_zero_padding(&mut buf, resp_off, "baseline_response")?;
        buf.extend_from_slice(raw_resp);
    }
    if let Some(ref pb) = path_bytes {
        append_zero_padding(&mut buf, norm_path_offset, "normalization_path")?;
        buf.extend_from_slice(pb);
    }
    append_zero_padding(&mut buf, file_len, "file_tail")?;

    // Optional test-only mutation hook fired strictly BEFORE C4 output-buffer verification and
    // before computing body_sha256 / header_sha256, ensuring every corruption is caught by the
    // equivalence verifier even when outer header/body digests are freshly computed.
    #[cfg(any(test, feature = "test-util"))]
    if let Some(hook) = mutate_body {
        hook(&mut buf);
    }

    // -----------------------------------------------------------------------
    // C4 Phase 3: Equivalence proof over the ACTUAL output buffer `buf` (§b.3).
    // -----------------------------------------------------------------------
    if buf.len() != file_len_usize {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: file_len,
            actual: usize_to_u64(buf.len(), "actual_file_len")?,
        });
    }

    let pub_slice =
        slice_range(&buf, PUBLICATION_OFFSET, PUBLICATION_RECORD_LEN as u64, "publication")?;
    let src_slice = slice_range(&buf, SOURCE_OFFSET, SOURCE_RECORD_LEN as u64, "source")?;
    let cov_slice = slice_range(&buf, COVERAGE_OFFSET, COVERAGE_RECORD_LEN as u64, "coverage")?;
    let bank_slice = slice_range(&buf, BANK_OFFSET, BANK_RECORD_LEN as u64, "bank")?;
    let comp_slice =
        slice_range(&buf, COMPLETION_OFFSET, COMPLETION_RECORD_LEN as u64, "completion")?;
    let lim_slice = slice_range(&buf, LIMITS_OFFSET, LIMITS_RECORD_LEN as u64, "limits")?;

    let v_limits = decode_limits(lim_slice)?;
    v_limits.validate()?;
    if v_limits != *params.limits {
        return Err(PublicationError::DigestMismatch { section: "limits" });
    }
    if file_len > v_limits.publication_file_bytes {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: v_limits.publication_file_bytes,
            actual: file_len,
        });
    }
    if u64::from(n_u32) > v_limits.manifest_keys {
        return Err(PublicationError::InvalidLength {
            section: "key_count",
            expected: v_limits.manifest_keys,
            actual: u64::from(n_u32),
        });
    }

    let v_source = decode_source(src_slice)?;
    let v_coverage = decode_coverage(cov_slice)?;
    let v_bank = decode_bank(bank_slice, true)?;
    let v_completion = decode_completion(comp_slice, false)?;
    let v_publication = decode_publication(pub_slice)?;

    if v_source != *params.source {
        return Err(PublicationError::SourceMismatch);
    }
    if v_coverage != coverage {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "encoded coverage record mismatch with encoding plan",
        });
    }
    if v_bank != *params.bank {
        return Err(PublicationError::InvalidBankRecord {
            reason: "encoded bank record mismatch with encoding plan",
        });
    }
    if v_completion != completion {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "encoded completion record mismatch with encoding plan",
        });
    }
    if v_publication != publication || v_publication.generation != params.generation {
        return Err(PublicationError::GenerationMismatch {
            expected: params.generation,
            actual: v_publication.generation,
        });
    }

    let expected_schema = schema_id();
    if v_coverage.schema_id != expected_schema {
        return Err(PublicationError::UnsupportedSchema {
            expected: expected_schema,
            actual: v_coverage.schema_id,
        });
    }
    if v_coverage.coverage_epoch == 0 {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "coverage_epoch must be >= 1",
        });
    }
    if v_coverage.key_count != n_u32 {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "coverage key_count mismatch with header",
        });
    }
    if v_coverage.baseline_count != b_u32 {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "coverage baseline_count mismatch with header",
        });
    }
    if v_coverage.flags != COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP {
        return Err(PublicationError::UnknownFlags {
            section: "coverage",
            flags: v_coverage.flags,
        });
    }
    if v_coverage.anchor_slot <= v_coverage.activation_slot_exclusive {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "anchor_slot must be strictly greater than activation_slot_exclusive",
        });
    }
    if b == 0 || b > n {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline_count must be in 1..=key_count",
        });
    }

    let man_len = (n as u64)
        .checked_mul(MANIFEST_STRIDE as u64)
        .ok_or(PublicationError::ArithmeticOverflow { context: "manifest_table_len" })?;
    let man_slice = slice_range(&buf, MANIFEST_OFFSET, man_len, "manifest")?;
    let v_manifest = decode_manifest_table(man_slice, n, &v_limits)?;
    if compute_manifest_digest(&v_manifest)? != v_coverage.manifest_digest {
        return Err(PublicationError::DigestMismatch { section: "manifest" });
    }
    if domain_hash("limits", lim_slice) != v_coverage.limits_digest {
        return Err(PublicationError::DigestMismatch { section: "limits" });
    }
    if compute_ack_digest(&v_source, &v_limits, &v_coverage) != v_coverage.ack_digest {
        return Err(PublicationError::DigestMismatch { section: "ack" });
    }

    let acc_len = (n as u64)
        .checked_mul(ACCOUNT_STRIDE as u64)
        .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_table_len" })?;
    let acc_slice = slice_range(&buf, accounts_offset, acc_len, "accounts")?;
    let blob_start = blob_offset;
    let blob_end = blob_start
        .checked_add(blob_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_end" })?;
    if blob_end > file_len {
        return Err(PublicationError::InvalidLength {
            section: "blob_len",
            expected: file_len.saturating_sub(blob_start),
            actual: blob_len,
        });
    }

    let mut v_cursor = blob_start;
    let mut v_total_account_data_len: u64 = 0;
    let mut v_clock_rec: Option<(AccountRecord, &[u8])> = None;

    for i in 0..n {
        let entry_slice = &acc_slice[i * ACCOUNT_STRIDE..(i + 1) * ACCOUNT_STRIDE];
        let rec = decode_account_record(entry_slice)?;
        if rec.key != v_manifest[i].key {
            return Err(PublicationError::KeyMismatch { section: "account", index: i });
        }
        validate_account_semantics(&rec, &v_manifest[i], &v_limits)?;

        // Prove zero-offset canonical Account256 in `buf` matches the exact verified header
        // whose `data_sha256` was certified and which was hashed into `account_map_digest`.
        if encode_canonical_account_header(&rec) != planned_account_headers[i] {
            return Err(PublicationError::DigestMismatch { section: "account_map" });
        }

        let (_, planned_data) = accounts.record_and_data(i);
        let raw_slice: &[u8] = if rec.data_len == 0 {
            if rec.data_offset != 0 {
                return Err(PublicationError::InvalidOffset {
                    section: "account_data",
                    expected: 0,
                    actual: rec.data_offset,
                });
            }
            if rec.data_sha256 != EMPTY_DATA_SHA256 {
                return Err(PublicationError::DigestMismatch { section: "account_data" });
            }
            if !planned_data.is_empty() {
                return Err(PublicationError::DigestMismatch { section: "account_data" });
            }
            &[]
        } else {
            let raw = take_canonical_blob_slice(
                &buf,
                &mut v_cursor,
                blob_start,
                blob_end,
                rec.data_offset,
                rec.data_len,
                "account_data",
            )?;
            if raw != planned_data {
                return Err(PublicationError::DigestMismatch { section: "account_data" });
            }
            raw
        };

        v_total_account_data_len = v_total_account_data_len
            .checked_add(rec.data_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "total_account_data_len" })?;
        if rec.key == CLOCK_SYSVAR_KEY {
            v_clock_rec = Some((rec, raw_slice));
        }
    }

    if v_total_account_data_len != total_account_data_len {
        return Err(PublicationError::InvalidLength {
            section: "total_account_data_len",
            expected: total_account_data_len,
            actual: v_total_account_data_len,
        });
    }

    let (buf_clock_rec, buf_clock_raw) =
        v_clock_rec.ok_or(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar key is missing from manifest/accounts",
        })?;
    let v_clock = validate_clock_account_parts(&buf_clock_rec, buf_clock_raw, v_bank.slot)?;
    let v_clock_digest = compute_canonical_account_digest_parts(&buf_clock_rec, buf_clock_raw)?;

    let kc_len = (n as u64)
        .checked_mul(KEY_COUNT_STRIDE as u64)
        .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_table_len" })?;
    let kc_slice = slice_range(&buf, key_counts_offset, kc_len, "key_counts")?;
    let v_key_counts = decode_key_counts_table(kc_slice, &v_manifest)?;
    validate_completion_counts(&v_completion, &v_key_counts, &v_limits)?;
    if v_completion.key_counts_digest != compute_key_counts_digest(&v_key_counts)? {
        return Err(PublicationError::DigestMismatch { section: "key_counts" });
    }

    let base_len = (b as u64)
        .checked_mul(BASELINE_STRIDE as u64)
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_table_len" })?;
    let base_slice = slice_range(&buf, baseline_offset, base_len, "baselines")?;
    let mut v_expected_first: u32 = 0;
    let mut v_total_baseline_raw: u64 = 0;

    for i in 0..b {
        let entry_slice = &base_slice[i * BASELINE_STRIDE..(i + 1) * BASELINE_STRIDE];
        let rec = decode_baseline_record(entry_slice)?;
        if rec.batch_id != i as u64 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "batch_id must be contiguous starting at 0",
            });
        }
        if rec.first_key_index != v_expected_first || rec.key_count == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline batch key range must be contiguous and non-empty",
            });
        }
        v_expected_first = v_expected_first
            .checked_add(rec.key_count)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
        if rec.context_slot <= v_coverage.activation_slot_exclusive
            || rec.context_slot > v_coverage.anchor_slot
        {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline context_slot outside (activation_slot_exclusive, anchor_slot]",
            });
        }
        if rec.request_len == 0 || rec.response_len == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline raw request and response must be non-empty",
            });
        }

        let mut zero_rec = rec;
        zero_rec.request_offset = 0;
        zero_rec.response_offset = 0;
        if encode_baseline_record(&zero_rec) != planned_baseline_headers[i] {
            return Err(PublicationError::DigestMismatch { section: "baselines" });
        }

        let (_, planned_req, planned_resp) = baselines.record_and_raw(i);
        let raw_req = take_canonical_blob_slice(
            &buf,
            &mut v_cursor,
            blob_start,
            blob_end,
            rec.request_offset,
            rec.request_len,
            "baseline_request",
        )?;
        if raw_req != planned_req {
            return Err(PublicationError::DigestMismatch { section: "baseline_request" });
        }
        let raw_resp = take_canonical_blob_slice(
            &buf,
            &mut v_cursor,
            blob_start,
            blob_end,
            rec.response_offset,
            rec.response_len,
            "baseline_response",
        )?;
        if raw_resp != planned_resp {
            return Err(PublicationError::DigestMismatch { section: "baseline_response" });
        }

        let batch_raw = rec
            .request_len
            .checked_add(rec.response_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        v_total_baseline_raw = v_total_baseline_raw
            .checked_add(batch_raw)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
        if v_total_baseline_raw > v_limits.baseline_raw_bytes {
            return Err(PublicationError::InvalidLength {
                section: "baseline_raw_bytes",
                expected: v_limits.baseline_raw_bytes,
                actual: v_total_baseline_raw,
            });
        }
    }

    if v_expected_first != n_u32 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline batches do not cover exact manifest key set",
        });
    }
    if v_coverage.baseline_digest != baseline_digest {
        return Err(PublicationError::DigestMismatch { section: "baselines" });
    }

    let v_path_proof = match v_completion.kind {
        CompletionKind::BootstrapRoot => {
            if v_bank.slot != v_coverage.anchor_slot
                || v_bank.bank_id != v_coverage.anchor_bank_id
                || v_bank.last_blockhash != v_coverage.anchor_last_blockhash
            {
                return Err(PublicationError::InvalidCoverageRecord {
                    reason: "BootstrapRoot bank must match coverage anchor",
                });
            }
            if norm_path_len < 8 {
                return Err(PublicationError::InvalidPathProof {
                    reason: "BootstrapRoot must include PathProof bytes",
                });
            }
            let path_raw = take_canonical_blob_slice(
                &buf,
                &mut v_cursor,
                blob_start,
                blob_end,
                norm_path_offset,
                norm_path_len,
                "normalization_path",
            )?;
            let decoded_path = decode_and_validate_path_proof(
                path_raw,
                norm_node_count,
                &v_manifest,
                &v_limits,
                &v_bank,
                &v_completion,
            )?;
            let calc_path_digest = domain_hash("path", path_raw);
            if v_completion.normalization_path_digest != calc_path_digest {
                return Err(PublicationError::DigestMismatch { section: "normalization_path" });
            }
            let calc_br = hash_baseline_root(
                &v_coverage.baseline_digest,
                &calc_path_digest,
                &account_map_digest,
            );
            if v_completion.baseline_root_digest != calc_br {
                return Err(PublicationError::DigestMismatch { section: "baseline_root" });
            }
            Some(decoded_path)
        }
        CompletionKind::Descendant => {
            if norm_path_offset != 0 || norm_path_len != 0 || norm_node_count != 0 {
                return Err(PublicationError::InvalidPathProof {
                    reason: "Descendant must have zero normalization path header fields",
                });
            }
            if v_bank.slot <= v_coverage.anchor_slot {
                return Err(PublicationError::InvalidBankRecord {
                    reason: "Descendant bank.slot must be > coverage.anchor_slot",
                });
            }
            None
        }
        CompletionKind::DeltaProof => {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "DeltaProof cannot be published standalone",
            });
        }
    };

    if v_cursor != blob_end {
        return Err(PublicationError::InvalidLength {
            section: "blob_len",
            expected: v_cursor.saturating_sub(blob_start),
            actual: blob_len,
        });
    }
    let blob_end_usize = u64_to_usize(blob_end, "blob_end")?;
    if !is_all_zero(&buf[blob_end_usize..]) {
        return Err(PublicationError::NonZeroPadding { section: "file_tail" });
    }

    if v_completion.blockmeta_digest
        != hash_blockmeta(
            &v_bank,
            v_completion.expected_transactions,
            v_completion.expected_entries,
        )
    {
        return Err(PublicationError::DigestMismatch { section: "blockmeta" });
    }
    if v_completion.processed_digest != hash_processed(&v_bank) {
        return Err(PublicationError::DigestMismatch { section: "processed" });
    }
    if v_completion.footer_digest != v_bank.footer_digest {
        return Err(PublicationError::DigestMismatch { section: "footer" });
    }

    if v_publication.source_digest != domain_hash("source", src_slice) {
        return Err(PublicationError::DigestMismatch { section: "source" });
    }
    if v_publication.coverage_digest != domain_hash("coverage", cov_slice) {
        return Err(PublicationError::DigestMismatch { section: "coverage" });
    }
    if v_publication.bank_record_digest != domain_hash("bank", bank_slice) {
        return Err(PublicationError::DigestMismatch { section: "bank" });
    }
    if v_publication.completion_digest != domain_hash("completion", comp_slice) {
        return Err(PublicationError::DigestMismatch { section: "completion" });
    }
    if v_publication.account_map_digest != account_map_digest {
        return Err(PublicationError::DigestMismatch { section: "account_map" });
    }
    if v_publication.clock_account_digest != v_clock_digest {
        return Err(PublicationError::DigestMismatch { section: "clock_account" });
    }
    if v_publication.publication_id != domain_hash("publication", &pub_slice[0..224]) {
        return Err(PublicationError::DigestMismatch { section: "publication_id" });
    }

    // Body is now proven valid and will never be mutated again. Hash the actual body slice once,
    // seal GenerationHeader, and re-decode/validate the header before returning.
    let body_sha256 = raw_sha256(&buf[GEN_HEADER_LEN..]);
    let mut header = GenerationHeader {
        magic: PAGE_MAGIC,
        major: FORMAT_MAJOR,
        minor: FORMAT_MINOR,
        header_len: GEN_HEADER_LEN as u32,
        file_len,
        publication_offset: PUBLICATION_OFFSET,
        source_offset: SOURCE_OFFSET,
        coverage_offset: COVERAGE_OFFSET,
        bank_offset: BANK_OFFSET,
        completion_offset: COMPLETION_OFFSET,
        limits_offset: LIMITS_OFFSET,
        manifest_offset: MANIFEST_OFFSET,
        accounts_offset,
        key_counts_offset,
        baseline_offset,
        blob_offset,
        blob_len,
        key_count: n_u32,
        baseline_count: b_u32,
        account_stride: ACCOUNT_STRIDE as u32,
        manifest_stride: MANIFEST_STRIDE as u32,
        key_count_stride: KEY_COUNT_STRIDE as u32,
        baseline_stride: BASELINE_STRIDE as u32,
        generation: params.generation,
        total_account_data_len: v_total_account_data_len,
        body_sha256,
        header_sha256: [0u8; 32],
        normalization_path_offset: norm_path_offset,
        normalization_path_len: norm_path_len,
        normalization_node_count: norm_node_count,
    };
    let mut header_bytes = encode_header(&header);
    header.header_sha256 = compute_header_sha256(&header_bytes);
    header_bytes[192..224].copy_from_slice(&header.header_sha256);
    buf[..GEN_HEADER_LEN].copy_from_slice(&header_bytes);

    // Re-read and verify GenerationHeader directly from `buf[..GEN_HEADER_LEN]`.
    let v_header = decode_header(&buf[..GEN_HEADER_LEN])?;
    validate_header_layout(&v_header, buf.len())?;
    if v_header.header_sha256 != compute_header_sha256(&buf[..GEN_HEADER_LEN]) {
        return Err(PublicationError::DigestMismatch { section: "header" });
    }
    if v_header.body_sha256 != body_sha256 {
        return Err(PublicationError::DigestMismatch { section: "body" });
    }
    if v_header.generation != v_publication.generation
        || v_header.total_account_data_len != v_total_account_data_len
    {
        return Err(PublicationError::InvalidHeaderField { field: "generation_or_total_len" });
    }

    let identity = PublicationIdentity {
        schema_id: v_coverage.schema_id,
        source_uuid: v_source.source_uuid,
        coverage_epoch: v_coverage.coverage_epoch,
        generation: v_publication.generation,
        publication_id: v_publication.publication_id,
    };

    let v_accounts = accounts.into_validated_accounts(&planned_account_offsets)?;
    let v_baselines = baselines.into_validated_baselines(&planned_baseline_offsets)?;

    let validated = ValidatedPage {
        header: v_header,
        identity,
        publication: v_publication,
        source: v_source,
        coverage: v_coverage,
        bank: v_bank,
        completion: v_completion,
        limits: v_limits,
        manifest: v_manifest,
        accounts: v_accounts,
        key_counts: v_key_counts,
        baselines: v_baselines,
        path_proof: v_path_proof,
        clock: v_clock,
    };

    Ok((buf, validated))
}

// ---------------------------------------------------------------------------
// Standalone record encoders / decoders (used by golden tests, IPC, and full decode)
// ---------------------------------------------------------------------------

/// Encodes a 256-byte `GenerationHeader` without mutating `header_sha256`.
#[must_use]
pub fn encode_header(h: &GenerationHeader) -> [u8; GEN_HEADER_LEN] {
    let mut out = [0u8; GEN_HEADER_LEN];
    out[0..8].copy_from_slice(&h.magic);
    out[8..10].copy_from_slice(&h.major.to_le_bytes());
    out[10..12].copy_from_slice(&h.minor.to_le_bytes());
    out[12..16].copy_from_slice(&h.header_len.to_le_bytes());
    out[16..24].copy_from_slice(&h.file_len.to_le_bytes());
    out[24..32].copy_from_slice(&h.publication_offset.to_le_bytes());
    out[32..40].copy_from_slice(&h.source_offset.to_le_bytes());
    out[40..48].copy_from_slice(&h.coverage_offset.to_le_bytes());
    out[48..56].copy_from_slice(&h.bank_offset.to_le_bytes());
    out[56..64].copy_from_slice(&h.completion_offset.to_le_bytes());
    out[64..72].copy_from_slice(&h.limits_offset.to_le_bytes());
    out[72..80].copy_from_slice(&h.manifest_offset.to_le_bytes());
    out[80..88].copy_from_slice(&h.accounts_offset.to_le_bytes());
    out[88..96].copy_from_slice(&h.key_counts_offset.to_le_bytes());
    out[96..104].copy_from_slice(&h.baseline_offset.to_le_bytes());
    out[104..112].copy_from_slice(&h.blob_offset.to_le_bytes());
    out[112..120].copy_from_slice(&h.blob_len.to_le_bytes());
    out[120..124].copy_from_slice(&h.key_count.to_le_bytes());
    out[124..128].copy_from_slice(&h.baseline_count.to_le_bytes());
    out[128..132].copy_from_slice(&h.account_stride.to_le_bytes());
    out[132..136].copy_from_slice(&h.manifest_stride.to_le_bytes());
    out[136..140].copy_from_slice(&h.key_count_stride.to_le_bytes());
    out[140..144].copy_from_slice(&h.baseline_stride.to_le_bytes());
    out[144..152].copy_from_slice(&h.generation.to_le_bytes());
    out[152..160].copy_from_slice(&h.total_account_data_len.to_le_bytes());
    out[160..192].copy_from_slice(&h.body_sha256);
    out[192..224].copy_from_slice(&h.header_sha256);
    out[224..232].copy_from_slice(&h.normalization_path_offset.to_le_bytes());
    out[232..240].copy_from_slice(&h.normalization_path_len.to_le_bytes());
    out[240..244].copy_from_slice(&h.normalization_node_count.to_le_bytes());
    out
}

/// Computes `SHA256(header[0..256] with bytes [192..224] zeroed)`.
#[must_use]
pub fn compute_header_sha256(header_bytes: &[u8]) -> [u8; 32] {
    let mut copy = [0u8; GEN_HEADER_LEN];
    let copy_len = header_bytes.len().min(GEN_HEADER_LEN);
    copy[..copy_len].copy_from_slice(&header_bytes[..copy_len]);
    copy[192..224].fill(0);
    raw_sha256(&copy)
}

/// Decodes and checks magic/version/reserved/strides on a 256-byte `GenerationHeader`.
pub fn decode_header(bytes: &[u8]) -> Result<GenerationHeader, PublicationError> {
    if bytes.len() < GEN_HEADER_LEN {
        return Err(PublicationError::TruncatedInput {
            expected: GEN_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    let magic = read_array::<8>(bytes, 0)?;
    let major = read_u16(bytes, 8)?;
    let minor = read_u16(bytes, 10)?;
    if magic != PAGE_MAGIC || major != FORMAT_MAJOR || minor != FORMAT_MINOR {
        return Err(PublicationError::UnsupportedFormat { magic, major, minor });
    }
    let header_len = read_u32(bytes, 12)?;
    if header_len != GEN_HEADER_LEN as u32 {
        return Err(PublicationError::InvalidHeaderField { field: "header_len" });
    }
    if !is_all_zero(&bytes[244..256]) {
        return Err(PublicationError::NonZeroReserved { section: "header" });
    }

    Ok(GenerationHeader {
        magic,
        major,
        minor,
        header_len,
        file_len: read_u64(bytes, 16)?,
        publication_offset: read_u64(bytes, 24)?,
        source_offset: read_u64(bytes, 32)?,
        coverage_offset: read_u64(bytes, 40)?,
        bank_offset: read_u64(bytes, 48)?,
        completion_offset: read_u64(bytes, 56)?,
        limits_offset: read_u64(bytes, 64)?,
        manifest_offset: read_u64(bytes, 72)?,
        accounts_offset: read_u64(bytes, 80)?,
        key_counts_offset: read_u64(bytes, 88)?,
        baseline_offset: read_u64(bytes, 96)?,
        blob_offset: read_u64(bytes, 104)?,
        blob_len: read_u64(bytes, 112)?,
        key_count: read_u32(bytes, 120)?,
        baseline_count: read_u32(bytes, 124)?,
        account_stride: read_u32(bytes, 128)?,
        manifest_stride: read_u32(bytes, 132)?,
        key_count_stride: read_u32(bytes, 136)?,
        baseline_stride: read_u32(bytes, 140)?,
        generation: read_u64(bytes, 144)?,
        total_account_data_len: read_u64(bytes, 152)?,
        body_sha256: read_array::<32>(bytes, 160)?,
        header_sha256: read_array::<32>(bytes, 192)?,
        normalization_path_offset: read_u64(bytes, 224)?,
        normalization_path_len: read_u64(bytes, 232)?,
        normalization_node_count: read_u32(bytes, 240)?,
    })
}

/// Validates all fixed offsets, strides, alignment, and checked section boundaries on a header.
pub fn validate_header_layout(
    h: &GenerationHeader,
    actual_len: usize,
) -> Result<(), PublicationError> {
    let actual_u64 = usize_to_u64(actual_len, "actual_file_len")?;
    if h.file_len != actual_u64 {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: h.file_len,
            actual: actual_u64,
        });
    }
    if h.file_len == 0
        || !h.file_len.is_multiple_of(PAGE_GRANULARITY)
        || h.file_len > HARD_LIMIT_PUBLICATION_FILE_BYTES
    {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: align4096(h.file_len.max(PAGE_GRANULARITY))?,
            actual: h.file_len,
        });
    }
    if h.account_stride != ACCOUNT_STRIDE as u32
        || h.manifest_stride != MANIFEST_STRIDE as u32
        || h.key_count_stride != KEY_COUNT_STRIDE as u32
        || h.baseline_stride != BASELINE_STRIDE as u32
    {
        return Err(PublicationError::InvalidHeaderField { field: "stride" });
    }
    if h.key_count == 0 || u64::from(h.key_count) > HARD_LIMIT_MANIFEST_KEYS {
        return Err(PublicationError::InvalidLength {
            section: "key_count",
            expected: HARD_LIMIT_MANIFEST_KEYS,
            actual: u64::from(h.key_count),
        });
    }

    check_offset("publication", PUBLICATION_OFFSET, h.publication_offset)?;
    check_offset("source", SOURCE_OFFSET, h.source_offset)?;
    check_offset("coverage", COVERAGE_OFFSET, h.coverage_offset)?;
    check_offset("bank", BANK_OFFSET, h.bank_offset)?;
    check_offset("completion", COMPLETION_OFFSET, h.completion_offset)?;
    check_offset("limits", LIMITS_OFFSET, h.limits_offset)?;
    check_offset("manifest", MANIFEST_OFFSET, h.manifest_offset)?;

    let n = u64::from(h.key_count);
    let b = u64::from(h.baseline_count);
    let exp_acc = MANIFEST_OFFSET
        .checked_add(
            n.checked_mul(MANIFEST_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "accounts_offset" })?;
    check_offset("accounts", exp_acc, h.accounts_offset)?;

    let exp_kc = exp_acc
        .checked_add(
            n.checked_mul(ACCOUNT_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_offset" })?;
    check_offset("key_counts", exp_kc, h.key_counts_offset)?;

    let exp_base = exp_kc
        .checked_add(
            n.checked_mul(KEY_COUNT_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_offset" })?;
    check_offset("baseline", exp_base, h.baseline_offset)?;

    let base_end = exp_base
        .checked_add(
            b.checked_mul(BASELINE_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?;
    let exp_blob = align64(base_end)?;
    check_offset("blob", exp_blob, h.blob_offset)?;

    let blob_end = h
        .blob_offset
        .checked_add(h.blob_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_end" })?;
    let expected_file_len = align4096(blob_end)?;
    if h.file_len != expected_file_len {
        return Err(PublicationError::InvalidLength {
            section: "file_len",
            expected: expected_file_len,
            actual: h.file_len,
        });
    }
    Ok(())
}

/// Encodes `Publication256`.
#[must_use]
pub fn encode_publication(p: &PublicationRecord) -> [u8; PUBLICATION_RECORD_LEN] {
    let mut out = [0u8; PUBLICATION_RECORD_LEN];
    out[0..8].copy_from_slice(&p.generation.to_le_bytes());
    out[8..40].copy_from_slice(&p.source_digest);
    out[40..72].copy_from_slice(&p.coverage_digest);
    out[72..104].copy_from_slice(&p.bank_record_digest);
    out[104..136].copy_from_slice(&p.completion_digest);
    out[136..168].copy_from_slice(&p.account_map_digest);
    out[168..200].copy_from_slice(&p.clock_account_digest);
    out[200..208].copy_from_slice(&p.published_mono_ns.to_le_bytes());
    out[208..216].copy_from_slice(&p.publish_ingress_high_seq.to_le_bytes());
    out[216..224].copy_from_slice(&p.revocation_epoch.to_le_bytes());
    out[224..256].copy_from_slice(&p.publication_id);
    out
}

/// Decodes `Publication256` and verifies its self-bound `publication_id`.
pub fn decode_publication(bytes: &[u8]) -> Result<PublicationRecord, PublicationError> {
    if bytes.len() != PUBLICATION_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "publication",
            expected: PUBLICATION_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    let rec = PublicationRecord {
        generation: read_u64(bytes, 0)?,
        source_digest: read_array::<32>(bytes, 8)?,
        coverage_digest: read_array::<32>(bytes, 40)?,
        bank_record_digest: read_array::<32>(bytes, 72)?,
        completion_digest: read_array::<32>(bytes, 104)?,
        account_map_digest: read_array::<32>(bytes, 136)?,
        clock_account_digest: read_array::<32>(bytes, 168)?,
        published_mono_ns: read_u64(bytes, 200)?,
        publish_ingress_high_seq: read_u64(bytes, 208)?,
        revocation_epoch: read_u64(bytes, 216)?,
        publication_id: read_array::<32>(bytes, 224)?,
    };
    if rec.generation == 0 {
        return Err(PublicationError::GenerationMismatch { expected: 1, actual: 0 });
    }
    Ok(rec)
}

/// Encodes `Source256`.
#[must_use]
pub fn encode_source(s: &SourceRecord) -> [u8; SOURCE_RECORD_LEN] {
    let mut out = [0u8; SOURCE_RECORD_LEN];
    out[0..2].copy_from_slice(&s.major.to_le_bytes());
    out[2..4].copy_from_slice(&s.minor.to_le_bytes());
    out[4..8].copy_from_slice(&s.flags.to_le_bytes());
    out[8..24].copy_from_slice(&s.source_uuid);
    out[24..40].copy_from_slice(&s.os_boot_id);
    out[40..72].copy_from_slice(&s.genesis_hash);
    out[72..104].copy_from_slice(&s.validator_identity);
    out[104..124].copy_from_slice(&s.validator_git);
    out[124..144].copy_from_slice(&s.plugin_git);
    out[144..176].copy_from_slice(&s.build_manifest_hash);
    out[176..208].copy_from_slice(&s.runtime_profile_hash);
    out[208..240].copy_from_slice(&s.deployment_binding_hash);
    out[240..248].copy_from_slice(&s.source_start_mono_ns.to_le_bytes());
    out
}

/// Decodes and validates `Source256`.
pub fn decode_source(bytes: &[u8]) -> Result<SourceRecord, PublicationError> {
    if bytes.len() != SOURCE_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "source",
            expected: SOURCE_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    if !is_all_zero(&bytes[248..256]) {
        return Err(PublicationError::NonZeroReserved { section: "source" });
    }
    let rec = SourceRecord {
        major: read_u16(bytes, 0)?,
        minor: read_u16(bytes, 2)?,
        flags: read_u32(bytes, 4)?,
        source_uuid: read_array::<16>(bytes, 8)?,
        os_boot_id: read_array::<16>(bytes, 24)?,
        genesis_hash: read_array::<32>(bytes, 40)?,
        validator_identity: read_array::<32>(bytes, 72)?,
        validator_git: read_array::<20>(bytes, 104)?,
        plugin_git: read_array::<20>(bytes, 124)?,
        build_manifest_hash: read_array::<32>(bytes, 144)?,
        runtime_profile_hash: read_array::<32>(bytes, 176)?,
        deployment_binding_hash: read_array::<32>(bytes, 208)?,
        source_start_mono_ns: read_u64(bytes, 240)?,
    };
    validate_source_record(&rec)?;
    Ok(rec)
}

fn validate_source_record(rec: &SourceRecord) -> Result<(), PublicationError> {
    if rec.major != FORMAT_MAJOR || rec.minor != FORMAT_MINOR {
        return Err(PublicationError::UnsupportedFormat {
            magic: PAGE_MAGIC,
            major: rec.major,
            minor: rec.minor,
        });
    }
    if rec.flags & !SOURCE_FLAGS_MASK != 0 {
        return Err(PublicationError::UnknownFlags {
            section: "source",
            flags: u64::from(rec.flags),
        });
    }
    if (rec.flags & SOURCE_FLAG_RUNTIME_PROFILE_PRESENT) == 0
        && rec.runtime_profile_hash != [0u8; 32]
    {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "source",
            field: "runtime_profile_hash",
        });
    }
    Ok(())
}

/// Encodes `Coverage256`.
#[must_use]
pub fn encode_coverage(c: &CoverageRecord) -> [u8; COVERAGE_RECORD_LEN] {
    let mut out = [0u8; COVERAGE_RECORD_LEN];
    out[0..8].copy_from_slice(&c.coverage_epoch.to_le_bytes());
    out[8..16].copy_from_slice(&c.activation_slot_exclusive.to_le_bytes());
    out[16..24].copy_from_slice(&c.activation_seq.to_le_bytes());
    out[24..32].copy_from_slice(&c.registration_request_id.to_le_bytes());
    out[32..64].copy_from_slice(&c.manifest_digest);
    out[64..96].copy_from_slice(&c.ack_digest);
    out[96..128].copy_from_slice(&c.limits_digest);
    out[128..160].copy_from_slice(&c.baseline_digest);
    out[160..192].copy_from_slice(&c.schema_id);
    out[192..196].copy_from_slice(&c.key_count.to_le_bytes());
    out[196..200].copy_from_slice(&c.baseline_count.to_le_bytes());
    out[200..208].copy_from_slice(&c.flags.to_le_bytes());
    out[208..216].copy_from_slice(&c.anchor_slot.to_le_bytes());
    out[216..224].copy_from_slice(&c.anchor_bank_id.to_le_bytes());
    out[224..256].copy_from_slice(&c.anchor_last_blockhash);
    out
}

/// Decodes `Coverage256`.
pub fn decode_coverage(bytes: &[u8]) -> Result<CoverageRecord, PublicationError> {
    if bytes.len() != COVERAGE_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "coverage",
            expected: COVERAGE_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    Ok(CoverageRecord {
        coverage_epoch: read_u64(bytes, 0)?,
        activation_slot_exclusive: read_u64(bytes, 8)?,
        activation_seq: read_u64(bytes, 16)?,
        registration_request_id: read_u64(bytes, 24)?,
        manifest_digest: read_array::<32>(bytes, 32)?,
        ack_digest: read_array::<32>(bytes, 64)?,
        limits_digest: read_array::<32>(bytes, 96)?,
        baseline_digest: read_array::<32>(bytes, 128)?,
        schema_id: read_array::<32>(bytes, 160)?,
        key_count: read_u32(bytes, 192)?,
        baseline_count: read_u32(bytes, 196)?,
        flags: read_u64(bytes, 200)?,
        anchor_slot: read_u64(bytes, 208)?,
        anchor_bank_id: read_u64(bytes, 216)?,
        anchor_last_blockhash: read_array::<32>(bytes, 224)?,
    })
}

/// Computes the registration ACK digest (`H("ack", Source256 || Limits128 || Coverage256_zeroed)`).
#[must_use]
pub fn compute_ack_digest(
    source: &SourceRecord,
    limits: &Limits,
    coverage: &CoverageRecord,
) -> [u8; 32] {
    let src_bytes = encode_source(source);
    let lim_bytes = encode_limits_bytes(limits);
    let mut cov_ack = *coverage;
    cov_ack.ack_digest = [0u8; 32];
    cov_ack.baseline_digest = [0u8; 32];
    cov_ack.baseline_count = 0;
    cov_ack.anchor_slot = 0;
    cov_ack.anchor_bank_id = 0;
    cov_ack.anchor_last_blockhash = [0u8; 32];
    let cov_bytes = encode_coverage(&cov_ack);

    let mut combined = [0u8; SOURCE_RECORD_LEN + LIMITS_RECORD_LEN + COVERAGE_RECORD_LEN];
    combined[..256].copy_from_slice(&src_bytes);
    combined[256..384].copy_from_slice(&lim_bytes);
    combined[384..640].copy_from_slice(&cov_bytes);
    domain_hash("ack", &combined)
}

/// Encodes `Bank256`.
#[must_use]
pub fn encode_bank(b: &BankRecord) -> [u8; BANK_RECORD_LEN] {
    let mut out = [0u8; BANK_RECORD_LEN];
    out[0..8].copy_from_slice(&b.slot.to_le_bytes());
    out[8..16].copy_from_slice(&b.bank_id.to_le_bytes());
    out[16..24].copy_from_slice(&b.parent_slot.to_le_bytes());
    out[24..32].copy_from_slice(&b.parent_bank_id.to_le_bytes());
    out[32..40].copy_from_slice(&b.flags.to_le_bytes());
    out[40..72].copy_from_slice(&b.last_blockhash);
    out[72..104].copy_from_slice(&b.parent_last_blockhash);
    out[104..136].copy_from_slice(&b.bank_hash);
    out[136..168].copy_from_slice(&b.footer_digest);
    out[168..176].copy_from_slice(&b.created_seq.to_le_bytes());
    out[176..184].copy_from_slice(&b.processed_seq.to_le_bytes());
    out[184..192].copy_from_slice(&b.blockmeta_seq.to_le_bytes());
    out[192..200].copy_from_slice(&b.created_mono_ns.to_le_bytes());
    out[200..208].copy_from_slice(&b.processed_mono_ns.to_le_bytes());
    out[208..216].copy_from_slice(&b.blockmeta_mono_ns.to_le_bytes());
    out
}

/// Decodes and validates `Bank256`.
pub fn decode_bank(bytes: &[u8], require_parent_id: bool) -> Result<BankRecord, PublicationError> {
    if bytes.len() != BANK_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "bank",
            expected: BANK_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    if !is_all_zero(&bytes[216..256]) {
        return Err(PublicationError::NonZeroReserved { section: "bank" });
    }
    let rec = BankRecord {
        slot: read_u64(bytes, 0)?,
        bank_id: read_u64(bytes, 8)?,
        parent_slot: read_u64(bytes, 16)?,
        parent_bank_id: read_u64(bytes, 24)?,
        flags: read_u64(bytes, 32)?,
        last_blockhash: read_array::<32>(bytes, 40)?,
        parent_last_blockhash: read_array::<32>(bytes, 72)?,
        bank_hash: read_array::<32>(bytes, 104)?,
        footer_digest: read_array::<32>(bytes, 136)?,
        created_seq: read_u64(bytes, 168)?,
        processed_seq: read_u64(bytes, 176)?,
        blockmeta_seq: read_u64(bytes, 184)?,
        created_mono_ns: read_u64(bytes, 192)?,
        processed_mono_ns: read_u64(bytes, 200)?,
        blockmeta_mono_ns: read_u64(bytes, 208)?,
    };
    validate_bank_record(&rec, require_parent_id)?;
    Ok(rec)
}

fn validate_bank_record(rec: &BankRecord, require_parent_id: bool) -> Result<(), PublicationError> {
    if rec.flags & !BANK_FLAGS_MASK != 0 {
        return Err(PublicationError::UnknownFlags { section: "bank", flags: rec.flags });
    }
    let parent_id_present = (rec.flags & BANK_FLAG_PARENT_ID_PRESENT) != 0;
    if require_parent_id && !parent_id_present {
        return Err(PublicationError::InvalidBankRecord {
            reason: "production publication requires parent_id_present=1",
        });
    }
    if !parent_id_present && rec.parent_bank_id != 0 {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "bank",
            field: "parent_bank_id",
        });
    }
    if (rec.flags & BANK_FLAG_BANK_HASH_PRESENT) != 0 {
        return Err(PublicationError::InvalidBankRecord {
            reason: "bank_hash_present must be 0 in lsb-shm-v2.0",
        });
    }
    if rec.bank_hash != [0u8; 32] {
        return Err(PublicationError::NonZeroUnsetOptional { section: "bank", field: "bank_hash" });
    }
    let footer_required = (rec.flags & BANK_FLAG_FOOTER_REQUIRED) != 0;
    let footer_present = (rec.flags & BANK_FLAG_FOOTER_PRESENT) != 0;
    if footer_required != footer_present {
        return Err(PublicationError::InvalidBankRecord {
            reason: "footer_required and footer_present must match",
        });
    }
    if !footer_present && rec.footer_digest != [0u8; 32] {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "bank",
            field: "footer_digest",
        });
    }
    if footer_present && rec.footer_digest == [0u8; 32] {
        return Err(PublicationError::InvalidBankRecord {
            reason: "footer_present=1 requires non-zero footer_digest",
        });
    }
    Ok(())
}

/// Encodes `Completion512`.
#[must_use]
pub fn encode_completion(c: &CompletionRecord) -> [u8; COMPLETION_RECORD_LEN] {
    let mut out = [0u8; COMPLETION_RECORD_LEN];
    out[0..4].copy_from_slice(&c.kind.as_u32().to_le_bytes());
    out[4..8].copy_from_slice(&c.checks.to_le_bytes());
    out[8..16].copy_from_slice(&c.account_fence_seq.to_le_bytes());
    out[16..24].copy_from_slice(&c.admitted_account_callbacks.to_le_bytes());
    out[24..32].copy_from_slice(&c.retained_account_callbacks.to_le_bytes());
    out[32..40].copy_from_slice(&c.signed_callbacks.to_le_bytes());
    out[40..48].copy_from_slice(&c.null_callbacks.to_le_bytes());
    out[48..56].copy_from_slice(&c.expected_transactions.to_le_bytes());
    out[56..64].copy_from_slice(&c.observed_transactions.to_le_bytes());
    out[64..72].copy_from_slice(&c.expected_entries.to_le_bytes());
    out[72..80].copy_from_slice(&c.observed_entries.to_le_bytes());
    out[80..88].copy_from_slice(&c.first_account_seq.to_le_bytes());
    out[88..96].copy_from_slice(&c.last_account_seq.to_le_bytes());
    out[96..104].copy_from_slice(&c.distinct_changed_keys.to_le_bytes());
    out[104..112].copy_from_slice(&c.duplicate_account_callbacks.to_le_bytes());
    out[112..144].copy_from_slice(&c.parent_publication_id);
    out[144..176].copy_from_slice(&c.baseline_root_digest);
    out[176..208].copy_from_slice(&c.key_counts_digest);
    out[208..240].copy_from_slice(&c.account_events_digest);
    out[240..272].copy_from_slice(&c.transactions_digest);
    out[272..304].copy_from_slice(&c.entries_digest);
    out[304..336].copy_from_slice(&c.delta_digest);
    out[336..368].copy_from_slice(&c.blockmeta_digest);
    out[368..400].copy_from_slice(&c.processed_digest);
    out[400..432].copy_from_slice(&c.footer_digest);
    out[432..464].copy_from_slice(&c.normalization_path_digest);
    out[464..472].copy_from_slice(&c.first_account_mono_ns.to_le_bytes());
    out[472..480].copy_from_slice(&c.last_account_mono_ns.to_le_bytes());
    out[480..488].copy_from_slice(&c.seal_mono_ns.to_le_bytes());
    out[488..492].copy_from_slice(&c.error_code.to_le_bytes());
    out[492..496].copy_from_slice(&c.flags.to_le_bytes());
    out
}

/// Decodes and validates `Completion512`.
pub fn decode_completion(
    bytes: &[u8],
    allow_delta_proof: bool,
) -> Result<CompletionRecord, PublicationError> {
    if bytes.len() != COMPLETION_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "completion",
            expected: COMPLETION_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    if !is_all_zero(&bytes[496..512]) {
        return Err(PublicationError::NonZeroReserved { section: "completion" });
    }
    let kind = CompletionKind::from_u32(read_u32(bytes, 0)?)?;
    if !allow_delta_proof && kind == CompletionKind::DeltaProof {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "DeltaProof cannot be published standalone",
        });
    }
    if allow_delta_proof && kind != CompletionKind::DeltaProof {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "PathProof node completion must have kind=DeltaProof",
        });
    }
    let checks = read_u32(bytes, 4)?;
    if checks != COMPLETION_CHECKS_FULL {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "completion checks bitmask must equal 0x1ff",
        });
    }
    let error_code = read_u32(bytes, 488)?;
    if error_code != 0 {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "valid completion proof must have error_code == 0",
        });
    }
    let flags = read_u32(bytes, 492)?;
    if flags & !COMPLETION_FLAGS_MASK != 0 {
        return Err(PublicationError::UnknownFlags {
            section: "completion",
            flags: u64::from(flags),
        });
    }

    let rec = CompletionRecord {
        kind,
        checks,
        account_fence_seq: read_u64(bytes, 8)?,
        admitted_account_callbacks: read_u64(bytes, 16)?,
        retained_account_callbacks: read_u64(bytes, 24)?,
        signed_callbacks: read_u64(bytes, 32)?,
        null_callbacks: read_u64(bytes, 40)?,
        expected_transactions: read_u64(bytes, 48)?,
        observed_transactions: read_u64(bytes, 56)?,
        expected_entries: read_u64(bytes, 64)?,
        observed_entries: read_u64(bytes, 72)?,
        first_account_seq: read_u64(bytes, 80)?,
        last_account_seq: read_u64(bytes, 88)?,
        distinct_changed_keys: read_u64(bytes, 96)?,
        duplicate_account_callbacks: read_u64(bytes, 104)?,
        parent_publication_id: read_array::<32>(bytes, 112)?,
        baseline_root_digest: read_array::<32>(bytes, 144)?,
        key_counts_digest: read_array::<32>(bytes, 176)?,
        account_events_digest: read_array::<32>(bytes, 208)?,
        transactions_digest: read_array::<32>(bytes, 240)?,
        entries_digest: read_array::<32>(bytes, 272)?,
        delta_digest: read_array::<32>(bytes, 304)?,
        blockmeta_digest: read_array::<32>(bytes, 336)?,
        processed_digest: read_array::<32>(bytes, 368)?,
        footer_digest: read_array::<32>(bytes, 400)?,
        normalization_path_digest: read_array::<32>(bytes, 432)?,
        first_account_mono_ns: read_u64(bytes, 464)?,
        last_account_mono_ns: read_u64(bytes, 472)?,
        seal_mono_ns: read_u64(bytes, 480)?,
        error_code,
        flags,
    };

    match rec.kind {
        CompletionKind::DeltaProof => {
            if rec.parent_publication_id != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "parent_publication_id",
                });
            }
            if rec.baseline_root_digest != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "baseline_root_digest",
                });
            }
            if rec.normalization_path_digest != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "normalization_path_digest",
                });
            }
        }
        CompletionKind::BootstrapRoot => {
            if rec.parent_publication_id != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "parent_publication_id",
                });
            }
            if rec.baseline_root_digest == [0u8; 32] {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "BootstrapRoot requires non-zero baseline_root_digest",
                });
            }
            if rec.normalization_path_digest == [0u8; 32] {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "BootstrapRoot requires non-zero normalization_path_digest",
                });
            }
        }
        CompletionKind::Descendant => {
            if rec.parent_publication_id == [0u8; 32] {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "Descendant requires non-zero parent_publication_id",
                });
            }
            if rec.baseline_root_digest != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "baseline_root_digest",
                });
            }
            if rec.normalization_path_digest != [0u8; 32] {
                return Err(PublicationError::NonZeroUnsetOptional {
                    section: "completion",
                    field: "normalization_path_digest",
                });
            }
        }
    }

    Ok(rec)
}

/// Decodes `Limits128`.
pub fn decode_limits(bytes: &[u8]) -> Result<Limits, PublicationError> {
    if bytes.len() != LIMITS_RECORD_LEN {
        return Err(PublicationError::InvalidLength {
            section: "limits",
            expected: LIMITS_RECORD_LEN as u64,
            actual: bytes.len() as u64,
        });
    }
    Ok(Limits {
        manifest_keys: read_u64(bytes, 0)?,
        account_data_bytes: read_u64(bytes, 8)?,
        publication_file_bytes: read_u64(bytes, 16)?,
        retained_shm_bytes: read_u64(bytes, 24)?,
        retained_publications: read_u64(bytes, 32)?,
        intake_bytes: read_u64(bytes, 40)?,
        intake_jobs: read_u64(bytes, 48)?,
        retained_delta_bytes: read_u64(bytes, 56)?,
        pending_banks: read_u64(bytes, 64)?,
        bank_account_callbacks: read_u64(bytes, 72)?,
        bank_transactions: read_u64(bytes, 80)?,
        bank_entries: read_u64(bytes, 88)?,
        control_frame_bytes: read_u64(bytes, 96)?,
        baseline_raw_bytes: read_u64(bytes, 104)?,
        readers: read_u64(bytes, 112)?,
        pins_per_reader: read_u64(bytes, 120)?,
    })
}

/// Encodes `Manifest64`.
#[must_use]
pub fn encode_manifest_entry(m: &ManifestEntry) -> [u8; MANIFEST_STRIDE] {
    let mut out = [0u8; MANIFEST_STRIDE];
    out[0..32].copy_from_slice(&m.key);
    out[32..40].copy_from_slice(&m.roles.to_le_bytes());
    out[40..48].copy_from_slice(&m.max_data_len.to_le_bytes());
    out[48..52].copy_from_slice(&m.presence_policy.as_u32().to_le_bytes());
    out[52..56].copy_from_slice(&m.source_class.as_u32().to_le_bytes());
    out
}

/// Decodes and validates a single `Manifest64`.
pub fn decode_manifest_entry(bytes: &[u8]) -> Result<ManifestEntry, PublicationError> {
    if bytes.len() != MANIFEST_STRIDE {
        return Err(PublicationError::InvalidLength {
            section: "manifest_entry",
            expected: MANIFEST_STRIDE as u64,
            actual: bytes.len() as u64,
        });
    }
    if !is_all_zero(&bytes[56..64]) {
        return Err(PublicationError::NonZeroReserved { section: "manifest_entry" });
    }
    let roles = read_u64(bytes, 32)?;
    if roles == 0 || (roles & !MANIFEST_ROLES_MASK) != 0 {
        return Err(PublicationError::UnknownFlags { section: "manifest_roles", flags: roles });
    }
    let presence_policy = PresencePolicy::from_u32(read_u32(bytes, 48)?)?;
    let source_class = SourceClass::from_u32(read_u32(bytes, 52)?)?;
    Ok(ManifestEntry {
        key: read_array::<32>(bytes, 0)?,
        roles,
        max_data_len: read_u64(bytes, 40)?,
        presence_policy,
        source_class,
    })
}

/// Encodes `Account256`.
#[must_use]
pub fn encode_account_record(a: &AccountRecord) -> [u8; ACCOUNT_STRIDE] {
    let mut out = [0u8; ACCOUNT_STRIDE];
    out[0..32].copy_from_slice(&a.key);
    out[32..64].copy_from_slice(&a.owner);
    out[64..72].copy_from_slice(&a.lamports.to_le_bytes());
    out[72..80].copy_from_slice(&a.rent_epoch.to_le_bytes());
    out[80..88].copy_from_slice(&a.data_offset.to_le_bytes());
    out[88..96].copy_from_slice(&a.data_len.to_le_bytes());
    out[96..104].copy_from_slice(&a.last_write_slot.to_le_bytes());
    out[104..112].copy_from_slice(&a.last_write_bank_id.to_le_bytes());
    out[112..120].copy_from_slice(&a.write_version.to_le_bytes());
    out[120..128].copy_from_slice(&a.baseline_observed_slot.to_le_bytes());
    out[128..136].copy_from_slice(&a.baseline_observed_bank_id.to_le_bytes());
    out[136..144].copy_from_slice(&a.covered_observed_seq.to_le_bytes());
    out[144..208].copy_from_slice(&a.signature);
    out[208..240].copy_from_slice(&a.data_sha256);
    out[240] = a.state.as_u8();
    out[241] = a.source_kind.as_u8();
    out[242] = u8::from(a.executable);
    out[243] = a.flags;
    out
}

/// Decodes and validates field-level invariants on `Account256`.
pub fn decode_account_record(bytes: &[u8]) -> Result<AccountRecord, PublicationError> {
    if bytes.len() != ACCOUNT_STRIDE {
        return Err(PublicationError::InvalidLength {
            section: "account",
            expected: ACCOUNT_STRIDE as u64,
            actual: bytes.len() as u64,
        });
    }
    if !is_all_zero(&bytes[244..256]) {
        return Err(PublicationError::NonZeroReserved { section: "account" });
    }
    let state = AccountState::from_u8(bytes[240])?;
    let source_kind = AccountSourceKind::from_u8(bytes[241])?;
    let executable = match bytes[242] {
        0 => false,
        1 => true,
        other => {
            return Err(PublicationError::InvalidEnumValue {
                section: "account",
                field: "executable",
                value: u64::from(other),
            });
        }
    };
    let flags = bytes[243];
    if flags & !ACCOUNT_FLAGS_MASK != 0 {
        return Err(PublicationError::UnknownFlags { section: "account", flags: u64::from(flags) });
    }

    let rec = AccountRecord {
        key: read_array::<32>(bytes, 0)?,
        owner: read_array::<32>(bytes, 32)?,
        lamports: read_u64(bytes, 64)?,
        rent_epoch: read_u64(bytes, 72)?,
        data_offset: read_u64(bytes, 80)?,
        data_len: read_u64(bytes, 88)?,
        last_write_slot: read_u64(bytes, 96)?,
        last_write_bank_id: read_u64(bytes, 104)?,
        write_version: read_u64(bytes, 112)?,
        baseline_observed_slot: read_u64(bytes, 120)?,
        baseline_observed_bank_id: read_u64(bytes, 128)?,
        covered_observed_seq: read_u64(bytes, 136)?,
        signature: read_array::<64>(bytes, 144)?,
        data_sha256: read_array::<32>(bytes, 208)?,
        state,
        source_kind,
        executable,
        flags,
    };
    validate_account_record_fields(&rec)?;
    Ok(rec)
}

/// Encodes canonical account header bytes (`Account256` with `data_offset = 0`).
#[must_use]
pub(crate) fn encode_canonical_account_header(rec: &AccountRecord) -> [u8; ACCOUNT_STRIDE] {
    let mut zeroed = *rec;
    zeroed.data_offset = 0;
    encode_account_record(&zeroed)
}

/// Encodes canonical account bytes (`Account256` with `data_offset = 0` followed by raw data).
#[must_use]
pub fn encode_canonical_account(acc: &OwnedAccountRecord) -> Vec<u8> {
    let hdr = encode_canonical_account_header(&acc.record);
    let mut out = Vec::with_capacity(ACCOUNT_STRIDE + acc.data.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&acc.data);
    out
}

/// Computes `H("account", canonical_account)` without concatenating into a temporary buffer.
pub(crate) fn compute_canonical_account_digest_parts(
    rec: &AccountRecord,
    data: &[u8],
) -> Result<[u8; 32], PublicationError> {
    let data_len = usize_to_u64(data.len(), "canonical_account_data_len")?;
    let total_len = (ACCOUNT_STRIDE as u64)
        .checked_add(data_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: "canonical_account_len" })?;
    let hdr = encode_canonical_account_header(rec);
    let mut hasher = DomainHasher::new("account", total_len);
    hasher.update(&hdr)?;
    hasher.update(data)?;
    hasher.finalize()
}

/// Computes `H("account", canonical_account)`.
pub fn compute_canonical_account_digest(
    acc: &OwnedAccountRecord,
) -> Result<[u8; 32], PublicationError> {
    compute_canonical_account_digest_parts(&acc.record, &acc.data)
}

/// Encodes `KeyCount64`.
#[must_use]
pub fn encode_key_count_record(kc: &KeyCountRecord) -> [u8; KEY_COUNT_STRIDE] {
    let mut out = [0u8; KEY_COUNT_STRIDE];
    out[0..32].copy_from_slice(&kc.key);
    out[32..40].copy_from_slice(&kc.admitted.to_le_bytes());
    out[40..48].copy_from_slice(&kc.retained.to_le_bytes());
    out[48..56].copy_from_slice(&kc.last_ingress_seq.to_le_bytes());
    out[56..64].copy_from_slice(&kc.selected_write_version.to_le_bytes());
    out
}

/// Decodes and validates a single `KeyCount64`.
pub fn decode_key_count_record(bytes: &[u8]) -> Result<KeyCountRecord, PublicationError> {
    if bytes.len() != KEY_COUNT_STRIDE {
        return Err(PublicationError::InvalidLength {
            section: "key_count",
            expected: KEY_COUNT_STRIDE as u64,
            actual: bytes.len() as u64,
        });
    }
    let rec = KeyCountRecord {
        key: read_array::<32>(bytes, 0)?,
        admitted: read_u64(bytes, 32)?,
        retained: read_u64(bytes, 40)?,
        last_ingress_seq: read_u64(bytes, 48)?,
        selected_write_version: read_u64(bytes, 56)?,
    };
    validate_key_count_record(&rec)?;
    Ok(rec)
}

/// Encodes `u64_le(N) || KeyCount64 * N` (matching `G4-zero-counts.bin` and `H("counts", ...)`).
pub fn encode_key_counts_payload(counts: &[KeyCountRecord]) -> Result<Vec<u8>, PublicationError> {
    let n = usize_to_u64(counts.len(), "key_counts_len")?;
    let total_len = n
        .checked_mul(KEY_COUNT_STRIDE as u64)
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_payload_len" })?;
    let total_usize = u64_to_usize(total_len, "key_counts_payload_len")?;
    let mut out = Vec::new();
    out.try_reserve_exact(total_usize).map_err(|_| PublicationError::ResourceLimit {
        resource: "key_counts_payload_alloc",
        current: total_len,
        limit: total_len,
    })?;
    out.extend_from_slice(&n.to_le_bytes());
    for kc in counts {
        out.extend_from_slice(&encode_key_count_record(kc));
    }
    Ok(out)
}

/// Computes `H("counts", u64_le(N) || KeyCount64 * N)` via streaming SHA-256.
pub fn compute_key_counts_digest(counts: &[KeyCountRecord]) -> Result<[u8; 32], PublicationError> {
    let n = usize_to_u64(counts.len(), "key_counts_len")?;
    let total_len = n
        .checked_mul(KEY_COUNT_STRIDE as u64)
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "key_counts_digest_len" })?;
    let mut hasher = DomainHasher::new("counts", total_len);
    hasher.update(&n.to_le_bytes())?;
    for kc in counts {
        hasher.update(&encode_key_count_record(kc))?;
    }
    hasher.finalize()
}

/// Computes `H("manifest", u64_le(N) || Manifest64 * N)` via streaming SHA-256.
pub fn compute_manifest_digest(manifest: &[ManifestEntry]) -> Result<[u8; 32], PublicationError> {
    let n = usize_to_u64(manifest.len(), "manifest_len")?;
    let total_len = n
        .checked_mul(MANIFEST_STRIDE as u64)
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "manifest_digest_len" })?;
    let mut hasher = DomainHasher::new("manifest", total_len);
    hasher.update(&n.to_le_bytes())?;
    for entry in manifest {
        hasher.update(&encode_manifest_entry(entry))?;
    }
    hasher.finalize()
}

/// Streams `H(tag, u64_le(N) || F(Account256_zero_offset || data_0) || ...)` without intermediate Vecs.
pub(crate) fn compute_framed_accounts_digest_stream<'a, I>(
    tag: &str,
    items: I,
) -> Result<[u8; 32], PublicationError>
where
    I: ExactSizeIterator<Item = (&'a AccountRecord, &'a [u8])> + Clone,
{
    let n = usize_to_u64(items.len(), "framed_accounts_len")?;
    let mut total_len: u64 = 8;
    for (_, data) in items.clone() {
        let data_len = usize_to_u64(data.len(), "framed_account_data_len")?;
        let canon_len = (ACCOUNT_STRIDE as u64)
            .checked_add(data_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "framed_account_canon_len" })?;
        let framed_len = 8u64
            .checked_add(canon_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "framed_account_framed_len" })?;
        total_len = total_len
            .checked_add(framed_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "framed_account_total_len" })?;
    }
    let mut hasher = DomainHasher::new(tag, total_len);
    hasher.update(&n.to_le_bytes())?;
    for (rec, data) in items {
        let hdr = encode_canonical_account_header(rec);
        hasher.update_framed_parts(&[&hdr, data])?;
    }
    hasher.finalize()
}

/// Computes `H("account-map", u64_le(N) || F(canon_acc_0) || ...)` via streaming SHA-256.
pub fn compute_account_map_digest(
    accounts: &[OwnedAccountRecord],
) -> Result<[u8; 32], PublicationError> {
    compute_framed_accounts_digest_stream(
        "account-map",
        accounts.iter().map(|acc| (&acc.record, acc.data.as_slice())),
    )
}

/// Computes `H("delta", u64_le(K) || F(canon_acc_0) || ...)` via streaming SHA-256.
pub fn compute_delta_digest(
    delta_accounts: &[OwnedAccountRecord],
) -> Result<[u8; 32], PublicationError> {
    compute_framed_accounts_digest_stream(
        "delta",
        delta_accounts.iter().map(|acc| (&acc.record, acc.data.as_slice())),
    )
}

/// Computes `H("account-events", ...)` for `(ingress_seq, callback_mono_ns, canonical_account)`
/// entries via streaming SHA-256 without intermediate concatenations.
pub fn compute_account_events_digest(
    events: &[(u64, u64, OwnedAccountRecord)],
) -> Result<[u8; 32], PublicationError> {
    let count = usize_to_u64(events.len(), "account_events_len")?;
    let mut total_len: u64 = 8;
    for (_, _, acc) in events {
        let data_len = usize_to_u64(acc.data.len(), "account_events_data_len")?;
        let item_len = (16u64 + ACCOUNT_STRIDE as u64)
            .checked_add(data_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "account_events_item_len" })?;
        let framed_len = 8u64
            .checked_add(item_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "account_events_framed_len" })?;
        total_len = total_len
            .checked_add(framed_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "account_events_total_len" })?;
    }
    let mut hasher = DomainHasher::new("account-events", total_len);
    hasher.update(&count.to_le_bytes())?;
    for (seq, mono_ns, acc) in events {
        let mut rec = acc.record;
        rec.covered_observed_seq = *seq;
        rec.data_offset = 0;
        let hdr = encode_account_record(&rec);
        let seq_le = seq.to_le_bytes();
        let mono_le = mono_ns.to_le_bytes();
        hasher.update_framed_parts(&[&seq_le, &mono_le, &hdr, acc.data.as_slice()])?;
    }
    hasher.finalize()
}

/// Encodes `Baseline128`.
#[must_use]
pub fn encode_baseline_record(b: &BaselineBatchRecord) -> [u8; BASELINE_STRIDE] {
    let mut out = [0u8; BASELINE_STRIDE];
    out[0..8].copy_from_slice(&b.batch_id.to_le_bytes());
    out[8..16].copy_from_slice(&b.context_slot.to_le_bytes());
    out[16..24].copy_from_slice(&b.resolved_bank_id.to_le_bytes());
    out[24..28].copy_from_slice(&b.first_key_index.to_le_bytes());
    out[28..32].copy_from_slice(&b.key_count.to_le_bytes());
    out[32..40].copy_from_slice(&b.request_offset.to_le_bytes());
    out[40..48].copy_from_slice(&b.request_len.to_le_bytes());
    out[48..56].copy_from_slice(&b.response_offset.to_le_bytes());
    out[56..64].copy_from_slice(&b.response_len.to_le_bytes());
    out[64..96].copy_from_slice(&b.request_sha256);
    out[96..128].copy_from_slice(&b.response_sha256);
    out
}

/// Decodes `Baseline128`.
pub fn decode_baseline_record(bytes: &[u8]) -> Result<BaselineBatchRecord, PublicationError> {
    if bytes.len() != BASELINE_STRIDE {
        return Err(PublicationError::InvalidLength {
            section: "baseline",
            expected: BASELINE_STRIDE as u64,
            actual: bytes.len() as u64,
        });
    }
    Ok(BaselineBatchRecord {
        batch_id: read_u64(bytes, 0)?,
        context_slot: read_u64(bytes, 8)?,
        resolved_bank_id: read_u64(bytes, 16)?,
        first_key_index: read_u32(bytes, 24)?,
        key_count: read_u32(bytes, 28)?,
        request_offset: read_u64(bytes, 32)?,
        request_len: read_u64(bytes, 40)?,
        response_offset: read_u64(bytes, 48)?,
        response_len: read_u64(bytes, 56)?,
        request_sha256: read_array::<32>(bytes, 64)?,
        response_sha256: read_array::<32>(bytes, 96)?,
    })
}

/// Streams `H("baselines", u64_le(B) || F(Baseline128_zero_offsets) || F(req) || F(resp) ...)`.
pub(crate) fn compute_baselines_digest_stream<'a, I>(items: I) -> Result<[u8; 32], PublicationError>
where
    I: ExactSizeIterator<Item = (&'a BaselineBatchRecord, &'a [u8], &'a [u8])> + Clone,
{
    let b = usize_to_u64(items.len(), "baselines_len")?;
    let mut total_len: u64 = 8;
    let rec_framed_len = 8u64 + BASELINE_STRIDE as u64;
    for (_, raw_req, raw_resp) in items.clone() {
        let req_len = usize_to_u64(raw_req.len(), "baselines_req_len")?;
        let resp_len = usize_to_u64(raw_resp.len(), "baselines_resp_len")?;
        let batch_len = rec_framed_len
            .checked_add(8)
            .and_then(|v| v.checked_add(req_len))
            .and_then(|v| v.checked_add(8))
            .and_then(|v| v.checked_add(resp_len))
            .ok_or(PublicationError::ArithmeticOverflow { context: "baselines_batch_len" })?;
        total_len = total_len
            .checked_add(batch_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baselines_total_len" })?;
    }
    let mut hasher = DomainHasher::new("baselines", total_len);
    hasher.update(&b.to_le_bytes())?;
    for (rec, raw_req, raw_resp) in items {
        let mut zeroed = *rec;
        zeroed.request_offset = 0;
        zeroed.response_offset = 0;
        let rec_bytes = encode_baseline_record(&zeroed);
        hasher.update_framed(&rec_bytes)?;
        hasher.update_framed(raw_req)?;
        hasher.update_framed(raw_resp)?;
    }
    hasher.finalize()
}

/// Computes `H("baselines", u64_le(B) || F(Baseline128_zero_offsets) || F(req) || F(resp) ...)`.
pub fn compute_baselines_digest(
    baselines: &[OwnedBaselineBatch],
) -> Result<[u8; 32], PublicationError> {
    compute_baselines_digest_stream(
        baselines.iter().map(|b| (&b.record, b.raw_request.as_slice(), b.raw_response.as_slice())),
    )
}

/// Computes `H("baselines", ...)` over borrowed [`OwnedBaselineBatch`] references without cloning.
pub fn compute_baselines_digest_refs(
    baselines: &[&OwnedBaselineBatch],
) -> Result<[u8; 32], PublicationError> {
    compute_baselines_digest_stream(
        baselines.iter().map(|b| (&b.record, b.raw_request.as_slice(), b.raw_response.as_slice())),
    )
}

/// Encodes a [`PathProof`] per spec §2.1.8 with exact pre-computed capacity and no intermediate
/// per-node buffers.
pub fn encode_path_proof(path: &PathProof) -> Result<Vec<u8>, PublicationError> {
    let count = usize_to_u64(path.nodes.len(), "path_proof_nodes")?;
    let mut node_lens = Vec::new();
    node_lens.try_reserve_exact(path.nodes.len()).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_encode_alloc",
        current: count,
        limit: count,
    })?;
    let mut total_len: u64 = 8;
    for node in &path.nodes {
        let kc_count = usize_to_u64(node.key_counts.len(), "path_node_key_counts")?;
        let kc_bytes = kc_count
            .checked_mul(KEY_COUNT_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_kc_bytes" })?;
        let mut node_len = (BANK_RECORD_LEN as u64)
            .checked_add(COMPLETION_RECORD_LEN as u64)
            .and_then(|v| v.checked_add(8))
            .and_then(|v| v.checked_add(kc_bytes))
            .and_then(|v| v.checked_add(8))
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_len" })?;
        for da in &node.delta_accounts {
            let dlen = usize_to_u64(da.data.len(), "path_node_delta_len")?;
            let framed_delta = (8u64 + ACCOUNT_STRIDE as u64)
                .checked_add(dlen)
                .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_delta_len" })?;
            node_len = node_len
                .checked_add(framed_delta)
                .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_len" })?;
        }
        node_lens.push(node_len);
        total_len = total_len
            .checked_add(8)
            .and_then(|v| v.checked_add(node_len))
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_proof_total_len" })?;
    }

    let total_usize = u64_to_usize(total_len, "path_proof_total_len")?;
    let mut out = Vec::new();
    out.try_reserve_exact(total_usize).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_encode_alloc",
        current: total_len,
        limit: total_len,
    })?;
    out.extend_from_slice(&count.to_le_bytes());
    for (node, node_len) in path.nodes.iter().zip(node_lens) {
        out.extend_from_slice(&node_len.to_le_bytes());
        out.extend_from_slice(&encode_bank(&node.bank));
        out.extend_from_slice(&encode_completion(&node.completion));
        let n = usize_to_u64(node.key_counts.len(), "path_node_key_counts")?;
        out.extend_from_slice(&n.to_le_bytes());
        for kc in &node.key_counts {
            out.extend_from_slice(&encode_key_count_record(kc));
        }
        let k = usize_to_u64(node.delta_accounts.len(), "path_node_deltas")?;
        out.extend_from_slice(&k.to_le_bytes());
        for da in &node.delta_accounts {
            let hdr = encode_canonical_account_header(&da.record);
            let canon_len = (ACCOUNT_STRIDE as u64)
                .checked_add(usize_to_u64(da.data.len(), "path_node_delta_len")?)
                .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_delta_len" })?;
            out.extend_from_slice(&canon_len.to_le_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&da.data);
        }
    }
    debug_assert_eq!(out.len(), total_usize);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal validation helpers
// ---------------------------------------------------------------------------

fn validate_manifest_entries(
    entries: &[ManifestEntry],
    limits: &Limits,
) -> Result<(), PublicationError> {
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(entries.len());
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
        if !seen.insert(entry.key) {
            return Err(PublicationError::DuplicateKey { key: entry.key });
        }
        if i > 0 && entries[i - 1].key >= entry.key {
            return Err(PublicationError::UnsortedKeys { index: i });
        }
    }
    Ok(())
}

fn decode_manifest_table(
    bytes: &[u8],
    count: usize,
    limits: &Limits,
) -> Result<Vec<ManifestEntry>, PublicationError> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let entry = decode_manifest_entry(&bytes[i * MANIFEST_STRIDE..(i + 1) * MANIFEST_STRIDE])?;
        out.push(entry);
    }
    validate_manifest_entries(&out, limits)?;
    Ok(out)
}

fn decode_key_counts_table(
    bytes: &[u8],
    manifest: &[ManifestEntry],
) -> Result<Vec<KeyCountRecord>, PublicationError> {
    let mut out = Vec::new();
    out.try_reserve_exact(manifest.len()).map_err(|_| PublicationError::ResourceLimit {
        resource: "key_counts_alloc",
        current: manifest.len() as u64,
        limit: manifest.len() as u64,
    })?;
    for (i, man) in manifest.iter().enumerate() {
        let kc = decode_key_count_record(&bytes[i * KEY_COUNT_STRIDE..(i + 1) * KEY_COUNT_STRIDE])?;
        if kc.key != man.key {
            return Err(PublicationError::KeyMismatch { section: "key_counts", index: i });
        }
        out.push(kc);
    }
    Ok(out)
}

fn validate_key_count_record(kc: &KeyCountRecord) -> Result<(), PublicationError> {
    if kc.admitted != kc.retained {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "per-key admitted must equal retained",
        });
    }
    if kc.admitted == 0 && (kc.last_ingress_seq != 0 || kc.selected_write_version != 0) {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "key_count",
            field: "zero_write_fields",
        });
    }
    Ok(())
}

fn validate_account_record_fields(rec: &AccountRecord) -> Result<(), PublicationError> {
    if (rec.flags & ACCOUNT_FLAG_LAST_WRITE_PAIR) == 0
        && (rec.last_write_slot != 0 || rec.last_write_bank_id != 0)
    {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "account",
            field: "last_write_pair",
        });
    }
    if (rec.flags & ACCOUNT_FLAG_WRITE_VERSION) == 0 && rec.write_version != 0 {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "account",
            field: "write_version",
        });
    }
    if (rec.flags & ACCOUNT_FLAG_SIGNATURE) == 0 && rec.signature != [0u8; 64] {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "account",
            field: "signature",
        });
    }
    if (rec.flags & ACCOUNT_FLAG_BASELINE_PAIR) == 0
        && (rec.baseline_observed_slot != 0 || rec.baseline_observed_bank_id != 0)
    {
        return Err(PublicationError::NonZeroUnsetOptional {
            section: "account",
            field: "baseline_observed_pair",
        });
    }

    match rec.source_kind {
        AccountSourceKind::FinalizedRpc => {
            if rec.flags != ACCOUNT_FLAG_BASELINE_PAIR {
                return Err(PublicationError::InvalidAccountRecord {
                    key: rec.key,
                    reason: "FinalizedRpc account must have flags == ACCOUNT_FLAG_BASELINE_PAIR (8)",
                });
            }
            match rec.state {
                AccountState::Present => {
                    if rec.lamports == 0 {
                        return Err(PublicationError::InvalidAccountRecord {
                            key: rec.key,
                            reason: "Present FinalizedRpc account must have lamports > 0",
                        });
                    }
                }
                AccountState::Absent => {
                    if rec.owner != [0u8; 32]
                        || rec.lamports != 0
                        || rec.rent_epoch != 0
                        || rec.executable
                        || rec.data_len != 0
                        || rec.data_offset != 0
                    {
                        return Err(PublicationError::UnprovenAbsence {
                            key: rec.key,
                            reason: "Absent FinalizedRpc account must have zeroed account fields",
                        });
                    }
                    if rec.data_sha256 != EMPTY_DATA_SHA256 {
                        return Err(PublicationError::DigestMismatch { section: "account_data" });
                    }
                }
            }
        }
        AccountSourceKind::CommittedStore => {
            let required = ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION;
            if (rec.flags & required) != required {
                return Err(PublicationError::InvalidAccountRecord {
                    key: rec.key,
                    reason: "CommittedStore account must set last_write_pair and write_version flags",
                });
            }
            if (rec.flags & ACCOUNT_FLAG_BASELINE_PAIR) != 0 {
                return Err(PublicationError::InvalidAccountRecord {
                    key: rec.key,
                    reason: "CommittedStore account must not set baseline_observed_pair flag",
                });
            }
            match rec.state {
                AccountState::Present => {
                    if rec.lamports == 0 {
                        return Err(PublicationError::InvalidAccountRecord {
                            key: rec.key,
                            reason: "Present CommittedStore account must have lamports > 0",
                        });
                    }
                    if (rec.flags & ACCOUNT_FLAG_RAW_TOMBSTONE) != 0 {
                        return Err(PublicationError::InvalidAccountRecord {
                            key: rec.key,
                            reason: "Present account cannot set raw_tombstone flag",
                        });
                    }
                }
                AccountState::Absent => {
                    if rec.lamports != 0 {
                        return Err(PublicationError::UnprovenAbsence {
                            key: rec.key,
                            reason: "Absent CommittedStore tombstone must have lamports == 0",
                        });
                    }
                    if (rec.flags & ACCOUNT_FLAG_RAW_TOMBSTONE) == 0 {
                        return Err(PublicationError::UnprovenAbsence {
                            key: rec.key,
                            reason: "Absent CommittedStore account must set raw_tombstone flag",
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_account_semantics(
    rec: &AccountRecord,
    manifest: &ManifestEntry,
    limits: &Limits,
) -> Result<(), PublicationError> {
    validate_account_record_fields(rec)?;
    if rec.data_len > limits.account_data_bytes {
        return Err(PublicationError::InvalidLength {
            section: "account_data_bytes",
            expected: limits.account_data_bytes,
            actual: rec.data_len,
        });
    }
    if rec.data_len > manifest.max_data_len {
        return Err(PublicationError::InvalidLength {
            section: "manifest_max_data_len",
            expected: manifest.max_data_len,
            actual: rec.data_len,
        });
    }
    if manifest.presence_policy == PresencePolicy::MustPresent && rec.state != AccountState::Present
    {
        return Err(PublicationError::UnprovenAbsence {
            key: rec.key,
            reason: "account marked MustPresent in manifest is Absent",
        });
    }
    Ok(())
}

fn validate_clock_account_parts(
    record: &AccountRecord,
    data: &[u8],
    bank_slot: u64,
) -> Result<FrozenClock, PublicationError> {
    if record.state != AccountState::Present {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar account must be Present",
        });
    }
    if record.owner != SYSVAR_OWNER {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar owner mismatch",
        });
    }
    if data.len() != CLOCK_ACCOUNT_DATA_LEN {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar data must be exactly 40 bytes",
        });
    }
    let clock = FrozenClock::decode(data)?;
    if clock.slot != bank_slot {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar slot does not match Bank.slot",
        });
    }
    Ok(clock)
}

fn validate_clock_account(
    clock_acc: &OwnedAccountRecord,
    bank_slot: u64,
) -> Result<FrozenClock, PublicationError> {
    validate_clock_account_parts(&clock_acc.record, &clock_acc.data, bank_slot)
}

fn validate_completion_counts(
    comp: &CompletionRecord,
    key_counts: &[KeyCountRecord],
    limits: &Limits,
) -> Result<(), PublicationError> {
    if comp.admitted_account_callbacks != comp.retained_account_callbacks {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "admitted_account_callbacks must equal retained_account_callbacks",
        });
    }
    if comp.admitted_account_callbacks > limits.bank_account_callbacks {
        return Err(PublicationError::InvalidLength {
            section: "bank_account_callbacks",
            expected: limits.bank_account_callbacks,
            actual: comp.admitted_account_callbacks,
        });
    }
    let signed_plus_null = comp
        .signed_callbacks
        .checked_add(comp.null_callbacks)
        .ok_or(PublicationError::ArithmeticOverflow { context: "signed_plus_null" })?;
    if signed_plus_null != comp.admitted_account_callbacks {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "signed_callbacks + null_callbacks must equal admitted_account_callbacks",
        });
    }
    if comp.expected_transactions != comp.observed_transactions
        || comp.observed_transactions > limits.bank_transactions
    {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "transaction counts must match and fit within limits",
        });
    }
    if comp.expected_entries != comp.observed_entries || comp.observed_entries > limits.bank_entries
    {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "entry counts must match and fit within limits",
        });
    }

    let mut sum_admitted: u64 = 0;
    let mut sum_retained: u64 = 0;
    let mut distinct: u64 = 0;
    for kc in key_counts {
        sum_admitted = sum_admitted
            .checked_add(kc.admitted)
            .ok_or(PublicationError::ArithmeticOverflow { context: "sum_admitted" })?;
        sum_retained = sum_retained
            .checked_add(kc.retained)
            .ok_or(PublicationError::ArithmeticOverflow { context: "sum_retained" })?;
        if kc.admitted > 0 {
            distinct = distinct
                .checked_add(1)
                .ok_or(PublicationError::ArithmeticOverflow { context: "distinct_changed_keys" })?;
        }
    }
    if sum_admitted != comp.admitted_account_callbacks
        || sum_retained != comp.retained_account_callbacks
        || distinct != comp.distinct_changed_keys
    {
        return Err(PublicationError::InvalidCompletionRecord {
            reason: "per-key counts do not sum to completion totals",
        });
    }

    if comp.admitted_account_callbacks == 0 {
        if comp.flags != 0
            || comp.first_account_seq != 0
            || comp.last_account_seq != 0
            || comp.duplicate_account_callbacks != 0
            || comp.first_account_mono_ns != 0
            || comp.last_account_mono_ns != 0
        {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "zero-write completion must have zero account callback metadata",
            });
        }
    } else {
        if comp.flags != COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "non-zero callbacks require has_account_callbacks flag",
            });
        }
        if comp.first_account_seq > comp.last_account_seq
            || comp.first_account_mono_ns > comp.last_account_mono_ns
        {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "account callback sequence or timestamp range inverted",
            });
        }
    }
    Ok(())
}

fn decode_and_validate_path_proof(
    raw: &[u8],
    expected_node_count: u32,
    manifest: &[ManifestEntry],
    limits: &Limits,
    top_bank: &BankRecord,
    top_completion: &CompletionRecord,
) -> Result<PathProof, PublicationError> {
    decode_and_validate_path_proof_budgeted::<NoopDecodeBudget>(
        raw,
        expected_node_count,
        manifest,
        limits,
        top_bank,
        top_completion,
        None,
    )
}

fn decode_and_validate_path_proof_budgeted<B: ReaderDecodeBudget>(
    raw: &[u8],
    expected_node_count: u32,
    manifest: &[ManifestEntry],
    limits: &Limits,
    top_bank: &BankRecord,
    top_completion: &CompletionRecord,
    mut budget: Option<&mut B>,
) -> Result<PathProof, PublicationError> {
    if raw.len() < 8 {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof shorter than 8 bytes",
        });
    }
    let node_count_u64 = read_u64(raw, 0)?;
    if node_count_u64 != u64::from(expected_node_count) {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node_count mismatch with header",
        });
    }

    // Bound `node_count` by the physical minimum size of each framed PathProof node BEFORE
    // performing any allocation (P2-04).
    let kc_table_len = manifest
        .len()
        .checked_mul(KEY_COUNT_STRIDE)
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_min_bytes" })?;
    let min_node_payload = BANK_RECORD_LEN
        .checked_add(COMPLETION_RECORD_LEN)
        .and_then(|v| v.checked_add(8))
        .and_then(|v| v.checked_add(kc_table_len))
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_min_bytes" })?;
    let min_framed_node_bytes = 8usize
        .checked_add(min_node_payload)
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_min_bytes" })?;
    let remaining_bytes = raw.len() - 8;
    let max_possible_nodes = remaining_bytes / min_framed_node_bytes;
    if node_count_u64 > max_possible_nodes as u64 {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node_count exceeds physical capacity of remaining bytes",
        });
    }

    let node_count = u64_to_usize(node_count_u64, "path_proof_node_count")?;
    let nodes_est_bytes = node_count
        .checked_mul(std::mem::size_of::<PathProofNode>())
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_proof_nodes_bytes" })?;
    if let Some(b) = budget.as_deref_mut() {
        b.reserve_path_proof_bytes(nodes_est_bytes)?;
    }

    let mut pos: usize = 8;
    let mut nodes = Vec::new();
    nodes.try_reserve_exact(node_count).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_nodes_alloc",
        current: node_count_u64,
        limit: max_possible_nodes as u64,
    })?;
    if nodes.capacity() > node_count
        && let Some(b) = budget.as_deref_mut()
    {
        let extra = (nodes.capacity() - node_count)
            .checked_mul(std::mem::size_of::<PathProofNode>())
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_proof_nodes_bytes" })?;
        b.reserve_path_proof_bytes(extra)?;
    }

    for ni in 0..node_count {
        let node_bytes = read_framed_slice(raw, &mut pos, "path_proof_node")?;
        let node =
            decode_path_proof_node_budgeted(node_bytes, manifest, limits, budget.as_deref_mut())?;

        if ni > 0 {
            let prev: &PathProofNode = &nodes[ni - 1];
            if node.bank.parent_slot != prev.bank.slot
                || node.bank.parent_last_blockhash != prev.bank.last_blockhash
            {
                return Err(PublicationError::InvalidPathProof {
                    reason: "path proof parent chain broken",
                });
            }
            if (node.bank.flags & BANK_FLAG_PARENT_ID_PRESENT) != 0
                && node.bank.parent_bank_id != prev.bank.bank_id
            {
                return Err(PublicationError::InvalidPathProof {
                    reason: "path proof parent_bank_id mismatch",
                });
            }
        }
        nodes.push(node);
    }

    if pos != raw.len() {
        return Err(PublicationError::InvalidPathProof {
            reason: "unreferenced trailing bytes in PathProof",
        });
    }

    if let Some(last) = nodes.last()
        && (last.bank != *top_bank
            || last.completion.key_counts_digest != top_completion.key_counts_digest
            || last.completion.delta_digest != top_completion.delta_digest)
    {
        return Err(PublicationError::InvalidPathProof {
            reason: "final PathProof node does not match top-level BootstrapRoot bank/completion",
        });
    }

    Ok(PathProof { nodes })
}

fn decode_path_proof_node_budgeted<B: ReaderDecodeBudget>(
    bytes: &[u8],
    manifest: &[ManifestEntry],
    limits: &Limits,
    mut budget: Option<&mut B>,
) -> Result<PathProofNode, PublicationError> {
    let min_fixed = BANK_RECORD_LEN + COMPLETION_RECORD_LEN + 8;
    if bytes.len() < min_fixed {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node truncated before header/counts",
        });
    }
    // PathProof nodes allow parent_id_present=0 only when parent predates activation (§2.1.4).
    let bank = decode_bank(&bytes[0..BANK_RECORD_LEN], false)?;
    let completion =
        decode_completion(&bytes[BANK_RECORD_LEN..BANK_RECORD_LEN + COMPLETION_RECORD_LEN], true)?;

    let mut pos = BANK_RECORD_LEN + COMPLETION_RECORD_LEN;
    let n_u64 = read_u64(bytes, pos)?;
    pos += 8;
    if n_u64 != manifest.len() as u64 {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node key_count mismatch with manifest",
        });
    }
    let kc_bytes_len = manifest
        .len()
        .checked_mul(KEY_COUNT_STRIDE)
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_kc_len" })?;
    let kc_end = pos
        .checked_add(kc_bytes_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_kc_end" })?;
    if kc_end > bytes.len() {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node key_counts truncated",
        });
    }
    let kc_alloc_bytes = manifest
        .len()
        .checked_mul(std::mem::size_of::<KeyCountRecord>())
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_kc_bytes" })?;
    if let Some(b) = budget.as_deref_mut() {
        b.reserve_path_proof_bytes(kc_alloc_bytes)?;
    }
    let key_counts = decode_key_counts_table(&bytes[pos..kc_end], manifest)?;
    if key_counts.capacity() > manifest.len()
        && let Some(b) = budget.as_deref_mut()
    {
        let extra = (key_counts.capacity() - manifest.len())
            .checked_mul(std::mem::size_of::<KeyCountRecord>())
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_kc_bytes" })?;
        b.reserve_path_proof_bytes(extra)?;
    }
    pos = kc_end;

    validate_completion_counts(&completion, &key_counts, limits)?;
    if completion.key_counts_digest != compute_key_counts_digest(&key_counts)? {
        return Err(PublicationError::DigestMismatch { section: "path_node_key_counts" });
    }
    if completion.blockmeta_digest
        != hash_blockmeta(&bank, completion.expected_transactions, completion.expected_entries)
    {
        return Err(PublicationError::DigestMismatch { section: "path_node_blockmeta" });
    }
    if completion.processed_digest != hash_processed(&bank) {
        return Err(PublicationError::DigestMismatch { section: "path_node_processed" });
    }
    if completion.footer_digest != bank.footer_digest {
        return Err(PublicationError::DigestMismatch { section: "path_node_footer" });
    }

    if pos + 8 > bytes.len() {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node missing delta count",
        });
    }
    let k_u64 = read_u64(bytes, pos)?;
    pos += 8;
    if k_u64 != completion.distinct_changed_keys {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof node delta count mismatch with distinct_changed_keys",
        });
    }
    let min_framed_delta_bytes = 8usize
        .checked_add(ACCOUNT_STRIDE)
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_delta_min_bytes" })?;
    let remaining_delta_bytes = bytes.len().saturating_sub(pos);
    let max_possible_deltas = (remaining_delta_bytes / min_framed_delta_bytes).min(manifest.len());
    if k_u64 > max_possible_deltas as u64 {
        return Err(PublicationError::InvalidPathProof {
            reason: "path proof delta count exceeds physical capacity of remaining bytes",
        });
    }
    let k = u64_to_usize(k_u64, "path_node_delta_count")?;
    let delta_vec_bytes = k
        .checked_mul(std::mem::size_of::<OwnedAccountRecord>())
        .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_deltas_bytes" })?;
    if let Some(b) = budget.as_deref_mut() {
        b.reserve_path_proof_bytes(delta_vec_bytes)?;
    }
    let mut delta_accounts: Vec<OwnedAccountRecord> = Vec::new();
    delta_accounts.try_reserve_exact(k).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_deltas_alloc",
        current: k_u64,
        limit: max_possible_deltas as u64,
    })?;
    if delta_accounts.capacity() > k
        && let Some(b) = budget.as_deref_mut()
    {
        let extra = (delta_accounts.capacity() - k)
            .checked_mul(std::mem::size_of::<OwnedAccountRecord>())
            .ok_or(PublicationError::ArithmeticOverflow { context: "path_node_deltas_bytes" })?;
        b.reserve_path_proof_bytes(extra)?;
    }

    for di in 0..k {
        let canon = read_framed_slice(bytes, &mut pos, "path_node_delta_account")?;
        if canon.len() < ACCOUNT_STRIDE {
            return Err(PublicationError::InvalidPathProof {
                reason: "delta account shorter than Account256",
            });
        }
        let rec = decode_account_record(&canon[..ACCOUNT_STRIDE])?;
        if rec.data_offset != 0 {
            return Err(PublicationError::InvalidOffset {
                section: "path_node_delta_account",
                expected: 0,
                actual: rec.data_offset,
            });
        }
        let raw_data = &canon[ACCOUNT_STRIDE..];
        if raw_data.len() as u64 != rec.data_len {
            return Err(PublicationError::InvalidLength {
                section: "path_node_delta_account_data",
                expected: rec.data_len,
                actual: raw_data.len() as u64,
            });
        }
        if raw_sha256(raw_data) != rec.data_sha256 {
            return Err(PublicationError::DigestMismatch {
                section: "path_node_delta_account_data",
            });
        }
        if di > 0 && delta_accounts[di - 1].record.key >= rec.key {
            return Err(PublicationError::UnsortedKeys { index: di });
        }
        let man_idx = manifest
            .binary_search_by_key(&rec.key, |m| m.key)
            .map_err(|_| PublicationError::MissingManifestKey { key: rec.key })?;
        if key_counts[man_idx].admitted == 0 {
            return Err(PublicationError::InvalidPathProof {
                reason: "delta account key has zero admitted callbacks in node key_counts",
            });
        }
        if rec.data_len > manifest[man_idx].max_data_len || rec.data_len > limits.account_data_bytes
        {
            return Err(PublicationError::InvalidLength {
                section: "path_node_delta_data_len",
                expected: manifest[man_idx].max_data_len,
                actual: rec.data_len,
            });
        }
        let data_vec = if raw_data.is_empty() {
            Vec::new()
        } else {
            if let Some(b) = budget.as_deref_mut() {
                b.reserve_path_proof_bytes(raw_data.len())?;
            }
            let mut v = Vec::new();
            v.try_reserve_exact(raw_data.len()).map_err(|_| PublicationError::ResourceLimit {
                resource: "path_proof_delta_data_alloc",
                current: raw_data.len() as u64,
                limit: limits.account_data_bytes,
            })?;
            v.extend_from_slice(raw_data);
            if v.capacity() > raw_data.len()
                && let Some(b) = budget.as_deref_mut()
            {
                b.reserve_path_proof_bytes(v.capacity() - raw_data.len())?;
            }
            v
        };
        delta_accounts.push(OwnedAccountRecord { record: rec, data: data_vec });
    }

    if pos != bytes.len() {
        return Err(PublicationError::InvalidPathProof {
            reason: "unreferenced trailing bytes in path proof node",
        });
    }
    if completion.delta_digest != compute_delta_digest(&delta_accounts)? {
        return Err(PublicationError::DigestMismatch { section: "path_node_delta" });
    }

    Ok(PathProofNode { bank, completion, key_counts, delta_accounts })
}

fn take_canonical_blob_slice<'a>(
    file: &'a [u8],
    cursor: &mut u64,
    blob_start: u64,
    blob_end: u64,
    offset: u64,
    len: u64,
    section: &'static str,
) -> Result<&'a [u8], PublicationError> {
    let end =
        offset.checked_add(len).ok_or(PublicationError::ArithmeticOverflow { context: section })?;
    if offset < blob_start || end > blob_end {
        return Err(PublicationError::InvalidOffset {
            section,
            expected: align64(*cursor)?,
            actual: offset,
        });
    }
    if offset < *cursor {
        return Err(PublicationError::OverlappingOrAliasedSlice { section });
    }
    let expected_offset = align64(*cursor)?;
    if offset != expected_offset {
        return Err(PublicationError::InvalidOffset {
            section,
            expected: expected_offset,
            actual: offset,
        });
    }
    let pad_start = u64_to_usize(*cursor, section)?;
    let pad_end = u64_to_usize(expected_offset, section)?;
    if !is_all_zero(&file[pad_start..pad_end]) {
        return Err(PublicationError::NonZeroPadding { section });
    }
    let end_usize = u64_to_usize(end, section)?;
    *cursor = end;
    Ok(&file[pad_end..end_usize])
}

fn check_offset(section: &'static str, expected: u64, actual: u64) -> Result<(), PublicationError> {
    if actual != expected {
        return Err(PublicationError::InvalidOffset { section, expected, actual });
    }
    Ok(())
}

fn slice_range<'a>(
    bytes: &'a [u8],
    offset: u64,
    len: u64,
    section: &'static str,
) -> Result<&'a [u8], PublicationError> {
    let end =
        offset.checked_add(len).ok_or(PublicationError::ArithmeticOverflow { context: section })?;
    let start_usize = u64_to_usize(offset, section)?;
    let end_usize = u64_to_usize(end, section)?;
    bytes
        .get(start_usize..end_usize)
        .ok_or(PublicationError::TruncatedInput { expected: end_usize, actual: bytes.len() })
}

fn read_framed_slice<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    section: &'static str,
) -> Result<&'a [u8], PublicationError> {
    let header_end =
        pos.checked_add(8).ok_or(PublicationError::ArithmeticOverflow { context: section })?;
    if header_end > bytes.len() {
        return Err(PublicationError::TruncatedInput { expected: header_end, actual: bytes.len() });
    }
    let item_len_u64 = read_u64(bytes, *pos)?;
    let item_len = u64_to_usize(item_len_u64, section)?;
    let item_end = header_end
        .checked_add(item_len)
        .ok_or(PublicationError::ArithmeticOverflow { context: section })?;
    if item_end > bytes.len() {
        return Err(PublicationError::TruncatedInput { expected: item_end, actual: bytes.len() });
    }
    *pos = item_end;
    Ok(&bytes[header_end..item_end])
}

#[inline]
pub(crate) fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

#[inline]
pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PublicationError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(PublicationError::TruncatedInput { expected: offset + 2, actual: bytes.len() })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PublicationError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(PublicationError::TruncatedInput { expected: offset + 4, actual: bytes.len() })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, PublicationError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(PublicationError::TruncatedInput { expected: offset + 8, actual: bytes.len() })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
pub(crate) fn read_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], PublicationError> {
    let end = offset
        .checked_add(N)
        .ok_or(PublicationError::ArithmeticOverflow { context: "read_array" })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(PublicationError::TruncatedInput { expected: end, actual: bytes.len() })?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::publication::writer::PublicationWriter;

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

    #[test]
    fn p1_14_verified_completion_rejects_unverified_or_inconsistent_facts() {
        let limits = Limits::hard_limits();
        let bank = make_bank(100);
        let manifest = vec![ManifestEntry {
            key: CLOCK_SYSVAR_KEY,
            roles: 8192,
            max_data_len: 40,
            presence_policy: PresencePolicy::MustPresent,
            source_class: SourceClass::AmmState,
        }];
        let clock_acc = make_clock_acc(100);
        let kc_one = vec![KeyCountRecord {
            key: CLOCK_SYSVAR_KEY,
            admitted: 1,
            retained: 1,
            last_ingress_seq: 1002,
            selected_write_version: 100,
        }];
        let kc_zero = vec![KeyCountRecord {
            key: CLOCK_SYSVAR_KEY,
            admitted: 0,
            retained: 0,
            last_ingress_seq: 0,
            selected_write_version: 0,
        }];
        let events_one = compute_account_events_digest(&[(1002, 1_002_000, clock_acc.clone())])
            .expect("events_one");
        let events_empty = compute_account_events_digest(&[]).expect("events_empty");
        let tx_empty = hash_transactions(&[]).expect("tx_empty");
        let ent_empty = hash_entries(&[]).expect("ent_empty");

        let valid_facts = CompletionFacts {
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
            account_events_digest: events_one,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: 1_004_001,
        };

        // 1. DeltaProof cannot obtain a standalone VerifiedCompletion.
        let mut delta_facts = valid_facts.clone();
        delta_facts.kind = CompletionKind::DeltaProof;
        assert!(matches!(
            VerifiedCompletion::verify(
                &delta_facts,
                &bank,
                &manifest,
                &kc_one,
                std::slice::from_ref(&clock_acc),
                &limits,
            ),
            Err(PublicationError::InvalidCompletionRecord { .. })
        ));

        // 2. Missing delta_accounts relative to key_counts must fail.
        assert!(matches!(
            VerifiedCompletion::verify(&valid_facts, &bank, &manifest, &kc_one, &[], &limits),
            Err(PublicationError::InvalidCompletionRecord { .. })
        ));

        // 3. Zero-write completion with fabricated non-empty account_events_digest must fail.
        let mut zero_bad_digest = valid_facts.clone();
        zero_bad_digest.null_callbacks = 0;
        zero_bad_digest.first_account_seq = 0;
        zero_bad_digest.last_account_seq = 0;
        zero_bad_digest.first_account_mono_ns = 0;
        zero_bad_digest.last_account_mono_ns = 0;
        zero_bad_digest.account_events_digest = [0x99u8; 32];
        assert!(matches!(
            VerifiedCompletion::verify(&zero_bad_digest, &bank, &manifest, &kc_zero, &[], &limits),
            Err(PublicationError::DigestMismatch { section: "account_events" })
        ));

        // 4. Zero-write with real empty digest succeeds and derives checks == COMPLETION_CHECKS_FULL.
        let mut zero_ok = zero_bad_digest;
        zero_ok.account_events_digest = events_empty;
        let vc_zero =
            VerifiedCompletion::verify(&zero_ok, &bank, &manifest, &kc_zero, &[], &limits)
                .expect("valid zero-write facts should verify");
        assert_eq!(vc_zero.checks(), COMPLETION_CHECKS_FULL);

        // 5. Non-zero callbacks with all-zero events digest must fail.
        let mut bad_events = valid_facts.clone();
        bad_events.account_events_digest = [0u8; 32];
        assert!(matches!(
            VerifiedCompletion::verify(
                &bad_events,
                &bank,
                &manifest,
                &kc_one,
                std::slice::from_ref(&clock_acc),
                &limits,
            ),
            Err(PublicationError::DigestMismatch { section: "account_events" })
        ));

        // 6. Zero transactions with bogus transactions_digest must fail.
        let mut bad_tx = valid_facts.clone();
        bad_tx.transactions_digest = [0x11u8; 32];
        assert!(matches!(
            VerifiedCompletion::verify(
                &bad_tx,
                &bank,
                &manifest,
                &kc_one,
                std::slice::from_ref(&clock_acc),
                &limits,
            ),
            Err(PublicationError::DigestMismatch { section: "transactions" })
        ));

        // 7. seal_mono_ns earlier than processed_mono_ns must fail.
        let mut bad_seal = valid_facts.clone();
        bad_seal.seal_mono_ns = bank.processed_mono_ns - 1;
        assert!(matches!(
            VerifiedCompletion::verify(
                &bad_seal,
                &bank,
                &manifest,
                &kc_one,
                std::slice::from_ref(&clock_acc),
                &limits,
            ),
            Err(PublicationError::InvalidCompletionRecord { .. })
        ));

        // 8. VerifiedCompletion bound to bank 100 cannot be substituted into bank 101 PublicationInputs.
        let vc_100 = VerifiedCompletion::verify(
            &valid_facts,
            &bank,
            &manifest,
            &kc_one,
            std::slice::from_ref(&clock_acc),
            &limits,
        )
        .expect("valid bank 100 completion");
        let req = b"{}".to_vec();
        let resp = b"{}".to_vec();
        let bad_sub_inputs = PublicationInputs {
            generation: 1,
            source: SourceRecord {
                major: FORMAT_MAJOR,
                minor: FORMAT_MINOR,
                flags: 0,
                source_uuid: [0x07u8; 16],
                os_boot_id: [0x08u8; 16],
                genesis_hash: [0x09u8; 32],
                validator_identity: [0x0au8; 32],
                validator_git: [0x0bu8; 20],
                plugin_git: [0x0cu8; 20],
                build_manifest_hash: [0x0du8; 32],
                runtime_profile_hash: [0u8; 32],
                deployment_binding_hash: [0x0fu8; 32],
                source_start_mono_ns: 1,
            },
            coverage_epoch: 1,
            activation_slot_exclusive: 97,
            activation_seq: 1,
            registration_request_id: 1,
            coverage_flags: COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP,
            anchor_slot: 101,
            anchor_bank_id: 101,
            anchor_last_blockhash: [0x65u8; 32],
            limits,
            bank: make_bank(101),
            completion: vc_100,
            manifest,
            accounts: vec![make_clock_acc(101)],
            key_counts: kc_one,
            baselines: vec![OwnedBaselineBatch {
                record: BaselineBatchRecord {
                    batch_id: 0,
                    context_slot: 99,
                    resolved_bank_id: 99,
                    first_key_index: 0,
                    key_count: 1,
                    request_offset: 0,
                    request_len: req.len() as u64,
                    response_offset: 0,
                    response_len: resp.len() as u64,
                    request_sha256: raw_sha256(&req),
                    response_sha256: raw_sha256(&resp),
                },
                raw_request: req,
                raw_response: resp,
            }],
            path_proof: Some(PathProof { nodes: Vec::new() }),
            parent: None,
            published_mono_ns: 1_014_002,
            publish_ingress_high_seq: 1014,
            revocation_epoch: 1,
        };
        assert!(matches!(
            VerifiedPublication::verify(bad_sub_inputs),
            Err(PublicationError::DigestMismatch { section: "verified_completion_bank" })
        ));
    }

    #[test]
    fn g8_verified_publication_reencode_matches_golden_fixtures() {
        let fixture_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/publication_v2");
        let boot_fixture =
            fs::read(fixture_dir.join("G8-bootstrap.bin")).expect("read G8-bootstrap.bin");
        let desc_fixture =
            fs::read(fixture_dir.join("G8-descendant.bin")).expect("read G8-descendant.bin");

        let decoded_boot = PublicationCodec::decode(&boot_fixture).expect("decode G8 bootstrap");
        let decoded_desc = PublicationCodec::decode(&desc_fixture).expect("decode G8 descendant");

        // Rebuild G8 BootstrapRoot via VerifiedCompletion::verify -> VerifiedPublication::verify -> verify_and_prepare.
        let boot_comp = decoded_boot.completion();
        let boot_path = decoded_boot.path_proof().expect("bootstrap path proof").clone();
        let boot_delta = boot_path.nodes.last().expect("last path node").delta_accounts.clone();
        let boot_facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: boot_comp.account_fence_seq,
            signed_callbacks: boot_comp.signed_callbacks,
            null_callbacks: boot_comp.null_callbacks,
            expected_transactions: boot_comp.expected_transactions,
            observed_transactions: boot_comp.observed_transactions,
            expected_entries: boot_comp.expected_entries,
            observed_entries: boot_comp.observed_entries,
            first_account_seq: boot_comp.first_account_seq,
            last_account_seq: boot_comp.last_account_seq,
            duplicate_account_callbacks: boot_comp.duplicate_account_callbacks,
            parent_publication_id: [0u8; 32],
            account_events_digest: boot_comp.account_events_digest,
            transactions_digest: boot_comp.transactions_digest,
            entries_digest: boot_comp.entries_digest,
            first_account_mono_ns: boot_comp.first_account_mono_ns,
            last_account_mono_ns: boot_comp.last_account_mono_ns,
            seal_mono_ns: boot_comp.seal_mono_ns,
        };
        let boot_vc = VerifiedCompletion::verify(
            &boot_facts,
            decoded_boot.bank(),
            decoded_boot.manifest(),
            decoded_boot.key_counts(),
            &boot_delta,
            decoded_boot.limits(),
        )
        .expect("verify G8 bootstrap completion");
        let boot_vp = VerifiedPublication::verify(PublicationInputs {
            generation: decoded_boot.identity().generation,
            source: *decoded_boot.source(),
            coverage_epoch: decoded_boot.coverage().coverage_epoch,
            activation_slot_exclusive: decoded_boot.coverage().activation_slot_exclusive,
            activation_seq: decoded_boot.coverage().activation_seq,
            registration_request_id: decoded_boot.coverage().registration_request_id,
            coverage_flags: decoded_boot.coverage().flags,
            anchor_slot: decoded_boot.coverage().anchor_slot,
            anchor_bank_id: decoded_boot.coverage().anchor_bank_id,
            anchor_last_blockhash: decoded_boot.coverage().anchor_last_blockhash,
            limits: *decoded_boot.limits(),
            bank: *decoded_boot.bank(),
            completion: boot_vc,
            manifest: decoded_boot.manifest().to_vec(),
            accounts: decoded_boot.accounts().to_vec(),
            key_counts: decoded_boot.key_counts().to_vec(),
            baselines: decoded_boot.baselines().to_vec(),
            path_proof: Some(boot_path),
            parent: None,
            published_mono_ns: decoded_boot.publication().published_mono_ns,
            publish_ingress_high_seq: decoded_boot.publication().publish_ingress_high_seq,
            revocation_epoch: decoded_boot.publication().revocation_epoch,
        })
        .expect("verify G8 bootstrap publication");
        let boot_parent_binding = boot_vp.parent_binding().expect("G8 bootstrap parent binding");
        let boot_prep = PublicationWriter::verify_and_prepare(boot_vp).expect("prepare bootstrap");
        assert_eq!(boot_prep.as_bytes(), boot_fixture.as_slice());

        // Rebuild G8 Descendant via VerifiedCompletion::verify -> VerifiedPublication::verify -> verify_and_prepare.
        let desc_comp = decoded_desc.completion();
        let desc_delta = vec![decoded_desc.accounts()[2].clone()];
        let mut desc_delta_canon = desc_delta;
        desc_delta_canon[0].record.data_offset = 0;
        let desc_facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: desc_comp.account_fence_seq,
            signed_callbacks: desc_comp.signed_callbacks,
            null_callbacks: desc_comp.null_callbacks,
            expected_transactions: desc_comp.expected_transactions,
            observed_transactions: desc_comp.observed_transactions,
            expected_entries: desc_comp.expected_entries,
            observed_entries: desc_comp.observed_entries,
            first_account_seq: desc_comp.first_account_seq,
            last_account_seq: desc_comp.last_account_seq,
            duplicate_account_callbacks: desc_comp.duplicate_account_callbacks,
            parent_publication_id: decoded_boot.identity().publication_id,
            account_events_digest: desc_comp.account_events_digest,
            transactions_digest: desc_comp.transactions_digest,
            entries_digest: desc_comp.entries_digest,
            first_account_mono_ns: desc_comp.first_account_mono_ns,
            last_account_mono_ns: desc_comp.last_account_mono_ns,
            seal_mono_ns: desc_comp.seal_mono_ns,
        };
        let desc_vc = VerifiedCompletion::verify(
            &desc_facts,
            decoded_desc.bank(),
            decoded_desc.manifest(),
            decoded_desc.key_counts(),
            &desc_delta_canon,
            decoded_desc.limits(),
        )
        .expect("verify G8 descendant completion");
        let desc_vp = VerifiedPublication::verify(PublicationInputs {
            generation: decoded_desc.identity().generation,
            source: *decoded_desc.source(),
            coverage_epoch: decoded_desc.coverage().coverage_epoch,
            activation_slot_exclusive: decoded_desc.coverage().activation_slot_exclusive,
            activation_seq: decoded_desc.coverage().activation_seq,
            registration_request_id: decoded_desc.coverage().registration_request_id,
            coverage_flags: decoded_desc.coverage().flags,
            anchor_slot: decoded_desc.coverage().anchor_slot,
            anchor_bank_id: decoded_desc.coverage().anchor_bank_id,
            anchor_last_blockhash: decoded_desc.coverage().anchor_last_blockhash,
            limits: *decoded_desc.limits(),
            bank: *decoded_desc.bank(),
            completion: desc_vc,
            manifest: decoded_desc.manifest().to_vec(),
            accounts: decoded_desc.accounts().to_vec(),
            key_counts: decoded_desc.key_counts().to_vec(),
            baselines: decoded_desc.baselines().to_vec(),
            path_proof: None,
            parent: Some(boot_parent_binding),
            published_mono_ns: decoded_desc.publication().published_mono_ns,
            publish_ingress_high_seq: decoded_desc.publication().publish_ingress_high_seq,
            revocation_epoch: decoded_desc.publication().revocation_epoch,
        })
        .expect("verify G8 descendant publication");
        let desc_prep = PublicationWriter::verify_and_prepare(desc_vp).expect("prepare descendant");
        assert_eq!(desc_prep.as_bytes(), desc_fixture.as_slice());
    }

    // Frozen reference implementations from base commit (Vec concatenation + domain_hash)
    // kept strictly inside #[cfg(test)] as independent oracle for C1 streaming SHA equivalence.
    fn ref_account_map_digest(accounts: &[OwnedAccountRecord]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut out = Vec::new();
        out.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
        for acc in accounts {
            let canon = encode_canonical_account(acc);
            push_framed(&mut out, &canon).expect("ref push_framed");
        }
        domain_hash("account-map", &out)
    }

    fn ref_delta_digest(accounts: &[OwnedAccountRecord]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut out = Vec::new();
        out.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
        for acc in accounts {
            let canon = encode_canonical_account(acc);
            push_framed(&mut out, &canon).expect("ref push_framed");
        }
        domain_hash("delta", &out)
    }

    fn ref_account_events_digest(events: &[(u64, u64, OwnedAccountRecord)]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut out = Vec::new();
        out.extend_from_slice(&(events.len() as u64).to_le_bytes());
        for (seq, mono_ns, acc) in events {
            let mut adjusted = acc.clone();
            adjusted.record.covered_observed_seq = *seq;
            adjusted.record.data_offset = 0;
            let canon = encode_canonical_account(&adjusted);
            let mut item = Vec::with_capacity(16 + canon.len());
            item.extend_from_slice(&seq.to_le_bytes());
            item.extend_from_slice(&mono_ns.to_le_bytes());
            item.extend_from_slice(&canon);
            push_framed(&mut out, &item).expect("ref push_framed");
        }
        domain_hash("account-events", &out)
    }

    fn ref_baselines_digest(baselines: &[OwnedBaselineBatch]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut out = Vec::new();
        out.extend_from_slice(&(baselines.len() as u64).to_le_bytes());
        for batch in baselines {
            let mut zeroed = batch.record;
            zeroed.request_offset = 0;
            zeroed.response_offset = 0;
            let rec_bytes = encode_baseline_record(&zeroed);
            push_framed(&mut out, &rec_bytes).expect("ref push_framed");
            push_framed(&mut out, &batch.raw_request).expect("ref push_framed");
            push_framed(&mut out, &batch.raw_response).expect("ref push_framed");
        }
        domain_hash("baselines", &out)
    }

    fn ref_key_counts_digest(counts: &[KeyCountRecord]) -> [u8; 32] {
        let mut out = Vec::with_capacity(8 + counts.len() * KEY_COUNT_STRIDE);
        out.extend_from_slice(&(counts.len() as u64).to_le_bytes());
        for kc in counts {
            out.extend_from_slice(&encode_key_count_record(kc));
        }
        domain_hash("counts", &out)
    }

    fn ref_manifest_digest(manifest: &[ManifestEntry]) -> [u8; 32] {
        let mut out = Vec::with_capacity(8 + manifest.len() * MANIFEST_STRIDE);
        out.extend_from_slice(&(manifest.len() as u64).to_le_bytes());
        for entry in manifest {
            out.extend_from_slice(&encode_manifest_entry(entry));
        }
        domain_hash("manifest", &out)
    }

    fn ref_hash_transactions(entries: &[(u64, [u8; 64], bool, bool)]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (index, signature, is_vote, failed) in entries {
            let mut item = [0u8; 74];
            item[0..8].copy_from_slice(&index.to_le_bytes());
            item[8..72].copy_from_slice(signature);
            item[72] = u8::from(*is_vote);
            item[73] = u8::from(*failed);
            push_framed(&mut buf, &item).expect("ref push_framed");
        }
        domain_hash("transactions", &buf)
    }

    fn ref_hash_entries(entries: &[(u64, u64, u64, u64, [u8; 32])]) -> [u8; 32] {
        use crate::publication::identity::push_framed;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (index, start_tx, exec_tx, num_hashes, hash) in entries {
            let mut item = [0u8; 64];
            item[0..8].copy_from_slice(&index.to_le_bytes());
            item[8..16].copy_from_slice(&start_tx.to_le_bytes());
            item[16..24].copy_from_slice(&exec_tx.to_le_bytes());
            item[24..32].copy_from_slice(&num_hashes.to_le_bytes());
            item[32..64].copy_from_slice(hash);
            push_framed(&mut buf, &item).expect("ref push_framed");
        }
        domain_hash("entries", &buf)
    }

    #[rstest::rstest]
    #[case::empty(0)]
    #[case::one(1)]
    #[case::sha_block_minus_1(63)]
    #[case::sha_block(64)]
    #[case::sha_block_plus_1(65)]
    #[case::page_minus_1(4095)]
    #[case::page_exact(4096)]
    #[case::page_plus_1(4097)]
    fn c1_streamed_digest_matches_frozen_reference(#[case] payload_len: usize) {
        let data: Vec<u8> = (0..payload_len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let acc1 = OwnedAccountRecord {
            record: AccountRecord {
                key: [0x11; 32],
                owner: [0x22; 32],
                lamports: 12345,
                rent_epoch: 7,
                // Deliberately non-zero offset to verify zero-offset canonicalization.
                data_offset: 8192,
                data_len: data.len() as u64,
                last_write_slot: 100,
                last_write_bank_id: 100,
                write_version: 55,
                baseline_observed_slot: 0,
                baseline_observed_bank_id: 0,
                covered_observed_seq: 999,
                signature: [0x33; 64],
                data_sha256: raw_sha256(&data),
                state: AccountState::Present,
                source_kind: AccountSourceKind::CommittedStore,
                executable: payload_len % 2 == 1,
                flags: ACCOUNT_FLAG_LAST_WRITE_PAIR
                    | ACCOUNT_FLAG_WRITE_VERSION
                    | ACCOUNT_FLAG_SIGNATURE,
            },
            data: data.clone(),
        };
        let acc_absent = OwnedAccountRecord {
            record: AccountRecord {
                key: [0x44; 32],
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

        // Empty slices match reference.
        assert_eq!(
            compute_account_map_digest(&[]).expect("empty map"),
            ref_account_map_digest(&[])
        );
        assert_eq!(compute_delta_digest(&[]).expect("empty delta"), ref_delta_digest(&[]));
        assert_eq!(
            compute_account_events_digest(&[]).expect("empty events"),
            ref_account_events_digest(&[])
        );
        assert_eq!(
            compute_baselines_digest(&[]).expect("empty baselines"),
            ref_baselines_digest(&[])
        );
        assert_eq!(
            compute_key_counts_digest(&[]).expect("empty counts"),
            ref_key_counts_digest(&[])
        );
        assert_eq!(compute_manifest_digest(&[]).expect("empty manifest"), ref_manifest_digest(&[]));
        assert_eq!(hash_transactions(&[]).expect("empty tx"), ref_hash_transactions(&[]));
        assert_eq!(hash_entries(&[]).expect("empty entries"), ref_hash_entries(&[]));

        // Non-empty slices match reference byte-for-byte.
        let accounts = vec![acc1.clone(), acc_absent];
        assert_eq!(
            compute_canonical_account_digest(&acc1).expect("canon acc"),
            domain_hash("account", &encode_canonical_account(&acc1))
        );
        assert_eq!(
            compute_account_map_digest(&accounts).expect("map"),
            ref_account_map_digest(&accounts)
        );
        assert_eq!(compute_delta_digest(&accounts).expect("delta"), ref_delta_digest(&accounts));

        // Duplicate account events with seq override (input covered_observed_seq = 999,
        // events rewrite to 1001 and 1005).
        let events = vec![(1001, 50_000, acc1.clone()), (1005, 51_000, acc1.clone())];
        assert_eq!(
            compute_account_events_digest(&events).expect("events"),
            ref_account_events_digest(&events)
        );

        // Baselines with deliberately non-zero request/response offsets.
        let req = if data.is_empty() { b"{}".to_vec() } else { data.clone() };
        let mut resp = req.clone();
        resp.push(b'!');
        let baselines = vec![OwnedBaselineBatch {
            record: BaselineBatchRecord {
                batch_id: 0,
                context_slot: 98,
                resolved_bank_id: 98,
                first_key_index: 0,
                key_count: 2,
                request_offset: 4096,
                request_len: req.len() as u64,
                response_offset: 8192,
                response_len: resp.len() as u64,
                request_sha256: raw_sha256(&req),
                response_sha256: raw_sha256(&resp),
            },
            raw_request: req,
            raw_response: resp,
        }];
        assert_eq!(
            compute_baselines_digest(&baselines).expect("baselines"),
            ref_baselines_digest(&baselines)
        );

        let counts = vec![
            KeyCountRecord {
                key: [0x11; 32],
                admitted: 2,
                retained: 2,
                last_ingress_seq: 1005,
                selected_write_version: 55,
            },
            KeyCountRecord {
                key: [0x44; 32],
                admitted: 0,
                retained: 0,
                last_ingress_seq: 0,
                selected_write_version: 0,
            },
        ];
        assert_eq!(
            compute_key_counts_digest(&counts).expect("counts"),
            ref_key_counts_digest(&counts)
        );

        let manifest = vec![
            ManifestEntry {
                key: [0x11; 32],
                roles: 1,
                max_data_len: 8192,
                presence_policy: PresencePolicy::MustPresent,
                source_class: SourceClass::AmmState,
            },
            ManifestEntry {
                key: [0x44; 32],
                roles: 2,
                max_data_len: 0,
                presence_policy: PresencePolicy::AllowProvenAbsent,
                source_class: SourceClass::ExternalDependency,
            },
        ];
        assert_eq!(
            compute_manifest_digest(&manifest).expect("manifest"),
            ref_manifest_digest(&manifest)
        );

        let txs = vec![(0, [0xaa; 64], false, false), (1, [0xbb; 64], true, true)];
        assert_eq!(hash_transactions(&txs).expect("txs"), ref_hash_transactions(&txs));
        let ents = vec![(0, 0, 2, 10, [0xcc; 32]), (1, 2, 0, 5, [0xdd; 32])];
        assert_eq!(hash_entries(&ents).expect("ents"), ref_hash_entries(&ents));
    }

    #[test]
    fn c1_domain_hasher_fails_closed_on_length_mismatch() {
        let mut h = DomainHasher::new("test", 10);
        h.update(&[1u8; 5]).expect("partial update");
        let err = h.finalize().expect_err("under-written stream must fail closed");
        assert!(matches!(
            err,
            PublicationError::InvalidLength {
                section: "domain_hash_stream",
                expected: 10,
                actual: 5
            }
        ));
    }

    fn build_synthetic_descendant_inputs(
        num_keys: usize,
        num_batches: usize,
        changed_count: usize,
        size_delta: isize,
    ) -> PublicationInputs {
        let limits = Limits::hard_limits();
        let source = SourceRecord {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            flags: SOURCE_FLAG_RUNTIME_PROFILE_PRESENT,
            source_uuid: [0x21u8; 16],
            os_boot_id: [0x22u8; 16],
            genesis_hash: [0x23u8; 32],
            validator_identity: [0x24u8; 32],
            validator_git: [0x25u8; 20],
            plugin_git: [0x26u8; 20],
            build_manifest_hash: [0x27u8; 32],
            runtime_profile_hash: [0x28u8; 32],
            deployment_binding_hash: [0x29u8; 32],
            source_start_mono_ns: 1,
        };
        let mut manifest = Vec::with_capacity(num_keys);
        manifest.push(ManifestEntry {
            key: CLOCK_SYSVAR_KEY,
            roles: 8192,
            max_data_len: 40,
            presence_policy: PresencePolicy::MustPresent,
            source_class: SourceClass::ProgramAndRuntime,
        });
        for i in 1..num_keys {
            let mut key = [0u8; 32];
            key[0] = 0x30;
            key[1..5].copy_from_slice(&(i as u32).to_be_bytes());
            manifest.push(ManifestEntry {
                key,
                roles: 1,
                max_data_len: 4096,
                presence_policy: if i % 7 == 0 {
                    PresencePolicy::AllowProvenAbsent
                } else {
                    PresencePolicy::MustPresent
                },
                source_class: SourceClass::AmmState,
            });
        }
        manifest.sort_by_key(|m| m.key);

        let slot = 101u64;
        let bank = make_bank(slot);
        let mut accounts = Vec::with_capacity(num_keys);
        let mut key_counts = Vec::with_capacity(num_keys);
        let mut delta_accounts = Vec::new();
        let mut events = Vec::new();

        let mut changed_so_far = 0usize;
        for (i, entry) in manifest.iter().enumerate() {
            if entry.key == CLOCK_SYSVAR_KEY {
                let mut acc = make_clock_acc(slot);
                let is_changed = changed_count > 0;
                if is_changed {
                    let seq = 2000 + i as u64;
                    acc.record.covered_observed_seq = seq;
                    key_counts.push(KeyCountRecord {
                        key: entry.key,
                        admitted: 1,
                        retained: 1,
                        last_ingress_seq: seq,
                        selected_write_version: acc.record.write_version,
                    });
                    delta_accounts.push(acc.clone());
                    events.push((seq, 2_000_000 + i as u64, acc.clone()));
                    changed_so_far += 1;
                } else {
                    acc.record.covered_observed_seq = 900;
                    key_counts.push(KeyCountRecord {
                        key: entry.key,
                        admitted: 0,
                        retained: 0,
                        last_ingress_seq: 0,
                        selected_write_version: 0,
                    });
                }
                accounts.push(acc);
            } else if entry.presence_policy == PresencePolicy::AllowProvenAbsent && i % 14 == 0 {
                let acc = OwnedAccountRecord {
                    record: AccountRecord {
                        key: entry.key,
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
                key_counts.push(KeyCountRecord {
                    key: entry.key,
                    admitted: 0,
                    retained: 0,
                    last_ingress_seq: 0,
                    selected_write_version: 0,
                });
                accounts.push(acc);
            } else {
                let base_len: isize = 37 + ((i % 9) * 19) as isize;
                let data_len = (base_len + if i == 0 { size_delta } else { 0 }).max(0) as usize;
                let data: Vec<u8> =
                    (0..data_len).map(|b| ((i * 13 + b * 7) & 0xff) as u8).collect();
                let is_changed = changed_so_far < changed_count;
                let seq = if is_changed { 2000 + i as u64 } else { 500 + i as u64 };
                let acc = OwnedAccountRecord {
                    record: AccountRecord {
                        key: entry.key,
                        owner: [0x55; 32],
                        lamports: 1000 + i as u64,
                        rent_epoch: 5,
                        data_offset: 0,
                        data_len: data.len() as u64,
                        last_write_slot: if is_changed { slot } else { 99 },
                        last_write_bank_id: if is_changed { slot } else { 99 },
                        write_version: 10 + i as u64,
                        baseline_observed_slot: 0,
                        baseline_observed_bank_id: 0,
                        covered_observed_seq: seq,
                        signature: [0u8; 64],
                        data_sha256: raw_sha256(&data),
                        state: AccountState::Present,
                        source_kind: AccountSourceKind::CommittedStore,
                        executable: i % 3 == 0,
                        flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION,
                    },
                    data,
                };
                if is_changed {
                    key_counts.push(KeyCountRecord {
                        key: entry.key,
                        admitted: 1,
                        retained: 1,
                        last_ingress_seq: seq,
                        selected_write_version: acc.record.write_version,
                    });
                    delta_accounts.push(acc.clone());
                    events.push((seq, 2_000_000 + i as u64, acc.clone()));
                    changed_so_far += 1;
                } else {
                    key_counts.push(KeyCountRecord {
                        key: entry.key,
                        admitted: 0,
                        retained: 0,
                        last_ingress_seq: 0,
                        selected_write_version: 0,
                    });
                }
                accounts.push(acc);
            }
        }

        let mut baselines = Vec::with_capacity(num_batches);
        let per_batch = num_keys / num_batches;
        let rem = num_keys % num_batches;
        let mut cursor_k = 0u32;
        for bi in 0..num_batches {
            let cnt = (per_batch + usize::from(bi < rem)) as u32;
            let req = format!("{{\"id\":{bi},\"k\":{cnt}}}").into_bytes();
            let resp = format!("{{\"id\":{bi},\"slot\":99,\"n\":{cnt}}}").into_bytes();
            baselines.push(OwnedBaselineBatch {
                record: BaselineBatchRecord {
                    batch_id: bi as u64,
                    context_slot: 99,
                    resolved_bank_id: 99,
                    first_key_index: cursor_k,
                    key_count: cnt,
                    request_offset: 0,
                    request_len: req.len() as u64,
                    response_offset: 0,
                    response_len: resp.len() as u64,
                    request_sha256: raw_sha256(&req),
                    response_sha256: raw_sha256(&resp),
                },
                raw_request: req,
                raw_response: resp,
            });
            cursor_k += cnt;
        }
        assert_eq!(cursor_k as usize, num_keys);

        let events_digest = compute_account_events_digest(&events).expect("events digest");
        let tx_empty = hash_transactions(&[]).expect("tx empty");
        let ent_empty = hash_entries(&[]).expect("ent empty");

        // Build a verified parent BootstrapRoot at generation 1, slot 100 so that every unchanged
        // account in the Descendant inherits from a real verified direct parent publication (N1-01).
        let parent_slot = 100u64;
        let parent_bank = make_bank(parent_slot);
        let mut parent_accounts = Vec::with_capacity(num_keys);
        let mut parent_key_counts = Vec::with_capacity(num_keys);
        let mut parent_deltas = Vec::new();
        let mut parent_events = Vec::new();
        for (i, entry) in manifest.iter().enumerate() {
            if entry.key == CLOCK_SYSVAR_KEY {
                let mut parent_clock = make_clock_acc(parent_slot);
                let seq = 1002u64;
                parent_clock.record.covered_observed_seq = seq;
                parent_key_counts.push(KeyCountRecord {
                    key: entry.key,
                    admitted: 1,
                    retained: 1,
                    last_ingress_seq: seq,
                    selected_write_version: parent_clock.record.write_version,
                });
                parent_deltas.push(parent_clock.clone());
                parent_events.push((seq, 1_002_000, parent_clock.clone()));
                parent_accounts.push(parent_clock);
            } else {
                let mut p_acc = accounts[i].clone();
                if key_counts[i].admitted > 0 {
                    p_acc.record.last_write_slot = 99;
                    p_acc.record.last_write_bank_id = 99;
                    p_acc.record.covered_observed_seq = 500 + i as u64;
                }
                parent_key_counts.push(KeyCountRecord {
                    key: entry.key,
                    admitted: 0,
                    retained: 0,
                    last_ingress_seq: 0,
                    selected_write_version: 0,
                });
                parent_accounts.push(p_acc);
            }
        }
        let parent_events_digest =
            compute_account_events_digest(&parent_events).expect("parent events digest");
        let parent_facts = CompletionFacts {
            kind: CompletionKind::BootstrapRoot,
            account_fence_seq: 1003,
            signed_callbacks: 0,
            null_callbacks: parent_events.len() as u64,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 1002,
            last_account_seq: 1002,
            duplicate_account_callbacks: 0,
            parent_publication_id: [0u8; 32],
            account_events_digest: parent_events_digest,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: 1_002_000,
            last_account_mono_ns: 1_002_000,
            seal_mono_ns: parent_bank.processed_mono_ns + 1,
        };
        let parent_vc = VerifiedCompletion::verify(
            &parent_facts,
            &parent_bank,
            &manifest,
            &parent_key_counts,
            &parent_deltas,
            &limits,
        )
        .expect("verify parent bootstrap completion");
        let parent_vp = VerifiedPublication::verify(PublicationInputs {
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
            bank: parent_bank,
            completion: parent_vc,
            manifest: manifest.clone(),
            accounts: parent_accounts,
            key_counts: parent_key_counts,
            baselines: baselines.clone(),
            path_proof: Some(PathProof { nodes: Vec::new() }),
            parent: None,
            published_mono_ns: parent_bank.processed_mono_ns + 2,
            publish_ingress_high_seq: 1004,
            revocation_epoch: 1,
        })
        .expect("verify parent bootstrap publication");
        let parent_binding = parent_vp.parent_binding().expect("extract parent binding");
        let parent_pub_id = parent_binding.publication_id();

        let admitted = events.len() as u64;
        let (first_seq, last_seq, first_mono, last_mono) = if admitted == 0 {
            (0, 0, 0, 0)
        } else {
            (
                events.first().expect("first").0,
                events.last().expect("last").0,
                events.first().expect("first").1,
                events.last().expect("last").1,
            )
        };
        let facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: last_seq.max(1000) + 10,
            signed_callbacks: 0,
            null_callbacks: admitted,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: first_seq,
            last_account_seq: last_seq,
            duplicate_account_callbacks: 0,
            parent_publication_id: parent_pub_id,
            account_events_digest: events_digest,
            transactions_digest: tx_empty,
            entries_digest: ent_empty,
            first_account_mono_ns: first_mono,
            last_account_mono_ns: last_mono,
            seal_mono_ns: bank.processed_mono_ns + 1,
        };
        let vc = VerifiedCompletion::verify(
            &facts,
            &bank,
            &manifest,
            &key_counts,
            &delta_accounts,
            &limits,
        )
        .expect("verify completion");

        PublicationInputs {
            generation: 2,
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
            bank,
            completion: vc,
            manifest,
            accounts,
            key_counts,
            baselines,
            path_proof: None,
            parent: Some(parent_binding),
            published_mono_ns: bank.processed_mono_ns + 2,
            publish_ingress_high_seq: 5000,
            revocation_epoch: 1,
        }
    }

    fn build_shared_certificates_for(
        inputs: &PublicationInputs,
    ) -> (EpochKey, Vec<VerifiedAccountEncoding>, VerifiedEpochBaselines) {
        let epoch_key = EpochKey {
            schema_id: schema_id(),
            source_digest: domain_hash("source", &encode_source(&inputs.source)),
            coverage_epoch: inputs.coverage_epoch,
            manifest_digest: compute_manifest_digest(&inputs.manifest).expect("manifest digest"),
            limits_digest: hash_limits(&inputs.limits),
            activation_slot_exclusive: inputs.activation_slot_exclusive,
            activation_seq: inputs.activation_seq,
            registration_request_id: inputs.registration_request_id,
            anchor_slot: inputs.anchor_slot,
            anchor_bank_id: inputs.anchor_bank_id,
            anchor_last_blockhash: inputs.anchor_last_blockhash,
        };
        let encs: Vec<VerifiedAccountEncoding> = inputs
            .accounts
            .iter()
            .zip(inputs.manifest.iter())
            .map(|(acc, man)| {
                VerifiedAccountEncoding::verify(
                    epoch_key,
                    man,
                    &inputs.limits,
                    acc.record,
                    acc.data.clone(),
                )
                .expect("verify account encoding")
            })
            .collect();
        let bls = VerifiedEpochBaselines::verify(
            epoch_key,
            inputs.manifest.len() as u32,
            &inputs.limits,
            inputs.baselines.clone(),
        )
        .expect("verify epoch baselines");
        (epoch_key, encs, bls)
    }

    #[rstest::rstest]
    #[case::zero_changed_1_batch(16, 1, 0, 0)]
    #[case::one_changed_1_batch(16, 1, 1, 0)]
    #[case::many_changed_1_batch(16, 1, 8, 128)]
    #[case::shrink_to_empty_320_batches(320, 320, 4, -37)]
    #[case::grow_320_batches(320, 320, 32, 300)]
    fn c2_c3_c4_c5_shared_matches_owned_and_decoder_byte_for_byte(
        #[case] num_keys: usize,
        #[case] num_batches: usize,
        #[case] changed_count: usize,
        #[case] size_delta: isize,
    ) {
        let inputs =
            build_synthetic_descendant_inputs(num_keys, num_batches, changed_count, size_delta);
        let (_epoch_key, encs, frozen_bl) = build_shared_certificates_for(&inputs);
        let enc_refs: Vec<&VerifiedAccountEncoding> = encs.iter().collect();

        let shared_vp = VerifiedPublication::verify_shared(SharedPublicationInputs {
            generation: inputs.generation,
            source: &inputs.source,
            coverage_epoch: inputs.coverage_epoch,
            activation_slot_exclusive: inputs.activation_slot_exclusive,
            activation_seq: inputs.activation_seq,
            registration_request_id: inputs.registration_request_id,
            coverage_flags: inputs.coverage_flags,
            anchor_slot: inputs.anchor_slot,
            anchor_bank_id: inputs.anchor_bank_id,
            anchor_last_blockhash: inputs.anchor_last_blockhash,
            limits: &inputs.limits,
            bank: &inputs.bank,
            completion: &inputs.completion,
            manifest: &inputs.manifest,
            accounts: &enc_refs,
            key_counts: &inputs.key_counts,
            baselines: &frozen_bl,
            expected_baseline_digest: frozen_bl.baseline_digest(),
            path_proof: inputs.path_proof.as_ref(),
            parent: inputs.parent.as_ref(),
            published_mono_ns: inputs.published_mono_ns,
            publish_ingress_high_seq: inputs.publish_ingress_high_seq,
            revocation_epoch: inputs.revocation_epoch,
        })
        .expect("verify_shared must succeed");

        let owned_vp = VerifiedPublication::verify(inputs).expect("owned verify must succeed");
        let (shared_bytes, shared_val) = shared_vp.into_parts();
        let (owned_bytes, owned_val) = owned_vp.into_parts();

        assert_eq!(
            shared_bytes, owned_bytes,
            "shared and owned encoded pages must be byte-identical"
        );
        assert_eq!(shared_val, owned_val, "shared and owned ValidatedPage must match");

        let decoded =
            PublicationCodec::decode(&shared_bytes).expect("independent decode must pass");
        assert_eq!(decoded, shared_val, "independent decode must match producer ValidatedPage");
    }

    fn run_verify_shared_for(
        inputs: &PublicationInputs,
    ) -> Result<VerifiedPublication, PublicationError> {
        let (_epoch_key, encs, frozen_bl) = build_shared_certificates_for(inputs);
        let enc_refs: Vec<&VerifiedAccountEncoding> = encs.iter().collect();
        VerifiedPublication::verify_shared(SharedPublicationInputs {
            generation: inputs.generation,
            source: &inputs.source,
            coverage_epoch: inputs.coverage_epoch,
            activation_slot_exclusive: inputs.activation_slot_exclusive,
            activation_seq: inputs.activation_seq,
            registration_request_id: inputs.registration_request_id,
            coverage_flags: inputs.coverage_flags,
            anchor_slot: inputs.anchor_slot,
            anchor_bank_id: inputs.anchor_bank_id,
            anchor_last_blockhash: inputs.anchor_last_blockhash,
            limits: &inputs.limits,
            bank: &inputs.bank,
            completion: &inputs.completion,
            manifest: &inputs.manifest,
            accounts: &enc_refs,
            key_counts: &inputs.key_counts,
            baselines: &frozen_bl,
            expected_baseline_digest: frozen_bl.baseline_digest(),
            path_proof: inputs.path_proof.as_ref(),
            parent: inputs.parent.as_ref(),
            published_mono_ns: inputs.published_mono_ns,
            publish_ingress_high_seq: inputs.publish_ingress_high_seq,
            revocation_epoch: inputs.revocation_epoch,
        })
    }

    #[test]
    fn c3_shared_account_encoding_keeps_full_provenance() {
        // Verify that identical account data bytes with different metadata (covered_observed_seq,
        // lamports, rent_epoch, owner, signature, write_version=0) applied to the bank delta
        // BEFORE VerifiedCompletion::verify produce distinct certificates and byte-identical pages
        // between verify_shared() and owned verify().
        let mut inputs = build_synthetic_descendant_inputs(8, 2, 2, 0);
        let idx = inputs
            .manifest
            .iter()
            .position(|m| {
                m.key != CLOCK_SYSVAR_KEY && m.presence_policy == PresencePolicy::MustPresent
            })
            .expect("business account");
        assert!(inputs.key_counts[idx].admitted > 0, "idx must be a changed key");
        inputs.accounts[idx].record.lamports += 777;
        inputs.accounts[idx].record.rent_epoch += 3;
        inputs.accounts[idx].record.owner = [0x9a; 32];
        inputs.accounts[idx].record.write_version = 0;
        inputs.accounts[idx].record.signature = [0x42; 64];
        inputs.accounts[idx].record.flags |= ACCOUNT_FLAG_SIGNATURE;
        inputs.accounts[idx].record.covered_observed_seq += 123;
        inputs.key_counts[idx].selected_write_version = 0;
        inputs.key_counts[idx].last_ingress_seq = inputs.accounts[idx].record.covered_observed_seq;

        let mut delta_accounts = Vec::new();
        let mut events = Vec::new();
        let mut signed_cb = 0u64;
        let mut null_cb = 0u64;
        for (i, kc) in inputs.key_counts.iter().enumerate() {
            if kc.admitted > 0 {
                let acc = inputs.accounts[i].clone();
                if (acc.record.flags & ACCOUNT_FLAG_SIGNATURE) != 0 {
                    signed_cb += 1;
                } else {
                    null_cb += 1;
                }
                events.push((kc.last_ingress_seq, 2_000_000 + i as u64, acc.clone()));
                delta_accounts.push(acc);
            }
        }
        events.sort_by_key(|e| e.0);
        let first_seq = events.first().expect("first").0;
        let last_seq = events.last().expect("last").0;
        let first_mono = events.first().expect("first").1;
        let last_mono = events.last().expect("last").1;
        let facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: last_seq + 10,
            signed_callbacks: signed_cb,
            null_callbacks: null_cb,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: first_seq,
            last_account_seq: last_seq,
            duplicate_account_callbacks: 0,
            parent_publication_id: inputs.parent.as_ref().expect("parent").publication_id(),
            account_events_digest: compute_account_events_digest(&events).expect("events"),
            transactions_digest: hash_transactions(&[]).expect("tx"),
            entries_digest: hash_entries(&[]).expect("ent"),
            first_account_mono_ns: first_mono,
            last_account_mono_ns: last_mono,
            seal_mono_ns: inputs.bank.processed_mono_ns + 5,
        };
        inputs.completion = VerifiedCompletion::verify(
            &facts,
            &inputs.bank,
            &inputs.manifest,
            &inputs.key_counts,
            &delta_accounts,
            &inputs.limits,
        )
        .expect("reverify completion after delta provenance mutation");

        let shared_vp = run_verify_shared_for(&inputs).expect("verify_shared with provenance");
        let owned_vp = VerifiedPublication::verify(inputs).expect("owned verify");
        assert_eq!(shared_vp.into_parts().0, owned_vp.into_parts().0);
    }

    #[rstest::rstest]
    #[case::lamports("lamports")]
    #[case::owner("owner")]
    #[case::executable("executable")]
    #[case::rent_epoch("rent_epoch")]
    #[case::data("data")]
    #[case::write_version("write_version")]
    #[case::signature("signature")]
    #[case::flags("flags")]
    #[case::covered_observed_seq("covered_observed_seq")]
    fn p1_02_mutated_changed_account_after_completion_is_rejected(#[case] field: &str) {
        let mut inputs = build_synthetic_descendant_inputs(8, 2, 2, 0);
        let idx = inputs
            .manifest
            .iter()
            .position(|m| {
                m.key != CLOCK_SYSVAR_KEY && m.presence_policy == PresencePolicy::MustPresent
            })
            .expect("business account");
        assert!(inputs.key_counts[idx].admitted > 0, "idx must be a changed key");
        let target_key = inputs.manifest[idx].key;

        match field {
            "lamports" => inputs.accounts[idx].record.lamports += 1,
            "owner" => inputs.accounts[idx].record.owner[0] ^= 0x01,
            "executable" => {
                inputs.accounts[idx].record.executable = !inputs.accounts[idx].record.executable
            }
            "rent_epoch" => inputs.accounts[idx].record.rent_epoch += 1,
            "data" => {
                inputs.accounts[idx].data[0] ^= 0xff;
                inputs.accounts[idx].record.data_sha256 = raw_sha256(&inputs.accounts[idx].data);
            }
            "write_version" => inputs.accounts[idx].record.write_version += 1,
            "signature" => {
                inputs.accounts[idx].record.signature = [0x42; 64];
                inputs.accounts[idx].record.flags |= ACCOUNT_FLAG_SIGNATURE;
            }
            "flags" => {
                // Toggle raw_tombstone + Absent state legally (semantic-valid tombstone) so the
                // delta binding itself catches the mismatch rather than semantic validation.
                inputs.manifest[idx].presence_policy = PresencePolicy::AllowProvenAbsent;
                // Re-build completion with AllowProvenAbsent? No: keep manifest untouched so
                // manifest digest matches, and instead toggle ACCOUNT_FLAG_SIGNATURE with a
                // valid signature change vs zeroed signature below.
                inputs.manifest[idx].presence_policy = PresencePolicy::MustPresent;
                inputs.accounts[idx].record.flags |= ACCOUNT_FLAG_SIGNATURE;
            }
            "covered_observed_seq" => inputs.accounts[idx].record.covered_observed_seq += 1,
            other => panic!("unknown field case: {other}"),
        }

        let shared_err = run_verify_shared_for(&inputs)
            .expect_err("verify_shared must reject changed account mutated after completion");
        assert!(
            matches!(shared_err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for {field} in verify_shared, got {shared_err:?}"
        );

        let owned_err = VerifiedPublication::verify(inputs)
            .expect_err("owned verify must reject changed account mutated after completion");
        assert!(
            matches!(owned_err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for {field} in owned verify, got {owned_err:?}"
        );
    }

    #[test]
    fn p1_02_old_certificate_and_payload_swap_with_same_seq_are_rejected() {
        let inputs = build_synthetic_descendant_inputs(8, 2, 2, 0);
        let idx = inputs
            .manifest
            .iter()
            .position(|m| {
                m.key != CLOCK_SYSVAR_KEY && m.presence_policy == PresencePolicy::MustPresent
            })
            .expect("business account");
        assert!(inputs.key_counts[idx].admitted > 0, "idx must be changed");
        let target_key = inputs.manifest[idx].key;

        let (epoch_key, base_encs, base_bl) = build_shared_certificates_for(&inputs);

        // Case 1: same epoch & key, old parent-head certificate replacing the new changed cert.
        let mut old_rec = *base_encs[idx].record();
        old_rec.last_write_slot = inputs.bank.parent_slot;
        old_rec.last_write_bank_id = inputs.bank.parent_bank_id;
        old_rec.write_version = old_rec.write_version.saturating_sub(1);
        old_rec.covered_observed_seq = 500;
        old_rec.lamports = old_rec.lamports.saturating_sub(10);
        let old_data = base_encs[idx].data().to_vec();
        let old_cert = VerifiedAccountEncoding::verify(
            epoch_key,
            &inputs.manifest[idx],
            &inputs.limits,
            old_rec,
            old_data.clone(),
        )
        .expect("old cert valid on its own");

        let mut swapped_encs = base_encs.clone();
        swapped_encs[idx] = old_cert;
        let refs: Vec<&VerifiedAccountEncoding> = swapped_encs.iter().collect();
        let err = VerifiedPublication::verify_shared(SharedPublicationInputs {
            generation: inputs.generation,
            source: &inputs.source,
            coverage_epoch: inputs.coverage_epoch,
            activation_slot_exclusive: inputs.activation_slot_exclusive,
            activation_seq: inputs.activation_seq,
            registration_request_id: inputs.registration_request_id,
            coverage_flags: inputs.coverage_flags,
            anchor_slot: inputs.anchor_slot,
            anchor_bank_id: inputs.anchor_bank_id,
            anchor_last_blockhash: inputs.anchor_last_blockhash,
            limits: &inputs.limits,
            bank: &inputs.bank,
            completion: &inputs.completion,
            manifest: &inputs.manifest,
            accounts: &refs,
            key_counts: &inputs.key_counts,
            baselines: &base_bl,
            expected_baseline_digest: base_bl.baseline_digest(),
            path_proof: None,
            parent: inputs.parent.as_ref(),
            published_mono_ns: inputs.published_mono_ns,
            publish_ingress_high_seq: inputs.publish_ingress_high_seq,
            revocation_epoch: inputs.revocation_epoch,
        })
        .expect_err("old certificate replacing changed key must be rejected");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for old cert swap, got {err:?}"
        );

        let mut owned_old = inputs.clone();
        owned_old.accounts[idx] = OwnedAccountRecord { record: old_rec, data: old_data };
        let err = VerifiedPublication::verify(owned_old)
            .expect_err("owned verify must reject old account replacing changed key");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for owned old swap, got {err:?}"
        );

        // Case 2: keep the new covered_observed_seq, write_version, and slot, but replace payload
        // bytes (freshly certified so data_sha256 matches the swapped payload).
        let mut forged_data = base_encs[idx].data().to_vec();
        forged_data[0] ^= 0xa5;
        let mut forged_rec = *base_encs[idx].record();
        forged_rec.data_sha256 = raw_sha256(&forged_data);
        let forged_cert = VerifiedAccountEncoding::verify(
            epoch_key,
            &inputs.manifest[idx],
            &inputs.limits,
            forged_rec,
            forged_data.clone(),
        )
        .expect("forged cert self-consistent");

        let mut forged_encs = base_encs.clone();
        forged_encs[idx] = forged_cert;
        let forged_refs: Vec<&VerifiedAccountEncoding> = forged_encs.iter().collect();
        let err = VerifiedPublication::verify_shared(SharedPublicationInputs {
            generation: inputs.generation,
            source: &inputs.source,
            coverage_epoch: inputs.coverage_epoch,
            activation_slot_exclusive: inputs.activation_slot_exclusive,
            activation_seq: inputs.activation_seq,
            registration_request_id: inputs.registration_request_id,
            coverage_flags: inputs.coverage_flags,
            anchor_slot: inputs.anchor_slot,
            anchor_bank_id: inputs.anchor_bank_id,
            anchor_last_blockhash: inputs.anchor_last_blockhash,
            limits: &inputs.limits,
            bank: &inputs.bank,
            completion: &inputs.completion,
            manifest: &inputs.manifest,
            accounts: &forged_refs,
            key_counts: &inputs.key_counts,
            baselines: &base_bl,
            expected_baseline_digest: base_bl.baseline_digest(),
            path_proof: None,
            parent: inputs.parent.as_ref(),
            published_mono_ns: inputs.published_mono_ns,
            publish_ingress_high_seq: inputs.publish_ingress_high_seq,
            revocation_epoch: inputs.revocation_epoch,
        })
        .expect_err("new seq with swapped payload must be rejected");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for payload swap, got {err:?}"
        );

        let mut owned_forged = inputs.clone();
        owned_forged.accounts[idx] = OwnedAccountRecord { record: forged_rec, data: forged_data };
        let err = VerifiedPublication::verify(owned_forged)
            .expect_err("owned verify must reject new seq with swapped payload");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == target_key),
            "expected InvalidAccountRecord for owned payload swap, got {err:?}"
        );

        // Case 3: unchanged key in Descendant claiming last_write_slot == bank.slot (> parent_slot).
        let unch_idx = inputs
            .key_counts
            .iter()
            .enumerate()
            .position(|(i, kc)| {
                kc.admitted == 0
                    && inputs.accounts[i].record.source_kind == AccountSourceKind::CommittedStore
            })
            .expect("unchanged CommittedStore key");
        let mut bad_unch = inputs.clone();
        bad_unch.accounts[unch_idx].record.last_write_slot = bad_unch.bank.slot;
        bad_unch.accounts[unch_idx].record.last_write_bank_id = bad_unch.bank.bank_id;
        let err = run_verify_shared_for(&bad_unch)
            .expect_err("unchanged key with last_write_slot == bank.slot must be rejected");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == bad_unch.manifest[unch_idx].key),
            "unexpected error for unchanged key lineage violation: {err:?}"
        );
        let err = VerifiedPublication::verify(bad_unch)
            .expect_err("owned verify must reject unchanged key with last_write_slot == bank.slot");
        assert!(
            matches!(err, PublicationError::InvalidAccountRecord { key, .. } if key == inputs.manifest[unch_idx].key),
            "unexpected error for owned unchanged key lineage violation: {err:?}"
        );
    }

    #[test]
    fn p1_02_selected_write_version_and_max_ingress_seq_differ_legal_case() {
        // Legal producer case (bank.rs + producer.rs:1906-1940):
        // Within one bank, key `idx` receives two callbacks:
        //   1) higher write_version (wv=500) at earlier ingress seq=2010
        //   2) lower write_version (wv=400) at later ingress seq=2050
        // bank.rs selects wv=500 for delta_accounts (retaining covered_observed_seq=2010 on the
        // delta record) and sets key_counts[idx] = { admitted: 2, retained: 2,
        // selected_write_version: 500, last_ingress_seq: 2050 }.
        // producer.rs then stamps covered_observed_seq = 2050 on the published account while
        // keeping wv=500 and wv=500's payload/metadata.
        let mut inputs = build_synthetic_descendant_inputs(8, 2, 2, 0);
        let idx = inputs
            .manifest
            .iter()
            .position(|m| {
                m.key != CLOCK_SYSVAR_KEY && m.presence_policy == PresencePolicy::MustPresent
            })
            .expect("business account");
        assert!(inputs.key_counts[idx].admitted > 0, "idx must be changed");

        let selected_seq = 2010u64;
        let max_ingress_seq = 2050u64;
        let selected_wv = 500u64;
        let lower_wv = 400u64;

        let mut selected_delta_acc = inputs.accounts[idx].clone();
        selected_delta_acc.record.write_version = selected_wv;
        selected_delta_acc.record.covered_observed_seq = selected_seq;
        selected_delta_acc.record.lamports = 9_999;

        let mut later_lower_wv_acc = selected_delta_acc.clone();
        later_lower_wv_acc.record.write_version = lower_wv;
        later_lower_wv_acc.record.covered_observed_seq = max_ingress_seq;
        later_lower_wv_acc.record.lamports = 8_888;

        inputs.key_counts[idx] = KeyCountRecord {
            key: inputs.manifest[idx].key,
            admitted: 2,
            retained: 2,
            last_ingress_seq: max_ingress_seq,
            selected_write_version: selected_wv,
        };

        // Published account uses the selected write_version's payload/metadata, stamped with
        // covered_observed_seq = kc.last_ingress_seq (2050).
        let mut published_acc = selected_delta_acc.clone();
        published_acc.record.covered_observed_seq = max_ingress_seq;
        inputs.accounts[idx] = published_acc;

        let clock_idx =
            inputs.manifest.iter().position(|m| m.key == CLOCK_SYSVAR_KEY).expect("clock key");
        let clock_seq = inputs.key_counts[clock_idx].last_ingress_seq;
        let clock_acc = inputs.accounts[clock_idx].clone();

        let mut delta_accounts = vec![clock_acc.clone(), selected_delta_acc.clone()];
        delta_accounts.sort_by_key(|a| a.record.key);
        let mut events = vec![
            (clock_seq, 2_000_000, clock_acc),
            (selected_seq, 2_000_010, selected_delta_acc.clone()),
            (max_ingress_seq, 2_000_050, later_lower_wv_acc),
        ];
        events.sort_by_key(|e| e.0);

        let facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: max_ingress_seq + 10,
            signed_callbacks: 0,
            null_callbacks: 3,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: events.first().expect("first").0,
            last_account_seq: events.last().expect("last").0,
            duplicate_account_callbacks: 0,
            parent_publication_id: inputs.parent.as_ref().expect("parent").publication_id(),
            account_events_digest: compute_account_events_digest(&events).expect("events"),
            transactions_digest: hash_transactions(&[]).expect("tx"),
            entries_digest: hash_entries(&[]).expect("ent"),
            first_account_mono_ns: events.first().expect("first").1,
            last_account_mono_ns: events.last().expect("last").1,
            seal_mono_ns: inputs.bank.processed_mono_ns + 5,
        };
        inputs.completion = VerifiedCompletion::verify(
            &facts,
            &inputs.bank,
            &inputs.manifest,
            &inputs.key_counts,
            &delta_accounts,
            &inputs.limits,
        )
        .expect("legal case where selected write_version seq < last_ingress_seq must verify");

        let shared_vp = run_verify_shared_for(&inputs)
            .expect("verify_shared must accept legal selected_wv/last_ingress_seq split");
        let owned_vp = VerifiedPublication::verify(inputs.clone())
            .expect("owned verify must accept legal selected_wv/last_ingress_seq split");
        assert_eq!(shared_vp.into_parts().0, owned_vp.into_parts().0);

        // Negative: leaving covered_observed_seq at selected_seq (2010) instead of stamping
        // kc.last_ingress_seq (2050) must be rejected by both verify_shared and owned verify.
        let mut stale_seq_inputs = inputs;
        stale_seq_inputs.accounts[idx].record.covered_observed_seq = selected_seq;
        let err = run_verify_shared_for(&stale_seq_inputs)
            .expect_err("verify_shared must reject unstamped covered_observed_seq");
        assert!(matches!(
            err,
            PublicationError::InvalidAccountRecord { key, .. } if key == stale_seq_inputs.manifest[idx].key
        ));
        let err = VerifiedPublication::verify(stale_seq_inputs)
            .expect_err("owned verify must reject unstamped covered_observed_seq");
        assert!(matches!(err, PublicationError::InvalidAccountRecord { .. }));
    }

    #[test]
    fn c2_c3_fault_injection_rejects_corrupted_certificates() {
        let inputs = build_synthetic_descendant_inputs(16, 4, 2, 0);
        let (epoch_key, base_encs, base_bl) = build_shared_certificates_for(&inputs);

        let run_shared = |encs: &[VerifiedAccountEncoding],
                          bl: &VerifiedEpochBaselines,
                          expected_bl_digest: [u8; 32]| {
            let refs: Vec<&VerifiedAccountEncoding> = encs.iter().collect();
            VerifiedPublication::verify_shared(SharedPublicationInputs {
                generation: inputs.generation,
                source: &inputs.source,
                coverage_epoch: inputs.coverage_epoch,
                activation_slot_exclusive: inputs.activation_slot_exclusive,
                activation_seq: inputs.activation_seq,
                registration_request_id: inputs.registration_request_id,
                coverage_flags: inputs.coverage_flags,
                anchor_slot: inputs.anchor_slot,
                anchor_bank_id: inputs.anchor_bank_id,
                anchor_last_blockhash: inputs.anchor_last_blockhash,
                limits: &inputs.limits,
                bank: &inputs.bank,
                completion: &inputs.completion,
                manifest: &inputs.manifest,
                accounts: &refs,
                key_counts: &inputs.key_counts,
                baselines: bl,
                expected_baseline_digest: expected_bl_digest,
                path_proof: None,
                parent: inputs.parent.as_ref(),
                published_mono_ns: inputs.published_mono_ns,
                publish_ingress_high_seq: inputs.publish_ingress_high_seq,
                revocation_epoch: inputs.revocation_epoch,
            })
        };

        // 1. Corrupted account cached data_sha256.
        let mut bad_encs = base_encs.clone();
        bad_encs[0].corrupt_data_sha256_for_test([0xff; 32]);
        assert!(matches!(
            run_shared(&bad_encs, &base_bl, base_bl.baseline_digest()),
            Err(PublicationError::DigestMismatch { section: "account_cache" })
        ));

        // 2. Corrupted account pre-encoded canonical_header bytes hint.
        let mut bad_encs = base_encs.clone();
        bad_encs[0].corrupt_canonical_header_for_test(64);
        assert!(matches!(
            run_shared(&bad_encs, &base_bl, base_bl.baseline_digest()),
            Err(PublicationError::DigestMismatch { section: "account_cache" })
        ));

        // 3. Wrong epoch on account certificate.
        let mut bad_encs = base_encs.clone();
        let mut wrong_epoch = epoch_key;
        wrong_epoch.coverage_epoch += 1;
        bad_encs[0].corrupt_epoch_key_for_test(wrong_epoch);
        assert!(matches!(
            run_shared(&bad_encs, &base_bl, base_bl.baseline_digest()),
            Err(PublicationError::EpochMismatch { .. })
        ));

        // 4. Corrupted manifest_entry metadata on account certificate.
        let mut bad_encs = base_encs.clone();
        let mut bad_man = *bad_encs[0].manifest_entry();
        bad_man.roles ^= 0x02;
        bad_encs[0].corrupt_manifest_entry_for_test(bad_man);
        assert!(matches!(
            run_shared(&bad_encs, &base_bl, base_bl.baseline_digest()),
            Err(PublicationError::ManifestMismatch)
        ));

        // 5. Swapped cache index (wrong key at slot 0 vs 1).
        let mut swapped = base_encs.clone();
        swapped.swap(0, 1);
        assert!(matches!(
            run_shared(&swapped, &base_bl, base_bl.baseline_digest()),
            Err(PublicationError::KeyMismatch { section: "account", index: 0 })
        ));

        // 6. Corrupted baseline_digest vs independent expected_baseline_digest.
        let mut bad_bl = base_bl.clone();
        bad_bl.corrupt_baseline_digest_for_test([0xee; 32]);
        assert!(matches!(
            run_shared(&base_encs, &bad_bl, base_bl.baseline_digest()),
            Err(PublicationError::DigestMismatch { section: "baselines" })
        ));

        // 7. Corrupted baseline batch record metadata.
        let mut bad_bl = base_bl.clone();
        bad_bl.corrupt_batch_record_for_test(0);
        assert!(matches!(
            run_shared(&base_encs, &bad_bl, base_bl.baseline_digest()),
            Err(PublicationError::DigestMismatch { section: "baseline_cache" })
        ));

        // 8. Corrupted baseline pre-encoded bytes hint.
        let mut bad_bl = base_bl.clone();
        bad_bl.corrupt_batch_encoded_hint_for_test(1, 8);
        assert!(matches!(
            run_shared(&base_encs, &bad_bl, base_bl.baseline_digest()),
            Err(PublicationError::DigestMismatch { section: "baseline_cache" })
        ));

        // 9. Corrupted baseline relative offset hint.
        let mut bad_bl = base_bl.clone();
        bad_bl.corrupt_batch_rel_offset_for_test(1);
        assert!(matches!(
            run_shared(&base_encs, &bad_bl, base_bl.baseline_digest()),
            Err(PublicationError::InvalidOffset { section: "baseline_cache_request", .. })
        ));

        // 10. Wrong epoch on baseline certificate.
        let mut bad_bl = base_bl.clone();
        bad_bl.corrupt_epoch_key_for_test(wrong_epoch);
        assert!(matches!(
            run_shared(&base_encs, &bad_bl, base_bl.baseline_digest()),
            Err(PublicationError::EpochMismatch { .. })
        ));
    }

    #[test]
    fn c4_producer_final_validation_rejects_output_buffer_corruption() {
        let inputs = build_synthetic_descendant_inputs(8, 2, 2, 0);
        let (_epoch_key, encs, frozen_bl) = build_shared_certificates_for(&inputs);
        let enc_refs: Vec<&VerifiedAccountEncoding> = encs.iter().collect();

        // Reference valid page to locate exact offsets for targeted mutations.
        let ref_vp = VerifiedPublication::verify(inputs.clone()).expect("reference verify");
        let ref_page = ref_vp.validated().clone();
        let acc0_off = ref_page.accounts()[0].record.data_offset as usize;
        let bl0_req_off = ref_page.baselines()[0].record.request_offset as usize;
        let bl0_resp_off = ref_page.baselines()[0].record.response_offset as usize;
        let accounts_tbl_off = ref_page.header().accounts_offset as usize;
        let blob_end = (ref_page.header().blob_offset + ref_page.header().blob_len) as usize;
        let tail_pad_off = blob_end;

        let run_mutated = |mutator: &mut dyn FnMut(&mut Vec<u8>)| {
            VerifiedPublication::verify_shared_with_mutation_hook_for_test(
                SharedPublicationInputs {
                    generation: inputs.generation,
                    source: &inputs.source,
                    coverage_epoch: inputs.coverage_epoch,
                    activation_slot_exclusive: inputs.activation_slot_exclusive,
                    activation_seq: inputs.activation_seq,
                    registration_request_id: inputs.registration_request_id,
                    coverage_flags: inputs.coverage_flags,
                    anchor_slot: inputs.anchor_slot,
                    anchor_bank_id: inputs.anchor_bank_id,
                    anchor_last_blockhash: inputs.anchor_last_blockhash,
                    limits: &inputs.limits,
                    bank: &inputs.bank,
                    completion: &inputs.completion,
                    manifest: &inputs.manifest,
                    accounts: &enc_refs,
                    key_counts: &inputs.key_counts,
                    baselines: &frozen_bl,
                    expected_baseline_digest: frozen_bl.baseline_digest(),
                    path_proof: None,
                    parent: inputs.parent.as_ref(),
                    published_mono_ns: inputs.published_mono_ns,
                    publish_ingress_high_seq: inputs.publish_ingress_high_seq,
                    revocation_epoch: inputs.revocation_epoch,
                },
                mutator,
            )
        };

        // 1. Corrupt account raw data byte.
        assert!(matches!(
            run_mutated(&mut |buf| buf[acc0_off] ^= 0x01),
            Err(PublicationError::DigestMismatch { section: "account_data" })
        ));

        // 2. Corrupt baseline raw request byte.
        assert!(matches!(
            run_mutated(&mut |buf| buf[bl0_req_off] ^= 0x01),
            Err(PublicationError::DigestMismatch { section: "baseline_request" })
        ));

        // 3. Corrupt baseline raw response byte.
        assert!(matches!(
            run_mutated(&mut |buf| buf[bl0_resp_off] ^= 0x01),
            Err(PublicationError::DigestMismatch { section: "baseline_response" })
        ));

        // 4. Corrupt Account256 reserved byte.
        assert!(matches!(
            run_mutated(&mut |buf| buf[accounts_tbl_off + 250] = 1),
            Err(PublicationError::NonZeroReserved { section: "account" })
        ));

        // 5. Corrupt Account256 data_offset.
        assert!(matches!(
            run_mutated(&mut |buf| {
                let bad_off = (acc0_off as u64 + 64).to_le_bytes();
                buf[accounts_tbl_off + 80..accounts_tbl_off + 88].copy_from_slice(&bad_off);
            }),
            Err(PublicationError::InvalidOffset { section: "account_data", .. })
        ));

        // 6. Corrupt trailing file padding (make non-zero).
        assert!(tail_pad_off < ref_page.file_len() as usize);
        assert!(matches!(
            run_mutated(&mut |buf| buf[tail_pad_off] = 0xaa),
            Err(PublicationError::NonZeroPadding { section: "file_tail" })
        ));

        // 7. Corrupt inter-blob 64-byte alignment padding before baseline 0 request.
        let acc_last = ref_page
            .accounts()
            .iter()
            .rev()
            .find(|a| a.record.data_len > 0)
            .expect("non-empty account");
        let gap_off = (acc_last.record.data_offset + acc_last.record.data_len) as usize;
        if gap_off < bl0_req_off {
            assert!(matches!(
                run_mutated(&mut |buf| buf[gap_off] = 0x55),
                Err(PublicationError::NonZeroPadding { section: "baseline_request" })
            ));
        }

        // 8. Corrupt Publication256 publication_id byte.
        assert!(matches!(
            run_mutated(&mut |buf| buf[PUBLICATION_OFFSET as usize + 224] ^= 0x01),
            Err(PublicationError::GenerationMismatch { .. })
                | Err(PublicationError::DigestMismatch { section: "publication_id" })
        ));
    }

    #[test]
    fn rev_rw3_unchanged_parent_binding_rejects_payload_and_metadata_swap() {
        // Unchanged CommittedStore key keeps old slot/seq/write_version, but payload or metadata
        // is replaced (freshly certified with matching data_sha256). Both verify_shared and owned
        // verify must reject with InvalidAccountRecord.
        let inputs = build_synthetic_descendant_inputs(16, 2, 2, 0);
        let unch_idx = inputs
            .key_counts
            .iter()
            .enumerate()
            .position(|(i, kc)| {
                kc.admitted == 0
                    && inputs.manifest[i].key != CLOCK_SYSVAR_KEY
                    && inputs.accounts[i].record.source_kind == AccountSourceKind::CommittedStore
                    && !inputs.accounts[i].data.is_empty()
            })
            .expect("unchanged CommittedStore key with non-empty data");
        let unch_key = inputs.manifest[unch_idx].key;

        let mut swapped_payload = inputs.clone();
        swapped_payload.accounts[unch_idx].data[0] ^= 0xa5;
        swapped_payload.accounts[unch_idx].record.data_sha256 =
            raw_sha256(&swapped_payload.accounts[unch_idx].data);

        let err_shared = run_verify_shared_for(&swapped_payload)
            .expect_err("verify_shared must reject unchanged key with replaced payload");
        assert!(
            matches!(err_shared, PublicationError::InvalidAccountRecord { key, .. } if key == unch_key),
            "expected InvalidAccountRecord for unchanged payload swap in verify_shared, got {err_shared:?}"
        );
        let err_owned = VerifiedPublication::verify(swapped_payload)
            .expect_err("owned verify must reject unchanged key with replaced payload");
        assert!(
            matches!(err_owned, PublicationError::InvalidAccountRecord { key, .. } if key == unch_key),
            "expected InvalidAccountRecord for unchanged payload swap in owned verify, got {err_owned:?}"
        );

        let mut swapped_meta = inputs.clone();
        swapped_meta.accounts[unch_idx].record.lamports += 1;
        assert!(matches!(
            run_verify_shared_for(&swapped_meta),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == unch_key
        ));
        assert!(matches!(
            VerifiedPublication::verify(swapped_meta),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == unch_key
        ));

        let mut swapped_seq = inputs;
        swapped_seq.accounts[unch_idx].record.covered_observed_seq += 1;
        assert!(matches!(
            run_verify_shared_for(&swapped_seq),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == unch_key
        ));
        assert!(matches!(
            VerifiedPublication::verify(swapped_seq),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == unch_key
        ));
    }

    #[test]
    fn rev_rw3_unchanged_parent_binding_rejects_wrong_parent_bank_and_missing_parent() {
        let inputs = build_synthetic_descendant_inputs(16, 2, 2, 0);

        // Missing parent binding on Descendant.
        let mut missing_parent = inputs.clone();
        missing_parent.parent = None;
        assert!(matches!(
            run_verify_shared_for(&missing_parent),
            Err(PublicationError::InvalidCompletionRecord { .. })
        ));
        assert!(matches!(
            VerifiedPublication::verify(missing_parent),
            Err(PublicationError::InvalidCompletionRecord { .. })
        ));

        // Wrong parent bank: parent binding is bank 100, child claims bank 102 with parent 101.
        let mut wrong_parent_bank = inputs;
        let mut bank_102 = make_bank(102);
        bank_102.parent_slot = 101;
        bank_102.parent_bank_id = 101;
        bank_102.parent_last_blockhash = [101u8; 32];
        wrong_parent_bank.bank = bank_102;
        let mut delta_102 = Vec::new();
        let mut events_102 = Vec::new();
        for (i, kc) in wrong_parent_bank.key_counts.iter_mut().enumerate() {
            if kc.admitted > 0 {
                if wrong_parent_bank.manifest[i].key == CLOCK_SYSVAR_KEY {
                    let mut c = make_clock_acc(102);
                    c.record.covered_observed_seq = kc.last_ingress_seq;
                    wrong_parent_bank.accounts[i] = c;
                } else {
                    wrong_parent_bank.accounts[i].record.last_write_slot = 102;
                    wrong_parent_bank.accounts[i].record.last_write_bank_id = 102;
                }
                kc.selected_write_version = wrong_parent_bank.accounts[i].record.write_version;
                delta_102.push(wrong_parent_bank.accounts[i].clone());
                events_102.push((
                    kc.last_ingress_seq,
                    2_000_000 + i as u64,
                    wrong_parent_bank.accounts[i].clone(),
                ));
            }
        }
        events_102.sort_by_key(|e| e.0);
        let facts_102 = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: events_102.last().expect("last").0 + 10,
            signed_callbacks: 0,
            null_callbacks: events_102.len() as u64,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: events_102.first().expect("first").0,
            last_account_seq: events_102.last().expect("last").0,
            duplicate_account_callbacks: 0,
            parent_publication_id: wrong_parent_bank
                .parent
                .as_ref()
                .expect("parent")
                .publication_id(),
            account_events_digest: compute_account_events_digest(&events_102).expect("events"),
            transactions_digest: hash_transactions(&[]).expect("tx"),
            entries_digest: hash_entries(&[]).expect("ent"),
            first_account_mono_ns: events_102.first().expect("first").1,
            last_account_mono_ns: events_102.last().expect("last").1,
            seal_mono_ns: bank_102.processed_mono_ns + 1,
        };
        wrong_parent_bank.completion = VerifiedCompletion::verify(
            &facts_102,
            &wrong_parent_bank.bank,
            &wrong_parent_bank.manifest,
            &wrong_parent_bank.key_counts,
            &delta_102,
            &wrong_parent_bank.limits,
        )
        .expect("verify completion for wrong parent bank test");
        assert!(matches!(
            run_verify_shared_for(&wrong_parent_bank),
            Err(PublicationError::InvalidBankRecord { .. })
        ));
        assert!(matches!(
            VerifiedPublication::verify(wrong_parent_bank),
            Err(PublicationError::InvalidBankRecord { .. })
        ));
    }

    #[test]
    fn rev_rw3_unchanged_parent_binding_rejects_finalized_rpc_baseline_replacement() {
        let inputs = build_synthetic_descendant_inputs(16, 2, 2, 0);
        let rpc_abs_idx = inputs
            .key_counts
            .iter()
            .enumerate()
            .position(|(i, kc)| {
                kc.admitted == 0
                    && inputs.accounts[i].record.source_kind == AccountSourceKind::FinalizedRpc
                    && inputs.accounts[i].record.state == AccountState::Absent
            })
            .expect("unchanged Absent FinalizedRpc key");
        let rpc_abs_key = inputs.manifest[rpc_abs_idx].key;
        let mut rpc_replaced = inputs;
        let fake_rpc_data = vec![0x7c; 32];
        rpc_replaced.accounts[rpc_abs_idx] = OwnedAccountRecord {
            record: AccountRecord {
                key: rpc_abs_key,
                owner: [0x66; 32],
                lamports: 42_000,
                rent_epoch: 1,
                data_offset: 0,
                data_len: fake_rpc_data.len() as u64,
                last_write_slot: 0,
                last_write_bank_id: 0,
                write_version: 0,
                baseline_observed_slot: 99,
                baseline_observed_bank_id: 99,
                covered_observed_seq: 0,
                signature: [0u8; 64],
                data_sha256: raw_sha256(&fake_rpc_data),
                state: AccountState::Present,
                source_kind: AccountSourceKind::FinalizedRpc,
                executable: false,
                flags: ACCOUNT_FLAG_BASELINE_PAIR,
            },
            data: fake_rpc_data,
        };
        assert!(matches!(
            run_verify_shared_for(&rpc_replaced),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == rpc_abs_key
        ));
        assert!(matches!(
            VerifiedPublication::verify(rpc_replaced),
            Err(PublicationError::InvalidAccountRecord { key, .. }) if key == rpc_abs_key
        ));
    }

    #[test]
    fn rev_rw3_unchanged_parent_binding_rejects_clock_at_skip_gap_slot() {
        // Parent 100 -> bank 103, synthetic zero-write Descendant (Clock admitted == 0), Clock has
        // last_write_slot == 101 (between parent 100 and bank 103). Narrowed exemption requires
        // last_write_slot == bank.slot (103), so 101 must be rejected with InvalidAccountRecord.
        let base_zero = build_synthetic_descendant_inputs(8, 1, 0, 0);
        let clock_idx =
            base_zero.manifest.iter().position(|m| m.key == CLOCK_SYSVAR_KEY).expect("clock key");
        assert_eq!(base_zero.key_counts[clock_idx].admitted, 0);

        let mut skip_bank = make_bank(103);
        skip_bank.parent_slot = 100;
        skip_bank.parent_bank_id = 100;
        skip_bank.parent_last_blockhash = [100u8; 32];

        let mut skip_inputs = base_zero;
        skip_inputs.bank = skip_bank;
        let mut gap_clock = make_clock_acc(103);
        gap_clock.record.last_write_slot = 101;
        gap_clock.record.last_write_bank_id = 101;
        gap_clock.record.covered_observed_seq = 900;
        skip_inputs.accounts[clock_idx] = gap_clock;

        let empty_events = compute_account_events_digest(&[]).expect("empty events");
        let skip_facts = CompletionFacts {
            kind: CompletionKind::Descendant,
            account_fence_seq: 1010,
            signed_callbacks: 0,
            null_callbacks: 0,
            expected_transactions: 0,
            observed_transactions: 0,
            expected_entries: 0,
            observed_entries: 0,
            first_account_seq: 0,
            last_account_seq: 0,
            duplicate_account_callbacks: 0,
            parent_publication_id: skip_inputs.parent.as_ref().expect("parent").publication_id(),
            account_events_digest: empty_events,
            transactions_digest: hash_transactions(&[]).expect("tx"),
            entries_digest: hash_entries(&[]).expect("ent"),
            first_account_mono_ns: 0,
            last_account_mono_ns: 0,
            seal_mono_ns: skip_bank.processed_mono_ns + 1,
        };
        skip_inputs.completion = VerifiedCompletion::verify(
            &skip_facts,
            &skip_inputs.bank,
            &skip_inputs.manifest,
            &skip_inputs.key_counts,
            &[],
            &skip_inputs.limits,
        )
        .expect("verify zero-write completion for skip-gap slot 103");

        let err_shared = run_verify_shared_for(&skip_inputs)
            .expect_err("verify_shared must reject Clock at skip-gap slot 101 for bank 103");
        assert!(
            matches!(err_shared, PublicationError::InvalidAccountRecord { key, .. } if key == CLOCK_SYSVAR_KEY),
            "expected InvalidAccountRecord for skip-gap Clock in verify_shared, got {err_shared:?}"
        );
        let err_owned = VerifiedPublication::verify(skip_inputs.clone())
            .expect_err("owned verify must reject Clock at skip-gap slot 101 for bank 103");
        assert!(
            matches!(err_owned, PublicationError::InvalidAccountRecord { key, .. } if key == CLOCK_SYSVAR_KEY),
            "expected InvalidAccountRecord for skip-gap Clock in owned verify, got {err_owned:?}"
        );

        // Positive control: Clock with last_write_slot == bank.slot (103) and bank_id == 103 passes.
        let mut valid_skip = skip_inputs;
        valid_skip.accounts[clock_idx].record.last_write_slot = 103;
        valid_skip.accounts[clock_idx].record.last_write_bank_id = 103;
        run_verify_shared_for(&valid_skip)
            .expect("verify_shared must accept synthetic zero-write Clock at exact bank.slot");
        VerifiedPublication::verify(valid_skip)
            .expect("owned verify must accept synthetic zero-write Clock at exact bank.slot");
    }
}
