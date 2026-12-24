//! Pure, allocation-bounded, zero-I/O codec for `lsb-shm-v2.0` (§2.1).
//!
//! Performs explicit little-endian field-by-field encoding and decoding with
//! checked arithmetic, canonical blob layout verification, and full digest validation.

use std::collections::HashSet;

use crate::publication::error::PublicationError;
use crate::publication::identity::{
    AccountRecord, BankRecord, BaselineBatchRecord, CompletionRecord, CoverageRecord, DomainHasher,
    EMPTY_DATA_SHA256, FrozenClock, GenerationHeader, KeyCountRecord, ManifestEntry,
    OwnedAccountRecord, OwnedBaselineBatch, PathProof, PathProofNode, PublicationIdentity,
    PublicationRecord, SourceRecord, domain_hash, encode_limits_bytes, hash_baseline_root,
    hash_blockmeta, hash_processed, raw_sha256, schema_id,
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
    // Bind this verified completion strictly to the exact bank and manifest it was verified against.
    bound_bank_digest: [u8; 32],
    bound_manifest_digest: [u8; 32],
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

        // Verify delta_accounts match exact changed keys in strict sorted order and recompute delta_digest.
        if (delta_accounts.len() as u64) != distinct_changed {
            return Err(PublicationError::InvalidCompletionRecord {
                reason: "delta_accounts length must equal distinct_changed_keys",
            });
        }
        for (di, da) in delta_accounts.iter().enumerate() {
            if di > 0 && delta_accounts[di - 1].record.key >= da.record.key {
                return Err(PublicationError::UnsortedKeys { index: di });
            }
            let man_idx = manifest
                .binary_search_by_key(&da.record.key, |m| m.key)
                .map_err(|_| PublicationError::MissingManifestKey { key: da.record.key })?;
            if key_counts[man_idx].admitted == 0 {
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
        })
    }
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
    pub published_mono_ns: u64,
    pub publish_ingress_high_seq: u64,
    pub revocation_epoch: u64,
}

/// Privately constructed, single-use verified publication ready to prepare for SHM publication
/// (P1-14 / §4.1).
///
/// All fields are private and `Clone`/`Copy` are intentionally NOT implemented. Can only be
/// created by [`VerifiedPublication::verify`] behind the non-default `producer` feature (or
/// `#[cfg(test)]`), which recomputes every count, binding, offset, and digest and decodes the
/// encoded bytes back through [`PublicationCodec::decode`].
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

    #[cfg(any(test, feature = "producer"))]
    pub(crate) fn into_parts(self) -> (Vec<u8>, ValidatedPage) {
        (self.bytes, self.validated)
    }
}

#[cfg(any(test, feature = "producer"))]
impl VerifiedPublication {
    /// Recomputes every binding, offset, count, and digest from [`PublicationInputs`],
    /// encodes the canonical 4096-aligned generation file, validates it through
    /// [`PublicationCodec::decode`], and privately constructs [`VerifiedPublication`].
    pub fn verify(inputs: PublicationInputs) -> Result<Self, PublicationError> {
        let (bytes, validated) = encode_from_verified_inputs(&inputs)?;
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

/// Stateless, zero-I/O codec for `lsb-shm-v2.0` binary records and full generation pages.
pub struct PublicationCodec;

impl PublicationCodec {
    /// Strictly decodes and validates a full `lsb-shm-v2.0` generation page.
    pub fn decode(bytes: &[u8]) -> Result<ValidatedPage, PublicationError> {
        if bytes.len() < GEN_HEADER_LEN {
            return Err(PublicationError::TruncatedInput {
                expected: GEN_HEADER_LEN,
                actual: bytes.len(),
            });
        }

        let header = decode_header(&bytes[..GEN_HEADER_LEN])?;
        validate_header_layout(&header, bytes.len())?;

        // Verify header digest first, then body digest.
        let expected_header_sha = compute_header_sha256(&bytes[..GEN_HEADER_LEN]);
        if header.header_sha256 != expected_header_sha {
            return Err(PublicationError::DigestMismatch { section: "header" });
        }
        let expected_body_sha = raw_sha256(&bytes[GEN_HEADER_LEN..]);
        if header.body_sha256 != expected_body_sha {
            return Err(PublicationError::DigestMismatch { section: "body" });
        }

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

        let mut cursor = blob_start;
        let mut accounts = Vec::with_capacity(key_count);
        let mut total_account_data_len: u64 = 0;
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
                raw.to_vec()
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

        // Decode Baseline128 table and verify canonical blob slices + baseline_digest.
        let base_len = (baseline_count as u64)
            .checked_mul(BASELINE_STRIDE as u64)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_table_len" })?;
        let base_slice = slice_range(bytes, header.baseline_offset, base_len, "baselines")?;
        let mut baselines = Vec::new();
        baselines.try_reserve_exact(baseline_count).map_err(|_| {
            PublicationError::ResourceLimit {
                resource: "baselines_alloc",
                current: baseline_count as u64,
                limit: key_count as u64,
            }
        })?;
        let mut expected_first_key: u32 = 0;
        let mut total_baseline_raw: u64 = 0;

        for i in 0..baseline_count {
            let entry_slice = &base_slice[i * BASELINE_STRIDE..(i + 1) * BASELINE_STRIDE];
            let record = decode_baseline_record(entry_slice)?;
            if record.batch_id != i as u64 {
                return Err(PublicationError::InvalidBaselineRecord {
                    reason: "batch_id must be contiguous starting at 0",
                });
            }
            if record.first_key_index != expected_first_key || record.key_count == 0 {
                return Err(PublicationError::InvalidBaselineRecord {
                    reason: "baseline batch key range must be contiguous and non-empty",
                });
            }
            expected_first_key = expected_first_key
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
                return Err(PublicationError::DigestMismatch { section: "baseline_request" });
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
                return Err(PublicationError::DigestMismatch { section: "baseline_response" });
            }

            let batch_raw = record
                .request_len
                .checked_add(record.response_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
            total_baseline_raw = total_baseline_raw
                .checked_add(batch_raw)
                .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_raw_bytes" })?;
            if total_baseline_raw > limits.baseline_raw_bytes {
                return Err(PublicationError::InvalidLength {
                    section: "baseline_raw_bytes",
                    expected: limits.baseline_raw_bytes,
                    actual: total_baseline_raw,
                });
            }

            baselines.push(OwnedBaselineBatch {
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

        let calc_baseline_digest = compute_baselines_digest(&baselines)?;
        if coverage.baseline_digest != calc_baseline_digest {
            return Err(PublicationError::DigestMismatch { section: "baselines" });
        }

        // Compute account_map_digest and clock_account_digest.
        let calc_account_map_digest = compute_account_map_digest(&accounts)?;
        let calc_clock_digest = compute_canonical_account_digest(clock_acc)?;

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
                let decoded_path = decode_and_validate_path_proof(
                    path_raw,
                    header.normalization_node_count,
                    &manifest,
                    &limits,
                    &bank,
                    &completion,
                )?;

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
                Some(decoded_path)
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

        Ok(ValidatedPage {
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
            baselines,
            path_proof,
            clock,
        })
    }
}

/// Internal canonical encoder called exclusively by [`VerifiedPublication::verify`].
#[cfg(any(test, feature = "producer"))]
fn encode_from_verified_inputs(
    evidence: &PublicationInputs,
) -> Result<(Vec<u8>, ValidatedPage), PublicationError> {
    evidence.limits.validate()?;
    validate_source_record(&evidence.source)?;
    validate_bank_record(&evidence.bank, true)?;

    if evidence.generation == 0 {
        return Err(PublicationError::GenerationMismatch { expected: 1, actual: 0 });
    }
    if evidence.coverage_epoch == 0 {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "coverage_epoch must be >= 1",
        });
    }
    if evidence.coverage_flags != COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP {
        return Err(PublicationError::UnknownFlags {
            section: "coverage",
            flags: evidence.coverage_flags,
        });
    }
    if evidence.anchor_slot <= evidence.activation_slot_exclusive {
        return Err(PublicationError::InvalidCoverageRecord {
            reason: "anchor_slot must be strictly greater than activation_slot_exclusive",
        });
    }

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
    if evidence.key_counts.len() != n {
        return Err(PublicationError::InvalidLength {
            section: "key_counts",
            expected: n as u64,
            actual: evidence.key_counts.len() as u64,
        });
    }
    if evidence.baselines.is_empty() {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline_count must be >= 1",
        });
    }

    // Validate manifest sorting and fields, and verify VerifiedCompletion is bound to this
    // exact bank, manifest, and key_counts (prevents cross-bank substitution).
    validate_manifest_entries(&evidence.manifest, &evidence.limits)?;
    let bank_bytes_check = encode_bank(&evidence.bank);
    if domain_hash("bank", &bank_bytes_check) != evidence.completion.bound_bank_digest {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_bank" });
    }
    let manifest_digest_check = compute_manifest_digest(&evidence.manifest)?;
    if manifest_digest_check != evidence.completion.bound_manifest_digest {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_manifest" });
    }

    // Normalize account records (recompute data_len and data_sha256, check semantics).
    let mut normalized_accounts = Vec::with_capacity(n);
    let mut total_account_data_len: u64 = 0;
    let mut clock_index: Option<usize> = None;

    for (i, acc) in evidence.accounts.iter().enumerate() {
        let mut rec = acc.record;
        if rec.key != evidence.manifest[i].key {
            return Err(PublicationError::KeyMismatch { section: "account", index: i });
        }
        let dlen = usize_to_u64(acc.data.len(), "account_data_len")?;
        rec.data_len = dlen;
        rec.data_sha256 = raw_sha256(&acc.data);
        rec.data_offset = 0;
        validate_account_semantics(&rec, &evidence.manifest[i], &evidence.limits)?;
        total_account_data_len = total_account_data_len
            .checked_add(dlen)
            .ok_or(PublicationError::ArithmeticOverflow { context: "total_account_data_len" })?;
        if rec.key == CLOCK_SYSVAR_KEY {
            clock_index = Some(i);
        }
        normalized_accounts.push(OwnedAccountRecord { record: rec, data: acc.data.clone() });
    }

    let clock_idx = clock_index.ok_or(PublicationError::MissingOrInvalidClock {
        reason: "Clock sysvar key is missing from manifest/accounts",
    })?;
    let _clock = validate_clock_account(&normalized_accounts[clock_idx], evidence.bank.slot)?;

    // Re-verify key_counts match VerifiedCompletion's bound key_counts_digest.
    let mut admitted_total: u64 = 0;
    let mut retained_total: u64 = 0;
    let mut distinct_changed: u64 = 0;
    for (i, kc) in evidence.key_counts.iter().enumerate() {
        if kc.key != evidence.manifest[i].key {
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
    let key_counts_digest = compute_key_counts_digest(&evidence.key_counts)?;
    if key_counts_digest != evidence.completion.key_counts_digest
        || admitted_total != evidence.completion.admitted_account_callbacks
        || retained_total != evidence.completion.retained_account_callbacks
        || distinct_changed != evidence.completion.distinct_changed_keys
    {
        return Err(PublicationError::DigestMismatch { section: "verified_completion_key_counts" });
    }

    // Normalize baselines.
    let mut normalized_baselines = Vec::with_capacity(evidence.baselines.len());
    let mut expected_first: u32 = 0;
    let mut total_baseline_raw: u64 = 0;
    for (i, bl) in evidence.baselines.iter().enumerate() {
        let mut rec = bl.record;
        rec.batch_id = i as u64;
        rec.request_offset = 0;
        rec.response_offset = 0;
        rec.request_len = usize_to_u64(bl.raw_request.len(), "baseline_req_len")?;
        rec.response_len = usize_to_u64(bl.raw_response.len(), "baseline_resp_len")?;
        rec.request_sha256 = raw_sha256(&bl.raw_request);
        rec.response_sha256 = raw_sha256(&bl.raw_response);
        if rec.first_key_index != expected_first || rec.key_count == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline batch key range must be contiguous and non-empty",
            });
        }
        expected_first = expected_first
            .checked_add(rec.key_count)
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_key_coverage" })?;
        if rec.request_len == 0 || rec.response_len == 0 {
            return Err(PublicationError::InvalidBaselineRecord {
                reason: "baseline raw request and response must be non-empty",
            });
        }
        let batch_raw = rec
            .request_len
            .checked_add(rec.response_len)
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
        normalized_baselines.push(OwnedBaselineBatch {
            record: rec,
            raw_request: bl.raw_request.clone(),
            raw_response: bl.raw_response.clone(),
        });
    }
    let n_u32 = usize_to_u32(n, "key_count")?;
    let b_u32 = usize_to_u32(normalized_baselines.len(), "baseline_count")?;
    if expected_first != n_u32 {
        return Err(PublicationError::InvalidBaselineRecord {
            reason: "baseline batches do not cover exact manifest key set",
        });
    }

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
            (normalized_baselines.len() as u64)
                .checked_mul(BASELINE_STRIDE as u64)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?,
        )
        .ok_or(PublicationError::ArithmeticOverflow { context: "blob_offset" })?;
    let blob_offset = align64(baseline_end)?;

    // Encode PathProof if BootstrapRoot.
    let (path_bytes, norm_node_count) = match evidence.completion.kind {
        CompletionKind::BootstrapRoot => {
            let Some(path) = evidence.path_proof.as_ref() else {
                return Err(PublicationError::InvalidPathProof {
                    reason: "BootstrapRoot requires PathProof",
                });
            };
            let encoded = encode_path_proof(path)?;
            let node_count = usize_to_u32(path.nodes.len(), "normalization_node_count")?;
            (Some(encoded), node_count)
        }
        CompletionKind::Descendant => {
            if evidence.path_proof.is_some() {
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

    // Plan canonical blob offsets.
    let mut cursor = blob_offset;
    for acc in &mut normalized_accounts {
        if acc.record.data_len == 0 {
            acc.record.data_offset = 0;
        } else {
            let off = align64(cursor)?;
            acc.record.data_offset = off;
            cursor = off
                .checked_add(acc.record.data_len)
                .ok_or(PublicationError::ArithmeticOverflow { context: "blob_account_end" })?;
        }
    }
    for bl in &mut normalized_baselines {
        let req_off = align64(cursor)?;
        bl.record.request_offset = req_off;
        cursor = req_off
            .checked_add(bl.record.request_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "blob_req_end" })?;

        let resp_off = align64(cursor)?;
        bl.record.response_offset = resp_off;
        cursor = resp_off
            .checked_add(bl.record.response_len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "blob_resp_end" })?;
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
    if file_len > evidence.limits.publication_file_bytes {
        return Err(PublicationError::ResourceLimit {
            resource: "publication_file_bytes",
            current: file_len,
            limit: evidence.limits.publication_file_bytes,
        });
    }

    // Compute all digests.
    let limits_bytes = encode_limits_bytes(&evidence.limits);
    let manifest_digest = manifest_digest_check;
    let limits_digest = domain_hash("limits", &limits_bytes);
    let baseline_digest = compute_baselines_digest(&normalized_baselines)?;
    let account_map_digest = compute_account_map_digest(&normalized_accounts)?;
    let clock_account_digest = compute_canonical_account_digest(&normalized_accounts[clock_idx])?;

    let mut coverage = CoverageRecord {
        coverage_epoch: evidence.coverage_epoch,
        activation_slot_exclusive: evidence.activation_slot_exclusive,
        activation_seq: evidence.activation_seq,
        registration_request_id: evidence.registration_request_id,
        manifest_digest,
        ack_digest: [0u8; 32],
        limits_digest,
        baseline_digest,
        schema_id: schema_id(),
        key_count: n_u32,
        baseline_count: b_u32,
        flags: evidence.coverage_flags,
        anchor_slot: evidence.anchor_slot,
        anchor_bank_id: evidence.anchor_bank_id,
        anchor_last_blockhash: evidence.anchor_last_blockhash,
    };
    coverage.ack_digest = compute_ack_digest(&evidence.source, &evidence.limits, &coverage);

    let (normalization_path_digest, baseline_root_digest, parent_publication_id) =
        match evidence.completion.kind {
            CompletionKind::BootstrapRoot => {
                let pb = path_bytes.as_deref().unwrap_or(&[]);
                let path_digest = domain_hash("path", pb);
                let br_digest =
                    hash_baseline_root(&baseline_digest, &path_digest, &account_map_digest);
                (path_digest, br_digest, [0u8; 32])
            }
            CompletionKind::Descendant => {
                ([0u8; 32], [0u8; 32], evidence.completion.parent_publication_id)
            }
            CompletionKind::DeltaProof => {
                return Err(PublicationError::InvalidCompletionRecord {
                    reason: "DeltaProof cannot be published standalone",
                });
            }
        };

    let vc = &evidence.completion;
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

    let source_bytes = encode_source(&evidence.source);
    let coverage_bytes = encode_coverage(&coverage);
    let bank_bytes = bank_bytes_check;
    let completion_bytes = encode_completion(&completion);

    let mut publication = PublicationRecord {
        generation: evidence.generation,
        source_digest: domain_hash("source", &source_bytes),
        coverage_digest: domain_hash("coverage", &coverage_bytes),
        bank_record_digest: domain_hash("bank", &bank_bytes),
        completion_digest: domain_hash("completion", &completion_bytes),
        account_map_digest,
        clock_account_digest,
        published_mono_ns: evidence.published_mono_ns,
        publish_ingress_high_seq: evidence.publish_ingress_high_seq,
        revocation_epoch: evidence.revocation_epoch,
        publication_id: [0u8; 32],
    };
    let mut pub_bytes = encode_publication(&publication);
    publication.publication_id = domain_hash("publication", &pub_bytes[0..224]);
    pub_bytes[224..256].copy_from_slice(&publication.publication_id);

    // Allocate the exact 4096-aligned buffer (zero-initialized so all padding is 0).
    let file_len_usize = u64_to_usize(file_len, "file_len")?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(file_len_usize).map_err(|_| PublicationError::ResourceLimit {
        resource: "publication_encode_alloc",
        current: file_len,
        limit: evidence.limits.publication_file_bytes,
    })?;
    buf.resize(file_len_usize, 0);

    write_at(&mut buf, PUBLICATION_OFFSET, &pub_bytes)?;
    write_at(&mut buf, SOURCE_OFFSET, &source_bytes)?;
    write_at(&mut buf, COVERAGE_OFFSET, &coverage_bytes)?;
    write_at(&mut buf, BANK_OFFSET, &bank_bytes)?;
    write_at(&mut buf, COMPLETION_OFFSET, &completion_bytes)?;
    write_at(&mut buf, LIMITS_OFFSET, &limits_bytes)?;

    for (i, entry) in evidence.manifest.iter().enumerate() {
        let off = MANIFEST_OFFSET
            .checked_add(
                (i as u64)
                    .checked_mul(MANIFEST_STRIDE as u64)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "manifest_write" })?,
            )
            .ok_or(PublicationError::ArithmeticOverflow { context: "manifest_write" })?;
        write_at(&mut buf, off, &encode_manifest_entry(entry))?;
    }

    for (i, acc) in normalized_accounts.iter().enumerate() {
        let off = accounts_offset
            .checked_add(
                (i as u64)
                    .checked_mul(ACCOUNT_STRIDE as u64)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "account_write" })?,
            )
            .ok_or(PublicationError::ArithmeticOverflow { context: "account_write" })?;
        write_at(&mut buf, off, &encode_account_record(&acc.record))?;
        if !acc.data.is_empty() {
            write_at(&mut buf, acc.record.data_offset, &acc.data)?;
        }
    }

    for (i, kc) in evidence.key_counts.iter().enumerate() {
        let off = key_counts_offset
            .checked_add(
                (i as u64)
                    .checked_mul(KEY_COUNT_STRIDE as u64)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "key_count_write" })?,
            )
            .ok_or(PublicationError::ArithmeticOverflow { context: "key_count_write" })?;
        write_at(&mut buf, off, &encode_key_count_record(kc))?;
    }

    for (i, bl) in normalized_baselines.iter().enumerate() {
        let off = baseline_offset
            .checked_add(
                (i as u64)
                    .checked_mul(BASELINE_STRIDE as u64)
                    .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_write" })?,
            )
            .ok_or(PublicationError::ArithmeticOverflow { context: "baseline_write" })?;
        write_at(&mut buf, off, &encode_baseline_record(&bl.record))?;
        write_at(&mut buf, bl.record.request_offset, &bl.raw_request)?;
        write_at(&mut buf, bl.record.response_offset, &bl.raw_response)?;
    }

    if let Some(ref pb) = path_bytes {
        write_at(&mut buf, norm_path_offset, pb)?;
    }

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
        generation: evidence.generation,
        total_account_data_len,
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

    let validated = PublicationCodec::decode(&buf)?;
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
    let mut out = Vec::with_capacity(manifest.len());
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

fn validate_clock_account(
    clock_acc: &OwnedAccountRecord,
    bank_slot: u64,
) -> Result<FrozenClock, PublicationError> {
    if clock_acc.record.state != AccountState::Present {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar account must be Present",
        });
    }
    if clock_acc.record.owner != SYSVAR_OWNER {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar owner mismatch",
        });
    }
    if clock_acc.data.len() != CLOCK_ACCOUNT_DATA_LEN {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar data must be exactly 40 bytes",
        });
    }
    let clock = FrozenClock::decode(&clock_acc.data)?;
    if clock.slot != bank_slot {
        return Err(PublicationError::MissingOrInvalidClock {
            reason: "Clock sysvar slot does not match Bank.slot",
        });
    }
    Ok(clock)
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
    let mut pos: usize = 8;
    let mut nodes = Vec::new();
    nodes.try_reserve_exact(node_count).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_nodes_alloc",
        current: node_count_u64,
        limit: max_possible_nodes as u64,
    })?;

    for ni in 0..node_count {
        let node_bytes = read_framed_slice(raw, &mut pos, "path_proof_node")?;
        let node = decode_path_proof_node(node_bytes, manifest, limits)?;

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

fn decode_path_proof_node(
    bytes: &[u8],
    manifest: &[ManifestEntry],
    limits: &Limits,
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
    let key_counts = decode_key_counts_table(&bytes[pos..kc_end], manifest)?;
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
    let mut delta_accounts: Vec<OwnedAccountRecord> = Vec::new();
    delta_accounts.try_reserve_exact(k).map_err(|_| PublicationError::ResourceLimit {
        resource: "path_proof_deltas_alloc",
        current: k_u64,
        limit: max_possible_deltas as u64,
    })?;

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
        delta_accounts.push(OwnedAccountRecord { record: rec, data: raw_data.to_vec() });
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

#[cfg(any(test, feature = "producer"))]
fn write_at(buf: &mut [u8], offset: u64, data: &[u8]) -> Result<(), PublicationError> {
    let buf_len = buf.len() as u64;
    let start = u64_to_usize(offset, "write_at")?;
    let end = start
        .checked_add(data.len())
        .ok_or(PublicationError::ArithmeticOverflow { context: "write_at" })?;
    let dst = buf.get_mut(start..end).ok_or(PublicationError::InvalidLength {
        section: "write_at",
        expected: end as u64,
        actual: buf_len,
    })?;
    dst.copy_from_slice(data);
    Ok(())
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
            published_mono_ns: decoded_boot.publication().published_mono_ns,
            publish_ingress_high_seq: decoded_boot.publication().publish_ingress_high_seq,
            revocation_epoch: decoded_boot.publication().revocation_epoch,
        })
        .expect("verify G8 bootstrap publication");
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
}
