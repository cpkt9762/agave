//! Domain records, publication identity, and domain-separated SHA-256 hashing (§2.1.8).

use sha2::{Digest, Sha256};

use crate::publication::error::PublicationError;
use crate::publication::layout::{
    AccountSourceKind, AccountState, CLOCK_ACCOUNT_DATA_LEN, CompletionKind, Limits,
    PresencePolicy, SourceClass, usize_to_u64,
};

/// Frozen schema string hashed under tag `"schema"` to derive [`schema_id`].
pub const SCHEMA_ID_ASCII: &[u8] = b"lsb-shm-v2.0-20261223";

/// Domain prefix for all tagged digests in `lsb-shm-v2.0`.
pub const DOMAIN_PREFIX: &[u8] = b"LSB2/";

/// Raw SHA-256 of the empty byte slice (`e3b0c442...`).
pub const EMPTY_DATA_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Computes raw SHA-256 without domain separation.
#[must_use]
pub fn raw_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Computes `H(tag, bytes) = SHA256("LSB2/" || tag || 0x00 || u64_le(len(bytes)) || bytes)`.
#[must_use]
pub fn domain_hash(tag: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PREFIX);
    hasher.update(tag.as_bytes());
    hasher.update([0u8]);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Incremental streaming domain-separated SHA-256 hasher for `lsb-shm-v2.0` (§2.1.8).
///
/// Produces byte-for-byte identical digests to [`domain_hash`] without concatenating payloads
/// into intermediate heap buffers. Tracks exact written byte counts so any framing mismatch
/// fails closed instead of silently returning a wrong digest.
pub(crate) struct DomainHasher {
    hasher: Sha256,
    expected_len: u64,
    written_len: u64,
}

impl DomainHasher {
    /// Initializes `SHA256("LSB2/" || tag || 0x00 || u64_le(expected_len))`.
    #[must_use]
    pub(crate) fn new(tag: &str, expected_len: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_PREFIX);
        hasher.update(tag.as_bytes());
        hasher.update([0u8]);
        hasher.update(expected_len.to_le_bytes());
        Self { hasher, expected_len, written_len: 0 }
    }

    /// Feeds raw bytes into the domain-separated payload stream.
    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), PublicationError> {
        let len = usize_to_u64(bytes.len(), "domain_hasher_update")?;
        self.written_len = self
            .written_len
            .checked_add(len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "domain_hasher_update" })?;
        self.hasher.update(bytes);
        Ok(())
    }

    /// Feeds `F(bytes) = u64_le(len(bytes)) || bytes` into the payload stream.
    pub(crate) fn update_framed(&mut self, bytes: &[u8]) -> Result<(), PublicationError> {
        let len = usize_to_u64(bytes.len(), "domain_hasher_framed")?;
        self.update(&len.to_le_bytes())?;
        self.update(bytes)
    }

    /// Feeds `F(head || tail) = u64_le(len(head) + len(tail)) || head || tail`.
    pub(crate) fn update_framed_parts(&mut self, parts: &[&[u8]]) -> Result<(), PublicationError> {
        let mut item_len: u64 = 0;
        for part in parts {
            let len = usize_to_u64(part.len(), "domain_hasher_framed_parts")?;
            item_len = item_len.checked_add(len).ok_or(PublicationError::ArithmeticOverflow {
                context: "domain_hasher_framed_parts",
            })?;
        }
        self.update(&item_len.to_le_bytes())?;
        for part in parts {
            self.update(part)?;
        }
        Ok(())
    }

    /// Finalizes the digest, failing closed if the total streamed bytes differ from `expected_len`.
    pub(crate) fn finalize(self) -> Result<[u8; 32], PublicationError> {
        if self.written_len != self.expected_len {
            return Err(PublicationError::InvalidLength {
                section: "domain_hash_stream",
                expected: self.expected_len,
                actual: self.written_len,
            });
        }
        Ok(self.hasher.finalize().into())
    }
}

/// Computes `H(tag, parts...)` without concatenating into an intermediate buffer.
pub fn domain_hash_parts(tag: &str, parts: &[&[u8]]) -> Result<[u8; 32], PublicationError> {
    let mut total_len: u64 = 0;
    for part in parts {
        let len = usize_to_u64(part.len(), "domain_hash_parts")?;
        total_len = total_len
            .checked_add(len)
            .ok_or(PublicationError::ArithmeticOverflow { context: "domain_hash_parts" })?;
    }
    let mut hasher = DomainHasher::new(tag, total_len);
    for part in parts {
        hasher.update(part)?;
    }
    hasher.finalize()
}

/// Appends length-prefixed framing `F(x) = u64_le(len(x)) || x` into `out`.
pub fn push_framed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PublicationError> {
    let len = usize_to_u64(bytes.len(), "push_framed")?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Returns the fixed `lsb-shm-v2.0-20261223` schema ID.
#[must_use]
pub fn schema_id() -> [u8; 32] {
    domain_hash("schema", SCHEMA_ID_ASCII)
}

/// Immutable publication identity tuple from spec §2.1.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicationIdentity {
    pub schema_id: [u8; 32],
    pub source_uuid: [u8; 16],
    pub coverage_epoch: u64,
    pub generation: u64,
    pub publication_id: [u8; 32],
}

/// 256-byte generation file header (`GenerationHeader`, §2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerationHeader {
    pub magic: [u8; 8],
    pub major: u16,
    pub minor: u16,
    pub header_len: u32,
    pub file_len: u64,
    pub publication_offset: u64,
    pub source_offset: u64,
    pub coverage_offset: u64,
    pub bank_offset: u64,
    pub completion_offset: u64,
    pub limits_offset: u64,
    pub manifest_offset: u64,
    pub accounts_offset: u64,
    pub key_counts_offset: u64,
    pub baseline_offset: u64,
    pub blob_offset: u64,
    pub blob_len: u64,
    pub key_count: u32,
    pub baseline_count: u32,
    pub account_stride: u32,
    pub manifest_stride: u32,
    pub key_count_stride: u32,
    pub baseline_stride: u32,
    pub generation: u64,
    pub total_account_data_len: u64,
    pub body_sha256: [u8; 32],
    pub header_sha256: [u8; 32],
    pub normalization_path_offset: u64,
    pub normalization_path_len: u64,
    pub normalization_node_count: u32,
}

/// 256-byte publication record (`Publication256`, §2.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationRecord {
    pub generation: u64,
    pub source_digest: [u8; 32],
    pub coverage_digest: [u8; 32],
    pub bank_record_digest: [u8; 32],
    pub completion_digest: [u8; 32],
    pub account_map_digest: [u8; 32],
    pub clock_account_digest: [u8; 32],
    pub published_mono_ns: u64,
    pub publish_ingress_high_seq: u64,
    pub revocation_epoch: u64,
    pub publication_id: [u8; 32],
}

/// 256-byte source provenance record (`Source256`, §2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRecord {
    pub major: u16,
    pub minor: u16,
    pub flags: u32,
    pub source_uuid: [u8; 16],
    pub os_boot_id: [u8; 16],
    pub genesis_hash: [u8; 32],
    pub validator_identity: [u8; 32],
    pub validator_git: [u8; 20],
    pub plugin_git: [u8; 20],
    pub build_manifest_hash: [u8; 32],
    pub runtime_profile_hash: [u8; 32],
    pub deployment_binding_hash: [u8; 32],
    pub source_start_mono_ns: u64,
}

/// 256-byte coverage record (`Coverage256`, §2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageRecord {
    pub coverage_epoch: u64,
    pub activation_slot_exclusive: u64,
    pub activation_seq: u64,
    pub registration_request_id: u64,
    pub manifest_digest: [u8; 32],
    pub ack_digest: [u8; 32],
    pub limits_digest: [u8; 32],
    pub baseline_digest: [u8; 32],
    pub schema_id: [u8; 32],
    pub key_count: u32,
    pub baseline_count: u32,
    pub flags: u64,
    pub anchor_slot: u64,
    pub anchor_bank_id: u64,
    pub anchor_last_blockhash: [u8; 32],
}

/// 256-byte bank record (`Bank256`, §2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankRecord {
    pub slot: u64,
    pub bank_id: u64,
    pub parent_slot: u64,
    pub parent_bank_id: u64,
    pub flags: u64,
    pub last_blockhash: [u8; 32],
    pub parent_last_blockhash: [u8; 32],
    pub bank_hash: [u8; 32],
    pub footer_digest: [u8; 32],
    pub created_seq: u64,
    pub processed_seq: u64,
    pub blockmeta_seq: u64,
    pub created_mono_ns: u64,
    pub processed_mono_ns: u64,
    pub blockmeta_mono_ns: u64,
}

/// 512-byte completion proof record (`Completion512`, §2.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionRecord {
    pub kind: CompletionKind,
    pub checks: u32,
    pub account_fence_seq: u64,
    pub admitted_account_callbacks: u64,
    pub retained_account_callbacks: u64,
    pub signed_callbacks: u64,
    pub null_callbacks: u64,
    pub expected_transactions: u64,
    pub observed_transactions: u64,
    pub expected_entries: u64,
    pub observed_entries: u64,
    pub first_account_seq: u64,
    pub last_account_seq: u64,
    pub distinct_changed_keys: u64,
    pub duplicate_account_callbacks: u64,
    pub parent_publication_id: [u8; 32],
    pub baseline_root_digest: [u8; 32],
    pub key_counts_digest: [u8; 32],
    pub account_events_digest: [u8; 32],
    pub transactions_digest: [u8; 32],
    pub entries_digest: [u8; 32],
    pub delta_digest: [u8; 32],
    pub blockmeta_digest: [u8; 32],
    pub processed_digest: [u8; 32],
    pub footer_digest: [u8; 32],
    pub normalization_path_digest: [u8; 32],
    pub first_account_mono_ns: u64,
    pub last_account_mono_ns: u64,
    pub seal_mono_ns: u64,
    pub error_code: u32,
    pub flags: u32,
}

/// 64-byte manifest declaration (`Manifest64`, §2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestEntry {
    pub key: [u8; 32],
    pub roles: u64,
    pub max_data_len: u64,
    pub presence_policy: PresencePolicy,
    pub source_class: SourceClass,
}

/// 256-byte account metadata record (`Account256`, §2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountRecord {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub rent_epoch: u64,
    pub data_offset: u64,
    pub data_len: u64,
    pub last_write_slot: u64,
    pub last_write_bank_id: u64,
    pub write_version: u64,
    pub baseline_observed_slot: u64,
    pub baseline_observed_bank_id: u64,
    pub covered_observed_seq: u64,
    pub signature: [u8; 64],
    pub data_sha256: [u8; 32],
    pub state: AccountState,
    pub source_kind: AccountSourceKind,
    pub executable: bool,
    pub flags: u8,
}

/// 64-byte per-key callback accounting record (`KeyCount64`, §2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCountRecord {
    pub key: [u8; 32],
    pub admitted: u64,
    pub retained: u64,
    pub last_ingress_seq: u64,
    pub selected_write_version: u64,
}

/// 128-byte baseline RPC batch descriptor (`Baseline128`, §2.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineBatchRecord {
    pub batch_id: u64,
    pub context_slot: u64,
    pub resolved_bank_id: u64,
    pub first_key_index: u32,
    pub key_count: u32,
    pub request_offset: u64,
    pub request_len: u64,
    pub response_offset: u64,
    pub response_len: u64,
    pub request_sha256: [u8; 32],
    pub response_sha256: [u8; 32],
}

/// Account record paired with owned raw account bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedAccountRecord {
    pub record: AccountRecord,
    pub data: Vec<u8>,
}

/// Baseline batch descriptor paired with raw JSON-RPC request/response bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBaselineBatch {
    pub record: BaselineBatchRecord,
    pub raw_request: Vec<u8>,
    pub raw_response: Vec<u8>,
}

/// Single ancestor bank node in a BootstrapRoot `PathProof` (§2.1.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProofNode {
    pub bank: BankRecord,
    pub completion: CompletionRecord,
    pub key_counts: Vec<KeyCountRecord>,
    pub delta_accounts: Vec<OwnedAccountRecord>,
}

/// Normalization chain proof from earliest baseline `B_i` to anchor `F`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProof {
    pub nodes: Vec<PathProofNode>,
}

/// Five-field Clock sysvar plus its exact 40-byte raw encoding (§2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrozenClock {
    pub slot: u64,
    pub epoch_start_timestamp: i64,
    pub epoch: u64,
    pub leader_schedule_epoch: u64,
    pub unix_timestamp: i64,
    pub raw_bytes: [u8; CLOCK_ACCOUNT_DATA_LEN],
}

impl FrozenClock {
    /// Decodes a Clock sysvar from exactly 40 little-endian bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, PublicationError> {
        if raw.len() != CLOCK_ACCOUNT_DATA_LEN {
            return Err(PublicationError::MissingOrInvalidClock {
                reason: "clock account data must be exactly 40 bytes",
            });
        }
        let mut raw_bytes = [0u8; CLOCK_ACCOUNT_DATA_LEN];
        raw_bytes.copy_from_slice(raw);
        let slot = u64::from_le_bytes([
            raw_bytes[0],
            raw_bytes[1],
            raw_bytes[2],
            raw_bytes[3],
            raw_bytes[4],
            raw_bytes[5],
            raw_bytes[6],
            raw_bytes[7],
        ]);
        let epoch_start_timestamp = i64::from_le_bytes([
            raw_bytes[8],
            raw_bytes[9],
            raw_bytes[10],
            raw_bytes[11],
            raw_bytes[12],
            raw_bytes[13],
            raw_bytes[14],
            raw_bytes[15],
        ]);
        let epoch = u64::from_le_bytes([
            raw_bytes[16],
            raw_bytes[17],
            raw_bytes[18],
            raw_bytes[19],
            raw_bytes[20],
            raw_bytes[21],
            raw_bytes[22],
            raw_bytes[23],
        ]);
        let leader_schedule_epoch = u64::from_le_bytes([
            raw_bytes[24],
            raw_bytes[25],
            raw_bytes[26],
            raw_bytes[27],
            raw_bytes[28],
            raw_bytes[29],
            raw_bytes[30],
            raw_bytes[31],
        ]);
        let unix_timestamp = i64::from_le_bytes([
            raw_bytes[32],
            raw_bytes[33],
            raw_bytes[34],
            raw_bytes[35],
            raw_bytes[36],
            raw_bytes[37],
            raw_bytes[38],
            raw_bytes[39],
        ]);
        Ok(Self {
            slot,
            epoch_start_timestamp,
            epoch,
            leader_schedule_epoch,
            unix_timestamp,
            raw_bytes,
        })
    }
}

/// Evidence proving why a manifest key is absent in the frozen snapshot (§2.1.4 / §2.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsenceEvidence {
    pub key: [u8; 32],
    pub source_kind: AccountSourceKind,
    pub is_raw_tombstone: bool,
    pub raw_owner: [u8; 32],
    pub raw_rent_epoch: u64,
    pub raw_executable: bool,
    pub raw_data: Vec<u8>,
    pub raw_data_sha256: [u8; 32],
    pub last_write_slot: Option<u64>,
    pub last_write_bank_id: Option<u64>,
    pub write_version: Option<u64>,
    pub baseline_observed_slot: Option<u64>,
    pub baseline_observed_bank_id: Option<u64>,
    pub covered_observed_seq: u64,
    pub signature: Option<[u8; 64]>,
}

/// Receipt proving a control-only health check succeeded against the live control area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlReceipt {
    pub identity: PublicationIdentity,
    pub checked_at_mono_ns: u64,
    pub heartbeat_mono_ns: u64,
    pub revocation_epoch: u64,
    pub ingress_high_seq: u64,
}

/// Receipt proving a freshness check succeeded against the live control area (§2.3.3 / §2.3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessReceipt {
    pub identity: PublicationIdentity,
    pub checked_at_mono_ns: u64,
    pub heartbeat_mono_ns: u64,
    pub revocation_epoch: u64,
    pub ingress_high_seq: u64,
    /// Number of non-exempt manifest keys whose per-key watermarks were checked.
    pub checked_keys: usize,
    /// Number of per-slot sysvar keys (`SourceClass::ProgramAndRuntime`) exempt from watermark checks.
    pub exempt_sysvar_keys: usize,
}

/// Computes `H("blockmeta", ...)` per spec §2.1.8.
#[must_use]
pub fn hash_blockmeta(
    bank: &BankRecord,
    executed_transaction_count: u64,
    entries_count: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 104];
    buf[0..8].copy_from_slice(&bank.slot.to_le_bytes());
    buf[8..16].copy_from_slice(&bank.bank_id.to_le_bytes());
    buf[16..24].copy_from_slice(&bank.parent_slot.to_le_bytes());
    buf[24..56].copy_from_slice(&bank.last_blockhash);
    buf[56..88].copy_from_slice(&bank.parent_last_blockhash);
    buf[88..96].copy_from_slice(&executed_transaction_count.to_le_bytes());
    buf[96..104].copy_from_slice(&entries_count.to_le_bytes());
    domain_hash("blockmeta", &buf)
}

/// Computes `H("processed", ...)` per spec §2.1.8.
#[must_use]
pub fn hash_processed(bank: &BankRecord) -> [u8; 32] {
    let mut buf = [0u8; 40];
    buf[0..8].copy_from_slice(&bank.slot.to_le_bytes());
    buf[8..16].copy_from_slice(&bank.bank_id.to_le_bytes());
    buf[16..24].copy_from_slice(&bank.parent_slot.to_le_bytes());
    buf[24..32].copy_from_slice(&bank.processed_seq.to_le_bytes());
    buf[32..40].copy_from_slice(&bank.processed_mono_ns.to_le_bytes());
    domain_hash("processed", &buf)
}

/// Computes `H("baseline-root", baseline_digest || path_digest || account_map_digest)`.
#[must_use]
pub fn hash_baseline_root(
    baseline_digest: &[u8; 32],
    normalization_path_digest: &[u8; 32],
    account_map_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 96];
    buf[0..32].copy_from_slice(baseline_digest);
    buf[32..64].copy_from_slice(normalization_path_digest);
    buf[64..96].copy_from_slice(account_map_digest);
    domain_hash("baseline-root", &buf)
}

/// Computes `H("transactions", ...)` for a list of `(index, signature, is_vote, failed)` tuples.
pub fn hash_transactions(
    entries: &[(u64, [u8; 64], bool, bool)],
) -> Result<[u8; 32], PublicationError> {
    let count = usize_to_u64(entries.len(), "hash_transactions")?;
    let framed_item_len = 8u64 + 74u64;
    let body_len = count
        .checked_mul(framed_item_len)
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "hash_transactions" })?;
    let mut hasher = DomainHasher::new("transactions", body_len);
    hasher.update(&count.to_le_bytes())?;
    for (index, signature, is_vote, failed) in entries {
        let mut item = [0u8; 74];
        item[0..8].copy_from_slice(&index.to_le_bytes());
        item[8..72].copy_from_slice(signature);
        item[72] = u8::from(*is_vote);
        item[73] = u8::from(*failed);
        hasher.update_framed(&item)?;
    }
    hasher.finalize()
}

/// Computes `H("entries", ...)` for `(index, starting_tx, executed_tx, num_hashes, hash)` tuples.
pub fn hash_entries(
    entries: &[(u64, u64, u64, u64, [u8; 32])],
) -> Result<[u8; 32], PublicationError> {
    let count = usize_to_u64(entries.len(), "hash_entries")?;
    let framed_item_len = 8u64 + 64u64;
    let body_len = count
        .checked_mul(framed_item_len)
        .and_then(|v| v.checked_add(8))
        .ok_or(PublicationError::ArithmeticOverflow { context: "hash_entries" })?;
    let mut hasher = DomainHasher::new("entries", body_len);
    hasher.update(&count.to_le_bytes())?;
    for (index, start_tx, exec_tx, num_hashes, hash) in entries {
        let mut item = [0u8; 64];
        item[0..8].copy_from_slice(&index.to_le_bytes());
        item[8..16].copy_from_slice(&start_tx.to_le_bytes());
        item[16..24].copy_from_slice(&exec_tx.to_le_bytes());
        item[24..32].copy_from_slice(&num_hashes.to_le_bytes());
        item[32..64].copy_from_slice(hash);
        hasher.update_framed(&item)?;
    }
    hasher.finalize()
}

/// Computes `H("footer", footer_prost_bytes)` per spec §2.1.8.
#[must_use]
pub fn hash_footer(footer_prost_bytes: &[u8]) -> [u8; 32] {
    domain_hash("footer", footer_prost_bytes)
}

/// Computes `H("limits", Limits128)` per spec §2.1.8.
#[must_use]
pub fn hash_limits(limits: &Limits) -> [u8; 32] {
    let bytes = encode_limits_bytes(limits);
    domain_hash("limits", &bytes)
}

/// Encodes `Limits128` as 16 contiguous LE u64 values.
#[must_use]
pub fn encode_limits_bytes(limits: &Limits) -> [u8; 128] {
    let mut out = [0u8; 128];
    let values = [
        limits.manifest_keys,
        limits.account_data_bytes,
        limits.publication_file_bytes,
        limits.retained_shm_bytes,
        limits.retained_publications,
        limits.intake_bytes,
        limits.intake_jobs,
        limits.retained_delta_bytes,
        limits.pending_banks,
        limits.bank_account_callbacks,
        limits.bank_transactions,
        limits.bank_entries,
        limits.control_frame_bytes,
        limits.baseline_raw_bytes,
        limits.readers,
        limits.pins_per_reader,
    ];
    for (i, v) in values.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    out
}
