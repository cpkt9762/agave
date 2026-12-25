//! Binary layout constants, enums, flags, and checked alignment for `lsb-shm-v2.0`.

use crate::publication::error::PublicationError;

/// Page file magic (`LSBPAGE2`).
pub const PAGE_MAGIC: [u8; 8] = *b"LSBPAGE2";
/// Control file magic (`LSBCTRL2`).
pub const CTRL_MAGIC: [u8; 8] = *b"LSBCTRL2";
/// Local IPC frame magic (`LSBIPC02`).
pub const IPC_MAGIC: [u8; 8] = *b"LSBIPC02";

/// Format major version.
pub const FORMAT_MAJOR: u16 = 2;
/// Format minor version.
pub const FORMAT_MINOR: u16 = 0;

/// Page granularity in bytes (4096).
pub const PAGE_GRANULARITY: u64 = 4096;
/// Record and blob item alignment in bytes (64).
pub const RECORD_ALIGNMENT: u64 = 64;

/// Control file header length in bytes.
pub const CTRL_HEADER_LEN: usize = 4096;
/// Watermark record stride in bytes.
pub const WATERMARK_STRIDE: usize = 64;
/// Offset of the first watermark record in the control file.
pub const WATERMARK_OFFSET: u64 = 4096;

/// Fixed generation header length in bytes.
pub const GEN_HEADER_LEN: usize = 256;
/// Fixed publication record length in bytes.
pub const PUBLICATION_RECORD_LEN: usize = 256;
/// Fixed source record length in bytes.
pub const SOURCE_RECORD_LEN: usize = 256;
/// Fixed coverage record length in bytes.
pub const COVERAGE_RECORD_LEN: usize = 256;
/// Fixed bank record length in bytes.
pub const BANK_RECORD_LEN: usize = 256;
/// Fixed completion record length in bytes.
pub const COMPLETION_RECORD_LEN: usize = 512;
/// Fixed limits record length in bytes.
pub const LIMITS_RECORD_LEN: usize = 128;

/// Fixed table entry strides.
pub const MANIFEST_STRIDE: usize = 64;
pub const ACCOUNT_STRIDE: usize = 256;
pub const KEY_COUNT_STRIDE: usize = 64;
pub const BASELINE_STRIDE: usize = 128;

/// Fixed section offsets inside a generation file.
pub const PUBLICATION_OFFSET: u64 = 256;
pub const SOURCE_OFFSET: u64 = 512;
pub const COVERAGE_OFFSET: u64 = 768;
pub const BANK_OFFSET: u64 = 1024;
pub const COMPLETION_OFFSET: u64 = 1280;
pub const LIMITS_OFFSET: u64 = 1792;
pub const MANIFEST_OFFSET: u64 = 1920;

/// Fixed IPC frame header length in bytes.
pub const IPC_HEADER_LEN: usize = 48;
/// Maximum UTF-8 error detail length in an IPC error frame.
pub const IPC_MAX_ERROR_DETAIL_LEN: usize = 1024;
/// Bit OR'd onto request opcode for ACK frames.
pub const IPC_ACK_FLAG: u16 = 0x8000;
/// Error frame opcode.
pub const IPC_ERROR_OPCODE: u16 = 0xffff;

/// Fixed bitmask required on every valid Completion512 record (`0x1ff`).
pub const COMPLETION_CHECKS_FULL: u32 = 0x1ff;

/// Allowed manifest role bitmask (bits 0..=15).
pub const MANIFEST_ROLES_MASK: u64 = 0xffff;

/// Source record flags bitmask (bit 0 = `runtime_profile_present`).
pub const SOURCE_FLAG_RUNTIME_PROFILE_PRESENT: u32 = 1 << 0;
pub const SOURCE_FLAGS_MASK: u32 = SOURCE_FLAG_RUNTIME_PROFILE_PRESENT;

/// Coverage record flags bitmask (bit 0 = full manifest captured before owner drop).
pub const COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP: u64 = 1 << 0;

/// Bank record flag bits.
pub const BANK_FLAG_PARENT_ID_PRESENT: u64 = 1 << 0;
pub const BANK_FLAG_BANK_HASH_PRESENT: u64 = 1 << 1;
pub const BANK_FLAG_FOOTER_REQUIRED: u64 = 1 << 2;
pub const BANK_FLAG_FOOTER_PRESENT: u64 = 1 << 3;
pub const BANK_FLAGS_MASK: u64 = BANK_FLAG_PARENT_ID_PRESENT
    | BANK_FLAG_BANK_HASH_PRESENT
    | BANK_FLAG_FOOTER_REQUIRED
    | BANK_FLAG_FOOTER_PRESENT;

/// Account record flag bits.
pub const ACCOUNT_FLAG_LAST_WRITE_PAIR: u8 = 1 << 0;
pub const ACCOUNT_FLAG_WRITE_VERSION: u8 = 1 << 1;
pub const ACCOUNT_FLAG_SIGNATURE: u8 = 1 << 2;
pub const ACCOUNT_FLAG_BASELINE_PAIR: u8 = 1 << 3;
pub const ACCOUNT_FLAG_RAW_TOMBSTONE: u8 = 1 << 4;
pub const ACCOUNT_FLAGS_MASK: u8 = ACCOUNT_FLAG_LAST_WRITE_PAIR
    | ACCOUNT_FLAG_WRITE_VERSION
    | ACCOUNT_FLAG_SIGNATURE
    | ACCOUNT_FLAG_BASELINE_PAIR
    | ACCOUNT_FLAG_RAW_TOMBSTONE;

/// Completion record flag bits.
pub const COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS: u32 = 1 << 0;
pub const COMPLETION_FLAGS_MASK: u32 = COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS;

/// Hard upper bounds from spec §2.1.6.
pub const HARD_LIMIT_MANIFEST_KEYS: u64 = 4_096;
pub const HARD_LIMIT_ACCOUNT_DATA_BYTES: u64 = 10_485_760;
pub const HARD_LIMIT_PUBLICATION_FILE_BYTES: u64 = 134_217_728;
pub const HARD_LIMIT_RETAINED_SHM_BYTES: u64 = 536_870_912;
pub const HARD_LIMIT_RETAINED_PUBLICATIONS: u64 = 8;
pub const HARD_LIMIT_INTAKE_BYTES: u64 = 67_108_864;
pub const HARD_LIMIT_INTAKE_JOBS: u64 = 65_536;
pub const HARD_LIMIT_RETAINED_DELTA_BYTES: u64 = 268_435_456;
pub const HARD_LIMIT_PENDING_BANKS: u64 = 2_048;
pub const HARD_LIMIT_BANK_ACCOUNT_CALLBACKS: u64 = 65_536;
pub const HARD_LIMIT_BANK_TRANSACTIONS: u64 = 131_072;
pub const HARD_LIMIT_BANK_ENTRIES: u64 = 65_536;
pub const HARD_LIMIT_CONTROL_FRAME_BYTES: u64 = 16_777_216;
pub const HARD_LIMIT_BASELINE_RAW_BYTES: u64 = 201_326_592;
pub const HARD_LIMIT_READERS: u64 = 4;
pub const HARD_LIMIT_PINS_PER_READER: u64 = 2;

/// Fixed slack added to the derived publisher scratch budget (16 MiB, spec §2.1.6).
///
/// Covers baseline batch tables, path proof metadata, and page alignment overhead beyond the
/// `3 * publication_file_bytes + manifest_keys * (64 + 256 + 64) + 2048` live-copy bound.
pub const PUBLISHER_SCRATCH_FIXED_SLACK: u64 = 16 * 1024 * 1024;

/// Derives the per-epoch publisher scratch budget from the negotiated
/// `publication_file_bytes` and `manifest_keys` limits (spec §2.1.6).
///
/// Why `3 * publication_file_bytes`: during `BootstrapRoot` assembly and verification
/// (`baseline.rs:724-795`), the live set simultaneously holds two copies of
/// `(accounts + baselines + path_proof)` (the input buffers plus the re-decoded
/// `ValidatedPage` verification copy) alongside the aligned encoded file bytes, and each
/// copy is bounded by `publication_file_bytes`. The remaining terms cover fixed
/// manifest/account/key-count tables (`manifest_keys * (64 + 256 + 64) + 2048`) and
/// [`PUBLISHER_SCRATCH_FIXED_SLACK`] (16 MiB) for batch tables, path proof, and alignment.
#[must_use]
pub const fn derived_publisher_scratch_bytes(
    publication_file_bytes: u64,
    manifest_keys: u64,
) -> u64 {
    publication_file_bytes
        .saturating_mul(3)
        .saturating_add(manifest_keys.saturating_mul(64 + 256 + 64))
        .saturating_add(2_048)
        .saturating_add(PUBLISHER_SCRATCH_FIXED_SLACK)
}

/// Default reader local snapshot retention caps from spec §2.3.3.
pub const DEFAULT_READER_MAX_SNAPSHOTS: usize = 2;
pub const DEFAULT_READER_MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;

/// Default timing bounds from spec §2.1.6.
pub const DEFAULT_HEARTBEAT_INTERVAL_NS: u64 = 100_000_000;
pub const DEFAULT_HEARTBEAT_TIMEOUT_NS: u64 = 500_000_000;
pub const DEFAULT_PIN_TIMEOUT_NS: u64 = 100_000_000;
pub const DEFAULT_COPY_TIMEOUT_NS: u64 = 1_000_000_000;

/// Clock sysvar public key (`SysvarC1ock11111111111111111111111111111111`).
pub const CLOCK_SYSVAR_KEY: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0xc7, 0x74, 0xc9, 0x28, 0x56, 0x63, 0x98, 0x69, 0x1d, 0x5e, 0xb6,
    0x8b, 0x5e, 0xb8, 0xa3, 0x9b, 0x4b, 0x6d, 0x5c, 0x73, 0x55, 0x5b, 0x21, 0x00, 0x00, 0x00, 0x00,
];

/// SlotHashes sysvar public key (`SysvarS1otHashes111111111111111111111111111`).
pub const SLOT_HASHES_SYSVAR_KEY: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2f, 0x0a, 0xaf, 0xc6, 0xf2, 0x65, 0xe3, 0xfb, 0x77, 0xcc, 0x7a,
    0xda, 0x82, 0xc5, 0x29, 0xd0, 0xbe, 0x3b, 0x13, 0x6e, 0x2d, 0x00, 0x55, 0x20, 0x00, 0x00, 0x00,
];

/// SlotHistory sysvar public key (`SysvarS1otHistory11111111111111111111111111`).
pub const SLOT_HISTORY_SYSVAR_KEY: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2f, 0x0a, 0xaf, 0xc8, 0x75, 0xe2, 0xe1, 0x84, 0x57, 0x7c, 0x50,
    0x69, 0xcf, 0xc8, 0x46, 0x49, 0xe3, 0xeb, 0x92, 0x78, 0x2f, 0x95, 0x8d, 0x48, 0x00, 0x00, 0x00,
];

/// RecentBlockhashes sysvar public key (`SysvarRecentB1ockHashes11111111111111111111`).
pub const RECENT_BLOCKHASHES_SYSVAR_KEY: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x56, 0x8e, 0xe0, 0x8a, 0x84, 0x5f, 0x73, 0xd2, 0x97, 0x88,
    0xcf, 0x03, 0x5c, 0x31, 0x45, 0xb2, 0x1a, 0xb3, 0x44, 0xd8, 0x06, 0x2e, 0xa9, 0x40, 0x00, 0x00,
];

/// Fixed set of four per-slot sysvars written on every bank (matches plugin
/// `MUST_HAVE_SYSVAR_ACCOUNTS`). These remain frozen at bank N in the snapshot and do not
/// participate in per-key freshness checks when registered under [`SourceClass::ProgramAndRuntime`].
pub const PER_SLOT_SYSVAR_KEYS: [[u8; 32]; 4] = [
    CLOCK_SYSVAR_KEY,
    SLOT_HASHES_SYSVAR_KEY,
    SLOT_HISTORY_SYSVAR_KEY,
    RECENT_BLOCKHASHES_SYSVAR_KEY,
];

/// Returns `true` if `key` is one of the four per-slot sysvar keys in [`PER_SLOT_SYSVAR_KEYS`].
#[must_use]
pub const fn is_per_slot_sysvar_key(key: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < PER_SLOT_SYSVAR_KEYS.len() {
        let target = &PER_SLOT_SYSVAR_KEYS[i];
        let mut j = 0;
        let mut eq = true;
        while j < 32 {
            if key[j] != target[j] {
                eq = false;
                break;
            }
            j += 1;
        }
        if eq {
            return true;
        }
        i += 1;
    }
    false
}

/// Sysvar owner program id (`Sysvar1111111111111111111111111111111111111`).
pub const SYSVAR_OWNER: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x75, 0xf7, 0x29, 0xc7, 0x3d, 0x93, 0x40, 0x8f, 0x21, 0x61, 0x20,
    0x06, 0x7e, 0xd8, 0x8c, 0x76, 0xe0, 0x8c, 0x28, 0x7f, 0xc1, 0x94, 0x60, 0x00, 0x00, 0x00, 0x00,
];

/// Serialized size of the Clock sysvar account data (five 8-byte LE fields).
pub const CLOCK_ACCOUNT_DATA_LEN: usize = 40;

/// Control area state machine values from spec §2.1.1 / §2.2.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum ControlState {
    Unregistered = 0,
    CatchingUp = 1,
    Ready = 2,
    Invalid = 3,
}

impl ControlState {
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Unregistered),
            1 => Some(Self::CatchingUp),
            2 => Some(Self::Ready),
            3 => Some(Self::Invalid),
            _ => None,
        }
    }
}

/// Account presence state in `Account256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AccountState {
    Present = 1,
    Absent = 2,
}

impl AccountState {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Result<Self, PublicationError> {
        match raw {
            1 => Ok(Self::Present),
            2 => Ok(Self::Absent),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "account",
                field: "state",
                value: raw as u64,
            }),
        }
    }
}

/// Account provenance in `Account256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AccountSourceKind {
    FinalizedRpc = 1,
    CommittedStore = 2,
}

impl AccountSourceKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Result<Self, PublicationError> {
        match raw {
            1 => Ok(Self::FinalizedRpc),
            2 => Ok(Self::CommittedStore),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "account",
                field: "source_kind",
                value: raw as u64,
            }),
        }
    }
}

/// Presence requirement declared in `Manifest64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PresencePolicy {
    MustPresent = 1,
    AllowProvenAbsent = 2,
}

impl PresencePolicy {
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(raw: u32) -> Result<Self, PublicationError> {
        match raw {
            1 => Ok(Self::MustPresent),
            2 => Ok(Self::AllowProvenAbsent),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "manifest",
                field: "presence_policy",
                value: raw as u64,
            }),
        }
    }
}

/// Manifest source class from spec §2.1.4 / §2.3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SourceClass {
    AmmState = 1,
    ProgramAndRuntime = 2,
    WalletAndNonce = 3,
    ExternalDependency = 4,
}

impl SourceClass {
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(raw: u32) -> Result<Self, PublicationError> {
        match raw {
            1 => Ok(Self::AmmState),
            2 => Ok(Self::ProgramAndRuntime),
            3 => Ok(Self::WalletAndNonce),
            4 => Ok(Self::ExternalDependency),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "manifest",
                field: "source_class",
                value: raw as u64,
            }),
        }
    }
}

/// Completion proof kind in `Completion512`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CompletionKind {
    DeltaProof = 0,
    BootstrapRoot = 1,
    Descendant = 2,
}

impl CompletionKind {
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(raw: u32) -> Result<Self, PublicationError> {
        match raw {
            0 => Ok(Self::DeltaProof),
            1 => Ok(Self::BootstrapRoot),
            2 => Ok(Self::Descendant),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "completion",
                field: "kind",
                value: raw as u64,
            }),
        }
    }
}

/// Control IPC request opcodes from spec §2.2.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IpcOpcode {
    Hello = 1,
    RegisterManifest = 2,
    SubmitBaselineBatch = 3,
    FinishBaseline = 4,
    PollReady = 5,
    Pin = 6,
    ReleasePin = 7,
    Close = 8,
    GetBankAnchor = 9,
}

impl IpcOpcode {
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn ack_code(self) -> u16 {
        (self as u16) | IPC_ACK_FLAG
    }

    pub const fn from_u16(raw: u16) -> Result<Self, PublicationError> {
        match raw {
            1 => Ok(Self::Hello),
            2 => Ok(Self::RegisterManifest),
            3 => Ok(Self::SubmitBaselineBatch),
            4 => Ok(Self::FinishBaseline),
            5 => Ok(Self::PollReady),
            6 => Ok(Self::Pin),
            7 => Ok(Self::ReleasePin),
            8 => Ok(Self::Close),
            9 => Ok(Self::GetBankAnchor),
            _ => Err(PublicationError::InvalidEnumValue {
                section: "ipc_header",
                field: "opcode",
                value: raw as u64,
            }),
        }
    }
}

/// Negotiated 128-byte physical bounds (`Limits128`, spec §2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    pub manifest_keys: u64,
    pub account_data_bytes: u64,
    pub publication_file_bytes: u64,
    pub retained_shm_bytes: u64,
    pub retained_publications: u64,
    pub intake_bytes: u64,
    pub intake_jobs: u64,
    pub retained_delta_bytes: u64,
    pub pending_banks: u64,
    pub bank_account_callbacks: u64,
    pub bank_transactions: u64,
    pub bank_entries: u64,
    pub control_frame_bytes: u64,
    pub baseline_raw_bytes: u64,
    pub readers: u64,
    pub pins_per_reader: u64,
}

impl Limits {
    /// Returns the hard upper limits frozen in spec §2.1.6.
    #[must_use]
    pub const fn hard_limits() -> Self {
        Self {
            manifest_keys: HARD_LIMIT_MANIFEST_KEYS,
            account_data_bytes: HARD_LIMIT_ACCOUNT_DATA_BYTES,
            publication_file_bytes: HARD_LIMIT_PUBLICATION_FILE_BYTES,
            retained_shm_bytes: HARD_LIMIT_RETAINED_SHM_BYTES,
            retained_publications: HARD_LIMIT_RETAINED_PUBLICATIONS,
            intake_bytes: HARD_LIMIT_INTAKE_BYTES,
            intake_jobs: HARD_LIMIT_INTAKE_JOBS,
            retained_delta_bytes: HARD_LIMIT_RETAINED_DELTA_BYTES,
            pending_banks: HARD_LIMIT_PENDING_BANKS,
            bank_account_callbacks: HARD_LIMIT_BANK_ACCOUNT_CALLBACKS,
            bank_transactions: HARD_LIMIT_BANK_TRANSACTIONS,
            bank_entries: HARD_LIMIT_BANK_ENTRIES,
            control_frame_bytes: HARD_LIMIT_CONTROL_FRAME_BYTES,
            baseline_raw_bytes: HARD_LIMIT_BASELINE_RAW_BYTES,
            readers: HARD_LIMIT_READERS,
            pins_per_reader: HARD_LIMIT_PINS_PER_READER,
        }
    }

    /// Validates that every limit is non-zero and does not exceed the hard limit.
    pub const fn validate(&self) -> Result<(), PublicationError> {
        let checks: [(&'static str, u64, u64); 16] = [
            ("manifest_keys", self.manifest_keys, HARD_LIMIT_MANIFEST_KEYS),
            ("account_data_bytes", self.account_data_bytes, HARD_LIMIT_ACCOUNT_DATA_BYTES),
            (
                "publication_file_bytes",
                self.publication_file_bytes,
                HARD_LIMIT_PUBLICATION_FILE_BYTES,
            ),
            ("retained_shm_bytes", self.retained_shm_bytes, HARD_LIMIT_RETAINED_SHM_BYTES),
            ("retained_publications", self.retained_publications, HARD_LIMIT_RETAINED_PUBLICATIONS),
            ("intake_bytes", self.intake_bytes, HARD_LIMIT_INTAKE_BYTES),
            ("intake_jobs", self.intake_jobs, HARD_LIMIT_INTAKE_JOBS),
            ("retained_delta_bytes", self.retained_delta_bytes, HARD_LIMIT_RETAINED_DELTA_BYTES),
            ("pending_banks", self.pending_banks, HARD_LIMIT_PENDING_BANKS),
            (
                "bank_account_callbacks",
                self.bank_account_callbacks,
                HARD_LIMIT_BANK_ACCOUNT_CALLBACKS,
            ),
            ("bank_transactions", self.bank_transactions, HARD_LIMIT_BANK_TRANSACTIONS),
            ("bank_entries", self.bank_entries, HARD_LIMIT_BANK_ENTRIES),
            ("control_frame_bytes", self.control_frame_bytes, HARD_LIMIT_CONTROL_FRAME_BYTES),
            ("baseline_raw_bytes", self.baseline_raw_bytes, HARD_LIMIT_BASELINE_RAW_BYTES),
            ("readers", self.readers, HARD_LIMIT_READERS),
            ("pins_per_reader", self.pins_per_reader, HARD_LIMIT_PINS_PER_READER),
        ];

        let mut i = 0;
        while i < checks.len() {
            let (field, value, max) = checks[i];
            if value == 0 || value > max {
                return Err(PublicationError::InvalidLimits { field, value, max });
            }
            i += 1;
        }
        if self.control_frame_bytes <= IPC_HEADER_LEN as u64 {
            return Err(PublicationError::InvalidLimits {
                field: "control_frame_bytes",
                value: self.control_frame_bytes,
                max: HARD_LIMIT_CONTROL_FRAME_BYTES,
            });
        }
        Ok(())
    }
}

/// Checked 64-byte upward alignment: `(x + 63) & !63`.
pub const fn align64(x: u64) -> Result<u64, PublicationError> {
    match x.checked_add(RECORD_ALIGNMENT - 1) {
        Some(v) => Ok(v & !(RECORD_ALIGNMENT - 1)),
        None => Err(PublicationError::ArithmeticOverflow { context: "align64" }),
    }
}

/// Checked 4096-byte upward alignment: `(x + 4095) & !4095`.
pub const fn align4096(x: u64) -> Result<u64, PublicationError> {
    match x.checked_add(PAGE_GRANULARITY - 1) {
        Some(v) => Ok(v & !(PAGE_GRANULARITY - 1)),
        None => Err(PublicationError::ArithmeticOverflow { context: "align4096" }),
    }
}

/// Checked `u64` to `usize` conversion.
pub fn u64_to_usize(value: u64, context: &'static str) -> Result<usize, PublicationError> {
    usize::try_from(value).map_err(|_| PublicationError::ArithmeticOverflow { context })
}

/// Checked `usize` to `u64` conversion.
pub fn usize_to_u64(value: usize, context: &'static str) -> Result<u64, PublicationError> {
    u64::try_from(value).map_err(|_| PublicationError::ArithmeticOverflow { context })
}

/// Checked `usize` to `u32` conversion.
pub fn usize_to_u32(value: usize, context: &'static str) -> Result<u32, PublicationError> {
    u32::try_from(value).map_err(|_| PublicationError::ArithmeticOverflow { context })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    fn derived_publisher_scratch_hard_limits_exact_value() {
        // 3 * 134,217,728 + 4,096 * (64 + 256 + 64) + 2,048 + 16,777,216 = 421,005,312 B (~401.50 MiB).
        const EXPECTED_HARD_LIMIT_SCRATCH_BYTES: u64 = 421_005_312;
        let hard = Limits::hard_limits();
        assert_eq!(
            derived_publisher_scratch_bytes(
                HARD_LIMIT_PUBLICATION_FILE_BYTES,
                HARD_LIMIT_MANIFEST_KEYS,
            ),
            EXPECTED_HARD_LIMIT_SCRATCH_BYTES
        );
        assert_eq!(
            derived_publisher_scratch_bytes(hard.publication_file_bytes, hard.manifest_keys),
            EXPECTED_HARD_LIMIT_SCRATCH_BYTES
        );
    }

    #[rstest]
    #[case::hard_limits(HARD_LIMIT_PUBLICATION_FILE_BYTES, HARD_LIMIT_MANIFEST_KEYS)]
    #[case::half_file_limit(64 * 1024 * 1024, 2_048)]
    #[case::small_negotiated(4 * 1024 * 1024, 8)]
    #[case::minimal_valid(4_096, 1)]
    fn derived_publisher_scratch_matches_limits_formula(
        #[case] publication_file_bytes: u64,
        #[case] manifest_keys: u64,
    ) {
        let mut limits = Limits::hard_limits();
        limits.publication_file_bytes = publication_file_bytes;
        limits.manifest_keys = manifest_keys;
        let expected = 3u64 * limits.publication_file_bytes
            + limits.manifest_keys * (64 + 256 + 64)
            + 2_048
            + PUBLISHER_SCRATCH_FIXED_SLACK;
        assert_eq!(
            derived_publisher_scratch_bytes(limits.publication_file_bytes, limits.manifest_keys),
            expected
        );
    }

    #[rstest]
    fn derived_publisher_scratch_saturates_without_overflow() {
        assert_eq!(derived_publisher_scratch_bytes(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(derived_publisher_scratch_bytes(u64::MAX / 2, 0), u64::MAX);
    }
}
