//! Typed errors and invalidation codes for `lsb-shm-v2.0` publications.

use thiserror::Error;

use crate::publication::layout::SourceClass;

/// Structural or runtime invalidation codes frozen in spec §2.2.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum Invalidation {
    SourceChanged = 1,
    CoverageChanged = 2,
    SourceGap = 3,
    SourceConflict = 4,
    LateData = 5,
    ResourceLimit = 6,
    IoFailure = 7,
    ForkUnproven = 8,
    DeadFork = 9,
    ClearedBank = 10,
    ForkSuperseded = 11,
    CompletionTimeout = 12,
    SourceUnhealthy = 13,
    SnapshotStale = 14,
    SnapshotExpired = 15,
}

impl Invalidation {
    /// Numeric wire/control-region code.
    #[must_use]
    pub const fn code(self) -> u64 {
        self as u64
    }

    /// Parses a numeric code from the control region or IPC error frame.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::SourceChanged),
            2 => Some(Self::CoverageChanged),
            3 => Some(Self::SourceGap),
            4 => Some(Self::SourceConflict),
            5 => Some(Self::LateData),
            6 => Some(Self::ResourceLimit),
            7 => Some(Self::IoFailure),
            8 => Some(Self::ForkUnproven),
            9 => Some(Self::DeadFork),
            10 => Some(Self::ClearedBank),
            11 => Some(Self::ForkSuperseded),
            12 => Some(Self::CompletionTimeout),
            13 => Some(Self::SourceUnhealthy),
            14 => Some(Self::SnapshotStale),
            15 => Some(Self::SnapshotExpired),
            _ => None,
        }
    }
}

/// Control IPC error codes frozen in spec §2.2.2 and §2.2.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum IpcErrorCode {
    SourceChanged = 1,
    CoverageChanged = 2,
    SourceGap = 3,
    SourceConflict = 4,
    LateData = 5,
    ResourceLimit = 6,
    IoFailure = 7,
    ForkUnproven = 8,
    DeadFork = 9,
    ClearedBank = 10,
    ForkSuperseded = 11,
    CompletionTimeout = 12,
    SourceUnhealthy = 13,
    SnapshotStale = 14,
    SnapshotExpired = 15,
    UnsupportedFormat = 16,
    InvalidRequest = 17,
    PeerRejected = 18,
    SessionBusy = 19,
    NotReady = 20,
    PublicationGone = 21,
    UnknownPin = 22,
    OutsideManifest = 23,
    InconsistentRpcAccount = 24,
    ManifestNotClosed = 25,
    InvalidPublication = 26,
}

impl IpcErrorCode {
    /// Numeric wire error code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Parses a wire error code.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::SourceChanged),
            2 => Some(Self::CoverageChanged),
            3 => Some(Self::SourceGap),
            4 => Some(Self::SourceConflict),
            5 => Some(Self::LateData),
            6 => Some(Self::ResourceLimit),
            7 => Some(Self::IoFailure),
            8 => Some(Self::ForkUnproven),
            9 => Some(Self::DeadFork),
            10 => Some(Self::ClearedBank),
            11 => Some(Self::ForkSuperseded),
            12 => Some(Self::CompletionTimeout),
            13 => Some(Self::SourceUnhealthy),
            14 => Some(Self::SnapshotStale),
            15 => Some(Self::SnapshotExpired),
            16 => Some(Self::UnsupportedFormat),
            17 => Some(Self::InvalidRequest),
            18 => Some(Self::PeerRejected),
            19 => Some(Self::SessionBusy),
            20 => Some(Self::NotReady),
            21 => Some(Self::PublicationGone),
            22 => Some(Self::UnknownPin),
            23 => Some(Self::OutsideManifest),
            24 => Some(Self::InconsistentRpcAccount),
            25 => Some(Self::ManifestNotClosed),
            26 => Some(Self::InvalidPublication),
            _ => None,
        }
    }
}

impl From<Invalidation> for IpcErrorCode {
    fn from(value: Invalidation) -> Self {
        match value {
            Invalidation::SourceChanged => Self::SourceChanged,
            Invalidation::CoverageChanged => Self::CoverageChanged,
            Invalidation::SourceGap => Self::SourceGap,
            Invalidation::SourceConflict => Self::SourceConflict,
            Invalidation::LateData => Self::LateData,
            Invalidation::ResourceLimit => Self::ResourceLimit,
            Invalidation::IoFailure => Self::IoFailure,
            Invalidation::ForkUnproven => Self::ForkUnproven,
            Invalidation::DeadFork => Self::DeadFork,
            Invalidation::ClearedBank => Self::ClearedBank,
            Invalidation::ForkSuperseded => Self::ForkSuperseded,
            Invalidation::CompletionTimeout => Self::CompletionTimeout,
            Invalidation::SourceUnhealthy => Self::SourceUnhealthy,
            Invalidation::SnapshotStale => Self::SnapshotStale,
            Invalidation::SnapshotExpired => Self::SnapshotExpired,
        }
    }
}

/// Errors produced by `lsb-shm-v2.0` codec, control plane, writer, and reader.
#[derive(Debug, Error)]
pub enum PublicationError {
    #[error("unsupported format: magic={magic:02x?} major={major} minor={minor}")]
    UnsupportedFormat { magic: [u8; 8], major: u16, minor: u16 },

    #[error("unsupported schema id")]
    UnsupportedSchema { expected: [u8; 32], actual: [u8; 32] },

    #[error("truncated input: expected at least {expected} bytes, got {actual}")]
    TruncatedInput { expected: usize, actual: usize },

    #[error("invalid header field: {field}")]
    InvalidHeaderField { field: &'static str },

    #[error("unknown flags in {section}: {flags:#x}")]
    UnknownFlags { section: &'static str, flags: u64 },

    #[error("non-zero reserved bytes in {section}")]
    NonZeroReserved { section: &'static str },

    #[error("unset optional field is non-zero in {section}.{field}")]
    NonZeroUnsetOptional { section: &'static str, field: &'static str },

    #[error("invalid enum value in {section}.{field}: {value}")]
    InvalidEnumValue { section: &'static str, field: &'static str, value: u64 },

    #[error("arithmetic overflow in {context}")]
    ArithmeticOverflow { context: &'static str },

    #[error("invalid offset in {section}: expected {expected}, got {actual}")]
    InvalidOffset { section: &'static str, expected: u64, actual: u64 },

    #[error("overlapping or aliased blob slice in {section}")]
    OverlappingOrAliasedSlice { section: &'static str },

    #[error("invalid length in {section}: expected {expected}, got {actual}")]
    InvalidLength { section: &'static str, expected: u64, actual: u64 },

    #[error("non-zero padding bytes in {section}")]
    NonZeroPadding { section: &'static str },

    #[error("digest mismatch in {section}")]
    DigestMismatch { section: &'static str },

    #[error("duplicate key in manifest or account table")]
    DuplicateKey { key: [u8; 32] },

    #[error("unsorted keys at index {index}")]
    UnsortedKeys { index: usize },

    #[error("key mismatch in {section} at index {index}")]
    KeyMismatch { section: &'static str, index: usize },

    #[error("missing manifest key")]
    MissingManifestKey { key: [u8; 32] },

    #[error("unproven account absence: {reason}")]
    UnprovenAbsence { key: [u8; 32], reason: &'static str },

    #[error("missing or invalid Clock sysvar account: {reason}")]
    MissingOrInvalidClock { reason: &'static str },

    #[error("invalid account record: {reason}")]
    InvalidAccountRecord { key: [u8; 32], reason: &'static str },

    #[error("invalid bank record: {reason}")]
    InvalidBankRecord { reason: &'static str },

    #[error("invalid completion record: {reason}")]
    InvalidCompletionRecord { reason: &'static str },

    #[error("invalid baseline record: {reason}")]
    InvalidBaselineRecord { reason: &'static str },

    #[error("invalid path proof: {reason}")]
    InvalidPathProof { reason: &'static str },

    #[error("invalid coverage record: {reason}")]
    InvalidCoverageRecord { reason: &'static str },

    #[error("invalid limits field {field}: value {value} exceeds hard limit {max} or is zero")]
    InvalidLimits { field: &'static str, value: u64, max: u64 },

    #[error("coverage epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },

    #[error("source identity mismatch")]
    SourceMismatch,

    #[error("manifest digest mismatch")]
    ManifestMismatch,

    #[error("generation mismatch: expected {expected}, got {actual}")]
    GenerationMismatch { expected: u64, actual: u64 },

    #[error("publication id mismatch")]
    PublicationIdMismatch,

    #[error("resource limit reached for {resource}: current {current}, limit {limit}")]
    ResourceLimit { resource: &'static str, current: u64, limit: u64 },

    #[error("publication source is not ready: control state={state}")]
    NotReady { state: u64 },

    #[error("publication source revoked: reason={reason:?} revocation_epoch={revocation_epoch}")]
    Revoked { reason: Invalidation, revocation_epoch: u64 },

    #[error("publication generation {generation} is no longer retained")]
    PublicationGone { generation: u64 },

    #[error("peer uid rejected: expected {expected_uid}, got {actual_uid}")]
    PeerRejected { expected_uid: u32, actual_uid: u32 },

    #[error("unknown or already released pin id {pin_id}")]
    UnknownPin { pin_id: u64 },

    #[error("control session is busy")]
    SessionBusy,

    #[error("protocol error: {detail}")]
    InvalidProtocol { detail: String },

    #[error("publication copy exceeded deadline")]
    CopyTimeout,

    #[error("pin request exceeded deadline")]
    PinTimeout,

    #[error("unsafe filesystem path or descriptor: {reason}")]
    UnsafePath { reason: &'static str },

    #[error("snapshot key is stale: expected seq {expected_seq}, observed {observed_seq}")]
    SnapshotStale { key: [u8; 32], expected_seq: u64, observed_seq: u64 },

    #[error("publication source unhealthy: {reason}")]
    SourceUnhealthy { reason: &'static str },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors returned by [`super::FrozenExecutionSnapshot`] accessors and freshness checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    #[error("requested account key is outside the registered manifest")]
    OutsideManifest { key: [u8; 32] },

    #[error("publication source changed or disconnected")]
    SourceChanged,

    #[error("publication coverage epoch changed")]
    CoverageChanged,

    #[error("publication source unhealthy: {reason}")]
    SourceUnhealthy { reason: &'static str },

    #[error("publication revoked: reason={reason:?} revocation_epoch={revocation_epoch}")]
    Revoked { reason: Invalidation, revocation_epoch: u64 },

    #[error("snapshot key is stale: expected seq {expected_seq}, observed {observed_seq}")]
    SnapshotStale { key: [u8; 32], expected_seq: u64, observed_seq: u64 },

    #[error("snapshot expired: age {age_ns} ns exceeds limit {max_age_ns} ns")]
    SnapshotExpired { age_ns: u64, max_age_ns: u64 },

    #[error("freshness check retry exhausted due to concurrent control updates")]
    FreshnessRetryExhausted,

    #[error("snapshot has no live source health handle attached")]
    MissingHealthHandle,

    #[error("per-slot sysvar key registered under non-ProgramAndRuntime source class: {actual:?}")]
    InvalidSysvarSourceClass { key: [u8; 32], actual: SourceClass },
}
