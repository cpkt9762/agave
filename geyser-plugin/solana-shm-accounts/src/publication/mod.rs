//! Versioned immutable SHM publication format `lsb-shm-v2.0`.

pub mod codec;
pub mod error;
pub mod identity;
pub mod layout;

pub use codec::{CompletionEvidence, PublicationCodec, PublicationEvidence, ValidatedPage};
pub use error::{Invalidation, IpcErrorCode, PublicationError, SnapshotError};
pub use identity::{
    AbsenceEvidence, AccountRecord, BankRecord, BaselineBatchRecord, CompletionRecord,
    CoverageRecord, EMPTY_DATA_SHA256, FreshnessReceipt, FrozenClock, GenerationHeader,
    KeyCountRecord, ManifestEntry, OwnedAccountRecord, OwnedBaselineBatch, PathProof,
    PathProofNode, PublicationIdentity, PublicationRecord, SCHEMA_ID_ASCII, SourceRecord,
    domain_hash, raw_sha256, schema_id,
};
pub use layout::{
    AccountSourceKind, AccountState, CLOCK_ACCOUNT_DATA_LEN, CLOCK_SYSVAR_KEY,
    COMPLETION_CHECKS_FULL, CTRL_MAGIC, CompletionKind, ControlState, FORMAT_MAJOR, FORMAT_MINOR,
    IPC_MAGIC, IpcOpcode, Limits, PAGE_MAGIC, PresencePolicy, SYSVAR_OWNER, SourceClass, align64,
    align4096,
};
