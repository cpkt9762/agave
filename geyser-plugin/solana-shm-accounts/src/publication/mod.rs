//! Versioned immutable SHM publication format `lsb-shm-v2.0`.
//!
//! # Security & Construction Boundary (P1-14)
//!
//! Under the default feature set, callers cannot construct a [`VerifiedCompletion`],
//! [`VerifiedPublication`], [`ValidatedPage`], or [`PreparedGeneration`] with public struct fields
//! or synthesize a `COMPLETION_CHECKS_FULL` page:
//!
//! ```compile_fail
//! use solana_shm_accounts::publication::VerifiedCompletion;
//! let _ = VerifiedCompletion { checks: 0x1ff };
//! ```
//!
//! ```compile_fail
//! use solana_shm_accounts::publication::VerifiedPublication;
//! let _ = VerifiedPublication { bytes: Vec::new() };
//! ```
//!
//! ```compile_fail
//! // Writer and producer-only constructors are not reachable under default features.
//! use solana_shm_accounts::publication::PublicationWriter;
//! let _ = std::any::type_name::<PublicationWriter>();
//! ```
//!
//! ```compile_fail
//! // Test hooks are gated behind the non-default `test-util` feature.
//! use solana_shm_accounts::publication::AcquireHooks;
//! let _ = AcquireHooks::default();
//! ```
//!
//! ```compile_fail
//! // Unverified public-field evidence types cannot be constructed to forge COMPLETION_CHECKS_FULL.
//! use solana_shm_accounts::publication::CompletionEvidence;
//! let _ = std::any::type_name::<CompletionEvidence>();
//! ```

pub mod codec;
pub mod control;
pub mod error;
pub mod identity;
pub mod layout;
pub mod reader;
pub mod writer;

#[cfg(any(test, feature = "producer"))]
pub use codec::{
    CompletionFacts, EpochKey, PublicationInputs, SharedPublicationInputs, VerifiedAccountEncoding,
    VerifiedEpochBaselines, VerifiedParentBinding,
};
pub use codec::{PublicationCodec, ValidatedPage, VerifiedCompletion, VerifiedPublication};
#[cfg(any(test, feature = "producer"))]
pub use control::ControlRegionWriter;
pub use control::{
    ControlRegionReader, ControlSnapshot, FileIdentity, IpcFrameHeader, PeerHealthProbe, PinAck,
    PinClient, current_euid, monotonic_now_ns,
};
pub use error::{Invalidation, IpcErrorCode, PublicationError, SnapshotError};
pub use identity::{
    AbsenceEvidence, AccountRecord, BankRecord, BaselineBatchRecord, CompletionRecord,
    ControlReceipt, CoverageRecord, EMPTY_DATA_SHA256, FreshnessReceipt, FrozenClock,
    GenerationHeader, KeyCountRecord, ManifestEntry, OwnedAccountRecord, OwnedBaselineBatch,
    PathProof, PathProofNode, PublicationIdentity, PublicationRecord, SCHEMA_ID_ASCII,
    SourceRecord, domain_hash, raw_sha256, schema_id,
};
pub use layout::{
    AccountSourceKind, AccountState, CLOCK_ACCOUNT_DATA_LEN, CLOCK_SYSVAR_KEY,
    COMPLETION_CHECKS_FULL, CTRL_MAGIC, CompletionKind, ControlState, FORMAT_MAJOR, FORMAT_MINOR,
    IPC_MAGIC, IpcOpcode, Limits, PAGE_MAGIC, PER_SLOT_SYSVAR_KEYS, PresencePolicy,
    RECENT_BLOCKHASHES_SYSVAR_KEY, SLOT_HASHES_SYSVAR_KEY, SLOT_HISTORY_SYSVAR_KEY, SYSVAR_OWNER,
    SourceClass, align64, align4096, is_per_slot_sysvar_key,
};
#[cfg(any(test, feature = "test-util"))]
pub use reader::AcquireHooks;
pub use reader::{
    AcquirePhaseTimings, FrozenAccount, FrozenAccountRef, FrozenExecutionSnapshot, LsManifest,
    PublicationClient, PublicationClientConfig, SourceHealthHandle,
};
pub use writer::PreparedGeneration;
#[cfg(any(test, feature = "producer"))]
pub use writer::{PublicationWriter, PublicationWriterConfig};
