//! V1 conformance and negative boundary tests for `lsb-shm-v2.0` (§2.1.9, §4.2).

#[cfg(feature = "test-util")]
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(feature = "test-util")]
use std::process::Command;
#[cfg(feature = "test-util")]
use std::sync::mpsc;
#[cfg(feature = "test-util")]
use std::thread;
#[cfg(feature = "test-util")]
use std::time::Duration;

use rstest::rstest;
use solana_shm_accounts::layout::{SHM_FORMAT_VERSION, SHM_MAGIC, ShmConfig};
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::codec::{
    CompletionFacts, PublicationInputs, VerifiedCompletion, VerifiedParentBinding,
    VerifiedPublication, compute_delta_digest,
};
use solana_shm_accounts::publication::codec::{
    PublicationCodec, compute_account_events_digest, compute_canonical_account_digest,
    compute_header_sha256, compute_key_counts_digest, decode_account_record, decode_bank,
    decode_header, decode_publication, encode_account_record, encode_bank, encode_header,
    encode_key_counts_payload, encode_publication, validate_header_layout,
};
use solana_shm_accounts::publication::control::ControlRegionReader;
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::control::{PinClient, current_euid, monotonic_now_ns};
use solana_shm_accounts::publication::error::PublicationError;
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::error::{Invalidation, SnapshotError};
use solana_shm_accounts::publication::identity::{
    AccountRecord, BankRecord, EMPTY_DATA_SHA256, GenerationHeader, KeyCountRecord,
    OwnedAccountRecord, PublicationRecord, domain_hash, raw_sha256, schema_id,
};
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::identity::{
    BaselineBatchRecord, CompletionRecord, ManifestEntry, OwnedBaselineBatch, PathProof,
    PathProofNode, SourceRecord, hash_blockmeta, hash_entries, hash_processed, hash_transactions,
};
use solana_shm_accounts::publication::layout::{
    ACCOUNT_FLAG_BASELINE_PAIR, ACCOUNT_FLAG_LAST_WRITE_PAIR, ACCOUNT_FLAG_RAW_TOMBSTONE,
    ACCOUNT_FLAG_SIGNATURE, ACCOUNT_FLAG_WRITE_VERSION, AccountSourceKind, AccountState,
    BANK_FLAG_PARENT_ID_PRESENT, FORMAT_MAJOR, FORMAT_MINOR, GEN_HEADER_LEN, PAGE_MAGIC,
};
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::layout::{
    CLOCK_SYSVAR_KEY, COMPLETION_CHECKS_FULL, COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
    COVERAGE_FLAG_FULL_MANIFEST_PRE_DROP, CompletionKind, ControlState, Limits, PresencePolicy,
    SOURCE_FLAG_RUNTIME_PROFILE_PRESENT, SYSVAR_OWNER, SourceClass,
};
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::reader::{
    AcquireHooks, FrozenAccountRef, LsManifest, PublicationClient, PublicationClientConfig,
};
#[cfg(feature = "test-util")]
use solana_shm_accounts::publication::writer::{
    PreparedGeneration, PublicationWriter, PublicationWriterConfig,
};
use solana_shm_accounts::writer::ShmWriter;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/publication_v2")
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(name);
    fs::read(&path).expect("golden fixture file should exist and be readable")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        write!(&mut out, "{b:02x}").expect("writing hex into String cannot fail");
    }
    out
}

fn recompute_outer_digests(buf: &mut [u8]) {
    let body_sha = raw_sha256(&buf[GEN_HEADER_LEN..]);
    buf[160..192].copy_from_slice(&body_sha);
    let header_sha = compute_header_sha256(&buf[..GEN_HEADER_LEN]);
    buf[192..224].copy_from_slice(&header_sha);
}

#[cfg(feature = "test-util")]
fn make_clock_raw(slot: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(&(slot as i64).to_le_bytes());
    out
}

#[cfg(feature = "test-util")]
fn make_g8_bank(slot: u64) -> BankRecord {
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

#[cfg(feature = "test-util")]
fn make_g8_clock_account(slot: u64) -> OwnedAccountRecord {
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

#[cfg(feature = "test-util")]
fn build_g8_bootstrap_inputs() -> PublicationInputs {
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
            source_class: SourceClass::AmmState,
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

    let clock_99 = make_g8_clock_account(99);
    let clock_100 = make_g8_clock_account(100);

    let tx_empty = hash_transactions(&[]).expect("empty tx digest");
    let ent_empty = hash_entries(&[]).expect("empty entries digest");

    // PathProof node 99
    let bank_99 = make_g8_bank(99);
    let kc_99 = vec![
        KeyCountRecord {
            key: g1_key,
            admitted: 1,
            retained: 1,
            last_ingress_seq: 990,
            selected_write_version: 11,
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
            last_ingress_seq: 992,
            selected_write_version: 99,
        },
    ];
    let delta_99 = vec![g1_acc.clone(), clock_99.clone()];
    let events_99 = compute_account_events_digest(&[
        (990, 990_000, g1_acc.clone()),
        (992, 992_000, clock_99.clone()),
    ])
    .expect("events_99 digest");
    let comp_99 = CompletionRecord {
        kind: CompletionKind::DeltaProof,
        checks: COMPLETION_CHECKS_FULL,
        account_fence_seq: 993,
        admitted_account_callbacks: 2,
        retained_account_callbacks: 2,
        signed_callbacks: 0,
        null_callbacks: 2,
        expected_transactions: 0,
        observed_transactions: 0,
        expected_entries: 0,
        observed_entries: 0,
        first_account_seq: 990,
        last_account_seq: 992,
        distinct_changed_keys: 2,
        duplicate_account_callbacks: 0,
        parent_publication_id: [0u8; 32],
        baseline_root_digest: [0u8; 32],
        key_counts_digest: compute_key_counts_digest(&kc_99).expect("kc_99 digest"),
        account_events_digest: events_99,
        transactions_digest: tx_empty,
        entries_digest: ent_empty,
        delta_digest: compute_delta_digest(&delta_99).expect("delta_99 digest"),
        blockmeta_digest: hash_blockmeta(&bank_99, 0, 0),
        processed_digest: hash_processed(&bank_99),
        footer_digest: [0u8; 32],
        normalization_path_digest: [0u8; 32],
        first_account_mono_ns: 990_000,
        last_account_mono_ns: 992_000,
        seal_mono_ns: 994_001,
        error_code: 0,
        flags: COMPLETION_FLAG_HAS_ACCOUNT_CALLBACKS,
    };

    // PathProof node 100
    let bank_100 = make_g8_bank(100);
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

    let req0 = br#"{"id":1,"jsonrpc":"2.0","method":"getMultipleAccounts","params":[["4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi"],{"commitment":"finalized","encoding":"base64","minContextSlot":98}]}"#.to_vec();
    let resp0 = br#"{"id":1,"jsonrpc":"2.0","result":{"context":{"slot":98},"value":[{"data":["AAH9","base64"],"executable":true,"lamports":41,"owner":"8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR","rentEpoch":9,"space":3}]}}"#.to_vec();
    let req1 = br#"{"id":2,"jsonrpc":"2.0","method":"getMultipleAccounts","params":[["GgBaCs3NCBuZN12kCJgAW63ydqohFkHEdfdEXBPzLHq"],{"commitment":"finalized","encoding":"base64","minContextSlot":98}]}"#.to_vec();
    let resp1 =
        br#"{"id":2,"jsonrpc":"2.0","result":{"context":{"slot":99},"value":[null]}}"#.to_vec();
    let req2 = br#"{"id":3,"jsonrpc":"2.0","method":"getMultipleAccounts","params":[["SysvarC1ock11111111111111111111111111111111"],{"commitment":"finalized","encoding":"base64","minContextSlot":98}]}"#.to_vec();
    let resp2 = br#"{"id":3,"jsonrpc":"2.0","result":{"context":{"slot":99},"value":[{"data":["YwAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAAAAAAAABjAAAAAAAAAA==","base64"],"executable":false,"lamports":1,"owner":"Sysvar1111111111111111111111111111111111111","rentEpoch":0,"space":40}]}}"#.to_vec();

    let baselines = vec![
        OwnedBaselineBatch {
            record: BaselineBatchRecord {
                batch_id: 0,
                context_slot: 98,
                resolved_bank_id: 98,
                first_key_index: 0,
                key_count: 1,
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
                first_key_index: 1,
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
        OwnedBaselineBatch {
            record: BaselineBatchRecord {
                batch_id: 2,
                context_slot: 99,
                resolved_bank_id: 99,
                first_key_index: 2,
                key_count: 1,
                request_offset: 0,
                request_len: req2.len() as u64,
                response_offset: 0,
                response_len: resp2.len() as u64,
                request_sha256: raw_sha256(&req2),
                response_sha256: raw_sha256(&resp2),
            },
            raw_request: req2,
            raw_response: resp2,
        },
    ];

    let limits = Limits::hard_limits();
    let boot_facts = CompletionFacts {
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
    let verified_comp =
        VerifiedCompletion::verify(&boot_facts, &bank_100, &manifest, &kc_100, &delta_100, &limits)
            .expect("verify G8 bootstrap completion");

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
        completion: verified_comp,
        manifest,
        accounts: vec![g1_acc, g2_acc, clock_100],
        key_counts: kc_100,
        baselines,
        path_proof: Some(PathProof {
            nodes: vec![
                PathProofNode {
                    bank: bank_99,
                    completion: comp_99,
                    key_counts: kc_99,
                    delta_accounts: delta_99,
                },
                PathProofNode {
                    bank: bank_100,
                    completion: comp_100,
                    key_counts: vec![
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
                    ],
                    delta_accounts: delta_100,
                },
            ],
        }),
        parent: None,
        published_mono_ns: 1_004_002,
        publish_ingress_high_seq: 1004,
        revocation_epoch: 1,
    }
}

#[cfg(feature = "test-util")]
fn build_g8_descendant_inputs(parent: VerifiedParentBinding) -> PublicationInputs {
    let parent_pub_id = parent.publication_id();
    let mut ev = build_g8_bootstrap_inputs();
    let clock_101 = make_g8_clock_account(101);
    let bank_101 = make_g8_bank(101);
    let g1_key = [0x01u8; 32];
    let g2_key = [0x04u8; 32];
    let events_101 = compute_account_events_digest(&[(1012, 1_012_000, clock_101.clone())])
        .expect("events_101 digest");

    ev.generation = 2;
    ev.bank = bank_101;
    ev.accounts[2] = clock_101.clone();
    ev.key_counts = vec![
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
            last_ingress_seq: 1012,
            selected_write_version: 101,
        },
    ];
    let facts = CompletionFacts {
        kind: CompletionKind::Descendant,
        account_fence_seq: 1013,
        signed_callbacks: 0,
        null_callbacks: 1,
        expected_transactions: 0,
        observed_transactions: 0,
        expected_entries: 0,
        observed_entries: 0,
        first_account_seq: 1012,
        last_account_seq: 1012,
        duplicate_account_callbacks: 0,
        parent_publication_id: parent_pub_id,
        account_events_digest: events_101,
        transactions_digest: hash_transactions(&[]).expect("empty tx"),
        entries_digest: hash_entries(&[]).expect("empty entries"),
        first_account_mono_ns: 1_012_000,
        last_account_mono_ns: 1_012_000,
        seal_mono_ns: 1_014_001,
    };
    ev.completion = VerifiedCompletion::verify(
        &facts,
        &ev.bank,
        &ev.manifest,
        &ev.key_counts,
        std::slice::from_ref(&clock_101),
        &ev.limits,
    )
    .expect("verify G8 descendant completion");
    ev.path_proof = None;
    ev.parent = Some(parent);
    ev.published_mono_ns = 1_014_002;
    ev.publish_ingress_high_seq = 1014;
    ev
}

#[cfg(feature = "test-util")]
fn prepare_inputs(inputs: PublicationInputs) -> PreparedGeneration {
    let verified = VerifiedPublication::verify(inputs).expect("verify publication inputs");
    PublicationWriter::verify_and_prepare(verified).expect("prepare verified generation")
}

#[test]
fn golden_v2_present_signed_bytes() {
    assert_eq!(
        hex_encode(&schema_id()),
        "486ccaafefc0948d9a0ffef3ffadcccfddc5edb9cdfa7b83e2b3a9d1381b1845"
    );

    let fixture = read_fixture("G1-present-signed.bin");
    assert_eq!(fixture.len(), 259);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "9adb5891f8198317218004618850b53454308cec9de95ec82b0f2e8c9fb0f844"
    );

    let data = vec![0x00u8, 0x01, 0xfe];
    let data_sha = raw_sha256(&data);
    assert_eq!(
        hex_encode(&data_sha),
        "5a4619fe8105da7516b3f3e4e8f79e47c542b20e615aa49aab8be3dfb5990215"
    );

    let rec = AccountRecord {
        key: [0x01u8; 32],
        owner: [0x02u8; 32],
        lamports: 42,
        rent_epoch: 9,
        data_offset: 4096,
        data_len: 3,
        last_write_slot: 100,
        last_write_bank_id: 7,
        write_version: 11,
        baseline_observed_slot: 0,
        baseline_observed_bank_id: 0,
        covered_observed_seq: 12,
        signature: [0x03u8; 64],
        data_sha256: data_sha,
        state: AccountState::Present,
        source_kind: AccountSourceKind::CommittedStore,
        executable: true,
        flags: ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION | ACCOUNT_FLAG_SIGNATURE,
    };

    let mut encoded = encode_account_record(&rec).to_vec();
    encoded.extend_from_slice(&data);
    assert_eq!(encoded, fixture);

    let decoded = decode_account_record(&fixture[..256]).expect("G1 record should decode");
    assert_eq!(decoded, rec);

    let digest = compute_canonical_account_digest(&OwnedAccountRecord { record: decoded, data })
        .expect("G1 canonical digest");
    assert_eq!(
        hex_encode(&digest),
        "246c111a7ac08c578f9ef29b41d3c71728acd1b7f53e7ece6dea9c9fc2d6dece"
    );
}

#[test]
fn golden_v2_absent_rpc_bytes() {
    let fixture = read_fixture("G2-absent-rpc.bin");
    assert_eq!(fixture.len(), 256);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "ec88c2d6e933d28eedac532d75edc260d53b3daae4c645bf671fc068cccfdc82"
    );

    let rec = AccountRecord {
        key: [0x04u8; 32],
        owner: [0u8; 32],
        lamports: 0,
        rent_epoch: 0,
        data_offset: 0,
        data_len: 0,
        last_write_slot: 0,
        last_write_bank_id: 0,
        write_version: 0,
        baseline_observed_slot: 90,
        baseline_observed_bank_id: 6,
        covered_observed_seq: 0,
        signature: [0u8; 64],
        data_sha256: EMPTY_DATA_SHA256,
        state: AccountState::Absent,
        source_kind: AccountSourceKind::FinalizedRpc,
        executable: false,
        flags: ACCOUNT_FLAG_BASELINE_PAIR,
    };
    assert_eq!(encode_account_record(&rec).as_slice(), fixture.as_slice());

    let decoded = decode_account_record(&fixture).expect("G2 record should decode");
    assert_eq!(decoded, rec);
    let digest =
        compute_canonical_account_digest(&OwnedAccountRecord { record: decoded, data: Vec::new() })
            .expect("G2 canonical digest");
    assert_eq!(
        hex_encode(&digest),
        "e72d0b43b7bf93dfcdccb927a22d9fdd85dfeca9702a720f7395315297df73b3"
    );
}

#[test]
fn golden_v2_tombstone_preserves_raw_bytes() {
    let fixture = read_fixture("G3-absent-tombstone.bin");
    assert_eq!(fixture.len(), 259);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "95b0a6aa7120392f53326e122da1a59fba916128a159a0a298d41d4d44958131"
    );

    let data = vec![0x00u8, 0x01, 0xfe];
    let rec = AccountRecord {
        key: [0x01u8; 32],
        owner: [0x02u8; 32],
        lamports: 0,
        rent_epoch: 9,
        data_offset: 4096,
        data_len: 3,
        last_write_slot: 100,
        last_write_bank_id: 7,
        write_version: 11,
        baseline_observed_slot: 0,
        baseline_observed_bank_id: 0,
        covered_observed_seq: 12,
        signature: [0x03u8; 64],
        data_sha256: raw_sha256(&data),
        state: AccountState::Absent,
        source_kind: AccountSourceKind::CommittedStore,
        executable: true,
        flags: ACCOUNT_FLAG_LAST_WRITE_PAIR
            | ACCOUNT_FLAG_WRITE_VERSION
            | ACCOUNT_FLAG_SIGNATURE
            | ACCOUNT_FLAG_RAW_TOMBSTONE,
    };

    let mut encoded = encode_account_record(&rec).to_vec();
    encoded.extend_from_slice(&data);
    assert_eq!(encoded, fixture);

    let decoded = decode_account_record(&fixture[..256]).expect("G3 record should decode");
    assert_eq!(decoded, rec);
    let g3_digest = compute_canonical_account_digest(&OwnedAccountRecord { record: decoded, data })
        .expect("G3 canonical digest");
    assert_eq!(
        hex_encode(&g3_digest),
        "8b771c624f7663c9030f4ce16644d866c968b3c0d0c4e0ee886f56cbbab3d777"
    );

    // Confirm G3 digest differs from G2 RPC absence digest.
    let g2_decoded = decode_account_record(&read_fixture("G2-absent-rpc.bin")).expect("G2");
    let g2_digest = compute_canonical_account_digest(&OwnedAccountRecord {
        record: g2_decoded,
        data: Vec::new(),
    })
    .expect("G2 digest");
    assert_ne!(g3_digest, g2_digest);
}

#[test]
fn golden_v2_zero_write_counts_bytes() {
    let fixture = read_fixture("G4-zero-counts.bin");
    assert_eq!(fixture.len(), 136);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "b11b65d231011a1a5796aa53167d51d34797141979600f3258e221c80b3019f4"
    );

    let counts = vec![
        KeyCountRecord {
            key: [0x01u8; 32],
            admitted: 0,
            retained: 0,
            last_ingress_seq: 0,
            selected_write_version: 0,
        },
        KeyCountRecord {
            key: [0x04u8; 32],
            admitted: 0,
            retained: 0,
            last_ingress_seq: 0,
            selected_write_version: 0,
        },
    ];
    let payload = encode_key_counts_payload(&counts).expect("encode G4 counts");
    assert_eq!(payload, fixture);

    let digest = compute_key_counts_digest(&counts).expect("G4 counts digest");
    assert_eq!(
        hex_encode(&digest),
        "7173815bda43d31d77923e6807c9e58cec2579f63f5eda4f5d8970d92c4ddfca"
    );

    let empty_events = compute_account_events_digest(&[]).expect("empty account-events digest");
    assert_eq!(
        hex_encode(&empty_events),
        "b40d81d3dcf67237bf2f5e720a98ed585a725e1e1d106d865be219b1f21aa1d8"
    );
}

#[test]
fn golden_v2_bank_zero_id_is_present() {
    let fixture = read_fixture("G5-bank-zero-id.bin");
    assert_eq!(fixture.len(), 256);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "3fead4b9b82610ddc5e87765808645ee20f1b3f9daf64ab8888b48deaa47da6a"
    );

    let bank = BankRecord {
        slot: 100,
        bank_id: 0,
        parent_slot: 99,
        parent_bank_id: 0,
        flags: BANK_FLAG_PARENT_ID_PRESENT,
        last_blockhash: [0x05u8; 32],
        parent_last_blockhash: [0x06u8; 32],
        bank_hash: [0u8; 32],
        footer_digest: [0u8; 32],
        created_seq: 1,
        processed_seq: 3,
        blockmeta_seq: 2,
        created_mono_ns: 10,
        processed_mono_ns: 30,
        blockmeta_mono_ns: 20,
    };

    let encoded = encode_bank(&bank);
    assert_eq!(encoded.as_slice(), fixture.as_slice());

    let decoded = decode_bank(&fixture, true).expect("G5 bank with bank_id=0 should decode");
    assert_eq!(decoded, bank);
    assert_eq!(
        hex_encode(&domain_hash("bank", &encoded)),
        "eab774333c19873da43528f3385c5c6465b8469d13f3fbe2f00e3c063c601191"
    );
}

#[test]
fn golden_v2_header_offsets_and_padding() {
    let fixture = read_fixture("G6-header.bin");
    assert_eq!(fixture.len(), 256);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "2c4c9aa9fb1603b8cac875bd409e18077d2477a992b1ac5d20d5270d61606d25"
    );

    // Synthetic body for G6: 4096-byte file, G1 data [00, 01, fe] at offset 2688, zeros elsewhere.
    let mut body = vec![0u8; 4096 - GEN_HEADER_LEN];
    body[2688 - GEN_HEADER_LEN..2688 - GEN_HEADER_LEN + 3].copy_from_slice(&[0x00, 0x01, 0xfe]);
    let body_sha = raw_sha256(&body);

    let mut hdr = GenerationHeader {
        magic: PAGE_MAGIC,
        major: FORMAT_MAJOR,
        minor: FORMAT_MINOR,
        header_len: 256,
        file_len: 4096,
        publication_offset: 256,
        source_offset: 512,
        coverage_offset: 768,
        bank_offset: 1024,
        completion_offset: 1280,
        limits_offset: 1792,
        manifest_offset: 1920,
        accounts_offset: 2048,
        key_counts_offset: 2560,
        baseline_offset: 2688,
        blob_offset: 2688,
        blob_len: 3,
        key_count: 2,
        baseline_count: 0,
        account_stride: 256,
        manifest_stride: 64,
        key_count_stride: 64,
        baseline_stride: 128,
        generation: 1,
        total_account_data_len: 3,
        body_sha256: body_sha,
        header_sha256: [0u8; 32],
        normalization_path_offset: 0,
        normalization_path_len: 0,
        normalization_node_count: 0,
    };
    let mut encoded = encode_header(&hdr);
    hdr.header_sha256 = compute_header_sha256(&encoded);
    encoded[192..224].copy_from_slice(&hdr.header_sha256);
    assert_eq!(encoded.as_slice(), fixture.as_slice());

    let decoded = decode_header(&fixture).expect("G6 header should decode");
    assert_eq!(decoded, hdr);
    validate_header_layout(&decoded, 4096).expect("G6 header layout must validate");

    // G6 is explicitly not a valid full publication page.
    let mut full_g6 = encoded.to_vec();
    full_g6.extend_from_slice(&body);
    let err = PublicationCodec::decode(&full_g6)
        .expect_err("synthetic G6 page must be rejected as full publication");
    assert!(matches!(err, PublicationError::InvalidLimits { .. }));
}

#[test]
fn golden_v2_publication_identity_bytes() {
    let fixture = read_fixture("G7-publication.bin");
    assert_eq!(fixture.len(), 256);
    assert_eq!(
        hex_encode(&raw_sha256(&fixture)),
        "9bbe8fc1b6ab3a695a1daaa08c66cc2b76aea899985ef43304f8a8b104407c9d"
    );

    let mut pub_rec = PublicationRecord {
        generation: 1,
        source_digest: [0x10u8; 32],
        coverage_digest: [0x11u8; 32],
        bank_record_digest: [0x12u8; 32],
        completion_digest: [0x13u8; 32],
        account_map_digest: [0x14u8; 32],
        clock_account_digest: [0x15u8; 32],
        published_mono_ns: 1000,
        publish_ingress_high_seq: 42,
        revocation_epoch: 1,
        publication_id: [0u8; 32],
    };
    let mut encoded = encode_publication(&pub_rec);
    pub_rec.publication_id = domain_hash("publication", &encoded[..224]);
    encoded[224..256].copy_from_slice(&pub_rec.publication_id);

    assert_eq!(encoded.as_slice(), fixture.as_slice());
    assert_eq!(
        hex_encode(&pub_rec.publication_id),
        "d2949cdc757979ad7153c79f81303730b612aeaeabd8fccf3630de902357fa82"
    );

    let decoded = decode_publication(&fixture).expect("G7 publication record should decode");
    assert_eq!(decoded, pub_rec);
}

#[test]
fn golden_v2_bootstrap_descendant_interop() {
    let bootstrap_fixture = read_fixture("G8-bootstrap.bin");
    let descendant_fixture = read_fixture("G8-descendant.bin");
    assert_eq!(bootstrap_fixture.len(), 8192);
    assert_eq!(descendant_fixture.len(), 8192);
    assert_eq!(
        hex_encode(&raw_sha256(&bootstrap_fixture)),
        "385ef20bf4824bf28cdffb21ff0c88ca4d74b4716623391bd2ffee8416eae65e"
    );
    assert_eq!(
        hex_encode(&raw_sha256(&descendant_fixture)),
        "367599164fa823b9cf236ff0026744e8c3ef34e57d846c8543ca7e9872501c01"
    );

    // 1. Decode fixtures directly and check exact semantic digests.
    let decoded_boot =
        PublicationCodec::decode(&bootstrap_fixture).expect("G8-bootstrap.bin must decode");
    assert_eq!(
        hex_encode(&decoded_boot.identity().publication_id),
        "3f70b88ce809b7742bc41cd607d36aac4ecdd7fb9bef13d8143dce684db8856d"
    );
    assert_eq!(
        hex_encode(&decoded_boot.coverage().baseline_digest),
        "c052a37bd73eec480f43871a74a3dbc577d847655dac1c11870262ead20cd187"
    );
    assert_eq!(
        hex_encode(&decoded_boot.completion().normalization_path_digest),
        "f8ade607c3c9ef41761e577bb34ac00c4e7442dc379713a79db7c942ee880fe0"
    );
    assert_eq!(decoded_boot.header().normalization_path_len, 2851);
    assert_eq!(decoded_boot.clock().slot, 100);

    let decoded_desc =
        PublicationCodec::decode(&descendant_fixture).expect("G8-descendant.bin must decode");
    assert_eq!(
        hex_encode(&decoded_desc.identity().publication_id),
        "8d4112457964ce836fe0b19ba9cf6de65370fe32c06d7064978bd6d66183e34b"
    );
    assert_eq!(
        decoded_desc.completion().parent_publication_id,
        decoded_boot.identity().publication_id
    );
    assert_eq!(decoded_desc.clock().slot, 101);

    // 2. Under `test-util`, independently re-encode via VerifiedPublication and assert byte-for-byte identity.
    #[cfg(feature = "test-util")]
    {
        let boot_inputs = build_g8_bootstrap_inputs();
        let boot_prep = prepare_inputs(boot_inputs);
        assert_eq!(boot_prep.as_bytes(), bootstrap_fixture.as_slice());
        assert_eq!(boot_prep.validated(), &decoded_boot);

        let desc_inputs =
            build_g8_descendant_inputs(boot_prep.parent_binding().expect("boot parent binding"));
        let desc_prep = prepare_inputs(desc_inputs);
        assert_eq!(desc_prep.as_bytes(), descendant_fixture.as_slice());
        assert_eq!(desc_prep.validated(), &decoded_desc);
    }
}

#[test]
fn v1_file_is_rejected_by_publication_reader() {
    let mut v1_bytes = vec![0u8; 4096];
    v1_bytes[0..8].copy_from_slice(&SHM_MAGIC.to_le_bytes());
    v1_bytes[8..16].copy_from_slice(&SHM_FORMAT_VERSION.to_le_bytes());

    let err = PublicationCodec::decode(&v1_bytes)
        .expect_err("v1 SHM file must be rejected by v2 publication codec");
    assert!(matches!(
        err,
        PublicationError::UnsupportedFormat { magic, .. }
            if magic == SHM_MAGIC.to_le_bytes()
    ));

    // Also create a real v1 SHM file on disk and verify ControlRegionReader rejects it.
    let sandbox = make_test_sandbox("v1_reject");
    let v1_path = sandbox.path().join("legacy_v1.shm");
    let v1_cfg = ShmConfig {
        shm_path: v1_path.to_string_lossy().into_owned(),
        accounts: vec![[0x11u8; 32]],
        capacities: vec![64],
    };
    let v1_writer = ShmWriter::create(&v1_cfg).expect("create real v1 shm file");
    v1_writer.set_ready();

    let ctrl_err = ControlRegionReader::open(&v1_path)
        .expect_err("ControlRegionReader must reject real v1 SHM file");
    assert!(matches!(
        ctrl_err,
        PublicationError::UnsupportedFormat { magic, .. }
            if magic == SHM_MAGIC.to_le_bytes()
    ));
}

#[rstest]
#[case::major_v1(0)]
#[case::minor_v1(1)]
#[case::source_unknown_flag(2)]
#[case::source_unset_runtime_profile(3)]
#[case::header_reserved_nonzero(4)]
#[case::bank_reserved_nonzero(5)]
#[case::account_reserved_nonzero(6)]
#[case::completion_reserved_nonzero(7)]
#[case::account_unset_optional_nonzero(8)]
fn unknown_minor_flags_and_reserved_are_rejected(#[case] case_id: usize) {
    let mut buf = read_fixture("G8-bootstrap.bin");
    match case_id {
        0 => {
            buf[8..10].copy_from_slice(&1u16.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("major=1 must fail");
            assert!(matches!(err, PublicationError::UnsupportedFormat { major: 1, .. }));
        }
        1 => {
            buf[10..12].copy_from_slice(&1u16.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("minor=1 must fail");
            assert!(matches!(err, PublicationError::UnsupportedFormat { minor: 1, .. }));
        }
        2 => {
            // Source flags at 512 + 4: set unknown bit1.
            buf[516..520].copy_from_slice(&0x03u32.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("unknown source flag must fail");
            assert!(matches!(
                err,
                PublicationError::UnknownFlags { section: "source", flags: 0x03 }
            ));
        }
        3 => {
            // Clear source runtime_profile_present bit0 while keeping runtime_profile_hash non-zero.
            buf[516..520].copy_from_slice(&0u32.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf)
                .expect_err("non-zero runtime_profile_hash with flag=0 must fail");
            assert!(matches!(
                err,
                PublicationError::NonZeroUnsetOptional {
                    section: "source",
                    field: "runtime_profile_hash"
                }
            ));
        }
        4 => {
            buf[244] = 1;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("header reserved!=0 must fail");
            assert!(matches!(err, PublicationError::NonZeroReserved { section: "header" }));
        }
        5 => {
            // Bank reserved starts at 1024 + 216 = 1240.
            buf[1240] = 0xff;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("bank reserved!=0 must fail");
            assert!(matches!(err, PublicationError::NonZeroReserved { section: "bank" }));
        }
        6 => {
            // First account record starts at 2112; reserved at +244.
            buf[2112 + 244] = 1;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("account reserved!=0 must fail");
            assert!(matches!(err, PublicationError::NonZeroReserved { section: "account" }));
        }
        7 => {
            // Completion starts at 1280; reserved at +496.
            buf[1280 + 496] = 1;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("completion reserved!=0 must fail");
            assert!(matches!(err, PublicationError::NonZeroReserved { section: "completion" }));
        }
        8 => {
            // Account[0] has signature flag=0, set a non-zero byte in signature (+144).
            buf[2112 + 144] = 0xaa;
            recompute_outer_digests(&mut buf);
            let err =
                PublicationCodec::decode(&buf).expect_err("non-zero unset signature must fail");
            assert!(matches!(
                err,
                PublicationError::NonZeroUnsetOptional { section: "account", field: "signature" }
            ));
        }
        _ => unreachable!("unexpected case id"),
    }
}

#[rstest]
#[case::blob_len_overflow(0)]
#[case::aliased_account_offset(1)]
#[case::non_canonical_gap_offset(2)]
#[case::trailing_garbage_in_page_pad(3)]
#[case::truncated_file_length(4)]
fn offset_overflow_overlap_and_length_are_rejected(#[case] case_id: usize) {
    let mut buf = read_fixture("G8-bootstrap.bin");
    match case_id {
        0 => {
            // Set blob_len = u64::MAX to trigger checked_add overflow in header layout validation.
            buf[112..120].copy_from_slice(&u64::MAX.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("blob_len overflow must fail");
            assert!(matches!(err, PublicationError::ArithmeticOverflow { context: "blob_end" }));
        }
        1 => {
            // Point Account[2] (Clock, offset 2112 + 2*256 + 80) to Account[0]'s offset (3456) to alias/overlap.
            let acc2_off = 2112 + 2 * 256;
            buf[acc2_off + 80..acc2_off + 88].copy_from_slice(&3456u64.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("aliased blob slice must fail");
            assert!(matches!(
                err,
                PublicationError::OverlappingOrAliasedSlice { section: "account_data" }
            ));
        }
        2 => {
            // Shift Account[2] data_offset forward by 64 bytes (skipping canonical offset 3520 -> 3584).
            let acc2_off = 2112 + 2 * 256;
            buf[acc2_off + 80..acc2_off + 88].copy_from_slice(&3584u64.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("non-canonical offset must fail");
            assert!(matches!(
                err,
                PublicationError::InvalidOffset {
                    section: "account_data",
                    expected: 3520,
                    actual: 3584
                }
            ));
        }
        3 => {
            // Flip a byte in trailing 4096 file padding (after blob_offset + blob_len = 3456 + 4259 = 7715).
            buf[8000] = 0x42;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("trailing garbage must fail");
            assert!(matches!(err, PublicationError::NonZeroPadding { section: "file_tail" }));
        }
        4 => {
            // Truncate file by 64 bytes without changing header.file_len.
            buf.truncate(8192 - 64);
            let err = PublicationCodec::decode(&buf).expect_err("truncated file must fail");
            assert!(matches!(
                err,
                PublicationError::InvalidLength {
                    section: "file_len",
                    expected: 8192,
                    actual: 8128
                }
            ));
        }
        _ => unreachable!("unexpected case id"),
    }
}

#[rstest]
#[case::header_sha256_tamper(0)]
#[case::body_sha256_tamper(1)]
#[case::source_digest_tamper(2)]
#[case::account_data_sha256_tamper(3)]
#[case::publication_id_tamper(4)]
#[case::key_counts_digest_tamper(5)]
fn header_body_and_record_digest_mismatch_are_rejected(#[case] case_id: usize) {
    let mut buf = read_fixture("G8-bootstrap.bin");
    match case_id {
        0 => {
            buf[192] ^= 0x01;
            let err = PublicationCodec::decode(&buf).expect_err("header_sha256 tamper must fail");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "header" }));
        }
        1 => {
            // Mutate a byte in body without recomputing body_sha256.
            buf[512 + 240] ^= 0x01;
            let err = PublicationCodec::decode(&buf).expect_err("body_sha256 tamper must fail");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "body" }));
        }
        2 => {
            // Tamper Publication.source_digest at 256 + 8.
            buf[264] ^= 0x01;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("source_digest tamper must fail");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "source" }));
        }
        3 => {
            // Tamper Account[0].data_sha256 at 2112 + 208.
            buf[2112 + 208] ^= 0x01;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("account data_sha256 tamper");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "account_data" }));
        }
        4 => {
            // Tamper Publication.publication_id at 256 + 224.
            buf[256 + 224] ^= 0x01;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("publication_id tamper must fail");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "publication_id" }));
        }
        5 => {
            // Tamper Completion.key_counts_digest at 1280 + 176.
            buf[1280 + 176] ^= 0x01;
            recompute_outer_digests(&mut buf);
            let err =
                PublicationCodec::decode(&buf).expect_err("key_counts_digest tamper must fail");
            assert!(matches!(err, PublicationError::DigestMismatch { section: "key_counts" }));
        }
        _ => unreachable!("unexpected case id"),
    }
}

#[rstest]
#[case::duplicate_manifest_key(0)]
#[case::missing_account_entry(1)]
#[case::account_key_mismatch(2)]
fn duplicate_or_missing_manifest_key_is_rejected(#[case] case_id: usize) {
    match case_id {
        0 => {
            // Duplicate key in Manifest64 table (copy key[0] onto key[1]).
            let mut buf = read_fixture("G8-bootstrap.bin");
            let k0 = buf[1920..1952].to_vec();
            buf[1920 + 64..1920 + 96].copy_from_slice(&k0);
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("duplicate manifest key must fail");
            assert!(matches!(err, PublicationError::DuplicateKey { .. }));
        }
        1 => {
            // Coverage key_count (offset 768 + 192) declares 2 while header/manifest has 3 (missing key).
            let mut buf = read_fixture("G8-bootstrap.bin");
            buf[768 + 192..768 + 196].copy_from_slice(&2u32.to_le_bytes());
            recompute_outer_digests(&mut buf);
            let err =
                PublicationCodec::decode(&buf).expect_err("coverage key_count mismatch must fail");
            assert!(matches!(err, PublicationError::InvalidCoverageRecord { .. }));
        }
        2 => {
            // Account[1].key does not match Manifest[1].key.
            let mut buf = read_fixture("G8-bootstrap.bin");
            buf[2112 + 256] ^= 0xff;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf).expect_err("account key mismatch must fail");
            assert!(matches!(err, PublicationError::KeyMismatch { section: "account", index: 1 }));
        }
        _ => unreachable!("unexpected case id"),
    }
}

#[rstest]
#[case::must_present_marked_absent(0)]
#[case::committed_absent_without_tombstone_flag(1)]
#[case::rpc_absent_with_nonzero_owner(2)]
#[case::missing_clock_key(3)]
#[case::clock_slot_mismatch(4)]
fn unproven_absence_and_missing_clock_are_rejected(#[case] case_id: usize) {
    match case_id {
        0 => {
            // Account[0] (offset 2112) is MustPresent in manifest; mark it Absent via FinalizedRpc.
            let mut buf = read_fixture("G8-bootstrap.bin");
            let off = 2112;
            buf[off + 32..off + 208].fill(0); // owner, lamports, rent, offset/len, last-write, sig
            buf[off + 120..off + 128].copy_from_slice(&98u64.to_le_bytes());
            buf[off + 128..off + 136].copy_from_slice(&98u64.to_le_bytes());
            buf[off + 208..off + 240].copy_from_slice(&EMPTY_DATA_SHA256);
            buf[off + 240] = AccountState::Absent.as_u8();
            buf[off + 241] = AccountSourceKind::FinalizedRpc.as_u8();
            buf[off + 242] = 0; // executable = false
            buf[off + 243] = ACCOUNT_FLAG_BASELINE_PAIR;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf)
                .expect_err("MustPresent account marked Absent must fail");
            assert!(matches!(err, PublicationError::UnprovenAbsence { .. }));
        }
        1 => {
            // CommittedStore Absent without raw_tombstone bit4.
            let mut buf = read_fixture("G8-bootstrap.bin");
            // Account[1] at 2112 + 256: make it CommittedStore, Absent, lamports=0, flags=3 (missing bit4).
            let off = 2112 + 256;
            buf[off + 120..off + 136].fill(0); // clear baseline pair
            buf[off + 240] = AccountState::Absent.as_u8();
            buf[off + 241] = AccountSourceKind::CommittedStore.as_u8();
            buf[off + 243] = ACCOUNT_FLAG_LAST_WRITE_PAIR | ACCOUNT_FLAG_WRITE_VERSION;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf)
                .expect_err("CommittedStore Absent without tombstone flag must fail");
            assert!(matches!(err, PublicationError::UnprovenAbsence { .. }));
        }
        2 => {
            // FinalizedRpc Absent with non-zero owner.
            let mut buf = read_fixture("G8-bootstrap.bin");
            let off = 2112 + 256;
            buf[off + 32] = 0x55;
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf)
                .expect_err("FinalizedRpc Absent with non-zero owner must fail");
            assert!(matches!(err, PublicationError::UnprovenAbsence { .. }));
        }
        3 => {
            // Replace Clock key (index 2 in Manifest64 at 1920 + 2*64 and Account256 at 2112 + 2*256)
            // with a non-Clock key and update coverage.manifest_digest so decode reaches Clock presence check.
            let mut buf = read_fixture("G8-bootstrap.bin");
            let non_clock = [0x99u8; 32];
            buf[1920 + 2 * 64..1920 + 2 * 64 + 32].copy_from_slice(&non_clock);
            buf[2112 + 2 * 256..2112 + 2 * 256 + 32].copy_from_slice(&non_clock);
            let mut man_payload = Vec::with_capacity(8 + 3 * 64);
            man_payload.extend_from_slice(&3u64.to_le_bytes());
            man_payload.extend_from_slice(&buf[1920..1920 + 3 * 64]);
            let new_man_digest = domain_hash("manifest", &man_payload);
            buf[768 + 32..768 + 64].copy_from_slice(&new_man_digest);
            // Update ack_digest so decode passes coverage checks and reaches missing Clock check.
            let mut cov_ack = buf[768..768 + 256].to_vec();
            cov_ack[64..96].fill(0);
            cov_ack[128..160].fill(0);
            cov_ack[196..200].fill(0);
            cov_ack[208..256].fill(0);
            let mut ack_input = Vec::with_capacity(256 + 128 + 256);
            ack_input.extend_from_slice(&buf[512..768]);
            ack_input.extend_from_slice(&buf[1792..1920]);
            ack_input.extend_from_slice(&cov_ack);
            let new_ack = domain_hash("ack", &ack_input);
            buf[768 + 64..768 + 96].copy_from_slice(&new_ack);
            recompute_outer_digests(&mut buf);
            let err = PublicationCodec::decode(&buf)
                .expect_err("publication without Clock sysvar must fail");
            assert!(matches!(err, PublicationError::MissingOrInvalidClock { .. }));
        }
        4 => {
            // Mutate Clock data (Account[2] blob slice) slot from 100 to 99 and update its data_sha256.
            let mut buf = read_fixture("G8-bootstrap.bin");
            let acc2_off = 2112 + 2 * 256;
            let data_off = u64::from_le_bytes(
                buf[acc2_off + 80..acc2_off + 88].try_into().expect("clock data_offset"),
            ) as usize;
            buf[data_off..data_off + 8].copy_from_slice(&99u64.to_le_bytes());
            let new_clock_sha = raw_sha256(&buf[data_off..data_off + 40]);
            buf[acc2_off + 208..acc2_off + 240].copy_from_slice(&new_clock_sha);
            recompute_outer_digests(&mut buf);
            let err =
                PublicationCodec::decode(&buf).expect_err("Clock.slot != Bank.slot must fail");
            assert!(matches!(err, PublicationError::MissingOrInvalidClock { .. }));
        }
        _ => unreachable!("unexpected case id"),
    }
}

// ---------------------------------------------------------------------------
// Runtime, pin, concurrency, disconnect, and fail-closed retention tests (V1)
// ---------------------------------------------------------------------------

struct TestSandbox {
    dir: PathBuf,
}

impl TestSandbox {
    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Allocates a short relative sandbox directory under `target/test-data/p/` (never `/tmp`),
/// keeping Unix domain socket paths well below macOS's 104-byte `SUN_LEN` cap.
fn make_test_sandbox(tag: &str) -> TestSandbox {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let short_tag: String = tag.chars().take(8).collect();
    let dir = PathBuf::from("target/test-data/p").join(format!("{short_tag}_{pid}_{seq}"));
    fs::create_dir_all(&dir).expect("create test sandbox under target/test-data/p");
    TestSandbox { dir }
}

#[cfg(feature = "test-util")]
fn build_descendant_step(
    base_bootstrap: &PublicationInputs,
    generation: u64,
    slot: u64,
    parent: VerifiedParentBinding,
) -> PublicationInputs {
    let parent_pub_id = parent.publication_id();
    let mut ev = base_bootstrap.clone();
    let clock_acc = make_g8_clock_account(slot);
    let bank = make_g8_bank(slot);
    let g1_key = [0x01u8; 32];
    let g2_key = [0x04u8; 32];
    let clk_seq = slot * 10 + 2;
    let events = compute_account_events_digest(&[(clk_seq, clk_seq * 1000, clock_acc.clone())])
        .expect("events digest");

    ev.generation = generation;
    ev.bank = bank;
    ev.accounts[2] = clock_acc.clone();
    ev.key_counts = vec![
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
            last_ingress_seq: clk_seq,
            selected_write_version: slot,
        },
    ];
    let facts = CompletionFacts {
        kind: CompletionKind::Descendant,
        account_fence_seq: slot * 10 + 3,
        signed_callbacks: 0,
        null_callbacks: 1,
        expected_transactions: 0,
        observed_transactions: 0,
        expected_entries: 0,
        observed_entries: 0,
        first_account_seq: clk_seq,
        last_account_seq: clk_seq,
        duplicate_account_callbacks: 0,
        parent_publication_id: parent_pub_id,
        account_events_digest: events,
        transactions_digest: hash_transactions(&[]).expect("empty tx"),
        entries_digest: hash_entries(&[]).expect("empty entries"),
        first_account_mono_ns: clk_seq * 1000,
        last_account_mono_ns: clk_seq * 1000,
        seal_mono_ns: (slot * 10 + 4) * 1000 + 1,
    };
    ev.completion = VerifiedCompletion::verify(
        &facts,
        &ev.bank,
        &ev.manifest,
        &ev.key_counts,
        std::slice::from_ref(&clock_acc),
        &ev.limits,
    )
    .expect("verify descendant completion");
    ev.path_proof = None;
    ev.parent = Some(parent);
    ev.published_mono_ns = (slot * 10 + 4) * 1000 + 2;
    ev.publish_ingress_high_seq = slot * 10 + 4;
    ev
}

#[cfg(feature = "test-util")]
fn sync_watermarks_for_inputs(writer: &PublicationWriter, ev: &PublicationInputs) {
    for acc in &ev.accounts {
        writer
            .update_watermark(&acc.record.key, acc.record.covered_observed_seq, ev.bank.slot)
            .expect("update watermark");
    }
    writer.update_heartbeat(monotonic_now_ns().expect("monotonic clock"));
}

#[cfg(feature = "test-util")]
fn wait_for_file(path: &Path, timeout: Duration) {
    let start = std::time::Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < timeout, "timed out waiting for sync file {}", path.display());
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(feature = "test-util")]
fn touch_file(path: &Path) {
    fs::write(path, b"ok").expect("write sync marker");
}

#[cfg(feature = "test-util")]
#[test]
fn release_acquire_never_returns_mixed_pages() {
    // Child process mode for true two-process G10 synchronization across the four boundaries:
    // head publish -> pin confirm -> copy -> release.
    if let Ok(role) = env::var("LSB_G10_CHILD_ROLE") {
        assert_eq!(role, "reader");
        let sync_dir = PathBuf::from(env::var("LSB_G10_SYNC_DIR").expect("sync dir env"));
        let coverage_dir =
            PathBuf::from(env::var("LSB_G10_COVERAGE_DIR").expect("coverage dir env"));
        let socket_path = PathBuf::from(env::var("LSB_G10_SOCKET_PATH").expect("socket path env"));
        let gen1_pub_id_hex = env::var("LSB_G10_GEN1_PUB_ID").expect("gen1 pub id env");

        let boot_ev = build_g8_bootstrap_inputs();
        let manifest = LsManifest::new(boot_ev.manifest.clone(), &boot_ev.limits)
            .expect("child build manifest");
        let client_cfg = PublicationClientConfig::with_defaults(
            coverage_dir,
            socket_path,
            boot_ev.source.source_uuid,
            boot_ev.source.os_boot_id,
            boot_ev.coverage_epoch,
        );
        let client = PublicationClient::connect(client_cfg).expect("child connect client");

        // Boundary hooks coordinate with parent process at head, pin, copy, and release.
        let s1 = sync_dir.clone();
        let s2 = sync_dir.clone();
        let s3 = sync_dir.clone();
        let s4 = sync_dir.clone();
        let mut after_head = move |gen_id: u64| {
            assert_eq!(gen_id, 1);
            touch_file(&s1.join("step1_head_acquired"));
            wait_for_file(&s1.join("step1_proceed"), Duration::from_secs(10));
        };
        let mut after_pin = move |gen_id: u64, _pin_id: u64| {
            assert_eq!(gen_id, 1);
            touch_file(&s2.join("step2_pinned"));
            // Parent publishes generation 2 while child holds pin on generation 1.
            wait_for_file(&s2.join("step2_proceed"), Duration::from_secs(10));
        };
        let mut after_copy = move |gen_id: u64| {
            assert_eq!(gen_id, 1);
            touch_file(&s3.join("step3_copied"));
            wait_for_file(&s3.join("step3_proceed"), Duration::from_secs(10));
        };
        let mut before_release = move |gen_id: u64, _pin_id: u64| {
            assert_eq!(gen_id, 1);
            touch_file(&s4.join("step4_before_release"));
            wait_for_file(&s4.join("step4_proceed"), Duration::from_secs(10));
        };

        let mut hooks = AcquireHooks {
            after_acquire_head: Some(&mut after_head),
            after_pin: Some(&mut after_pin),
            after_copy: Some(&mut after_copy),
            before_release_pin: Some(&mut before_release),
        };

        let snap1 = client
            .acquire_latest_with_hooks(&manifest, &mut hooks)
            .expect("child acquire gen 1 while gen 2 publishes concurrently");
        // Verify snapshot 1 is 100% consistent generation 1 (never mixed with generation 2).
        assert_eq!(snap1.identity().generation, 1);
        assert_eq!(snap1.bank().slot, 100);
        assert_eq!(snap1.clock().slot, 100);
        assert_eq!(hex_encode(&snap1.identity().publication_id), gen1_pub_id_hex);
        assert!(matches!(
            snap1.account(&[0x01u8; 32]).expect("g1 account"),
            FrozenAccountRef::Present(a) if a.lamports == 42 && a.data == [0x00, 0x01, 0xfe]
        ));
        assert!(matches!(
            snap1.account(&[0x04u8; 32]).expect("g2 account"),
            FrozenAccountRef::Absent(ev) if !ev.is_raw_tombstone
        ));
        assert!(matches!(snap1.account(&[0xffu8; 32]), Err(SnapshotError::OutsideManifest { .. })));
        drop(snap1);

        // Now wait for parent to advance watermarks for gen 2 and acquire gen 2 cleanly.
        touch_file(&sync_dir.join("child_gen1_done"));
        wait_for_file(&sync_dir.join("parent_gen2_watermarks_ready"), Duration::from_secs(10));

        let snap2 = client.acquire_latest(&manifest).expect("child acquire gen 2");
        assert_eq!(snap2.identity().generation, 2);
        assert_eq!(snap2.bank().slot, 101);
        assert_eq!(snap2.clock().slot, 101);
        assert_eq!(hex_encode(&snap2.completion().parent_publication_id), gen1_pub_id_hex);
        return;
    }

    // Parent process (writer).
    let sandbox = make_test_sandbox("g10");
    let data_root = sandbox.path().join("d");
    let socket_path = sandbox.path().join("c.sock");
    let sync_dir = sandbox.path().join("s");
    fs::create_dir_all(&sync_dir).expect("create sync dir");

    let boot_ev = build_g8_bootstrap_inputs();
    let writer = PublicationWriter::create(PublicationWriterConfig {
        data_root,
        socket_path: socket_path.clone(),
        source: boot_ev.source,
        limits: boot_ev.limits,
        coverage_epoch: boot_ev.coverage_epoch,
        manifest: boot_ev.manifest.clone(),
        consumer_uid: current_euid(),
        initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
    })
    .expect("create PublicationWriter");

    sync_watermarks_for_inputs(&writer, &boot_ev);
    let prep1 = prepare_inputs(boot_ev);
    let parent1 = prep1.parent_binding().expect("gen 1 parent binding");
    let id1 = writer.publish(prep1).expect("publish gen 1");

    let exe = env::current_exe().expect("current test executable");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("release_acquire_never_returns_mixed_pages")
        .env("LSB_G10_CHILD_ROLE", "reader")
        .env("LSB_G10_SYNC_DIR", &sync_dir)
        .env("LSB_G10_COVERAGE_DIR", writer.coverage_dir())
        .env("LSB_G10_SOCKET_PATH", &socket_path)
        .env("LSB_G10_GEN1_PUB_ID", hex_encode(&id1.publication_id))
        .spawn()
        .expect("spawn G10 child reader process");

    // Step 1: child acquired head=1.
    wait_for_file(&sync_dir.join("step1_head_acquired"), Duration::from_secs(10));
    writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
    touch_file(&sync_dir.join("step1_proceed"));

    // Step 2: child pinned gen 1. Publish gen 2 while gen 1 is pinned.
    wait_for_file(&sync_dir.join("step2_pinned"), Duration::from_secs(10));
    assert_eq!(writer.pin_count_for(1).expect("pin count"), 1);
    let desc_ev = build_g8_descendant_inputs(parent1);
    let prep2 = prepare_inputs(desc_ev.clone());
    let _id2 = writer.publish(prep2).expect("publish gen 2 while gen 1 pinned");
    assert_eq!(writer.control_snapshot().latest_generation, 2);
    writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
    touch_file(&sync_dir.join("step2_proceed"));

    // Step 3: child copied gen 1 bytes.
    wait_for_file(&sync_dir.join("step3_copied"), Duration::from_secs(10));
    writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
    touch_file(&sync_dir.join("step3_proceed"));

    // Step 4: child verified gen 1 and is about to release pin.
    wait_for_file(&sync_dir.join("step4_before_release"), Duration::from_secs(10));
    assert_eq!(writer.pin_count_for(1).expect("pin still held"), 1);
    writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
    touch_file(&sync_dir.join("step4_proceed"));

    // Wait for child to finish gen 1, then advance watermarks for gen 2.
    wait_for_file(&sync_dir.join("child_gen1_done"), Duration::from_secs(10));
    sync_watermarks_for_inputs(&writer, &desc_ev);
    touch_file(&sync_dir.join("parent_gen2_watermarks_ready"));

    let status = child.wait().expect("wait for G10 child process");
    assert!(status.success(), "G10 child reader process exited with {status}");
}

#[cfg(feature = "test-util")]
#[test]
fn pin_before_copy_prevents_generation_reuse() {
    let sandbox = make_test_sandbox("pin_keep");
    let data_root = sandbox.path().join("d");
    let socket_path = sandbox.path().join("c.sock");

    let mut boot_ev = build_g8_bootstrap_inputs();
    boot_ev.limits.retained_publications = 3;

    let writer = PublicationWriter::create(PublicationWriterConfig {
        data_root,
        socket_path: socket_path.clone(),
        source: boot_ev.source,
        limits: boot_ev.limits,
        coverage_epoch: boot_ev.coverage_epoch,
        manifest: boot_ev.manifest.clone(),
        consumer_uid: current_euid(),
        initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
    })
    .expect("create writer");
    sync_watermarks_for_inputs(&writer, &boot_ev);

    let prep1 = prepare_inputs(boot_ev.clone());
    let parent1 = prep1.parent_binding().expect("gen 1 parent binding");
    let id1 = writer.publish(prep1).expect("publish gen 1");
    let gen1_path = writer.generation_path(1);
    let gen1_sha_before = raw_sha256(&fs::read(&gen1_path).expect("read gen 1 file"));

    let manifest =
        LsManifest::new(boot_ev.manifest.clone(), &boot_ev.limits).expect("build manifest");
    let client = PublicationClient::connect(PublicationClientConfig::with_defaults(
        writer.coverage_dir().to_path_buf(),
        socket_path,
        boot_ev.source.source_uuid,
        boot_ev.source.os_boot_id,
        boot_ev.coverage_epoch,
    ))
    .expect("connect reader");

    let (pinned_tx, pinned_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let manifest_reader = manifest.clone();

    let reader_thread = thread::spawn(move || {
        let mut on_pin = move |gen_id: u64, _pin_id: u64| {
            pinned_tx.send(gen_id).expect("notify pinned");
            resume_rx.recv().expect("wait for resume");
        };
        let mut hooks = AcquireHooks { after_pin: Some(&mut on_pin), ..AcquireHooks::default() };
        client
            .acquire_latest_with_hooks(&manifest_reader, &mut hooks)
            .expect("pinned gen 1 copy should succeed")
    });

    assert_eq!(pinned_rx.recv().expect("wait for gen 1 pin"), 1);

    // Advance head to gen 2 and gen 3 while gen 1 is pinned.
    let ev2 = build_descendant_step(&boot_ev, 2, 101, parent1);
    let prep2 = prepare_inputs(ev2);
    let parent2 = prep2.parent_binding().expect("gen 2 parent binding");
    let _id2 = writer.publish(prep2).expect("publish 2");
    let ev3 = build_descendant_step(&boot_ev, 3, 102, parent2);
    let prep3 = prepare_inputs(ev3);
    let parent3 = prep3.parent_binding().expect("gen 3 parent binding");
    let _id3 = writer.publish(prep3).expect("publish 3");
    assert_eq!(writer.control_snapshot().latest_generation, 3);

    // Gen 1 file must still exist untouched and byte-identical.
    let gen1_sha_during = raw_sha256(&fs::read(&gen1_path).expect("gen 1 still present"));
    assert_eq!(gen1_sha_before, gen1_sha_during);

    // Resume reader copy + verification + release.
    writer.update_heartbeat(monotonic_now_ns().expect("heartbeat"));
    resume_tx.send(()).expect("resume reader");
    let snap1 = reader_thread.join().expect("reader thread join");
    assert_eq!(snap1.identity().generation, 1);
    assert_eq!(snap1.identity().publication_id, id1.publication_id);
    assert_eq!(snap1.clock().slot, 100);
    drop(snap1);

    // After pin is released, publishing gen 4 reclaims unpinned old generations without reusing gen 1 path.
    let ev4 = build_descendant_step(&boot_ev, 4, 103, parent3);
    let id4 = writer.publish(prepare_inputs(ev4)).expect("publish 4 after pin release");
    assert_eq!(id4.generation, 4);
    assert!(writer.generation_path(4).exists());
}

#[cfg(feature = "test-util")]
fn build_runtime_clock_bootstrap_inputs() -> PublicationInputs {
    let mut ev = build_g8_bootstrap_inputs();
    for entry in &mut ev.manifest {
        if entry.key == CLOCK_SYSVAR_KEY {
            entry.source_class = SourceClass::ProgramAndRuntime;
        }
    }
    let clock_100 = make_g8_clock_account(100);
    let delta_100 = vec![clock_100.clone()];
    let events_100 =
        compute_account_events_digest(&[(1002, 1_002_000, clock_100)]).expect("events_100 digest");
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
        &ev.bank,
        &ev.manifest,
        &ev.key_counts,
        &delta_100,
        &ev.limits,
    )
    .expect("verify runtime-clock bootstrap completion");
    ev
}

#[cfg(feature = "test-util")]
#[rstest]
#[case::socket_disconnect(0)]
#[case::writer_death(1)]
fn disconnect_and_writer_death_revoke_execution(#[case] case_id: usize) {
    let sandbox = make_test_sandbox(if case_id == 0 { "disc" } else { "wdead" });
    let data_root = sandbox.path().join("d");
    let socket_path = sandbox.path().join("c.sock");

    let boot_ev = build_runtime_clock_bootstrap_inputs();
    let writer = PublicationWriter::create(PublicationWriterConfig {
        data_root,
        socket_path: socket_path.clone(),
        source: boot_ev.source,
        limits: boot_ev.limits,
        coverage_epoch: boot_ev.coverage_epoch,
        manifest: boot_ev.manifest.clone(),
        consumer_uid: current_euid(),
        initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
    })
    .expect("create writer");
    sync_watermarks_for_inputs(&writer, &boot_ev);

    let manifest =
        LsManifest::new(boot_ev.manifest.clone(), &boot_ev.limits).expect("build manifest");
    let source = boot_ev.source;
    let epoch = boot_ev.coverage_epoch;
    let prep1 = prepare_inputs(boot_ev);
    let id1 = writer.publish(prep1).expect("publish gen 1");

    let client = PublicationClient::connect(PublicationClientConfig::with_defaults(
        writer.coverage_dir().to_path_buf(),
        socket_path,
        source.source_uuid,
        source.os_boot_id,
        epoch,
    ))
    .expect("connect reader");

    let snapshot = client.acquire_latest(&manifest).expect("initial acquire should succeed");
    let keys: Vec<[u8; 32]> = manifest.entries().iter().map(|m| m.key).collect();
    let receipt =
        snapshot.check_freshness(&keys).expect("freshness must pass before disconnect/death");
    assert_eq!(receipt.identity, id1);

    match case_id {
        0 => {
            client.disconnect().expect("disconnect client socket");
            // Owned bytes remain readable for diagnostics.
            assert_eq!(snapshot.identity().publication_id, id1.publication_id);
            assert_eq!(snapshot.clock().slot, 100);
            assert!(matches!(
                snapshot.account(&[0x01u8; 32]).expect("diagnostic read"),
                FrozenAccountRef::Present(a) if a.lamports == 42
            ));

            // Execution eligibility is immediately revoked.
            let fresh_err = snapshot
                .check_freshness(&keys)
                .expect_err("freshness must fail after socket disconnect");
            assert_eq!(fresh_err, SnapshotError::SourceChanged);

            let acq_err =
                client.acquire_latest(&manifest).expect_err("acquire after disconnect must fail");
            assert!(matches!(
                acq_err,
                PublicationError::Revoked { reason: Invalidation::SourceChanged, .. }
            ));
        }
        1 => {
            // Simulate writer exit / death.
            drop(writer);
            // Owned bytes remain readable for diagnostics.
            assert_eq!(snapshot.identity().publication_id, id1.publication_id);
            assert_eq!(snapshot.clock().slot, 100);
            assert!(matches!(
                snapshot.account(&[0x01u8; 32]).expect("diagnostic read"),
                FrozenAccountRef::Present(a) if a.lamports == 42
            ));

            // Execution eligibility is immediately revoked via control region Invalid + revocation++.
            let fresh_err = snapshot
                .check_freshness(&keys)
                .expect_err("freshness must fail after writer death");
            assert!(matches!(
                fresh_err,
                SnapshotError::Revoked { reason: Invalidation::SourceChanged, .. }
            ));

            let acq_err =
                client.acquire_latest(&manifest).expect_err("acquire after writer death must fail");
            assert!(matches!(
                acq_err,
                PublicationError::Revoked { reason: Invalidation::SourceChanged, .. }
            ));
        }
        _ => unreachable!("unexpected case id"),
    }
}

#[cfg(feature = "test-util")]
#[rstest]
#[case::retained_publications_exhausted(0)]
#[case::pins_per_reader_exhausted(1)]
fn full_retention_fails_closed_without_overwrite(#[case] case_id: usize) {
    let sandbox = make_test_sandbox(if case_id == 0 { "retfull" } else { "pinfull" });
    let data_root = sandbox.path().join("d");
    let socket_path = sandbox.path().join("c.sock");

    let mut boot_ev = build_g8_bootstrap_inputs();
    boot_ev.limits.retained_publications = 2;
    boot_ev.limits.pins_per_reader = 1;

    let writer = PublicationWriter::create(PublicationWriterConfig {
        data_root,
        socket_path: socket_path.clone(),
        source: boot_ev.source,
        limits: boot_ev.limits,
        coverage_epoch: boot_ev.coverage_epoch,
        manifest: boot_ev.manifest.clone(),
        consumer_uid: current_euid(),
        initial_heartbeat_mono_ns: monotonic_now_ns().expect("monotonic clock"),
    })
    .expect("create writer");
    sync_watermarks_for_inputs(&writer, &boot_ev);

    let prep1 = prepare_inputs(boot_ev.clone());
    let parent1 = prep1.parent_binding().expect("gen 1 parent binding");
    let id1 = writer.publish(prep1).expect("publish 1");
    let ev2 = build_descendant_step(&boot_ev, 2, 101, parent1);
    let prep2 = prepare_inputs(ev2);
    let parent2 = prep2.parent_binding().expect("gen 2 parent binding");
    let id2 = writer.publish(prep2).expect("publish 2");

    let gen1_path = writer.generation_path(1);
    let gen2_path = writer.generation_path(2);
    let gen1_sha = raw_sha256(&fs::read(&gen1_path).expect("read gen 1"));
    let gen2_sha = raw_sha256(&fs::read(&gen2_path).expect("read gen 2"));

    let mut pin_client =
        PinClient::connect(&socket_path, Duration::from_millis(500)).expect("connect PinClient");
    let pin1 = pin_client.pin(boot_ev.coverage_epoch, 1, id1.publication_id).expect("pin gen 1");
    assert_eq!(pin1.generation, 1);

    match case_id {
        0 => {
            // Gen 1 is pinned and Gen 2 is latest, so neither can be reclaimed; retained_publications=2 is full.
            let ev3 = build_descendant_step(&boot_ev, 3, 102, parent2);
            let prep3 = prepare_inputs(ev3);
            let err = writer
                .publish(prep3)
                .expect_err("publishing beyond retained_publications must fail closed");
            assert!(matches!(
                err,
                PublicationError::ResourceLimit {
                    resource: "retained_publications",
                    current: 3,
                    limit: 2
                }
            ));

            // Control region must already be Invalid with fatal_code == ResourceLimit and incremented revocation_epoch.
            let ctrl = writer.control_snapshot();
            assert_eq!(ctrl.state, Some(ControlState::Invalid));
            assert_eq!(ctrl.fatal_code, Invalidation::ResourceLimit.code());
            assert!(ctrl.revocation_epoch > 1);
            assert_eq!(ctrl.latest_generation, 2);

            // Existing files must be completely untouched and gen 3 must not exist.
            assert_eq!(raw_sha256(&fs::read(&gen1_path).expect("gen 1 untouched")), gen1_sha);
            assert_eq!(raw_sha256(&fs::read(&gen2_path).expect("gen 2 untouched")), gen2_sha);
            assert!(!writer.generation_path(3).exists());
        }
        1 => {
            // pins_per_reader == 1: second concurrent pin must fail closed with ResourceLimit.
            let err = pin_client
                .pin(boot_ev.coverage_epoch, 2, id2.publication_id)
                .expect_err("second pin beyond pins_per_reader must fail");
            assert!(matches!(err, PublicationError::ResourceLimit { .. }));

            // Existing files must remain untouched.
            assert_eq!(raw_sha256(&fs::read(&gen1_path).expect("gen 1 untouched")), gen1_sha);
            assert_eq!(raw_sha256(&fs::read(&gen2_path).expect("gen 2 untouched")), gen2_sha);
        }
        _ => unreachable!("unexpected case id"),
    }

    let _ = pin_client.release_pin(boot_ev.coverage_epoch, pin1.pin_id);
}

#[test]
fn path_proof_huge_node_count_with_valid_outer_digest_is_rejected() {
    // P2-04: Short PathProof with huge consistent node_count (header + PathProof match)
    // and valid outer header/body/completion/publication digests must fail closed BEFORE
    // any large Vec allocation.
    let mut buf = read_fixture("G8-bootstrap.bin");
    let hdr = decode_header(&buf[..GEN_HEADER_LEN]).expect("decode G8 header");
    let path_off = hdr.normalization_path_offset as usize;
    let path_len = hdr.normalization_path_len as usize;
    assert!(path_len >= 8);

    let huge_node_count: u32 = u32::MAX;
    // Set matching huge node_count in both GenerationHeader (offset 240..244) and PathProof prefix (first 8 bytes).
    buf[240..244].copy_from_slice(&huge_node_count.to_le_bytes());
    buf[path_off..path_off + 8].copy_from_slice(&u64::from(huge_node_count).to_le_bytes());

    // Recompute PathProof digest, baseline_root_digest, completion_digest, publication_id, body_sha256, header_sha256
    // so every outer digest is valid and the decoder reaches PathProof node_count validation.
    let new_path_digest = domain_hash("path", &buf[path_off..path_off + path_len]);
    let cov_baseline_digest: [u8; 32] =
        buf[768 + 128..768 + 160].try_into().expect("baseline_digest slice");
    let pub_account_map_digest: [u8; 32] =
        buf[256 + 136..256 + 168].try_into().expect("account_map_digest slice");
    let mut br_input = [0u8; 96];
    br_input[0..32].copy_from_slice(&cov_baseline_digest);
    br_input[32..64].copy_from_slice(&new_path_digest);
    br_input[64..96].copy_from_slice(&pub_account_map_digest);
    let new_baseline_root = domain_hash("baseline-root", &br_input);

    // Update Completion512 (offset 1280): baseline_root_digest (+144) and normalization_path_digest (+432).
    buf[1280 + 144..1280 + 176].copy_from_slice(&new_baseline_root);
    buf[1280 + 432..1280 + 464].copy_from_slice(&new_path_digest);
    let new_comp_digest = domain_hash("completion", &buf[1280..1280 + 512]);
    // Update Publication256 (offset 256): completion_digest (+104) and publication_id (+224).
    buf[256 + 104..256 + 136].copy_from_slice(&new_comp_digest);
    let new_pub_id = domain_hash("publication", &buf[256..256 + 224]);
    buf[256 + 224..256 + 256].copy_from_slice(&new_pub_id);

    recompute_outer_digests(&mut buf);

    let err = PublicationCodec::decode(&buf)
        .expect_err("huge consistent node_count in short PathProof must fail closed");
    assert!(matches!(
        err,
        PublicationError::InvalidPathProof {
            reason: "path proof node_count exceeds physical capacity of remaining bytes"
        }
    ));
}

#[test]
fn p1_14_default_public_api_rejects_forged_completion_checks() {
    // Under default features, external callers only have read-only decode; any page whose
    // completion checks bitmask is not COMPLETION_CHECKS_FULL (0x1ff) is rejected even when
    // outer digests are recomputed. Compile-time unreachability of struct-literal construction
    // and producer/test-util constructors is verified by the `compile_fail` doctests in
    // `solana_shm_accounts::publication`.
    let mut buf = read_fixture("G8-bootstrap.bin");
    // Clear bit 0 of Completion512.checks (offset 1280 + 4).
    buf[1284..1288].copy_from_slice(&0x1feu32.to_le_bytes());
    let new_comp_digest = domain_hash("completion", &buf[1280..1280 + 512]);
    buf[256 + 104..256 + 136].copy_from_slice(&new_comp_digest);
    let new_pub_id = domain_hash("publication", &buf[256..256 + 224]);
    buf[256 + 224..256 + 256].copy_from_slice(&new_pub_id);
    recompute_outer_digests(&mut buf);

    let err = PublicationCodec::decode(&buf)
        .expect_err("completion with checks != 0x1ff must be rejected");
    assert!(matches!(err, PublicationError::InvalidCompletionRecord { .. }));
}

#[cfg(feature = "test-util")]
#[test]
fn rw3_a1_serial_and_parallel_decode_equivalence_over_corpus() {
    let assert_same_decode = |label: &str, buf: &[u8]| {
        let serial = PublicationCodec::decode_serial(buf);
        let parallel = PublicationCodec::decode(buf);
        match (serial, parallel) {
            (Ok(s_page), Ok(p_page)) => {
                assert_eq!(s_page, p_page, "{label}: Ok(ValidatedPage) mismatch");
            }
            (Err(s_err), Err(p_err)) => {
                assert_eq!(
                    format!("{s_err:?}"),
                    format!("{p_err:?}"),
                    "{label}: Err Debug mismatch"
                );
                assert_eq!(s_err.to_string(), p_err.to_string(), "{label}: Err Display mismatch");
            }
            (s, p) => panic!("{label}: serial={s:?} vs parallel={p:?}"),
        }
    };

    // Valid golden fixtures: BootstrapRoot and Descendant.
    let boot = read_fixture("G8-bootstrap.bin");
    let desc = read_fixture("G8-descendant.bin");
    assert_same_decode("valid_g8_bootstrap", &boot);
    assert_same_decode("valid_g8_descendant", &desc);

    // Build full negative corpus covering every existing malformed-input case.
    let mut cases: Vec<(&'static str, Vec<u8>)> = Vec::new();

    cases.push(("truncated_short_header", vec![0u8; 64]));
    {
        let mut v1 = vec![0u8; 4096];
        v1[0..8].copy_from_slice(&SHM_MAGIC.to_le_bytes());
        cases.push(("v1_magic", v1));
    }

    let mut add_case = |name: &'static str, mutate: &dyn Fn(&mut Vec<u8>)| {
        let mut buf = boot.clone();
        mutate(&mut buf);
        cases.push((name, buf));
    };

    add_case("major_v1", &|b| {
        b[8..10].copy_from_slice(&1u16.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("minor_v1", &|b| {
        b[10..12].copy_from_slice(&1u16.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("source_unknown_flag", &|b| {
        b[516..520].copy_from_slice(&0x03u32.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("source_unset_runtime_profile", &|b| {
        b[516..520].copy_from_slice(&0u32.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("header_reserved_nonzero", &|b| {
        b[244] = 1;
        recompute_outer_digests(b);
    });
    add_case("bank_reserved_nonzero", &|b| {
        b[1240] = 0xff;
        recompute_outer_digests(b);
    });
    add_case("account_reserved_nonzero", &|b| {
        b[2112 + 244] = 1;
        recompute_outer_digests(b);
    });
    add_case("completion_reserved_nonzero", &|b| {
        b[1280 + 496] = 1;
        recompute_outer_digests(b);
    });
    add_case("account_unset_signature_nonzero", &|b| {
        b[2112 + 144] = 0xaa;
        recompute_outer_digests(b);
    });
    add_case("blob_len_overflow", &|b| {
        b[112..120].copy_from_slice(&u64::MAX.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("aliased_account_offset", &|b| {
        let acc2_off = 2112 + 2 * 256;
        b[acc2_off + 80..acc2_off + 88].copy_from_slice(&3456u64.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("non_canonical_gap_offset", &|b| {
        let acc2_off = 2112 + 2 * 256;
        b[acc2_off + 80..acc2_off + 88].copy_from_slice(&3584u64.to_le_bytes());
        recompute_outer_digests(b);
    });
    add_case("trailing_garbage_in_page_pad", &|b| {
        b[8000] = 0x42;
        recompute_outer_digests(b);
    });
    add_case("truncated_file_length", &|b| {
        b.truncate(8192 - 64);
    });
    add_case("header_sha256_tamper", &|b| {
        b[192] ^= 0x01;
    });
    add_case("body_sha256_tamper", &|b| {
        b[512 + 240] ^= 0x01;
    });
    add_case("source_digest_tamper", &|b| {
        b[264] ^= 0x01;
        recompute_outer_digests(b);
    });
    add_case("account_data_sha256_tamper", &|b| {
        b[2112 + 208] ^= 0x01;
        recompute_outer_digests(b);
    });
    add_case("publication_id_tamper", &|b| {
        b[256 + 224] ^= 0x01;
        recompute_outer_digests(b);
    });
    add_case("key_counts_digest_tamper", &|b| {
        b[1280 + 176] ^= 0x01;
        recompute_outer_digests(b);
    });
    add_case("duplicate_manifest_key", &|b| {
        let k0 = b[1920..1952].to_vec();
        b[1920 + 64..1920 + 96].copy_from_slice(&k0);
        recompute_outer_digests(b);
    });
    add_case("account_key_mismatch", &|b| {
        b[2112] ^= 0x01;
        recompute_outer_digests(b);
    });
    add_case("forged_completion_checks", &|b| {
        b[1284..1288].copy_from_slice(&0x1feu32.to_le_bytes());
        let new_comp_digest = domain_hash("completion", &b[1280..1280 + 512]);
        b[256 + 104..256 + 136].copy_from_slice(&new_comp_digest);
        let new_pub_id = domain_hash("publication", &b[256..256 + 224]);
        b[256 + 224..256 + 256].copy_from_slice(&new_pub_id);
        recompute_outer_digests(b);
    });
    add_case("path_proof_huge_node_count", &|b| {
        let hdr = decode_header(&b[..GEN_HEADER_LEN]).expect("decode header");
        let path_off = hdr.normalization_path_offset as usize;
        let path_len = hdr.normalization_path_len as usize;
        b[240..244].copy_from_slice(&u32::MAX.to_le_bytes());
        b[path_off..path_off + 8].copy_from_slice(&u64::from(u32::MAX).to_le_bytes());
        let new_path_digest = domain_hash("path", &b[path_off..path_off + path_len]);
        let cov_bl: [u8; 32] = b[768 + 128..768 + 160].try_into().expect("bl");
        let pub_map: [u8; 32] = b[256 + 136..256 + 168].try_into().expect("map");
        let mut br_in = [0u8; 96];
        br_in[0..32].copy_from_slice(&cov_bl);
        br_in[32..64].copy_from_slice(&new_path_digest);
        br_in[64..96].copy_from_slice(&pub_map);
        let new_br = domain_hash("baseline-root", &br_in);
        b[1280 + 144..1280 + 176].copy_from_slice(&new_br);
        b[1280 + 432..1280 + 464].copy_from_slice(&new_path_digest);
        let new_comp = domain_hash("completion", &b[1280..1280 + 512]);
        b[256 + 104..256 + 136].copy_from_slice(&new_comp);
        let new_pid = domain_hash("publication", &b[256..256 + 224]);
        b[256 + 224..256 + 256].copy_from_slice(&new_pid);
        recompute_outer_digests(b);
    });

    // Combined-fault precedence cases: header > body > record errors.
    add_case("combined_header_and_body_error", &|b| {
        b[192] ^= 0x01; // header_sha256
        b[516..520].copy_from_slice(&0x03u32.to_le_bytes()); // body + record error
    });
    add_case("combined_body_and_source_flag_error", &|b| {
        b[516..520].copy_from_slice(&0x03u32.to_le_bytes());
    });
    add_case("combined_body_and_account_reserved_error", &|b| {
        b[2112 + 244] = 1;
    });
    add_case("combined_body_and_account_data_sha_error", &|b| {
        b[2112 + 208] ^= 0x01;
    });
    add_case("combined_body_and_non_canonical_offset_error", &|b| {
        let acc2_off = 2112 + 2 * 256;
        b[acc2_off + 80..acc2_off + 88].copy_from_slice(&3584u64.to_le_bytes());
    });
    add_case("combined_body_and_tail_padding_error", &|b| {
        b[8000] = 0x42;
    });

    for (name, buf) in &cases {
        assert_same_decode(name, buf);
    }

    // Explicitly verify precedence invariants on combined faults.
    let header_and_body =
        cases.iter().find(|(n, _)| *n == "combined_header_and_body_error").unwrap();
    assert!(matches!(
        PublicationCodec::decode(&header_and_body.1),
        Err(PublicationError::DigestMismatch { section: "header" })
    ));
    for name in [
        "combined_body_and_source_flag_error",
        "combined_body_and_account_reserved_error",
        "combined_body_and_account_data_sha_error",
        "combined_body_and_non_canonical_offset_error",
        "combined_body_and_tail_padding_error",
    ] {
        let (_, buf) = cases.iter().find(|(n, _)| *n == name).unwrap();
        assert!(
            matches!(
                PublicationCodec::decode(buf),
                Err(PublicationError::DigestMismatch { section: "body" })
            ),
            "{name}: parallel decode must return body DigestMismatch before record error"
        );
    }
}
