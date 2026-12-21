pub use agave_geyser_plugin_interface::geyser_plugin_interface::PreAccountEntry;
use {
    crate::{
        account_loader::AccountLoader,
        pre_accounts_derived::PreAccountsDerivationConfig,
        transaction_processing_callback::AccountLoadCallback,
    },
    solana_account::ReadableAccount,
    solana_pubkey::Pubkey,
    solana_svm_transaction::svm_transaction::SVMTransaction,
    std::collections::HashSet,
};

type TxPreAccounts = Vec<PreAccountEntry>;
type BatchPreAccounts = Vec<TxPreAccounts>;

// Trait for operating cleanly over Option<PreAccountsCollector>
pub(crate) trait PreAccountsCollectionRoutines {
    fn collect_pre_accounts<CB: AccountLoadCallback>(
        &mut self,
        account_loader: &mut AccountLoader<CB>,
        transaction: &impl SVMTransaction,
        program_ids: Option<&HashSet<Pubkey>>,
        cpi_program_ids: Option<&HashSet<Pubkey>>,
        derivation: &PreAccountsDerivationConfig,
    );

    fn push_empty(&mut self);
}

#[derive(Debug, Default)]
pub struct PreAccountsCollector {
    pre_accounts: BatchPreAccounts,
}

impl PreAccountsCollector {
    pub(crate) fn new_with_transaction_count(transaction_count: usize) -> Self {
        Self {
            pre_accounts: Vec::with_capacity(transaction_count),
        }
    }

    pub fn into_vecs(self) -> BatchPreAccounts {
        self.pre_accounts
    }

    pub(crate) fn lengths_match_expected(&self, expected_len: usize) -> bool {
        self.pre_accounts.len() == expected_len
    }
}

impl PreAccountsCollectionRoutines for PreAccountsCollector {
    fn collect_pre_accounts<CB: AccountLoadCallback>(
        &mut self,
        account_loader: &mut AccountLoader<CB>,
        transaction: &impl SVMTransaction,
        program_ids: Option<&HashSet<Pubkey>>,
        cpi_program_ids: Option<&HashSet<Pubkey>>,
        derivation: &PreAccountsDerivationConfig,
    ) {
        let has_matching_program = program_ids.is_some_and(|ids| {
            transaction
                .program_instructions_iter()
                .any(|(program_id, _)| ids.contains(program_id))
        }) || cpi_program_ids.is_some_and(|ids| {
            // account_keys includes resolved ALT addresses. Presence is sufficient:
            // this policy deliberately also captures keys not invoked at runtime.
            !ids.is_empty()
                && transaction
                    .account_keys()
                    .iter()
                    .any(|key| ids.contains(key))
        });

        if !has_matching_program {
            self.push_empty();
            return;
        }

        let mut tx_pre_accounts = vec![];
        for (index, key) in transaction.account_keys().iter().enumerate() {
            if !transaction.is_invoked(index)
                && let Some(loaded) = account_loader.load_account(key)
            {
                let account = &loaded.account;
                tx_pre_accounts.push(PreAccountEntry {
                    pubkey: *key,
                    owner: *account.owner(),
                    lamports: account.lamports(),
                    data: account.data().to_vec(),
                    executable: account.executable(),
                    rent_epoch: account.rent_epoch(),
                });
            }
        }

        crate::pre_accounts_derived::append_derived_accounts(
            &*account_loader,
            transaction,
            &mut tx_pre_accounts,
            derivation,
        );
        self.pre_accounts.push(tx_pre_accounts);
    }

    fn push_empty(&mut self) {
        self.pre_accounts.push(vec![]);
    }
}

impl PreAccountsCollectionRoutines for Option<PreAccountsCollector> {
    fn collect_pre_accounts<CB: AccountLoadCallback>(
        &mut self,
        account_loader: &mut AccountLoader<CB>,
        transaction: &impl SVMTransaction,
        program_ids: Option<&HashSet<Pubkey>>,
        cpi_program_ids: Option<&HashSet<Pubkey>>,
        derivation: &PreAccountsDerivationConfig,
    ) {
        if let Some(inner) = self {
            inner.collect_pre_accounts(
                account_loader,
                transaction,
                program_ids,
                cpi_program_ids,
                derivation,
            )
        }
    }

    fn push_empty(&mut self) {
        if let Some(inner) = self {
            inner.push_empty()
        }
    }
}

/// Whether either independently configured snapshot selection policy is active.
pub fn pre_accounts_enabled(
    program_ids: Option<&HashSet<Pubkey>>,
    cpi_program_ids: Option<&HashSet<Pubkey>>,
) -> bool {
    program_ids.is_some_and(|ids| !ids.is_empty())
        || cpi_program_ids.is_some_and(|ids| !ids.is_empty())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_account::{AccountSharedData, WritableAccount},
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::{
            Message, SanitizedMessage,
            v0::{LoadedAddresses, LoadedMessage},
        },
        solana_signature::Signature,
        solana_signer::Signer,
        solana_svm_feature_set::SVMFeatureSet,
        solana_svm_transaction::svm_message::SVMMessage,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
        std::{borrow::Cow, collections::HashMap},
        test_case::test_case,
    };

    struct Callbacks(Pubkey, AccountSharedData);

    impl AccountLoadCallback for Callbacks {
        fn get_account_shared_data(&self, key: &Pubkey) -> Option<AccountSharedData> {
            (*key == self.0).then(|| self.1.clone())
        }
    }

    struct MapCallbacks(HashMap<Pubkey, AccountSharedData>);

    impl AccountLoadCallback for MapCallbacks {
        fn get_account_shared_data(&self, pubkey: &Pubkey) -> Option<AccountSharedData> {
            self.0.get(pubkey).cloned()
        }
    }

    fn make_tx(payer: &Keypair, program_id: Pubkey, account: Pubkey) -> SanitizedTransaction {
        let ix = Instruction::new_with_bytes(
            program_id,
            &[1, 2],
            vec![AccountMeta::new(account, false)],
        );
        let msg = Message::new(&[ix], Some(&payer.pubkey()));
        let tx = Transaction::new_unsigned(msg);
        SanitizedTransaction::from_transaction_for_tests(tx)
    }

    #[test]
    fn test_pre_accounts_collector_matches_invoked_program_and_captures_metadata() {
        let payer = Keypair::new();
        let program_id = Pubkey::new_unique();
        let other_program = Pubkey::new_unique();
        let target_account = Pubkey::new_unique();
        let owner = Pubkey::new_unique();

        let mut target_data = AccountSharedData::new(12_345, 4, &owner);
        target_data.set_data_from_slice(&[9, 8, 7, 6]);
        target_data.set_rent_epoch(77);

        let payer_data = AccountSharedData::new(99_999, 0, &solana_sdk_ids::system_program::id());
        let mut program_data = AccountSharedData::new(1, 2, &solana_sdk_ids::bpf_loader::id());
        program_data.set_executable(true);

        let callbacks = MapCallbacks(HashMap::from([
            (payer.pubkey(), payer_data),
            (target_account, target_data),
            (program_id, program_data),
        ]));
        let features = SVMFeatureSet::all_enabled();
        let mut loader =
            AccountLoader::new_with_loaded_accounts_capacity(None, &callbacks, &features, 8);

        let matching_tx = make_tx(&payer, program_id, target_account);
        let non_matching_tx = make_tx(&payer, other_program, target_account);
        let program_ids = HashSet::from([program_id]);
        let derivation = PreAccountsDerivationConfig::default();

        let mut collector = PreAccountsCollector::new_with_transaction_count(2);
        collector.collect_pre_accounts(&mut loader, &matching_tx, Some(&program_ids), None, &derivation);
        collector.collect_pre_accounts(&mut loader, &non_matching_tx, Some(&program_ids), None, &derivation);
        assert!(collector.lengths_match_expected(2));

        let batches = collector.into_vecs();
        assert_eq!(batches.len(), 2);
        assert!(batches[1].is_empty());

        assert!(!batches[0].iter().any(|e| e.pubkey == program_id));
        let captured = batches[0]
            .iter()
            .find(|e| e.pubkey == target_account)
            .expect("target account must be captured");
        assert_eq!(captured.owner, owner);
        assert_eq!(captured.lamports, 12_345);
        assert_eq!(captured.data, vec![9, 8, 7, 6]);
        assert!(!captured.executable);
        assert_eq!(captured.rent_epoch, 77);
    }

    // The target key is an instruction account, not a top-level program. It need
    // not actually be invoked: account-key presence is precisely the B3 policy.
    #[test_case(false, false, false, false; "default_none")]
    #[test_case(false, false, true, false; "default_empty")]
    #[test_case(true, false, false, true; "top_level_only")]
    #[test_case(false, true, false, true; "cpi_only")]
    #[test_case(true, true, false, true; "both_policies_dedup")]
    fn test_pre_accounts_cpi_policy_selection(
        top: bool,
        cpi: bool,
        empty: bool,
        expected: bool,
    ) {
        let payer = Pubkey::new_unique();
        let outer = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let instruction = Instruction::new_with_bytes(
            outer,
            &[],
            vec![AccountMeta::new_readonly(target, false)],
        );
        let transaction = SanitizedTransaction::from_transaction_for_tests(
            Transaction::new_unsigned(Message::new(&[instruction], Some(&payer))),
        );
        let mut account = AccountSharedData::new(100, 3, &outer);
        account.set_data_from_slice(&[1, 2, 3]);
        let callbacks = Callbacks(payer, account.clone());
        let features = SVMFeatureSet::default();
        let mut loader =
            AccountLoader::new_with_loaded_accounts_capacity(None, &callbacks, &features, 3);
        let top_ids = HashSet::from([outer]);
        let cpi_ids = if empty {
            HashSet::new()
        } else {
            HashSet::from([target])
        };
        let mut collector = PreAccountsCollector::new_with_transaction_count(2);
        collector.collect_pre_accounts(
            &mut loader,
            &transaction,
            top.then_some(&top_ids),
            (cpi || empty).then_some(&cpi_ids),
            &PreAccountsDerivationConfig::default(),
        );
        // An unregistered key never matches and must still append an empty vec.
        let other_ids = HashSet::from([Pubkey::new_unique()]);
        collector.collect_pre_accounts(
            &mut loader,
            &transaction,
            None,
            Some(&other_ids),
            &PreAccountsDerivationConfig::default(),
        );
        let snapshots = collector.into_vecs();
        assert_eq!(snapshots.len(), 2);
        assert!(snapshots[1].is_empty());
        assert_eq!(snapshots[0].len(), usize::from(expected));
        if expected {
            let entry = &snapshots[0][0];
            assert_eq!(entry.pubkey, payer);
            assert_eq!(entry.owner, *account.owner());
            assert_eq!(entry.lamports, account.lamports());
            assert_eq!(entry.data, account.data());
            assert_eq!(entry.executable, account.executable());
            assert_eq!(entry.rent_epoch, account.rent_epoch());
        }
    }

    #[test]
    fn test_pre_accounts_cpi_alt_loaded_key() {
        let payer = Pubkey::new_unique();
        let outer = Pubkey::new_unique();
        let target = Pubkey::new_unique();
        let message = SanitizedMessage::V0(LoadedMessage {
            message: Cow::Owned(solana_message::v0::Message {
                header: solana_message::MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![payer, outer],
                recent_blockhash: Hash::default(),
                instructions: vec![solana_message::compiled_instruction::CompiledInstruction {
                    program_id_index: 1,
                    accounts: vec![2],
                    data: vec![],
                }],
                address_table_lookups: vec![solana_message::v0::MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: vec![],
                    readonly_indexes: vec![0],
                }],
            }),
            loaded_addresses: Cow::Owned(LoadedAddresses {
                writable: vec![],
                readonly: vec![target],
            }),
            is_writable_account_cache: vec![true, false, false],
        });
        let transaction = SanitizedTransaction::try_new_from_fields(
            message,
            Hash::default(),
            false,
            vec![Signature::default()],
        )
        .expect("valid resolved v0 transaction");
        assert!(
            !transaction
                .message()
                .static_account_keys()
                .contains(&target)
        );
        assert!(transaction.account_keys().iter().any(|key| key == &target));
        let callbacks = Callbacks(payer, AccountSharedData::new(42, 0, &outer));
        let features = SVMFeatureSet::default();
        let mut loader =
            AccountLoader::new_with_loaded_accounts_capacity(None, &callbacks, &features, 3);
        let mut collector = PreAccountsCollector::new_with_transaction_count(1);
        collector.collect_pre_accounts(
            &mut loader,
            &transaction,
            None,
            Some(&HashSet::from([target])),
            &PreAccountsDerivationConfig::default(),
        );
        assert_eq!(collector.into_vecs()[0][0].lamports, 42);
    }

    #[test_case(false, false, false; "neither")]
    #[test_case(true, false, true; "top_only")]
    #[test_case(false, true, true; "cpi_only")]
    #[test_case(true, true, true; "both")]
    fn test_pre_accounts_cpi_enablement(top: bool, cpi: bool, expected: bool) {
        let ids = HashSet::from([Pubkey::new_unique()]);
        assert_eq!(
            pre_accounts_enabled(top.then_some(&ids), cpi.then_some(&ids)),
            expected
        );
        assert!(!pre_accounts_enabled(
            Some(&HashSet::new()),
            Some(&HashSet::new())
        ));
    }
}
