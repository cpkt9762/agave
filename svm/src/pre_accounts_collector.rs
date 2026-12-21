pub use agave_geyser_plugin_interface::geyser_plugin_interface::PreAccountEntry;
use {
    crate::{
        account_loader::AccountLoader,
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
        program_ids: &HashSet<Pubkey>,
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
        program_ids: &HashSet<Pubkey>,
    ) {
        let has_matching_program = transaction
            .program_instructions_iter()
            .any(|(program_id, _)| program_ids.contains(program_id));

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
        program_ids: &HashSet<Pubkey>,
    ) {
        if let Some(inner) = self {
            inner.collect_pre_accounts(account_loader, transaction, program_ids)
        }
    }

    fn push_empty(&mut self) {
        if let Some(inner) = self {
            inner.push_empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_account::{AccountSharedData, WritableAccount},
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::Message,
        solana_signer::Signer,
        solana_svm_feature_set::SVMFeatureSet,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
        std::collections::HashMap,
    };

    struct TestCallbacks(HashMap<Pubkey, AccountSharedData>);

    impl AccountLoadCallback for TestCallbacks {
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

        let callbacks = TestCallbacks(HashMap::from([
            (payer.pubkey(), payer_data),
            (target_account, target_data),
            (program_id, program_data),
        ]));
        let features = SVMFeatureSet::all_enabled();
        let mut loader = AccountLoader::new_with_loaded_accounts_capacity(None, &callbacks, &features, 8);

        let matching_tx = make_tx(&payer, program_id, target_account);
        let non_matching_tx = make_tx(&payer, other_program, target_account);
        let program_ids = HashSet::from([program_id]);

        let mut collector = PreAccountsCollector::new_with_transaction_count(2);
        collector.collect_pre_accounts(&mut loader, &matching_tx, &program_ids);
        collector.collect_pre_accounts(&mut loader, &non_matching_tx, &program_ids);
        assert!(collector.lengths_match_expected(2));

        let batches = collector.into_vecs();
        assert_eq!(batches.len(), 2);
        assert!(batches[1].is_empty());

        // Invoked program account must not be captured; non-invoked accounts must carry full metadata.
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
}
