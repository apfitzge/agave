use {
    crate::transaction_meta::TransactionMeta,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_svm_transaction::{
        svm_message::{SVMMessage, SVMStaticMessage},
        svm_transaction::{SVMStaticTransaction, SVMTransaction},
    },
    solana_transaction::{sanitized::SanitizedTransaction, versioned::VersionedTransaction},
    std::borrow::Cow,
};

pub trait StaticMessageWithMeta: TransactionMeta + SVMStaticMessage {}
impl<T: TransactionMeta + SVMStaticMessage> StaticMessageWithMeta for T {}

pub fn writable_accounts(transaction: &impl SVMMessage) -> impl Iterator<Item = &Pubkey> + Clone {
    transaction
        .account_keys()
        .iter()
        .enumerate()
        .filter_map(|(index, key)| transaction.is_writable(index).then_some(key))
}

/// Signature-based lookup key for a sanitized transaction with a known message hash.
pub fn signature_index_key(
    tx: &(impl SVMStaticTransaction + ?Sized),
    message_hash: &Hash,
) -> Signature {
    match tx.version() {
        solana_transaction::versioned::TransactionVersion::Number(2) => {
            solana_transaction::txid::index_key(message_hash)
        }
        _ => *tx
            .signature()
            .as_ed25519()
            .expect("pre-V2 signatures are Ed25519"),
    }
}

pub trait StaticTransactionWithMeta: TransactionMeta + SVMStaticTransaction {
    /// Key for signature-based transaction lookups and log notifications.
    /// Use the transaction's signatures directly for verification.
    fn index_key(&self) -> Signature {
        signature_index_key(self, self.message_hash())
    }

    /// Required to interact with several legacy interfaces that require
    /// `VersionedTransaction`. This should not be used unless necessary, as it
    /// performs numerous allocations that negatively impact performance.
    fn to_versioned_transaction(&self) -> VersionedTransaction;

    /// Returns the serialized transaction size in bytes.
    /// Runtime metadata is not included.
    fn serialized_size(&self) -> usize;
}

pub trait TransactionWithMeta: StaticTransactionWithMeta + SVMTransaction {
    /// Required to interact with geyser plugins.
    /// This function should not be used except for interacting with geyser.
    /// It may do numerous allocations that negatively impact performance.
    fn as_sanitized_transaction(&self) -> Cow<'_, SanitizedTransaction>;
}
