use {
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_status_client_types::{
        EncodedTransaction, UiMessage, UiRawMessage, UiSignature, UiTransaction,
    },
};

pub(crate) fn json_encode_transaction(transaction: &VersionedTransaction) -> EncodedTransaction {
    EncodedTransaction::Json(UiTransaction {
        signatures: UiSignature::encode_signatures(transaction),
        message: UiMessage::Raw(UiRawMessage::from(&transaction.message)),
    })
}
