#![cfg(feature = "agave-unstable-api")]
#![allow(clippy::arithmetic_side_effects)]

pub use {
    crate::extract_memos::extract_and_fmt_memos,
    solana_reward_info::RewardType,
    solana_transaction_status_client_types::{
        ConfirmedTransactionStatusWithSignature, EncodeError, EncodedConfirmedBlock,
        EncodedConfirmedTransactionWithStatusMeta, EncodedTransaction,
        EncodedTransactionWithStatusMeta, InnerInstruction, InnerInstructions, Reward, Rewards,
        TransactionBinaryEncoding, TransactionConfirmationStatus, TransactionDetails,
        TransactionStatus, TransactionStatusMeta, TransactionTokenBalance, UiAccountsList,
        UiAddressTableLookup, UiCompiledInstruction, UiConfirmedBlock, UiInnerInstructions,
        UiInstruction, UiLoadedAddresses, UiMessage, UiParsedInstruction, UiParsedMessage,
        UiPartiallyDecodedInstruction, UiRawMessage, UiReturnDataEncoding, UiSignature,
        UiTransaction, UiTransactionEncoding, UiTransactionReturnData, UiTransactionStatusMeta,
        UiTransactionTokenBalance, encode_transaction_id, option_serializer,
    },
};
use {
    crate::{
        option_serializer::OptionSerializer,
        parse_accounts::{
            parse_legacy_message_accounts, parse_v0_message_accounts, parse_v1_message_accounts,
        },
        parse_instruction::parse,
    },
    agave_reserved_account_keys::ReservedAccountKeys,
    base64::{Engine, prelude::BASE64_STANDARD},
    serde::{Deserialize, Serialize},
    solana_clock::{Slot, UnixTimestamp},
    solana_entry::block_component::VersionedBlockMarker,
    solana_hash::Hash,
    solana_instruction::TRANSACTION_LEVEL_STACK_HEIGHT,
    solana_message::{
        AccountKeys, Message, VersionedMessage,
        compiled_instruction::CompiledInstruction,
        v0::{self, LoadedAddresses, LoadedMessage},
    },
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    solana_transaction::{
        Transaction,
        versioned::{TransactionVersion, VersionedTransaction},
    },
    solana_transaction_error::TransactionError,
    solana_transaction_status_client_types::{UiTransactionConfig, base58},
    std::collections::HashSet,
    thiserror::Error,
};

pub mod extract_memos;
pub mod parse_accounts;
pub mod parse_address_lookup_table;
pub mod parse_associated_token;
pub mod parse_bpf_loader;
pub mod parse_instruction;
pub mod parse_stake;
pub mod parse_system;
pub mod parse_token;
pub mod parse_vote;
pub mod token_balances;

fn serialize_versioned_transaction(transaction: &VersionedTransaction) -> Vec<u8> {
    wincode::serialize(transaction).expect("serialize versioned transaction")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockEncodingOptions {
    pub transaction_details: TransactionDetails,
    pub show_rewards: bool,
    pub max_supported_transaction_version: Option<u8>,
    pub omit_signatures: bool,
}

/// Represents types that can be encoded into one of several encoding formats
pub trait Encodable {
    type Encoded;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded;
}

/// Represents types that can be encoded into one of several encoding formats
pub trait EncodableWithMeta {
    type Encoded;
    fn encode_with_meta(
        &self,
        encoding: UiTransactionEncoding,
        meta: &TransactionStatusMeta,
    ) -> Self::Encoded;
}

trait JsonAccounts {
    type Encoded;
    fn build_json_accounts(&self) -> Self::Encoded;
}

fn make_ui_partially_decoded_instruction(
    instruction: &CompiledInstruction,
    account_keys: &AccountKeys,
    stack_height: Option<u32>,
) -> UiPartiallyDecodedInstruction {
    UiPartiallyDecodedInstruction {
        program_id: account_keys[instruction.program_id_index as usize].to_string(),
        accounts: instruction
            .accounts
            .iter()
            .map(|&i| account_keys[i as usize].to_string())
            .collect(),
        data: base58::encode(&instruction.data),
        stack_height,
    }
}

pub fn parse_ui_instruction(
    instruction: &CompiledInstruction,
    account_keys: &AccountKeys,
    stack_height: Option<u32>,
) -> UiInstruction {
    let program_id = &account_keys[instruction.program_id_index as usize];
    if let Ok(parsed_instruction) = parse(program_id, instruction, account_keys, stack_height) {
        UiInstruction::Parsed(UiParsedInstruction::Parsed(parsed_instruction))
    } else {
        UiInstruction::Parsed(UiParsedInstruction::PartiallyDecoded(
            make_ui_partially_decoded_instruction(instruction, account_keys, stack_height),
        ))
    }
}

/// Maps a list of inner instructions from `solana_sdk` into a list of this
/// crate's representation of inner instructions (with instruction indices).
pub fn map_inner_instructions(
    inner_instructions: solana_message::inner_instruction::InnerInstructionsList,
) -> impl Iterator<Item = InnerInstructions> {
    inner_instructions
        .into_iter()
        .enumerate()
        .map(|(index, instructions)| InnerInstructions {
            index: index as u8,
            instructions: instructions
                .into_iter()
                .map(|info| InnerInstruction {
                    stack_height: Some(u32::from(info.stack_height)),
                    instruction: info.instruction,
                })
                .collect(),
        })
        .filter(|i| !i.instructions.is_empty())
}

pub fn parse_ui_inner_instructions(
    inner_instructions: InnerInstructions,
    account_keys: &AccountKeys,
) -> UiInnerInstructions {
    UiInnerInstructions {
        index: inner_instructions.index,
        instructions: inner_instructions
            .instructions
            .iter()
            .map(
                |InnerInstruction {
                     instruction: ix,
                     stack_height,
                 }| { parse_ui_instruction(ix, account_keys, *stack_height) },
            )
            .collect(),
    }
}

fn build_simple_ui_transaction_status_meta(
    meta: TransactionStatusMeta,
    show_rewards: bool,
) -> UiTransactionStatusMeta {
    UiTransactionStatusMeta {
        err: meta.status.clone().map_err(Into::into).err(),
        status: meta.status.map_err(Into::into),
        fee: meta.fee,
        pre_balances: meta.pre_balances,
        post_balances: meta.post_balances,
        inner_instructions: OptionSerializer::Skip,
        log_messages: OptionSerializer::Skip,
        pre_token_balances: meta
            .pre_token_balances
            .map(|balance| balance.into_iter().map(Into::into).collect())
            .into(),
        post_token_balances: meta
            .post_token_balances
            .map(|balance| balance.into_iter().map(Into::into).collect())
            .into(),
        rewards: if show_rewards {
            meta.rewards.into()
        } else {
            OptionSerializer::Skip
        },
        loaded_addresses: OptionSerializer::Skip,
        return_data: OptionSerializer::Skip,
        compute_units_consumed: OptionSerializer::Skip,
        cost_units: OptionSerializer::Skip,
        loaded_accounts_data_size: OptionSerializer::Skip,
    }
}

fn parse_ui_transaction_status_meta(
    meta: TransactionStatusMeta,
    static_keys: &[Pubkey],
    show_rewards: bool,
) -> UiTransactionStatusMeta {
    let account_keys = AccountKeys::new(static_keys, Some(&meta.loaded_addresses));
    UiTransactionStatusMeta {
        err: meta.status.clone().map_err(Into::into).err(),
        status: meta.status.map_err(Into::into),
        fee: meta.fee,
        pre_balances: meta.pre_balances,
        post_balances: meta.post_balances,
        inner_instructions: meta
            .inner_instructions
            .map(|ixs| {
                ixs.into_iter()
                    .map(|ix| parse_ui_inner_instructions(ix, &account_keys))
                    .collect()
            })
            .into(),
        log_messages: meta.log_messages.into(),
        pre_token_balances: meta
            .pre_token_balances
            .map(|balance| balance.into_iter().map(Into::into).collect())
            .into(),
        post_token_balances: meta
            .post_token_balances
            .map(|balance| balance.into_iter().map(Into::into).collect())
            .into(),
        rewards: if show_rewards { meta.rewards } else { None }.into(),
        loaded_addresses: OptionSerializer::Skip,
        return_data: OptionSerializer::or_skip(
            meta.return_data.map(|return_data| return_data.into()),
        ),
        compute_units_consumed: OptionSerializer::or_skip(meta.compute_units_consumed),
        cost_units: OptionSerializer::or_skip(meta.cost_units),
        loaded_accounts_data_size: OptionSerializer::or_skip(meta.loaded_accounts_data_size),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewardsAndNumPartitions {
    pub rewards: Rewards,
    pub num_partitions: Option<u64>,
}

#[derive(Debug, Error)]
pub enum ConvertBlockError {
    #[error("transactions missing after converted, before: {0}, after: {1}")]
    TransactionsMissing(usize, usize),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConfirmedBlock {
    pub previous_blockhash: String,
    pub blockhash: String,
    pub parent_slot: Slot,
    pub transactions: Vec<TransactionWithStatusMeta>,
    pub rewards: Rewards,
    pub num_partitions: Option<u64>,
    pub block_time: Option<UnixTimestamp>,
    pub block_height: Option<u64>,
}

// Confirmed block with type guarantees that transaction metadata
// is always present. Used for uploading to BigTable.
#[derive(Clone, Debug, PartialEq)]
pub struct VersionedConfirmedBlock {
    pub previous_blockhash: String,
    pub blockhash: String,
    pub parent_slot: Slot,
    pub transactions: Vec<VersionedTransactionWithStatusMeta>,
    pub rewards: Rewards,
    pub num_partitions: Option<u64>,
    pub block_time: Option<UnixTimestamp>,
    pub block_height: Option<u64>,
}

impl From<VersionedConfirmedBlock> for ConfirmedBlock {
    fn from(block: VersionedConfirmedBlock) -> Self {
        Self {
            previous_blockhash: block.previous_blockhash,
            blockhash: block.blockhash,
            parent_slot: block.parent_slot,
            transactions: block
                .transactions
                .into_iter()
                .map(TransactionWithStatusMeta::Complete)
                .collect(),
            rewards: block.rewards,
            num_partitions: block.num_partitions,
            block_time: block.block_time,
            block_height: block.block_height,
        }
    }
}

impl TryFrom<ConfirmedBlock> for VersionedConfirmedBlock {
    type Error = ConvertBlockError;

    fn try_from(block: ConfirmedBlock) -> Result<Self, Self::Error> {
        let expected_transaction_count = block.transactions.len();

        let txs: Vec<_> = block
            .transactions
            .into_iter()
            .filter_map(|tx| match tx {
                TransactionWithStatusMeta::MissingMetadata(_) => None,
                TransactionWithStatusMeta::Complete(tx) => Some(tx),
            })
            .collect();

        if txs.len() != expected_transaction_count {
            return Err(ConvertBlockError::TransactionsMissing(
                expected_transaction_count,
                txs.len(),
            ));
        }

        Ok(Self {
            previous_blockhash: block.previous_blockhash,
            blockhash: block.blockhash,
            parent_slot: block.parent_slot,
            transactions: txs,
            rewards: block.rewards,
            num_partitions: block.num_partitions,
            block_time: block.block_time,
            block_height: block.block_height,
        })
    }
}

impl ConfirmedBlock {
    pub fn encode_with_options(
        self,
        encoding: UiTransactionEncoding,
        options: BlockEncodingOptions,
    ) -> Result<UiConfirmedBlock, EncodeError> {
        let (transactions, signatures, transaction_ids) = match options.transaction_details {
            TransactionDetails::Full => (
                Some(
                    self.transactions
                        .into_iter()
                        .map(|tx_with_meta| {
                            tx_with_meta.encode_with_omit_signatures(
                                encoding,
                                options.max_supported_transaction_version,
                                options.show_rewards,
                                options.omit_signatures,
                            )
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                ),
                None,
                None,
            ),
            TransactionDetails::Signatures => (
                None,
                Some(
                    self.transactions
                        .into_iter()
                        .map(|tx_with_meta| tx_with_meta.transaction_signature().to_string())
                        .collect(),
                ),
                None,
            ),
            TransactionDetails::Ids => (
                None,
                None,
                Some(
                    self.transactions
                        .into_iter()
                        .map(|tx| encode_transaction_id(&tx.transaction_signature()))
                        .collect(),
                ),
            ),
            TransactionDetails::None => (None, None, None),
            TransactionDetails::Accounts => (
                Some(
                    self.transactions
                        .into_iter()
                        .map(|tx_with_meta| {
                            tx_with_meta.build_json_accounts_with_omit_signatures(
                                options.max_supported_transaction_version,
                                options.show_rewards,
                                options.omit_signatures,
                            )
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                ),
                None,
                None,
            ),
        };
        Ok(UiConfirmedBlock {
            previous_blockhash: self.previous_blockhash,
            blockhash: self.blockhash,
            parent_slot: self.parent_slot,
            transactions,
            signatures,
            transaction_ids,
            rewards: if options.show_rewards {
                Some(self.rewards)
            } else {
                None
            },
            num_reward_partitions: self.num_partitions,
            block_time: self.block_time,
            block_height: self.block_height,
        })
    }
}

// Confirmed block with type guarantees that transaction metadata is always
// present, as well as the entry data and block markers needed to
// cryptographically verify the block. Used for uploading to BigTable.
pub struct VersionedConfirmedBlockWithSplitComponents {
    pub block: VersionedConfirmedBlock,
    pub entries: Vec<EntrySummary>,
    pub markers: Vec<VersionedBlockMarker>,
}

// Data needed to reconstruct an Entry, given an ordered list of transactions in
// a block. Used for uploading to BigTable.
#[derive(Clone, Copy)]
pub struct EntrySummary {
    pub num_hashes: u64,
    pub hash: Hash,
    pub num_transactions: u64,
    pub starting_transaction_index: usize,
}

#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum TransactionWithStatusMeta {
    // Very old transactions may be missing metadata
    MissingMetadata(Transaction),
    // Versioned stored transaction always have metadata
    Complete(VersionedTransactionWithStatusMeta),
}

#[derive(Clone, Debug, PartialEq)]
pub struct VersionedTransactionWithStatusMeta {
    pub transaction: VersionedTransaction,
    pub meta: TransactionStatusMeta,
}

impl TransactionWithStatusMeta {
    pub fn get_status_meta(&self) -> Option<TransactionStatusMeta> {
        match self {
            Self::MissingMetadata(_) => None,
            Self::Complete(tx_with_meta) => Some(tx_with_meta.meta.clone()),
        }
    }

    pub fn get_transaction(&self) -> VersionedTransaction {
        match self {
            Self::MissingMetadata(transaction) => VersionedTransaction::from(transaction.clone()),
            Self::Complete(tx_with_meta) => tx_with_meta.transaction.clone(),
        }
    }

    pub fn transaction_signature(&self) -> Signature {
        match self {
            Self::MissingMetadata(transaction) => transaction.signatures[0],
            Self::Complete(VersionedTransactionWithStatusMeta { transaction, .. }) => transaction
                .index_key()
                .expect("committed transaction has an index key"),
        }
    }

    pub fn encode(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        self.encode_with_omit_signatures(
            encoding,
            max_supported_transaction_version,
            show_rewards,
            false,
        )
    }

    pub fn encode_with_omit_signatures(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
        omit_signatures: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        match self {
            Self::MissingMetadata(ref transaction) => {
                let mut encoded = transaction.encode(encoding);
                if omit_signatures
                    && let EncodedTransaction::Json(ref mut ui_tx) = encoded
                {
                    ui_tx.signatures.clear();
                }
                Ok(EncodedTransactionWithStatusMeta {
                    version: None,
                    transaction_id: transaction.signatures.first().map(encode_transaction_id),
                    transaction: encoded,
                    meta: None,
                })
            }
            Self::Complete(tx_with_meta) => tx_with_meta.encode_with_omit_signatures(
                encoding,
                max_supported_transaction_version,
                show_rewards,
                omit_signatures,
            ),
        }
    }

    pub fn account_keys(&self) -> AccountKeys<'_> {
        match self {
            Self::MissingMetadata(tx) => AccountKeys::new(&tx.message.account_keys, None),
            Self::Complete(tx_with_meta) => tx_with_meta.account_keys(),
        }
    }

    #[cfg(test)]
    fn build_json_accounts(
        self,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        self.build_json_accounts_with_omit_signatures(
            max_supported_transaction_version,
            show_rewards,
            false,
        )
    }

    fn build_json_accounts_with_omit_signatures(
        self,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
        omit_signatures: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        match self {
            Self::MissingMetadata(ref transaction) => {
                let mut encoded = transaction.build_json_accounts();
                if omit_signatures
                    && let EncodedTransaction::Accounts(ref mut accounts_list) = encoded
                {
                    accounts_list.signatures.clear();
                }
                Ok(EncodedTransactionWithStatusMeta {
                    version: None,
                    transaction_id: None,
                    transaction: encoded,
                    meta: None,
                })
            }
            Self::Complete(tx_with_meta) => tx_with_meta
                .build_json_accounts_with_omit_signatures(
                    max_supported_transaction_version,
                    show_rewards,
                    omit_signatures,
                ),
        }
    }
}

impl VersionedTransactionWithStatusMeta {
    fn validate_version(
        &self,
        max_supported_transaction_version: Option<u8>,
    ) -> Result<Option<TransactionVersion>, EncodeError> {
        match (
            max_supported_transaction_version,
            self.transaction.version(),
        ) {
            // Set to none because old clients can't handle this field
            (None, TransactionVersion::LEGACY) => Ok(None),
            (None, TransactionVersion::Number(version)) => {
                Err(EncodeError::UnsupportedTransactionVersion(version))
            }
            (Some(_), TransactionVersion::LEGACY) => Ok(Some(TransactionVersion::LEGACY)),
            (Some(max_version), TransactionVersion::Number(version)) => {
                if version <= max_version {
                    Ok(Some(TransactionVersion::Number(version)))
                } else {
                    Err(EncodeError::UnsupportedTransactionVersion(version))
                }
            }
        }
    }

    pub fn encode(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        self.encode_with_omit_signatures(
            encoding,
            max_supported_transaction_version,
            show_rewards,
            false,
        )
    }

    pub fn encode_with_omit_signatures(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
        omit_signatures: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        let version = self.validate_version(max_supported_transaction_version)?;

        Ok(EncodedTransactionWithStatusMeta {
            transaction_id: self
                .transaction
                .index_key()
                .map(|key| encode_transaction_id(&key)),
            transaction: encode_versioned_transaction_with_meta(
                &self.transaction,
                encoding,
                &self.meta,
                omit_signatures,
            ),
            meta: Some(match encoding {
                UiTransactionEncoding::JsonParsed => parse_ui_transaction_status_meta(
                    self.meta,
                    self.transaction.message.static_account_keys(),
                    show_rewards,
                ),
                _ => {
                    let mut meta = UiTransactionStatusMeta::from(self.meta);
                    if !show_rewards {
                        meta.rewards = OptionSerializer::None;
                    }
                    meta
                }
            }),
            version,
        })
    }

    pub fn account_keys(&self) -> AccountKeys<'_> {
        AccountKeys::new(
            self.transaction.message.static_account_keys(),
            Some(&self.meta.loaded_addresses),
        )
    }

    fn build_json_accounts_with_omit_signatures(
        self,
        max_supported_transaction_version: Option<u8>,
        show_rewards: bool,
        omit_signatures: bool,
    ) -> Result<EncodedTransactionWithStatusMeta, EncodeError> {
        let version = self.validate_version(max_supported_transaction_version)?;
        let reserved_account_keys = ReservedAccountKeys::new_all_activated();

        let account_keys = match &self.transaction.message {
            VersionedMessage::Legacy(message) => parse_legacy_message_accounts(message),
            VersionedMessage::V0(message) => {
                let loaded_message = LoadedMessage::new_borrowed(
                    message,
                    &self.meta.loaded_addresses,
                    &reserved_account_keys.active,
                );
                parse_v0_message_accounts(&loaded_message)
            }
            VersionedMessage::V1(message) | VersionedMessage::V2(message) => {
                parse_v1_message_accounts(message)
            }
        };

        let signatures = if omit_signatures {
            encode_omitted_signatures(&self.transaction)
        } else {
            UiSignature::encode_signatures(&self.transaction)
        };

        Ok(EncodedTransactionWithStatusMeta {
            transaction_id: None,
            transaction: EncodedTransaction::Accounts(UiAccountsList {
                signatures,
                account_keys,
            }),
            meta: Some(build_simple_ui_transaction_status_meta(
                self.meta,
                show_rewards,
            )),
            version,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmedTransactionWithStatusMeta {
    pub slot: Slot,
    pub tx_with_meta: TransactionWithStatusMeta,
    pub block_time: Option<UnixTimestamp>,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VersionedConfirmedTransactionWithStatusMeta {
    pub slot: Slot,
    pub tx_with_meta: VersionedTransactionWithStatusMeta,
    pub block_time: Option<UnixTimestamp>,
}

impl ConfirmedTransactionWithStatusMeta {
    pub fn encode(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
    ) -> Result<EncodedConfirmedTransactionWithStatusMeta, EncodeError> {
        self.encode_with_omit_signatures(encoding, max_supported_transaction_version, false)
    }

    pub fn encode_with_omit_signatures(
        self,
        encoding: UiTransactionEncoding,
        max_supported_transaction_version: Option<u8>,
        omit_signatures: bool,
    ) -> Result<EncodedConfirmedTransactionWithStatusMeta, EncodeError> {
        Ok(EncodedConfirmedTransactionWithStatusMeta {
            slot: self.slot,
            transaction: self.tx_with_meta.encode_with_omit_signatures(
                encoding,
                max_supported_transaction_version,
                true,
                omit_signatures,
            )?,
            block_time: self.block_time,
            transaction_index: Some(self.index),
        })
    }

    pub fn get_transaction(&self) -> VersionedTransaction {
        self.tx_with_meta.get_transaction()
    }
}

fn encode_omitted_signatures(transaction: &VersionedTransaction) -> Vec<UiSignature> {
    match &transaction.message {
        VersionedMessage::V2(_) => transaction
            .index_key()
            .map(|key| vec![UiSignature::Legacy(encode_transaction_id(&key))])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn encode_versioned_transaction_with_meta(
    transaction: &VersionedTransaction,
    encoding: UiTransactionEncoding,
    meta: &TransactionStatusMeta,
    omit_signatures: bool,
) -> EncodedTransaction {
    let encode_sigs = || {
        if omit_signatures {
            encode_omitted_signatures(transaction)
        } else {
            UiSignature::encode_signatures(transaction)
        }
    };
    match encoding {
        UiTransactionEncoding::Binary => EncodedTransaction::LegacyBinary(
            bs58::encode(serialize_versioned_transaction(transaction)).into_string(),
        ),
        UiTransactionEncoding::Base58 => EncodedTransaction::Binary(
            bs58::encode(serialize_versioned_transaction(transaction)).into_string(),
            TransactionBinaryEncoding::Base58,
        ),
        UiTransactionEncoding::Base64 => EncodedTransaction::Binary(
            BASE64_STANDARD.encode(serialize_versioned_transaction(transaction)),
            TransactionBinaryEncoding::Base64,
        ),
        UiTransactionEncoding::Json => EncodedTransaction::Json(UiTransaction {
            signatures: encode_sigs(),
            message: UiMessage::Raw(UiRawMessage::from(&transaction.message)),
        }),
        UiTransactionEncoding::JsonParsed => EncodedTransaction::Json(UiTransaction {
            signatures: encode_sigs(),
            message: match &transaction.message {
                VersionedMessage::Legacy(message) => {
                    message.encode(UiTransactionEncoding::JsonParsed)
                }
                VersionedMessage::V0(message) => {
                    message.encode_with_meta(UiTransactionEncoding::JsonParsed, meta)
                }
                VersionedMessage::V1(message) | VersionedMessage::V2(message) => {
                    message.encode(UiTransactionEncoding::JsonParsed)
                }
            },
        }),
    }
}

impl EncodableWithMeta for VersionedTransaction {
    type Encoded = EncodedTransaction;
    fn encode_with_meta(
        &self,
        encoding: UiTransactionEncoding,
        meta: &TransactionStatusMeta,
    ) -> Self::Encoded {
        encode_versioned_transaction_with_meta(self, encoding, meta, false)
    }
}

impl Encodable for VersionedTransaction {
    type Encoded = EncodedTransaction;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded {
        match encoding {
            UiTransactionEncoding::Binary => EncodedTransaction::LegacyBinary(
                bs58::encode(serialize_versioned_transaction(self)).into_string(),
            ),
            UiTransactionEncoding::Base58 => EncodedTransaction::Binary(
                bs58::encode(serialize_versioned_transaction(self)).into_string(),
                TransactionBinaryEncoding::Base58,
            ),
            UiTransactionEncoding::Base64 => EncodedTransaction::Binary(
                BASE64_STANDARD.encode(serialize_versioned_transaction(self)),
                TransactionBinaryEncoding::Base64,
            ),
            UiTransactionEncoding::Json | UiTransactionEncoding::JsonParsed => {
                EncodedTransaction::Json(UiTransaction {
                    signatures: UiSignature::encode_signatures(self),
                    message: match &self.message {
                        VersionedMessage::Legacy(message) => {
                            message.encode(UiTransactionEncoding::JsonParsed)
                        }
                        VersionedMessage::V0(message) => {
                            message.encode(UiTransactionEncoding::JsonParsed)
                        }
                        VersionedMessage::V1(message) | VersionedMessage::V2(message) => {
                            message.encode(UiTransactionEncoding::JsonParsed)
                        }
                    },
                })
            }
        }
    }
}

impl Encodable for Transaction {
    type Encoded = EncodedTransaction;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded {
        match encoding {
            UiTransactionEncoding::Binary => EncodedTransaction::LegacyBinary(
                bs58::encode(wincode::serialize(self).unwrap()).into_string(),
            ),
            UiTransactionEncoding::Base58 => EncodedTransaction::Binary(
                bs58::encode(wincode::serialize(self).unwrap()).into_string(),
                TransactionBinaryEncoding::Base58,
            ),
            UiTransactionEncoding::Base64 => EncodedTransaction::Binary(
                BASE64_STANDARD.encode(wincode::serialize(self).unwrap()),
                TransactionBinaryEncoding::Base64,
            ),
            UiTransactionEncoding::Json | UiTransactionEncoding::JsonParsed => {
                EncodedTransaction::Json(UiTransaction {
                    signatures: self
                        .signatures
                        .iter()
                        .map(|sig| UiSignature::Legacy(sig.to_string()))
                        .collect(),
                    message: self.message.encode(encoding),
                })
            }
        }
    }
}

impl JsonAccounts for Transaction {
    type Encoded = EncodedTransaction;
    fn build_json_accounts(&self) -> Self::Encoded {
        EncodedTransaction::Accounts(UiAccountsList {
            signatures: self
                .signatures
                .iter()
                .map(|sig| UiSignature::Legacy(sig.to_string()))
                .collect(),
            account_keys: parse_legacy_message_accounts(&self.message),
        })
    }
}

impl Encodable for Message {
    type Encoded = UiMessage;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded {
        if encoding == UiTransactionEncoding::JsonParsed {
            let account_keys = AccountKeys::new(&self.account_keys, None);
            UiMessage::Parsed(UiParsedMessage {
                account_keys: parse_legacy_message_accounts(self),
                recent_blockhash: self.recent_blockhash.to_string(),
                instructions: self
                    .instructions
                    .iter()
                    .map(|instruction| {
                        parse_ui_instruction(
                            instruction,
                            &account_keys,
                            Some(TRANSACTION_LEVEL_STACK_HEIGHT as u32),
                        )
                    })
                    .collect(),
                address_table_lookups: None,
                transaction_config: None,
            })
        } else {
            UiMessage::Raw(UiRawMessage::from(self))
        }
    }
}

impl Encodable for v0::Message {
    type Encoded = UiMessage;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded {
        if encoding == UiTransactionEncoding::JsonParsed {
            let account_keys = AccountKeys::new(&self.account_keys, None);
            let loaded_addresses = LoadedAddresses::default();
            let loaded_message =
                LoadedMessage::new_borrowed(self, &loaded_addresses, &HashSet::new());
            UiMessage::Parsed(UiParsedMessage {
                account_keys: parse_v0_message_accounts(&loaded_message),
                recent_blockhash: self.recent_blockhash.to_string(),
                instructions: self
                    .instructions
                    .iter()
                    .map(|instruction| {
                        parse_ui_instruction(
                            instruction,
                            &account_keys,
                            Some(TRANSACTION_LEVEL_STACK_HEIGHT as u32),
                        )
                    })
                    .collect(),
                address_table_lookups: None,
                transaction_config: None,
            })
        } else {
            UiMessage::Raw(UiRawMessage::from(self))
        }
    }
}

impl EncodableWithMeta for v0::Message {
    type Encoded = UiMessage;
    fn encode_with_meta(
        &self,
        encoding: UiTransactionEncoding,
        meta: &TransactionStatusMeta,
    ) -> Self::Encoded {
        if encoding == UiTransactionEncoding::JsonParsed {
            let reserved_account_keys = ReservedAccountKeys::new_all_activated();
            let account_keys = AccountKeys::new(&self.account_keys, Some(&meta.loaded_addresses));
            let loaded_message = LoadedMessage::new_borrowed(
                self,
                &meta.loaded_addresses,
                &reserved_account_keys.active,
            );
            UiMessage::Parsed(UiParsedMessage {
                account_keys: parse_v0_message_accounts(&loaded_message),
                recent_blockhash: self.recent_blockhash.to_string(),
                instructions: self
                    .instructions
                    .iter()
                    .map(|instruction| {
                        parse_ui_instruction(
                            instruction,
                            &account_keys,
                            Some(TRANSACTION_LEVEL_STACK_HEIGHT as u32),
                        )
                    })
                    .collect(),
                address_table_lookups: Some(
                    self.address_table_lookups.iter().map(Into::into).collect(),
                ),
                transaction_config: None,
            })
        } else {
            UiMessage::Raw(UiRawMessage::from(self))
        }
    }
}

impl Encodable for solana_message::v1::Message {
    type Encoded = UiMessage;
    fn encode(&self, encoding: UiTransactionEncoding) -> Self::Encoded {
        if encoding == UiTransactionEncoding::JsonParsed {
            let account_keys = AccountKeys::new(&self.account_keys, None);
            UiMessage::Parsed(UiParsedMessage {
                account_keys: parse_v1_message_accounts(self),
                recent_blockhash: self.lifetime_specifier.to_string(),
                instructions: self
                    .instructions
                    .iter()
                    .map(|instruction| {
                        parse_ui_instruction(
                            instruction,
                            &account_keys,
                            Some(TRANSACTION_LEVEL_STACK_HEIGHT as u32),
                        )
                    })
                    .collect(),
                address_table_lookups: None,
                transaction_config: Some(UiTransactionConfig::from(&self.config)),
            })
        } else {
            UiMessage::Raw(UiRawMessage::from(self))
        }
    }
}

// A serialized `Vec<TransactionByAddrInfo>` is stored in the `tx-by-addr` table.  The row keys are
// the one's compliment of the slot so that rows may be listed in reverse order
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionByAddrInfo {
    pub signature: Signature,          // The transaction signature
    pub err: Option<TransactionError>, // None if the transaction executed successfully
    pub index: u32,                    // Where the transaction is located in the block
    pub memo: Option<String>,          // Transaction memo
    pub block_time: Option<UnixTimestamp>,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_ui_transaction_status_meta_ctors_serialization() {
        let meta = TransactionStatusMeta {
            status: Ok(()),
            fee: 1234,
            pre_balances: vec![1, 2, 3],
            post_balances: vec![4, 5, 6],
            inner_instructions: None,
            log_messages: None,
            pre_token_balances: None,
            post_token_balances: None,
            rewards: None,
            loaded_addresses: LoadedAddresses {
                writable: vec![],
                readonly: vec![],
            },
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
            loaded_accounts_data_size: None,
        };
        #[rustfmt::skip]
        let expected_json_output_value: serde_json::Value = serde_json::from_str(
            "{\
             \"err\":null,\
             \"status\":{\"Ok\":null},\
             \"fee\":1234,\
             \"preBalances\":[1,2,3],\
             \"postBalances\":[4,5,6],\
             \"innerInstructions\":null,\
             \"logMessages\":null,\
             \"preTokenBalances\":null,\
             \"postTokenBalances\":null,\
             \"rewards\":null,\
             \"loadedAddresses\":{\
                 \"readonly\": [],\
                 \"writable\": []\
             }\
             }",
        )
        .unwrap();
        let ui_meta_from: UiTransactionStatusMeta = meta.clone().into();
        assert_eq!(
            serde_json::to_value(ui_meta_from).unwrap(),
            expected_json_output_value
        );

        #[rustfmt::skip]
        let expected_json_output_value: serde_json::Value = serde_json::from_str(
            "{\
             \"err\":null,\
             \"status\":{\"Ok\":null},\
             \"fee\":1234,\
             \"preBalances\":[1,2,3],\
             \"postBalances\":[4,5,6],\
             \"innerInstructions\":null,\
             \"logMessages\":null,\
             \"preTokenBalances\":null,\
             \"postTokenBalances\":null,\
             \"rewards\":null\
             }",
        )
        .unwrap();
        let ui_meta_parse_with_rewards = parse_ui_transaction_status_meta(meta.clone(), &[], true);
        assert_eq!(
            serde_json::to_value(ui_meta_parse_with_rewards).unwrap(),
            expected_json_output_value
        );

        let ui_meta_parse_no_rewards = parse_ui_transaction_status_meta(meta, &[], false);
        assert_eq!(
            serde_json::to_value(ui_meta_parse_no_rewards).unwrap(),
            expected_json_output_value
        );
    }

    #[test]
    fn test_transaction_id_without_metadata() {
        let signature = Signature::from([2u8; 64]);
        let tx = TransactionWithStatusMeta::MissingMetadata(Transaction {
            signatures: vec![signature],
            ..Transaction::default()
        });
        let full = tx
            .clone()
            .encode(UiTransactionEncoding::Json, None, false)
            .unwrap();
        assert_eq!(full.transaction_id, Some("02".repeat(64)));

        let accounts = tx.build_json_accounts(None, false).unwrap();
        assert!(
            serde_json::to_value(accounts)
                .unwrap()
                .get("transactionId")
                .is_none()
        );
    }

    #[test]
    fn test_confirmed_transaction_with_status_meta_encode() {
        use solana_transaction::versioned::VersionedTransaction;

        let pubkey1 = solana_pubkey::new_rand();
        let pubkey2 = solana_pubkey::new_rand();

        let message = solana_message::v0::Message {
            header: solana_message::MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![pubkey1, pubkey2],
            recent_blockhash: solana_hash::Hash::default(),
            instructions: vec![],
            address_table_lookups: vec![],
        };

        let tx = VersionedTransaction {
            signatures: vec![solana_signature::Signature::from([1u8; 64])].into(),
            message: solana_message::VersionedMessage::V0(message),
        };

        let meta = TransactionStatusMeta {
            status: Ok(()),
            fee: 5000,
            pre_balances: vec![1_000_000, 0],
            post_balances: vec![994_900, 100],
            inner_instructions: None,
            log_messages: None,
            pre_token_balances: None,
            post_token_balances: None,
            rewards: None,
            loaded_addresses: LoadedAddresses::default(),
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
            loaded_accounts_data_size: None,
        };

        let confirmed_tx = ConfirmedTransactionWithStatusMeta {
            slot: 42,
            tx_with_meta: TransactionWithStatusMeta::Complete(VersionedTransactionWithStatusMeta {
                transaction: tx,
                meta,
            }),
            block_time: Some(1234567890),
            index: 7,
        };

        let encoded = confirmed_tx
            .encode(UiTransactionEncoding::Base64, Some(0))
            .unwrap();

        assert_eq!(
            serde_json::to_value(&encoded).unwrap()["transactionId"],
            "01".repeat(64)
        );
        assert_eq!(encoded.slot, 42);
        assert_eq!(encoded.block_time, Some(1234567890));
        assert_eq!(encoded.transaction_index, Some(7));
    }

    #[test]
    fn test_json_ed25519_signature_encoding() {
        let signature = Signature::from([0xab; 64]);
        for (message, expected) in [
            (
                VersionedMessage::V1(solana_message::v1::Message::default()),
                UiSignature::Legacy(signature.to_string()),
            ),
            (
                VersionedMessage::V2(solana_message::v1::Message::default()),
                UiSignature::Ed25519 {
                    signature: "ab".repeat(64),
                },
            ),
        ] {
            let transaction = VersionedTransaction {
                signatures: vec![signature].into(),
                message,
            };
            let EncodedTransaction::Json(encoded) = transaction.encode(UiTransactionEncoding::Json)
            else {
                panic!("expected JSON output");
            };
            assert_eq!(encoded.signatures, [expected]);
        }
    }

    #[test]
    fn test_v1_binary_encoding_uses_wire_format() {
        let message = solana_message::v1::Message::new(
            solana_message::MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            solana_message::v1::TransactionConfig::empty(),
            solana_hash::Hash::new_from_array([7; solana_hash::HASH_BYTES]),
            vec![
                solana_pubkey::Pubkey::new_unique(),
                solana_pubkey::Pubkey::new_unique(),
            ],
            vec![],
        );
        let transaction = VersionedTransaction {
            signatures: vec![solana_signature::Signature::default()].into(),
            message: solana_message::VersionedMessage::V1(message),
        };

        let EncodedTransaction::Binary(encoded, TransactionBinaryEncoding::Base64) =
            transaction.encode(UiTransactionEncoding::Base64)
        else {
            panic!("expected binary base64 output");
        };
        let bytes = BASE64_STANDARD.decode(&encoded).unwrap();

        assert_eq!(bytes[0], solana_message::v1::V1_PREFIX);
        assert_eq!(bytes, wincode::serialize(&transaction).unwrap());
        assert_eq!(
            EncodedTransaction::Binary(encoded, TransactionBinaryEncoding::Base64).decode(),
            Some(transaction)
        );
    }

    fn build_test_v2_mldsa44_transaction() -> VersionedTransaction {
        let v2_message = solana_message::VersionedMessage::V2(solana_message::v1::Message::new(
            solana_message::MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            solana_message::v1::TransactionConfig::empty(),
            solana_hash::Hash::new_from_array([9; solana_hash::HASH_BYTES]),
            vec![
                solana_pubkey::Pubkey::new_unique(),
                solana_pubkey::Pubkey::new_unique(),
            ],
            vec![],
        ));
        let ed25519_v2_tx = VersionedTransaction {
            signatures: vec![solana_signature::Signature::from([5u8; 64])].into(),
            message: v2_message,
        };
        let mut wire = wincode::serialize(&ed25519_v2_tx).unwrap();
        // Replace trailing 1B Ed25519 scheme (0x00) + 64B Ed25519 signature with ML-DSA-44 (0x01 + 1B bump + 1312B pubkey + 2420B sig).
        wire.truncate(wire.len() - 65);
        wire.push(0x01);
        wire.push(254u8);
        wire.extend(std::iter::repeat_n(0xabu8, 1312));
        wire.extend(std::iter::repeat_n(0xcdu8, 2420));
        wincode::deserialize(&wire).unwrap()
    }

    #[test]
    fn test_v2_mldsa44_omit_signatures_preserves_txid_message_and_meta() {
        let v2_tx = build_test_v2_mldsa44_transaction();
        let expected_v2_hex = encode_transaction_id(&v2_tx.index_key().unwrap());
        assert_eq!(expected_v2_hex.len(), 64);

        let meta = TransactionStatusMeta {
            fee: 5_000,
            pre_balances: vec![1_000_000, 500_000],
            post_balances: vec![995_000, 500_000],
            compute_units_consumed: Some(150),
            ..TransactionStatusMeta::default()
        };
        let v2_with_meta = VersionedTransactionWithStatusMeta {
            transaction: v2_tx,
            meta,
        };

        for encoding in [
            UiTransactionEncoding::Json,
            UiTransactionEncoding::JsonParsed,
        ] {
            // Default encode() and omit_signatures: false are identical and include full ML-DSA-44 bytes.
            let default_encoded = v2_with_meta
                .clone()
                .encode(encoding, Some(2), false)
                .unwrap();
            let explicit_false = v2_with_meta
                .clone()
                .encode_with_omit_signatures(encoding, Some(2), false, false)
                .unwrap();
            assert_eq!(default_encoded, explicit_false);

            let EncodedTransaction::Json(ref default_ui_tx) = default_encoded.transaction else {
                panic!("expected Json transaction");
            };
            assert_eq!(default_ui_tx.signatures.len(), 1);
            match &default_ui_tx.signatures[0] {
                UiSignature::MlDsa44 {
                    signature,
                    public_key,
                    bump,
                } => {
                    assert_eq!(signature.len(), 2420 * 2);
                    assert_eq!(public_key.len(), 1312 * 2);
                    assert_eq!(*bump, 254);
                }
                other => panic!("expected MlDsa44 signature, got {other:?}"),
            }

            // omit_signatures: true strips raw ML-DSA-44 bytes and emits canonical 64-char hex V2 txid.
            let omitted_encoded = v2_with_meta
                .clone()
                .encode_with_omit_signatures(encoding, Some(2), false, true)
                .unwrap();

            assert_eq!(
                omitted_encoded.transaction_id.as_deref(),
                Some(expected_v2_hex.as_str())
            );
            assert_eq!(omitted_encoded.transaction_id, default_encoded.transaction_id);
            assert_eq!(omitted_encoded.meta, default_encoded.meta);
            assert_eq!(omitted_encoded.version, default_encoded.version);

            let EncodedTransaction::Json(ref omitted_ui_tx) = omitted_encoded.transaction else {
                panic!("expected Json transaction");
            };
            assert_eq!(
                omitted_ui_tx.signatures,
                vec![UiSignature::Legacy(expected_v2_hex.clone())]
            );
            assert_eq!(omitted_ui_tx.message, default_ui_tx.message);

            let full_json = serde_json::to_string(&default_encoded).unwrap();
            let omitted_json = serde_json::to_string(&omitted_encoded).unwrap();
            assert!(
                omitted_json.len() < full_json.len(),
                "expected omit_signatures JSON ({}) to be smaller than full JSON ({})",
                omitted_json.len(),
                full_json.len()
            );
            // Stripping 4,840 hex sig chars + 2,624 hex pubkey chars + JSON keys saves >7,400 bytes per V2 ML-DSA-44 tx.
            assert!(full_json.len() - omitted_json.len() > 7_400);
        }

        // ConfirmedTransactionWithStatusMeta (getTransaction path) preserves behavior as well.
        let confirmed = ConfirmedTransactionWithStatusMeta {
            slot: 42,
            tx_with_meta: TransactionWithStatusMeta::Complete(v2_with_meta),
            block_time: Some(1_700_000_000),
            index: 0,
        };
        let full_confirmed = confirmed
            .clone()
            .encode(UiTransactionEncoding::Json, Some(2))
            .unwrap();
        let omitted_confirmed = confirmed
            .encode_with_omit_signatures(UiTransactionEncoding::Json, Some(2), true)
            .unwrap();
        assert_eq!(
            omitted_confirmed.transaction.transaction_id.as_deref(),
            Some(expected_v2_hex.as_str())
        );
        assert_eq!(
            omitted_confirmed.transaction.meta,
            full_confirmed.transaction.meta
        );
        let EncodedTransaction::Json(ref omitted_confirmed_tx) =
            omitted_confirmed.transaction.transaction
        else {
            panic!("expected Json transaction");
        };
        assert_eq!(
            omitted_confirmed_tx.signatures,
            vec![UiSignature::Legacy(expected_v2_hex)]
        );
    }

    #[test]
    fn test_confirmed_block_omit_signatures_mixed_versions() {
        let legacy_sig = solana_signature::Signature::from([1u8; 64]);
        let legacy_tx = TransactionWithStatusMeta::Complete(VersionedTransactionWithStatusMeta {
            transaction: VersionedTransaction {
                signatures: vec![legacy_sig].into(),
                message: solana_message::VersionedMessage::Legacy(
                    solana_message::Message::default(),
                ),
            },
            meta: TransactionStatusMeta::default(),
        });

        let v0_sig = solana_signature::Signature::from([2u8; 64]);
        let v0_tx = TransactionWithStatusMeta::Complete(VersionedTransactionWithStatusMeta {
            transaction: VersionedTransaction {
                signatures: vec![v0_sig].into(),
                message: solana_message::VersionedMessage::V0(
                    solana_message::v0::Message::default(),
                ),
            },
            meta: TransactionStatusMeta::default(),
        });

        let v2_tx = build_test_v2_mldsa44_transaction();
        let expected_v2_hex = encode_transaction_id(&v2_tx.index_key().unwrap());
        let v2_with_meta = TransactionWithStatusMeta::Complete(VersionedTransactionWithStatusMeta {
            transaction: v2_tx,
            meta: TransactionStatusMeta::default(),
        });

        let block = ConfirmedBlock {
            previous_blockhash: String::new(),
            blockhash: String::new(),
            parent_slot: 0,
            transactions: vec![legacy_tx, v0_tx, v2_with_meta],
            rewards: vec![],
            num_partitions: None,
            block_time: None,
            block_height: None,
        };

        let full_block = block
            .clone()
            .encode_with_options(
                UiTransactionEncoding::Json,
                BlockEncodingOptions {
                    transaction_details: TransactionDetails::Full,
                    show_rewards: false,
                    max_supported_transaction_version: Some(2),
                    omit_signatures: false,
                },
            )
            .unwrap();

        let omitted_block = block
            .encode_with_options(
                UiTransactionEncoding::Json,
                BlockEncodingOptions {
                    transaction_details: TransactionDetails::Full,
                    show_rewards: false,
                    max_supported_transaction_version: Some(2),
                    omit_signatures: true,
                },
            )
            .unwrap();

        let full_txs = full_block.transactions.as_ref().unwrap();
        let omitted_txs = omitted_block.transactions.as_ref().unwrap();
        assert_eq!(omitted_txs.len(), 3);

        // Legacy and V0 keep transaction_id, message, meta; signatures omitted when omit_signatures: true.
        for i in [0, 1] {
            assert_eq!(omitted_txs[i].transaction_id, full_txs[i].transaction_id);
            assert_eq!(omitted_txs[i].meta, full_txs[i].meta);
            let EncodedTransaction::Json(ref full_ui) = full_txs[i].transaction else {
                panic!("expected Json");
            };
            let EncodedTransaction::Json(ref omitted_ui) = omitted_txs[i].transaction else {
                panic!("expected Json");
            };
            assert_eq!(full_ui.signatures.len(), 1);
            assert!(omitted_ui.signatures.is_empty());
            assert_eq!(omitted_ui.message, full_ui.message);
        }

        // V2 ML-DSA-44 keeps canonical 64-char hex txid in both transaction_id and signatures[0].
        assert_eq!(
            omitted_txs[2].transaction_id.as_deref(),
            Some(expected_v2_hex.as_str())
        );
        assert_eq!(omitted_txs[2].meta, full_txs[2].meta);
        let EncodedTransaction::Json(ref full_v2_ui) = full_txs[2].transaction else {
            panic!("expected Json");
        };
        let EncodedTransaction::Json(ref omitted_v2_ui) = omitted_txs[2].transaction else {
            panic!("expected Json");
        };
        assert_eq!(
            omitted_v2_ui.signatures,
            vec![UiSignature::Legacy(expected_v2_hex)]
        );
        assert_eq!(omitted_v2_ui.message, full_v2_ui.message);
    }
}
