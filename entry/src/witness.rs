//! Merkle-committed prunable post-quantum witness separation for Solana entries.
//!
//! In SIMD-0759, `Entry::hash_transactions` commits only to raw signature bytes
//! (`signature.signature()`), excluding `scheme`, `bump`, and `public_key`.
//! This module separates typed signature witnesses from transaction messages into
//! a prunable `EntryWitnessBundle` committed by a domain-separated SHA-256 Merkle
//! root (`witness_root`) over `(tx_index, scheme, bump, public_key, signature)`.
//!
//! Validators and archival RPC nodes can persist `PrunedEntry` in the primary
//! ledger column family and store `EntryWitnessBundle` in a dedicated `pq_witness`
//! column family that is safely pruned after finality + retention window without
//! breaking transaction lookup, message replay, or commitment verification.

use {
    crate::entry::{Entry, next_hash},
    solana_hash::Hash,
    solana_merkle_tree::MerkleTree,
    solana_message::VersionedMessage,
    solana_sha256_hasher::hashv,
    solana_signature::Signature,
    solana_transaction::versioned::VersionedTransaction,
    solana_typed_signature::{SignatureScheme, TypedSignature, TypedSignatures},
    thiserror::Error,
    wincode::{SchemaRead, SchemaWrite},
};

const WITNESS_LEAF_DOMAIN: &[u8] = b"solana-pq-witness-leaf-v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WitnessError {
    #[error("witness root mismatch between pruned entry and bundle")]
    WitnessRootMismatch,
    #[error("transaction count mismatch between pruned entry and witness bundle")]
    TransactionCountMismatch,
    #[error("transaction index mismatch at position {expected}, found {found}")]
    TransactionIndexMismatch { expected: u32, found: u32 },
    #[error("unknown signature scheme byte {0}")]
    UnknownScheme(u8),
    #[error("invalid signature bytes for scheme {0}")]
    InvalidSignatureBytes(u8),
    #[error("reconstructed entry PoH hash mismatch")]
    PohHashMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct DetachedSignatureWitness {
    pub scheme: u8,
    pub bump: u8,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct DetachedTransactionWitness {
    pub tx_index: u32,
    pub signatures: Vec<DetachedSignatureWitness>,
}

/// Base entry persisted in the primary blockstore after detaching PQ signature witnesses.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PrunedEntry {
    pub num_hashes: u64,
    pub hash: Hash,
    pub witness_root: Hash,
    pub base_messages: Vec<VersionedMessage>,
}

/// Prunable witness bundle stored in a dedicated RocksDB column family (`pq_witness`).
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct EntryWitnessBundle {
    pub witness_root: Hash,
    pub transactions: Vec<DetachedTransactionWitness>,
}

fn leaf_hash(tx_index: u32, witness: &DetachedSignatureWitness) -> Hash {
    let idx_bytes = tx_index.to_le_bytes();
    let scheme_byte = [witness.scheme];
    let bump_byte = [witness.bump];
    let pk_len = (witness.public_key.len() as u32).to_le_bytes();
    let sig_len = (witness.signature.len() as u32).to_le_bytes();
    hashv(&[
        WITNESS_LEAF_DOMAIN,
        &idx_bytes,
        &scheme_byte,
        &bump_byte,
        &pk_len,
        &witness.public_key,
        &sig_len,
        &witness.signature,
    ])
}

fn detach_signature(sig: TypedSignature<'_>) -> DetachedSignatureWitness {
    let scheme = match sig.scheme() {
        SignatureScheme::Ed25519 => 0u8,
        SignatureScheme::MlDsa44 => 1u8,
    };
    DetachedSignatureWitness {
        scheme,
        bump: sig.bump(),
        public_key: sig.public_key().to_vec(),
        signature: sig.signature().to_vec(),
    }
}

/// Compute the Merkle root over all typed signature witnesses in `transactions`.
pub fn compute_witness_root(transactions: &[VersionedTransaction]) -> Hash {
    let leaves: Vec<Hash> = transactions
        .iter()
        .enumerate()
        .flat_map(|(tx_idx, tx)| {
            tx.signatures
                .iter()
                .map(move |sig| leaf_hash(tx_idx as u32, &detach_signature(sig)))
        })
        .collect();
    if leaves.is_empty() {
        return Hash::default();
    }
    let tree = MerkleTree::new(&leaves);
    *tree.get_root().unwrap_or(&Hash::default())
}

/// Compute the Merkle root directly from a detached `EntryWitnessBundle`.
pub fn compute_bundle_witness_root(bundle: &EntryWitnessBundle) -> Hash {
    let leaves: Vec<Hash> = bundle
        .transactions
        .iter()
        .flat_map(|tx_w| {
            tx_w.signatures
                .iter()
                .map(move |sig_w| leaf_hash(tx_w.tx_index, sig_w))
        })
        .collect();
    if leaves.is_empty() {
        return Hash::default();
    }
    let tree = MerkleTree::new(&leaves);
    *tree.get_root().unwrap_or(&Hash::default())
}

/// Split an `Entry` into a compact `PrunedEntry` (messages + `witness_root`) and
/// a prunable `EntryWitnessBundle` (all typed signatures).
pub fn split_entry_witnesses(entry: &Entry) -> (PrunedEntry, EntryWitnessBundle) {
    let mut tx_witnesses = Vec::with_capacity(entry.transactions.len());
    let mut base_messages = Vec::with_capacity(entry.transactions.len());

    for (tx_idx, tx) in entry.transactions.iter().enumerate() {
        base_messages.push(tx.message.clone());
        let signatures = tx.signatures.iter().map(detach_signature).collect();
        tx_witnesses.push(DetachedTransactionWitness {
            tx_index: tx_idx as u32,
            signatures,
        });
    }

    let witness_root = compute_witness_root(&entry.transactions);
    let pruned = PrunedEntry {
        num_hashes: entry.num_hashes,
        hash: entry.hash,
        witness_root,
        base_messages,
    };
    let bundle = EntryWitnessBundle {
        witness_root,
        transactions: tx_witnesses,
    };
    (pruned, bundle)
}

/// Verify that `bundle` matches `pruned.witness_root` and has matching transaction indices.
pub fn verify_witness_bundle(pruned: &PrunedEntry, bundle: &EntryWitnessBundle) -> bool {
    if pruned.base_messages.len() != bundle.transactions.len() {
        return false;
    }
    if pruned.witness_root != bundle.witness_root {
        return false;
    }
    for (idx, tx_w) in bundle.transactions.iter().enumerate() {
        if tx_w.tx_index != idx as u32 {
            return false;
        }
    }
    compute_bundle_witness_root(bundle) == pruned.witness_root
}

/// Reconstruct a full `Entry` from `PrunedEntry` + `EntryWitnessBundle` and verify
/// both `witness_root` and PoH `entry.hash` against `prev_hash`.
pub fn reconstruct_entry(
    prev_hash: &Hash,
    pruned: &PrunedEntry,
    bundle: &EntryWitnessBundle,
) -> Result<Entry, WitnessError> {
    if pruned.base_messages.len() != bundle.transactions.len() {
        return Err(WitnessError::TransactionCountMismatch);
    }
    if pruned.witness_root != bundle.witness_root
        || compute_bundle_witness_root(bundle) != pruned.witness_root
    {
        return Err(WitnessError::WitnessRootMismatch);
    }

    let mut transactions = Vec::with_capacity(pruned.base_messages.len());
    for (idx, (msg, tx_w)) in pruned
        .base_messages
        .iter()
        .zip(bundle.transactions.iter())
        .enumerate()
    {
        if tx_w.tx_index != idx as u32 {
            return Err(WitnessError::TransactionIndexMismatch {
                expected: idx as u32,
                found: tx_w.tx_index,
            });
        }
        let signatures = match msg {
            VersionedMessage::V2(_) => {
                let mut raw = Vec::new();
                for sig_w in &tx_w.signatures {
                    match sig_w.scheme {
                        0 => {
                            if sig_w.signature.len() != 64 || !sig_w.public_key.is_empty() {
                                return Err(WitnessError::InvalidSignatureBytes(0));
                            }
                            raw.push(0u8);
                            raw.extend_from_slice(&sig_w.signature);
                        }
                        1 => {
                            if sig_w.public_key.len() != 1312 || sig_w.signature.len() != 2420 {
                                return Err(WitnessError::InvalidSignatureBytes(1));
                            }
                            raw.push(1u8);
                            raw.push(sig_w.bump);
                            raw.extend_from_slice(&sig_w.public_key);
                            raw.extend_from_slice(&sig_w.signature);
                        }
                        other => return Err(WitnessError::UnknownScheme(other)),
                    }
                }
                TypedSignatures::from_prefixed_bytes(&raw)
                    .map_err(|_| WitnessError::InvalidSignatureBytes(1))?
            }
            _ => {
                let mut ed_sigs = Vec::with_capacity(tx_w.signatures.len());
                for sig_w in &tx_w.signatures {
                    let sig = Signature::try_from(sig_w.signature.as_slice())
                        .map_err(|_| WitnessError::InvalidSignatureBytes(0))?;
                    ed_sigs.push(sig);
                }
                TypedSignatures::from(ed_sigs)
            }
        };
        transactions.push(VersionedTransaction {
            signatures,
            message: msg.clone(),
        });
    }

    let expected_hash = next_hash(prev_hash, pruned.num_hashes, &transactions);
    if expected_hash != pruned.hash {
        return Err(WitnessError::PohHashMismatch);
    }

    Ok(Entry {
        num_hashes: pruned.num_hashes,
        hash: pruned.hash,
        transactions,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_instruction::{AccountMeta, Instruction},
        solana_message::v1,
        solana_ml_dsa_keypair::MlDsa44Keypair,
        solana_sdk_ids::system_program,
        solana_typed_signature::TypedSigner,
    };

    fn make_mldsa44_2sig_tx(seed1: u8, seed2: u8, blockhash: Hash) -> VersionedTransaction {
        let ml1 = MlDsa44Keypair::from_seed(&[seed1; 32]);
        let ml2 = MlDsa44Keypair::from_seed(&[seed2; 32]);
        let ix = Instruction::new_with_bytes(
            system_program::ID,
            &[0u8; 4],
            vec![
                AccountMeta::new(ml1.address(), true),
                AccountMeta::new_readonly(ml2.address(), true),
            ],
        );
        let msg = v1::Message::try_compile_with_config(
            &ml1.address(),
            &[ix],
            blockhash,
            v1::TransactionConfig::empty()
                .with_compute_unit_limit(150)
                .with_loaded_accounts_data_size_limit(32 * 1024),
        )
        .unwrap();
        VersionedTransaction::try_new_typed(
            VersionedMessage::V2(msg),
            &[&ml1 as &dyn TypedSigner, &ml2 as &dyn TypedSigner],
        )
        .unwrap()
    }

    #[test]
    fn test_pq_witness_split_verify_reconstruct_and_prune_savings() {
        let prev_hash = Hash::new_unique();
        let tx = make_mldsa44_2sig_tx(1, 2, prev_hash);
        let txs = vec![tx; 8];
        let entry = Entry {
            num_hashes: 1,
            hash: next_hash(&prev_hash, 1, &txs),
            transactions: txs,
        };

        let full_bytes = wincode::serialize(&entry).unwrap().len();
        let (pruned, mut bundle) = split_entry_witnesses(&entry);
        let pruned_bytes = wincode::serialize(&pruned).unwrap().len();

        // Pruning PQ witnesses removes >97% of serialized blockstore bytes
        let reduction_pct = (1.0 - (pruned_bytes as f64 / full_bytes as f64)) * 100.0;
        assert!(
            reduction_pct > 97.0,
            "expected >97% reduction, got {reduction_pct:.2}% ({pruned_bytes} vs {full_bytes})"
        );
        assert!(verify_witness_bundle(&pruned, &bundle));

        // Exact byte-for-byte reconstruction
        let rebuilt = reconstruct_entry(&prev_hash, &pruned, &bundle).unwrap();
        assert_eq!(rebuilt, entry);

        // Tampering with 1 bit of public_key invalidates witness_root
        // (unlike Entry::hash_transactions which ignores public_key!)
        bundle.transactions[0].signatures[0].public_key[0] ^= 0x01;
        assert!(!verify_witness_bundle(&pruned, &bundle));
        assert_eq!(
            reconstruct_entry(&prev_hash, &pruned, &bundle).unwrap_err(),
            WitnessError::WitnessRootMismatch
        );
    }
}
