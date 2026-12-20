#![cfg(feature = "agave-unstable-api")]
use {
    solana_fee_structure::FeeDetails,
    solana_svm_transaction::{
        svm_message::SVMStaticMessage, svm_transaction::SVMStaticTransaction,
    },
};

/// Baseline per-signature wire size for Ed25519 in TxV2 (1 B scheme + 64 B signature).
pub const SIGNATURE_WITNESS_BASELINE_BYTES: u64 = 65;

/// Granularity in bytes for byte-weighted PQ signature witness fees (1 Ed25519 signature unit).
pub const WITNESS_FEE_UNIT_BYTES: u64 = 64;

/// Bools indicating the activation of features relevant
/// to the fee calculation.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct FeeFeatures {
    pub enable_pq_witness_byte_pricing: bool,
}

/// Calculate fee for `SanitizedMessage`
pub fn calculate_fee(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
) -> u64 {
    calculate_fee_details(
        message,
        lamports_per_signature,
        prioritization_fee,
        fee_features,
    )
    .total_fee()
}

pub fn calculate_fee_details(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    _fee_features: FeeFeatures,
) -> FeeDetails {
    FeeDetails::new(
        calculate_signature_fee(SignatureCounts::from(message), lamports_per_signature),
        prioritization_fee,
    )
}

/// Calculate fee details for a statically loaded transaction, applying byte-weighted
/// PQ signature witness pricing when `fee_features.enable_pq_witness_byte_pricing` is active.
pub fn calculate_fee_details_for_tx(
    transaction: &(impl SVMStaticTransaction + SVMStaticMessage),
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
) -> FeeDetails {
    let base_sig_fee =
        calculate_signature_fee(SignatureCounts::from(transaction), lamports_per_signature);
    let witness_fee = if fee_features.enable_pq_witness_byte_pricing {
        let excess_bytes = excess_witness_bytes_for_tx(transaction);
        calculate_witness_fee(excess_bytes, lamports_per_signature)
    } else {
        0
    };
    FeeDetails::new(base_sig_fee.saturating_add(witness_fee), prioritization_fee)
}

/// Sum of signature witness wire bytes exceeding the 65-byte Ed25519 baseline.
pub fn excess_witness_bytes_for_tx(transaction: &impl SVMStaticTransaction) -> u64 {
    transaction
        .signatures_iter()
        .map(|sig| {
            let wire_len = 1usize
                .saturating_add(usize::from(!sig.public_key().is_empty()))
                .saturating_add(sig.public_key().len())
                .saturating_add(sig.signature().len()) as u64;
            wire_len.saturating_sub(SIGNATURE_WITNESS_BASELINE_BYTES)
        })
        .fold(0u64, u64::saturating_add)
}

/// Calculate the additional lamport fee for signature witness bytes exceeding the Ed25519 baseline,
/// billed per 64-byte Ed25519-equivalent unit (rounded up).
pub fn calculate_witness_fee(excess_witness_bytes: u64, lamports_per_signature: u64) -> u64 {
    excess_witness_bytes
        .div_ceil(WITNESS_FEE_UNIT_BYTES)
        .saturating_mul(lamports_per_signature)
}

/// Calculate fees from signatures.
pub fn calculate_signature_fee(
    SignatureCounts {
        num_transaction_signatures,
        num_ed25519_signatures,
        num_secp256k1_signatures,
        num_secp256r1_signatures,
    }: SignatureCounts,
    lamports_per_signature: u64,
) -> u64 {
    let signature_count = num_transaction_signatures
        .saturating_add(num_ed25519_signatures)
        .saturating_add(num_secp256k1_signatures)
        .saturating_add(num_secp256r1_signatures);
    signature_count.saturating_mul(lamports_per_signature)
}

pub struct SignatureCounts {
    pub num_transaction_signatures: u64,
    pub num_ed25519_signatures: u64,
    pub num_secp256k1_signatures: u64,
    pub num_secp256r1_signatures: u64,
}

impl<Tx: SVMStaticMessage> From<&Tx> for SignatureCounts {
    fn from(message: &Tx) -> Self {
        Self {
            num_transaction_signatures: message.num_transaction_signatures(),
            num_ed25519_signatures: message.num_ed25519_signatures(),
            num_secp256k1_signatures: message.num_secp256k1_signatures(),
            num_secp256r1_signatures: message.num_secp256r1_signatures(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_signature_fee() {
        const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

        // Impossible case - 0 signatures.
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 0,
                    num_ed25519_signatures: 0,
                    num_secp256k1_signatures: 0,
                    num_secp256r1_signatures: 0,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            0
        );

        // Simple signature
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 1,
                    num_ed25519_signatures: 0,
                    num_secp256k1_signatures: 0,
                    num_secp256r1_signatures: 0,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            LAMPORTS_PER_SIGNATURE
        );

        // Pre-compile signatures.
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 1,
                    num_ed25519_signatures: 2,
                    num_secp256k1_signatures: 3,
                    num_secp256r1_signatures: 4,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            10 * LAMPORTS_PER_SIGNATURE
        );
    }

    #[test]
    fn test_calculate_witness_fee_eliminates_pq_subsidy() {
        const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

        // Ed25519 baseline: 0 excess bytes -> 0 witness fee.
        assert_eq!(calculate_witness_fee(0, LAMPORTS_PER_SIGNATURE), 0);

        // 1-signer ML-DSA-44: 3,734 - 65 = 3,669 excess bytes -> ceil(3,669 / 64) = 58 units.
        // Total fee = 5,000 (base) + 58 * 5,000 (witness) = 295,000 lamports (59x Ed25519).
        let excess_1sig = 3_734 - SIGNATURE_WITNESS_BASELINE_BYTES;
        assert_eq!(excess_1sig, 3_669);
        assert_eq!(
            calculate_witness_fee(excess_1sig, LAMPORTS_PER_SIGNATURE),
            58 * LAMPORTS_PER_SIGNATURE
        );

        // 2-signer ML-DSA-44: 7,338 excess bytes -> ceil(7,338 / 64) = 115 units.
        let excess_2sig = 2 * excess_1sig;
        assert_eq!(
            calculate_witness_fee(excess_2sig, LAMPORTS_PER_SIGNATURE),
            115 * LAMPORTS_PER_SIGNATURE
        );
    }
}
