#![cfg(feature = "agave-unstable-api")]
use {
    solana_fee_structure::FeeDetails,
    solana_svm_transaction::{
        svm_message::SVMStaticMessage, svm_transaction::SVMStaticTransaction,
    },
};

/// Baseline per-signature wire size for Ed25519 in TxV2 (1 B scheme + 64 B signature).
pub const SIGNATURE_WITNESS_BASELINE_BYTES: u64 = 65;

/// Granularity in bytes for static parity byte-weighted PQ signature witness fees
/// (SIMD-0781 Section 4.1: 1 Ed25519 signature unit = 64 B).
pub const WITNESS_FEE_UNIT_BYTES: u64 = 64;

/// Recommended Congestion-Aware Convex Witness Market constants (SIMD-0781 Section 4.2).
/// Reproducible economic stress tests: https://github.com/0xNyk/solana-pq-benchmarks
///
/// Base fee per excess witness byte above the 65 B Ed25519 baseline at normal load (U <= 50%).
pub const BASE_WITNESS_FEE_LAMPORTS_PER_BYTE: u64 = 50;
/// Slot witness utilization target ratio in basis points (5,000 bps = 50.0%).
pub const SLOT_WITNESS_TARGET_RATIO_BPS: u64 = 5_000;
/// Quadratic surge coefficient k for utilization above `SLOT_WITNESS_TARGET_RATIO_BPS`.
pub const CONGESTION_CURVE_K: u64 = 20;
/// Maximum surge multiplier at 100% slot witness utilization (1 + 20 * 1^2 = 21x).
pub const MAX_WITNESS_FEE_MULTIPLIER: u64 = 1 + CONGESTION_CURVE_K;

const BPS_DENOMINATOR: u64 = 10_000;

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
///
/// Implements the stateless SIMD-0781 Section 4.1 parity baseline when slot witness
/// utilization is not supplied; see `calculate_fee_details_for_tx_with_utilization` for the
/// staged Section 4.2 Congestion-Aware Convex Witness Market helper.
///
/// Staging note: `Bank` currently invokes the message-only `calculate_fee_details` path and
/// exposes `FeeFeatures::enable_pq_witness_byte_pricing`. Live `Bank` fee-deduction wiring
/// (passing transaction witness bytes and deterministic parent-slot utilization from
/// `CostTracker` / `Bank` without introducing mid-slot parallel-execution non-determinism)
/// is intentionally staged for a follow-up consensus PR.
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

/// Staged SIMD-0781 Section 4.2 Congestion-Aware Convex Witness Market helper
/// (`50 lamports/B` base above 65 B, `U_target = 50%`, `k = 20`, `21x` cap) when
/// `fee_features.enable_pq_witness_byte_pricing` is active.
///
/// Not yet called on the live `Bank` execution path; ready for deterministic parent-slot
/// witness-utilization wiring via `CostTracker` / `Bank` in a follow-up consensus PR.
pub fn calculate_fee_details_for_tx_with_utilization(
    transaction: &(impl SVMStaticTransaction + SVMStaticMessage),
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
    slot_witness_utilization_bps: u64,
) -> FeeDetails {
    let base_sig_fee =
        calculate_signature_fee(SignatureCounts::from(transaction), lamports_per_signature);
    let witness_fee = if fee_features.enable_pq_witness_byte_pricing {
        let excess_bytes = excess_witness_bytes_for_tx(transaction);
        calculate_convex_witness_fee(excess_bytes, slot_witness_utilization_bps)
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
/// billed per 64-byte Ed25519-equivalent unit (rounded up; SIMD-0781 Section 4.1 static parity).
pub fn calculate_witness_fee(excess_witness_bytes: u64, lamports_per_signature: u64) -> u64 {
    excess_witness_bytes
        .div_ceil(WITNESS_FEE_UNIT_BYTES)
        .saturating_mul(lamports_per_signature)
}

/// Calculate the additional lamport fee under the SIMD-0781 Section 4.2 Congestion-Aware
/// Convex Witness Market using deterministic integer arithmetic (zero floating point):
///
/// - `M(U) = 1` for `U <= 5,000 bps (50%)`
/// - `M(U) = 1 + 20 * ((U - 5,000) / 5,000)^2` for `5,000 < U <= 10,000 bps` (capped at `21x`)
/// - `witness_fee = round(excess_witness_bytes * 50 * M(U))`
pub fn calculate_convex_witness_fee(
    excess_witness_bytes: u64,
    slot_witness_utilization_bps: u64,
) -> u64 {
    if excess_witness_bytes == 0 {
        return 0;
    }
    let u_bps = slot_witness_utilization_bps.min(BPS_DENOMINATOR);
    let base_fee = (excess_witness_bytes as u128) * (BASE_WITNESS_FEE_LAMPORTS_PER_BYTE as u128);
    if u_bps <= SLOT_WITNESS_TARGET_RATIO_BPS {
        return u64::try_from(base_fee).unwrap_or(u64::MAX);
    }

    let excess_u = (u_bps - SLOT_WITNESS_TARGET_RATIO_BPS) as u128;
    let target = SLOT_WITNESS_TARGET_RATIO_BPS as u128;
    let target_sq = target * target;
    let multiplier_num = target_sq + (CONGESTION_CURVE_K as u128) * excess_u * excess_u;
    let rounded = (base_fee * multiplier_num + target_sq / 2) / target_sq;
    u64::try_from(rounded).unwrap_or(u64::MAX)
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

    #[test]
    fn test_calculate_convex_witness_fee_simd0781() {
        const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

        // Ed25519 baseline: 0 excess bytes -> 0 witness fee at any utilization.
        assert_eq!(calculate_convex_witness_fee(0, 0), 0);
        assert_eq!(calculate_convex_witness_fee(0, 10_000), 0);

        // Normal load (U <= 50% / 5,000 bps): 50 lamports/byte flat, 35.4% cheaper than static parity.
        // 1-sig ML-DSA-44 (3,669 excess B): 183,450 witness + 5,000 base = 188,450 lamports.
        let mldsa_1sig = 3_734 - SIGNATURE_WITNESS_BASELINE_BYTES;
        assert_eq!(
            LAMPORTS_PER_SIGNATURE + calculate_convex_witness_fee(mldsa_1sig, 0),
            188_450
        );
        assert_eq!(
            LAMPORTS_PER_SIGNATURE + calculate_convex_witness_fee(mldsa_1sig, 5_000),
            188_450
        );

        // 2-sig ML-DSA-44 (7,338 excess B): 366,900 witness + 10,000 base = 376,900 lamports.
        let mldsa_2sig = 2 * mldsa_1sig;
        assert_eq!(
            2 * LAMPORTS_PER_SIGNATURE + calculate_convex_witness_fee(mldsa_2sig, 5_000),
            376_900
        );

        // 1-sig FN-DSA-512 (1,565 - 65 = 1,500 excess B): 75,000 witness + 5,000 base = 80,000 lamports.
        let fndsa_1sig = 1_565 - SIGNATURE_WITNESS_BASELINE_BYTES;
        assert_eq!(
            LAMPORTS_PER_SIGNATURE + calculate_convex_witness_fee(fndsa_1sig, 5_000),
            80_000
        );

        // Mid-surge (U = 75% / 7,500 bps): M(0.75) = 1 + 20 * 0.5^2 = 6x.
        assert_eq!(
            calculate_convex_witness_fee(mldsa_1sig, 7_500),
            mldsa_1sig * BASE_WITNESS_FEE_LAMPORTS_PER_BYTE * 6
        );

        // Full saturation (U = 100% / 10,000 bps): M(1.0) = 21x cap.
        // 2-sig ML-DSA-44 = 10,000 + 7,338 * 50 * 21 = 7,714,900 lamports/tx.
        // Over 4,140 txs/slot = 31.939686 SOL/slot (771x over flat 0.0414 SOL/slot).
        let full_surge_2sig =
            2 * LAMPORTS_PER_SIGNATURE + calculate_convex_witness_fee(mldsa_2sig, 10_000);
        assert_eq!(full_surge_2sig, 7_714_900);
        assert_eq!(full_surge_2sig * 4_140, 31_939_686_000);

        // Utilization above 10,000 bps clamps cleanly at 21x.
        assert_eq!(
            calculate_convex_witness_fee(mldsa_2sig, 15_000),
            mldsa_2sig * BASE_WITNESS_FEE_LAMPORTS_PER_BYTE * MAX_WITNESS_FEE_MULTIPLIER
        );
    }
}
