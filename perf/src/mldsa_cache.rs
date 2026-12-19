//! Validator-local sharded LRU cache for pre-expanded ML-DSA-44 verifying keys.
//!
//! Each `TypedSignature::verify` call for ML-DSA-44 derives the PDA address
//! (SHA-256 + on-curve check) and calls `ml_dsa::VerifyingKey::decode`, which
//! runs `ExpandA(rho)` (16 SHAKE-128 passes), computes `NTT(2^13 * t1)`, and
//! hashes `tr = SHAKE-256(pk)`, then discards the expanded key immediately.
//!
//! On Solana, repeat signers (market makers, searchers, keepers, hot wallets)
//! sign a large share of transactions in every slot. Caching the pre-expanded
//! `VerifyingKey<MlDsa44>` keyed by `Pubkey` (with byte-for-byte verification
//! of `bump` and the 1,312-byte raw public key on hit) skips both PDA
//! derivation and key expansion without changing consensus or wire format.
//!
//! Cache pollution defense: entries are only inserted after both PDA derivation
//! and `verify_with_context` succeed, so invalid signatures cannot evict hot
//! legitimate signers.

use {
    lru::LruCache,
    ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature as MlDsa44Signature, VerifyingKey},
    parking_lot::Mutex,
    solana_pubkey::Pubkey,
    solana_typed_signature::{ML_DSA_44_PUBLIC_KEY_BYTES, SignatureScheme, TypedSignature},
    std::{
        num::NonZeroUsize,
        sync::{Arc, OnceLock},
    },
};

/// Default number of independent LRU shards (must be a power of two).
pub const DEFAULT_NUM_SHARDS: usize = 64;

/// Default total cached ML-DSA-44 verifying keys across all shards.
/// At ~26 KiB per expanded key, 16,384 entries use ~418 MiB of validator RAM.
pub const DEFAULT_TOTAL_CAPACITY: usize = 16_384;

/// Pre-expanded ML-DSA-44 verifying key bound to its exact bump and raw public key.
#[derive(Debug)]
pub struct CachedMlDsa44Key {
    bump: u8,
    public_key: Box<[u8; ML_DSA_44_PUBLIC_KEY_BYTES]>,
    verifying_key: VerifyingKey<MlDsa44>,
}

impl CachedMlDsa44Key {
    /// Returns the stack size of `CachedMlDsa44Key` (excluding heap allocations).
    pub const fn stack_size_bytes() -> usize {
        std::mem::size_of::<Self>()
    }

    /// Returns the stack size of `VerifyingKey<MlDsa44>`.
    pub const fn verifying_key_stack_size_bytes() -> usize {
        std::mem::size_of::<VerifyingKey<MlDsa44>>()
    }

    #[inline]
    fn matches(&self, bump: u8, public_key: &[u8]) -> bool {
        self.bump == bump && self.public_key.as_slice() == public_key
    }
}

type CacheShard = Mutex<LruCache<Pubkey, Arc<CachedMlDsa44Key>>>;

/// Sharded, validator-local LRU cache of pre-expanded ML-DSA-44 verifying keys.
pub struct MlDsa44VerifyingKeyCache {
    shards: Box<[CacheShard]>,
    shard_mask: usize,
}

impl MlDsa44VerifyingKeyCache {
    /// Creates a new sharded cache with `num_shards` (rounded up to a power of
    /// two, minimum 1) and `total_capacity` total entries distributed evenly.
    pub fn new(num_shards: usize, total_capacity: usize) -> Self {
        let shard_count = num_shards.max(1).next_power_of_two();
        let per_shard = total_capacity
            .checked_add(shard_count.saturating_sub(1))
            .unwrap_or(total_capacity)
            .checked_div(shard_count)
            .unwrap_or(1)
            .max(1);
        let cap = NonZeroUsize::new(per_shard).expect("per_shard >= 1");

        let shards = (0..shard_count)
            .map(|_| Mutex::new(LruCache::new(cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            shards,
            shard_mask: shard_count.saturating_sub(1),
        }
    }

    /// Returns the shard index for `address`.
    #[inline]
    fn shard_index(&self, address: &Pubkey) -> usize {
        usize::from(address.as_ref()[0]) & self.shard_mask
    }

    /// Returns the number of shards.
    pub fn num_shards(&self) -> usize {
        self.shards.len()
    }

    /// Returns the total number of cached entries across all shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().len())
            .fold(0usize, usize::saturating_add)
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all entries across all shards.
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().clear();
        }
    }

    /// Verifies a `TypedSignature` using the cache for ML-DSA-44 keys.
    ///
    /// Returns `(is_valid, was_cache_hit)`.
    pub fn verify_with_hit_info(
        &self,
        signature: TypedSignature<'_>,
        address: &Pubkey,
        message: &[u8],
    ) -> (bool, bool) {
        if let Some(ed25519_sig) = signature.as_ed25519() {
            return (ed25519_sig.verify(address.as_ref(), message), false);
        }

        match signature.scheme() {
            SignatureScheme::Ed25519 => (false, false),
            SignatureScheme::MlDsa44 => self.verify_mldsa44(signature, address, message),
        }
    }

    /// Verifies a `TypedSignature` using the cache for ML-DSA-44 keys.
    #[inline]
    pub fn verify(
        &self,
        signature: TypedSignature<'_>,
        address: &Pubkey,
        message: &[u8],
    ) -> bool {
        self.verify_with_hit_info(signature, address, message).0
    }

    fn verify_mldsa44(
        &self,
        signature: TypedSignature<'_>,
        address: &Pubkey,
        message: &[u8],
    ) -> (bool, bool) {
        let bump = signature.bump();
        let raw_pk_slice = signature.public_key();
        let shard_idx = self.shard_index(address);

        // Fast path: brief lock to clone Arc, release lock before verification math.
        let cached = {
            let mut guard = self.shards[shard_idx].lock();
            guard.get(address).cloned()
        };

        if let Some(entry) = cached
            && entry.matches(bump, raw_pk_slice)
        {
            let Ok(ml_sig) = MlDsa44Signature::<MlDsa44>::try_from(signature.signature()) else {
                return (false, true);
            };
            let valid =
                entry
                    .verifying_key
                    .verify_with_context(message, address.as_ref(), &ml_sig);
            return (valid, true);
        }

        // Slow path: full PDA derivation + key expansion + verification.
        if signature.derived_address().as_ref() != Some(address) {
            return (false, false);
        }

        let (Ok(encoded_pk), Ok(ml_sig)) = (
            EncodedVerifyingKey::<MlDsa44>::try_from(raw_pk_slice),
            MlDsa44Signature::<MlDsa44>::try_from(signature.signature()),
        ) else {
            return (false, false);
        };

        let verifying_key = VerifyingKey::<MlDsa44>::decode(&encoded_pk);
        let valid = verifying_key.verify_with_context(message, address.as_ref(), &ml_sig);

        // Cache-pollution defense: only cache keys that verified a valid signature.
        if valid
            && let Ok(raw_pk_array) = <[u8; ML_DSA_44_PUBLIC_KEY_BYTES]>::try_from(raw_pk_slice)
        {
            let entry = Arc::new(CachedMlDsa44Key {
                bump,
                public_key: Box::new(raw_pk_array),
                verifying_key,
            });
            self.shards[shard_idx].lock().put(*address, entry);
        }

        (valid, false)
    }
}

static GLOBAL_MLDSA44_CACHE: OnceLock<MlDsa44VerifyingKeyCache> = OnceLock::new();

/// Returns the process-wide validator-local ML-DSA-44 verifying key cache.
#[inline]
pub fn global_mldsa44_cache() -> &'static MlDsa44VerifyingKeyCache {
    GLOBAL_MLDSA44_CACHE
        .get_or_init(|| MlDsa44VerifyingKeyCache::new(DEFAULT_NUM_SHARDS, DEFAULT_TOTAL_CAPACITY))
}

/// Verifies a single typed signature using the global ML-DSA-44 key cache.
#[inline]
pub fn verify_typed_signature(
    signature: TypedSignature<'_>,
    address: &Pubkey,
    message: &[u8],
) -> bool {
    global_mldsa44_cache().verify(signature, address, message)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        rayon::prelude::*,
        solana_keypair::Keypair,
        solana_ml_dsa_keypair::MlDsa44Keypair,
        solana_signer::Signer,
        solana_typed_signature::{TypedSignatures, TypedSigner},
    };

    fn keypair_from_id(id: u64) -> MlDsa44Keypair {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&id.to_le_bytes());
        MlDsa44Keypair::from_seed(&seed)
    }

    fn sign_typed(kp: &MlDsa44Keypair, msg: &[u8]) -> (Pubkey, TypedSignatures) {
        let mut sigs = TypedSignatures::new();
        kp.try_sign_typed(msg, &mut sigs).unwrap();
        (kp.address(), sigs)
    }

    #[test]
    fn test_cache_miss_then_hit_and_tamper_rejection() {
        let cache = MlDsa44VerifyingKeyCache::new(8, 64);
        let kp = keypair_from_id(1);
        let msg = b"agave-mldsa-cache-test";
        let (addr, sigs) = sign_typed(&kp, msg);
        let sig = sigs.get(0).unwrap();

        assert_eq!(cache.verify_with_hit_info(sig, &addr, msg), (true, false));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.verify_with_hit_info(sig, &addr, msg), (true, true));
        assert_eq!(
            cache.verify_with_hit_info(sig, &addr, b"tampered"),
            (false, true)
        );

        let mut bad_sig_bytes = sig.signature().to_vec();
        bad_sig_bytes[0] ^= 0x80;
        let mut bad_sigs = TypedSignatures::new();
        bad_sigs
            .push_parts(
                SignatureScheme::MlDsa44,
                sig.bump(),
                sig.public_key(),
                &bad_sig_bytes,
            )
            .unwrap();
        assert_eq!(
            cache.verify_with_hit_info(bad_sigs.get(0).unwrap(), &addr, msg),
            (false, true)
        );
    }

    #[test]
    fn test_invalid_signature_does_not_pollute_or_evict() {
        let cache = MlDsa44VerifyingKeyCache::new(1, 2);
        let msg = b"slot-msg";
        let (a1, s1) = sign_typed(&keypair_from_id(10), msg);
        let (a2, s2) = sign_typed(&keypair_from_id(11), msg);
        let (a3, s3) = sign_typed(&keypair_from_id(12), msg);

        assert!(cache.verify(s1.get(0).unwrap(), &a1, msg));
        assert!(cache.verify(s2.get(0).unwrap(), &a2, msg));
        assert_eq!(cache.len(), 2);

        // Invalid signature for cold key must not evict a1 or a2.
        assert!(!cache.verify(s3.get(0).unwrap(), &a3, b"wrong-msg"));
        assert_eq!(
            cache.verify_with_hit_info(s1.get(0).unwrap(), &a1, msg),
            (true, true)
        );
        assert_eq!(
            cache.verify_with_hit_info(s2.get(0).unwrap(), &a2, msg),
            (true, true)
        );

        // Valid signature for a3 evicts LRU entry a1.
        assert_eq!(
            cache.verify_with_hit_info(s3.get(0).unwrap(), &a3, msg),
            (true, false)
        );
        assert_eq!(
            cache.verify_with_hit_info(s1.get(0).unwrap(), &a1, msg),
            (true, false)
        );
    }

    #[test]
    fn test_ed25519_and_concurrent_mldsa_verification() {
        let cache = MlDsa44VerifyingKeyCache::new(64, 256);
        let msg = b"concurrent-sigverify";

        let ed = Keypair::new();
        let ed_sig = ed.sign_message(msg);
        let mut ed_sigs = TypedSignatures::new();
        ed_sigs.push_ed25519(&ed_sig);
        assert!(cache.verify(ed_sigs.get(0).unwrap(), &ed.pubkey(), msg));
        assert!(!cache.verify(ed_sigs.get(0).unwrap(), &ed.pubkey(), b"bad"));

        let batch: Vec<(Pubkey, TypedSignatures, bool)> = (0..64u64)
            .map(|i| {
                let kp = keypair_from_id(100 + (i % 8));
                let (addr, sigs) = sign_typed(&kp, msg);
                (addr, sigs, i % 4 != 0)
            })
            .collect();

        assert!(batch.par_iter().all(|(addr, sigs, expected)| {
            let payload: &[u8] = if *expected { msg } else { b"bad" };
            cache.verify(sigs.get(0).unwrap(), addr, payload) == *expected
        }));
    }
}
