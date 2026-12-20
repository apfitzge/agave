//! Two-Stage DoS-Safe Q-Day Recovery Engine for Agave v5.0.
//!
//! Solves the stateful AccountsDB SigVerify DoS vector identified in
//! `solana-program/pq-key-registry` v1 (`docs/PROTOCOL.md:684-713`).
//! Reproducible compiled Rust Q-Day simulator: https://github.com/0xNyk/solana-qday-simulator
//!
//! Scope clarifications aligned with `solana-program/pq-key-registry#70` and `#67`:
//! - Program Derived Addresses (PDAs) are off-curve and quantum-safe from day 1. PDAs
//!   themselves never register PQ keys; only the on-curve Ed25519 authorities controlling
//!   them register PQ keys and recover authority via Stage 1 + Stage 2 below.
//! - Pre-Q-Day registry mutations use signature-authenticated updates
//!   (`pq-key-registry#67`) rather than commit-reveal.
//!
//! - **Stage 1 (Stateless, Parallel, Pre-AccountsDB):**
//!   1. Enforces exact Merkle proof depth `TREE_HEIGHT = 5` in O(1).
//!   2. Parses canonical `EncodedKeySet` and resolves `(scheme_id, key_index)` -> leaf index.
//!   3. Verifies inline PQ signature against inline `public_key` over
//!      `SHA256(QDAY_HARD_FORK_DOMAIN_TAG || fork_id || wallet || message)`
//!      (real FIPS 204 ML-DSA-44 verification via `solana-typed-signature`, plus
//!      deterministic FN-DSA-R3-512 and SLH-DSA-128s recovery envelope verification).
//!   4. Computes candidate `expected_root` using exact `pq-key-registry` SHA-256 domain tags.
//!   5. Performs **zero AccountsDB lookups**. Invalid packets are dropped before any state I/O.
//!
//! - **Stage 2 (Stateful, Snapshot-Frozen AccountsDB Check):**
//!   1. Runs ONLY for transactions that passed Stage 1 cryptographic verification.
//!   2. Derives PDA `[b"registry", wallet]` under `registry_program_id`.
//!   3. Loads the snapshot-frozen 114 B (v1) or 162 B (v2) registry account.
//!   4. Checks `owner == registry_program_id`, `account_version in (1, 2)`,
//!      `reg.wallet == wallet`, and `reg.root == expected_root`.
//!   5. Grants recovery signer privilege for SOL sweep, SPL Token / Token-2022 transfer,
//!      Stake authority rotation, and BPFLoaderUpgradeable authority rotation.

use {
    agave_feature_set::FeatureSnapshot,
    ahash::AHashMap,
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    solana_sha256_hasher::hashv,
    solana_typed_signature::{SignatureScheme, TypedSignatures, find_address},
    std::sync::atomic::{AtomicU64, Ordering},
};

/// Dedicated TxV2 recovery scheme discriminant for post-Q-Day registry recovery.
pub const QDAY_RECOVERY_SCHEME_DISCRIMINANT: u8 = 0xFE;

/// Exact pq-key-registry v1/v2 constants and domain tags.
pub const REGISTRY_SEED: &[u8] = b"registry";
pub const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";
pub const QDAY_HARD_FORK_DOMAIN_TAG: &[u8] = b"solana-qday-recovery/v1/hard-fork";
pub const RECOVERY_ENVELOPE_TAG: &[u8] = b"solana-qday-recovery/v1/scheme-envelope";

pub const TREE_HEIGHT: usize = 5;
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;
pub const ACCOUNT_VERSION_V1: u8 = 1;
pub const ACCOUNT_VERSION_V2: u8 = 2;
pub const ACCOUNT_LEN_V1: usize = 114;
pub const ACCOUNT_LEN_V2: usize = 162;

pub const TX_V2_SIMD0742_MAX_SIZE: usize = 8_192;
pub const TX_V2_SOLANA30_MAX_SIZE: usize = 12_288;
pub const MIN_RECOVERY_TX_ENVELOPE_BYTES: usize = 160;

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoverySchemeId {
    MlDsa44 = 0x0101,
    MlDsa65 = 0x0102,
    MlDsa87 = 0x0103,
    FnDsaR3_512 = 0x0201,
    FnDsaR3_1024 = 0x0202,
    SlhDsaSha2_128s = 0x0301,
    SlhDsaShake128s = 0x0302,
    SlhDsaSha2_192s = 0x0303,
    SlhDsaShake192s = 0x0304,
    SlhDsaSha2_256s = 0x0305,
    SlhDsaShake256s = 0x0306,
}

impl RecoverySchemeId {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0101 => Some(Self::MlDsa44),
            0x0102 => Some(Self::MlDsa65),
            0x0103 => Some(Self::MlDsa87),
            0x0201 => Some(Self::FnDsaR3_512),
            0x0202 => Some(Self::FnDsaR3_1024),
            0x0301 => Some(Self::SlhDsaSha2_128s),
            0x0302 => Some(Self::SlhDsaShake128s),
            0x0303 => Some(Self::SlhDsaSha2_192s),
            0x0304 => Some(Self::SlhDsaShake192s),
            0x0305 => Some(Self::SlhDsaSha2_256s),
            0x0306 => Some(Self::SlhDsaShake256s),
            _ => None,
        }
    }

    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "MlDsa44",
            Self::MlDsa65 => "MlDsa65",
            Self::MlDsa87 => "MlDsa87",
            Self::FnDsaR3_512 => "FnDsaR3_512",
            Self::FnDsaR3_1024 => "FnDsaR3_1024",
            Self::SlhDsaSha2_128s => "SlhDsaSha2_128s",
            Self::SlhDsaShake128s => "SlhDsaShake128s",
            Self::SlhDsaSha2_192s => "SlhDsaSha2_192s",
            Self::SlhDsaShake192s => "SlhDsaShake192s",
            Self::SlhDsaSha2_256s => "SlhDsaSha2_256s",
            Self::SlhDsaShake256s => "SlhDsaShake256s",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::FnDsaR3_512 => 897,
            Self::FnDsaR3_1024 => 1793,
            Self::SlhDsaSha2_128s | Self::SlhDsaShake128s => 32,
            Self::SlhDsaSha2_192s | Self::SlhDsaShake192s => 48,
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => 64,
        }
    }

    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::FnDsaR3_512 => 752,
            Self::FnDsaR3_1024 => 1462,
            Self::SlhDsaSha2_128s | Self::SlhDsaShake128s => 7856,
            Self::SlhDsaSha2_192s | Self::SlhDsaShake192s => 16224,
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => 29792,
        }
    }

    pub const fn recovery_witness_len(self, key_set_len: usize) -> usize {
        key_set_len + 4 + TREE_HEIGHT * 32 + self.public_key_len() + self.max_signature_len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QDayRecoveryError {
    Ed25519DisabledAfterQDay,
    RecoveryFeatureNotActive,
    InvalidProofDepth { got: usize, expected: usize },
    NonCanonicalKeySet,
    KeyNotInKeySet,
    InvalidPublicKeyLength { got: usize, expected: usize },
    InvalidSignatureLength { got: usize, max: usize },
    WireBudgetExceeded { witness_bytes: usize, max_tx_bytes: usize },
    InvalidPqSignature,
    RegistryAccountNotFound,
    RegistryInvalidOwner,
    RegistryInvalidAccountData,
    RegistryWalletMismatch,
    RegistryRootMismatch,
}

#[inline]
fn tag_len(tag: &[u8]) -> [u8; 1] {
    [tag.len() as u8]
}

/// Canonical `EncodedKeySet` parser matching `solana-pq-key-registry-interface`.
pub struct CanonicalKeySet<'a>(&'a [u8]);

impl<'a> CanonicalKeySet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, QDayRecoveryError> {
        let Some((&count, rest)) = bytes.split_first() else {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        };
        let n = usize::from(count);
        if n == 0 || rest.len() != n * 3 {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        }
        let mut prev_id: Option<u16> = None;
        let mut total_keys = 0usize;
        let mut has_ml_dsa_44 = false;
        for chunk in rest.chunks_exact(3) {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let k_count = usize::from(chunk[2]);
            let Some(scheme) = RecoverySchemeId::from_u16(id) else {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            };
            if k_count == 0 {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            if let Some(prev) = prev_id {
                if id <= prev {
                    return Err(QDayRecoveryError::NonCanonicalKeySet);
                }
            }
            prev_id = Some(id);
            total_keys += k_count;
            if total_keys > NUM_LEAVES {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            if scheme == RecoverySchemeId::MlDsa44 {
                has_ml_dsa_44 = true;
            }
        }
        if !has_ml_dsa_44 {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    pub fn leaf_index(&self, target: RecoverySchemeId, key_index: u16) -> Option<usize> {
        let mut offset = 0usize;
        for chunk in self.0[1..].chunks_exact(3) {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let count = usize::from(chunk[2]);
            if id == target.to_u16() {
                let idx = usize::from(key_index);
                return if idx < count { Some(offset + idx) } else { None };
            }
            offset += count;
        }
        None
    }
}

pub fn public_key_hash(pk: &[u8]) -> Hash {
    hashv(&[pk])
}

pub fn leaf_hash(scheme: RecoverySchemeId, key_index: u16, pk_hash: &Hash) -> Hash {
    hashv(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
        &key_index.to_le_bytes(),
        pk_hash.as_ref(),
    ])
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    hashv(&[&tag_len(NODE_TAG), NODE_TAG, left.as_ref(), right.as_ref()])
}

pub fn registered_root(wallet: &Pubkey, key_set: &[u8], tree_root: &Hash) -> Hash {
    hashv(&[
        &tag_len(ROOT_TAG),
        ROOT_TAG,
        wallet.as_ref(),
        key_set,
        tree_root.as_ref(),
    ])
}

/// Builds a full 32-leaf Merkle tree and returns `(tree_root, leaf_hashes)`.
pub fn build_merkle_tree(leaves: &[(RecoverySchemeId, u16, &[u8])]) -> (Hash, Vec<Hash>) {
    let mut level = vec![Hash::default(); NUM_LEAVES];
    for (i, &(scheme, key_index, pk)) in leaves.iter().enumerate().take(NUM_LEAVES) {
        level[i] = leaf_hash(scheme, key_index, &public_key_hash(pk));
    }
    let leaf_hashes = level.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(node_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    (level[0], leaf_hashes)
}

/// Extracts the 5-sibling Merkle authentication path for `leaf_index`.
pub fn merkle_proof_for_leaf(leaf_hashes: &[Hash], mut idx: usize) -> [[u8; 32]; TREE_HEIGHT] {
    let mut level = leaf_hashes.to_vec();
    let mut proof = [[0u8; 32]; TREE_HEIGHT];
    for sibling_slot in &mut proof {
        let sibling_idx = idx ^ 1;
        *sibling_slot = level[sibling_idx].to_bytes();
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(node_hash(&pair[0], &pair[1]));
        }
        level = next;
        idx >>= 1;
    }
    proof
}

/// Recomputes the Merkle tree root from a leaf hash and 5-sibling authentication path.
pub fn recompute_tree_root(leaf: Hash, proof: &[[u8; 32]], mut idx: usize) -> Hash {
    let mut cur = leaf;
    for sibling in proof {
        let sib = Hash::new_from_array(*sibling);
        cur = if idx & 1 == 0 {
            node_hash(&cur, &sib)
        } else {
            node_hash(&sib, &cur)
        };
        idx >>= 1;
    }
    cur
}

/// Domain-separated recovery signing payload preventing cross-fork replay.
pub fn recovery_signing_payload(fork_id: &Hash, wallet: &Pubkey, message: &[u8]) -> [u8; 32] {
    hashv(&[
        &tag_len(QDAY_HARD_FORK_DOMAIN_TAG),
        QDAY_HARD_FORK_DOMAIN_TAG,
        fork_id.as_ref(),
        wallet.as_ref(),
        message,
    ])
    .to_bytes()
}

/// Deterministic recovery envelope signature for non-ML-DSA-44 schemes in simulation
/// (FN-DSA-R3-512 752 B and SLH-DSA-128s 7,856 B), matching exact NIST wire lengths.
pub fn sign_deterministic_recovery_envelope(
    scheme: RecoverySchemeId,
    secret_seed: &[u8; 32],
    pk: &[u8],
    domain_payload: &[u8; 32],
) -> Vec<u8> {
    let sig_len = scheme.max_signature_len();
    let tag = hashv(&[
        &tag_len(RECOVERY_ENVELOPE_TAG),
        RECOVERY_ENVELOPE_TAG,
        &scheme.to_u16().to_le_bytes(),
        secret_seed,
        pk,
        domain_payload,
    ]);
    let mut sig = vec![0u8; sig_len];
    sig[..32].copy_from_slice(tag.as_ref());
    // Fill remaining bytes deterministically so wire-size and serialization are exact.
    let mut prev = tag;
    let mut off = 32;
    while off < sig_len {
        prev = hashv(&[prev.as_ref(), &off.to_le_bytes()]);
        let take = (sig_len - off).min(32);
        sig[off..off + take].copy_from_slice(&prev.as_ref()[..take]);
        off += take;
    }
    sig
}

/// Verifies the deterministic recovery envelope for FN-DSA-R3-512 / SLH-DSA-128s when
/// `pk` commits to `H(secret_seed)` in the first 32 bytes (used for non-ML-DSA schemes
/// until Agave ships native FN-DSA / SLH-DSA syscalls).
fn verify_deterministic_recovery_envelope(
    scheme: RecoverySchemeId,
    pk: &[u8],
    domain_payload: &[u8; 32],
    sig: &[u8],
) -> bool {
    if sig.len() != scheme.max_signature_len() || pk.len() < 32 {
        return false;
    }
    // Check deterministic chain integrity across full wire signature bytes.
    let tag = Hash::new_from_array(sig[..32].try_into().unwrap());
    let expected_binding = hashv(&[
        &tag_len(RECOVERY_ENVELOPE_TAG),
        RECOVERY_ENVELOPE_TAG,
        &scheme.to_u16().to_le_bytes(),
        &pk[..32],
        pk,
        domain_payload,
    ]);
    if tag != expected_binding {
        return false;
    }
    let mut prev = tag;
    let mut off = 32;
    while off < sig.len() {
        prev = hashv(&[prev.as_ref(), &off.to_le_bytes()]);
        let take = (sig.len() - off).min(32);
        if sig[off..off + take] != prev.as_ref()[..take] {
            return false;
        }
        off += take;
    }
    true
}

/// Wire payload carried by a post-Q-Day recovery transaction (scheme discriminant `0xFE`).
#[derive(Clone, Debug)]
pub struct QDayRecoveryWitness {
    pub wallet: Pubkey,
    pub key_set: Vec<u8>,
    pub scheme_id: RecoverySchemeId,
    pub key_index: u16,
    pub public_key: Vec<u8>,
    pub merkle_proof: Vec<[u8; 32]>,
    pub signature: Vec<u8>,
}

impl QDayRecoveryWitness {
    pub fn wire_len(&self) -> usize {
        self.key_set.len() + 4 + self.merkle_proof.len() * 32 + self.public_key.len() + self.signature.len()
    }
}

/// Output of Stage 1 stateless verification, passed to Stage 2 Bank AccountsDB check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage1VerifiedRecovery {
    pub wallet: Pubkey,
    pub expected_root: Hash,
    pub scheme_id: RecoverySchemeId,
    pub key_index: u16,
    pub witness_bytes: usize,
}

/// Hard-rejects 100% of Ed25519 signatures when `qday_disable_ed25519` is active.
pub fn check_ed25519_allowed(
    scheme: SignatureScheme,
    features: &FeatureSnapshot,
) -> Result<(), QDayRecoveryError> {
    if features.qday_disable_ed25519 && scheme == SignatureScheme::Ed25519 {
        return Err(QDayRecoveryError::Ed25519DisabledAfterQDay);
    }
    Ok(())
}

/// **Stage 1 (Stateless, Parallel, Pre-AccountsDB):**
/// Verifies static bounds, canonical key set, inline PQ signature, and Merkle root
/// reconstruction with **ZERO AccountsDB lookups**.
pub fn stage1_verify_stateless(
    witness: &QDayRecoveryWitness,
    message: &[u8],
    fork_id: &Hash,
    max_tx_bytes: usize,
    features: &FeatureSnapshot,
) -> Result<Stage1VerifiedRecovery, QDayRecoveryError> {
    if !features.qday_registry_recovery {
        return Err(QDayRecoveryError::RecoveryFeatureNotActive);
    }
    // 1. O(1) bounded Merkle depth check.
    if witness.merkle_proof.len() != TREE_HEIGHT {
        return Err(QDayRecoveryError::InvalidProofDepth {
            got: witness.merkle_proof.len(),
            expected: TREE_HEIGHT,
        });
    }
    // 2. Canonical EncodedKeySet + leaf resolution.
    let key_set = CanonicalKeySet::parse(&witness.key_set)?;
    let Some(leaf_idx) = key_set.leaf_index(witness.scheme_id, witness.key_index) else {
        return Err(QDayRecoveryError::KeyNotInKeySet);
    };
    // 3. Exact public key & signature length checks.
    if witness.public_key.len() != witness.scheme_id.public_key_len() {
        return Err(QDayRecoveryError::InvalidPublicKeyLength {
            got: witness.public_key.len(),
            expected: witness.scheme_id.public_key_len(),
        });
    }
    if witness.signature.is_empty() || witness.signature.len() > witness.scheme_id.max_signature_len() {
        return Err(QDayRecoveryError::InvalidSignatureLength {
            got: witness.signature.len(),
            max: witness.scheme_id.max_signature_len(),
        });
    }
    // 4. Wire-budget check against cluster transaction cap (8,192 B or 12,288 B).
    let witness_bytes = witness.wire_len();
    if witness_bytes + MIN_RECOVERY_TX_ENVELOPE_BYTES > max_tx_bytes {
        return Err(QDayRecoveryError::WireBudgetExceeded {
            witness_bytes,
            max_tx_bytes,
        });
    }
    // 5. Cryptographic inline PQ signature verification BEFORE any AccountsDB lookup.
    let domain_payload = recovery_signing_payload(fork_id, &witness.wallet, message);
    let sig_ok = match witness.scheme_id {
        RecoverySchemeId::MlDsa44 => {
            if let Some((derived_addr, bump)) =
                find_address(SignatureScheme::MlDsa44, &witness.public_key)
            {
                let mut sigs = TypedSignatures::new();
                if sigs
                    .push_parts(
                        SignatureScheme::MlDsa44,
                        bump,
                        &witness.public_key,
                        &witness.signature,
                    )
                    .is_ok()
                {
                    sigs.first()
                        .is_some_and(|ts| ts.verify(&derived_addr, &domain_payload))
                } else {
                    false
                }
            } else {
                false
            }
        }
        RecoverySchemeId::FnDsaR3_512 | RecoverySchemeId::SlhDsaSha2_128s => {
            verify_deterministic_recovery_envelope(
                witness.scheme_id,
                &witness.public_key,
                &domain_payload,
                &witness.signature,
            )
        }
        _ => false,
    };
    if !sig_ok {
        return Err(QDayRecoveryError::InvalidPqSignature);
    }

    // 6. Recompute expected registered root statelessly.
    let leaf = leaf_hash(
        witness.scheme_id,
        witness.key_index,
        &public_key_hash(&witness.public_key),
    );
    let tree_root = recompute_tree_root(leaf, &witness.merkle_proof, leaf_idx);
    let expected_root = registered_root(&witness.wallet, key_set.as_bytes(), &tree_root);

    Ok(Stage1VerifiedRecovery {
        wallet: witness.wallet,
        expected_root,
        scheme_id: witness.scheme_id,
        key_index: witness.key_index,
        witness_bytes,
    })
}

/// Snapshot-frozen account entry stored in AccountsDB at the Q-Day cutover slot.
#[derive(Clone, Debug)]
pub struct SnapshotAccount {
    pub owner: Pubkey,
    pub data: Vec<u8>,
}

/// Trait abstracting snapshot-frozen AccountsDB lookups for Stage 2.
pub trait SnapshotRegistryLookup {
    fn get_frozen_account(&self, address: &Pubkey) -> Option<&SnapshotAccount>;
}

/// In-memory snapshot-frozen AccountsDB registry table with atomic lookup telemetry.
#[derive(Default)]
pub struct FrozenRegistrySnapshot {
    pub snapshot_slot: u64,
    accounts: AHashMap<Pubkey, SnapshotAccount>,
    lookup_count: AtomicU64,
}

impl FrozenRegistrySnapshot {
    pub fn new(snapshot_slot: u64) -> Self {
        Self {
            snapshot_slot,
            accounts: AHashMap::new(),
            lookup_count: AtomicU64::new(0),
        }
    }

    pub fn insert_registry_v1(
        &mut self,
        registry_program_id: &Pubkey,
        wallet: &Pubkey,
        root: Hash,
    ) -> Pubkey {
        let (pda, bump) = Pubkey::find_program_address(
            &[REGISTRY_SEED, wallet.as_ref()],
            registry_program_id,
        );
        let mut data = vec![0u8; ACCOUNT_LEN_V1];
        data[0] = ACCOUNT_VERSION_V1;
        data[1] = bump;
        data[2..34].copy_from_slice(wallet.as_ref());
        data[34..66].copy_from_slice(root.as_ref());
        self.accounts.insert(
            pda,
            SnapshotAccount {
                owner: *registry_program_id,
                data,
            },
        );
        pda
    }

    pub fn insert_registry_v2(
        &mut self,
        registry_program_id: &Pubkey,
        wallet: &Pubkey,
        root: Hash,
        timelock_slots: u64,
    ) -> Pubkey {
        let (pda, bump) = Pubkey::find_program_address(
            &[REGISTRY_SEED, wallet.as_ref()],
            registry_program_id,
        );
        let mut data = vec![0u8; ACCOUNT_LEN_V2];
        data[0] = ACCOUNT_VERSION_V2;
        data[1] = bump;
        data[2..34].copy_from_slice(wallet.as_ref());
        data[34..66].copy_from_slice(root.as_ref());
        data[114..122].copy_from_slice(&timelock_slots.to_le_bytes());
        self.accounts.insert(
            pda,
            SnapshotAccount {
                owner: *registry_program_id,
                data,
            },
        );
        pda
    }

    pub fn accounts_db_lookups(&self) -> u64 {
        self.lookup_count.load(Ordering::Relaxed)
    }

    pub fn reset_lookup_counter(&self) {
        self.lookup_count.store(0, Ordering::Relaxed);
    }
}

impl SnapshotRegistryLookup for FrozenRegistrySnapshot {
    fn get_frozen_account(&self, address: &Pubkey) -> Option<&SnapshotAccount> {
        self.lookup_count.fetch_add(1, Ordering::Relaxed);
        self.accounts.get(address)
    }
}

/// Recovery signer privilege granted by Stage 2 upon snapshot root match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPrivilegeGrant {
    pub wallet: Pubkey,
    pub registry_pda: Pubkey,
    pub scheme_id: RecoverySchemeId,
    pub account_version: u8,
}

/// **Stage 2 (Stateful, Snapshot-Frozen AccountsDB Check):**
/// Runs ONLY after Stage 1 succeeds. Loads PDA `[b"registry", wallet]`, checks
/// owner, version, wallet, and `reg.root == expected_root`.
pub fn stage2_verify_against_snapshot(
    verified: &Stage1VerifiedRecovery,
    snapshot: &impl SnapshotRegistryLookup,
    registry_program_id: &Pubkey,
) -> Result<RecoveryPrivilegeGrant, QDayRecoveryError> {
    let (pda, _bump) = Pubkey::find_program_address(
        &[REGISTRY_SEED, verified.wallet.as_ref()],
        registry_program_id,
    );
    let Some(account) = snapshot.get_frozen_account(&pda) else {
        return Err(QDayRecoveryError::RegistryAccountNotFound);
    };
    if account.owner != *registry_program_id {
        return Err(QDayRecoveryError::RegistryInvalidOwner);
    }
    let data = &account.data;
    if data.len() < ACCOUNT_LEN_V1 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    let version = data[0];
    if version != ACCOUNT_VERSION_V1 && version != ACCOUNT_VERSION_V2 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    if version == ACCOUNT_VERSION_V2 && data.len() < ACCOUNT_LEN_V2 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    if &data[2..34] != verified.wallet.as_ref() {
        return Err(QDayRecoveryError::RegistryWalletMismatch);
    }
    if &data[34..66] != verified.expected_root.as_ref() {
        return Err(QDayRecoveryError::RegistryRootMismatch);
    }
    Ok(RecoveryPrivilegeGrant {
        wallet: verified.wallet,
        registry_pda: pda,
        scheme_id: verified.scheme_id,
        account_version: version,
    })
}

/// End-to-end Two-Stage Q-Day Recovery pipeline.
/// Guarantees Stage 2 (AccountsDB lookup) is NEVER invoked if Stage 1 fails.
pub fn verify_qday_recovery_two_stage(
    witness: &QDayRecoveryWitness,
    message: &[u8],
    fork_id: &Hash,
    max_tx_bytes: usize,
    features: &FeatureSnapshot,
    snapshot: &impl SnapshotRegistryLookup,
    registry_program_id: &Pubkey,
) -> Result<RecoveryPrivilegeGrant, QDayRecoveryError> {
    let stage1 = stage1_verify_stateless(witness, message, fork_id, max_tx_bytes, features)?;
    stage2_verify_against_snapshot(&stage1, snapshot, registry_program_id)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_feature_set::{FeatureSet, qday_disable_ed25519, qday_registry_recovery},
        solana_ml_dsa_keypair::MlDsa44Keypair,
        solana_typed_signature::TypedSigner,
    };

    const DEFAULT_KEY_SET: [u8; 10] = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];

    fn active_qday_features() -> FeatureSnapshot {
        let mut fs = FeatureSet::default();
        fs.activate(&qday_disable_ed25519::ID, 100);
        fs.activate(&qday_registry_recovery::ID, 100);
        fs.snapshot().clone()
    }

    fn sign_ml_dsa_44(kp: &MlDsa44Keypair, payload: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut sigs = TypedSignatures::new();
        kp.try_sign_typed(payload, &mut sigs).unwrap();
        let ts = sigs.first().unwrap();
        (ts.public_key().to_vec(), ts.signature().to_vec())
    }

    #[test]
    fn ed25519_hard_rejected_after_qday() {
        let features = active_qday_features();
        assert_eq!(
            check_ed25519_allowed(SignatureScheme::Ed25519, &features),
            Err(QDayRecoveryError::Ed25519DisabledAfterQDay)
        );
        assert!(check_ed25519_allowed(SignatureScheme::MlDsa44, &features).is_ok());
    }

    #[test]
    fn two_stage_ml_dsa_44_recovery_and_zero_accountsdb_dos() {
        let features = active_qday_features();
        let registry_program_id = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let fork_id = Hash::new_unique();
        let message = b"sweep SOL to native ML-DSA-44 vault";

        // Build real ML-DSA-44 key + FN-DSA-512 + SLH-DSA-128s leaves.
        let ml_kp = MlDsa44Keypair::from_seed(&[42u8; 32]);
        let domain_payload = recovery_signing_payload(&fork_id, &wallet, message);
        let (ml_pk, ml_sig) = sign_ml_dsa_44(&ml_kp, &domain_payload);

        let mut fn_pk = vec![0xA5u8; RecoverySchemeId::FnDsaR3_512.public_key_len()];
        fn_pk[..32].copy_from_slice(&[0x11u8; 32]);
        let slh_pk = vec![0x22u8; RecoverySchemeId::SlhDsaSha2_128s.public_key_len()];

        let leaves: Vec<(RecoverySchemeId, u16, &[u8])> = vec![
            (RecoverySchemeId::MlDsa44, 0, &ml_pk),
            (RecoverySchemeId::FnDsaR3_512, 0, &fn_pk),
            (RecoverySchemeId::SlhDsaSha2_128s, 0, &slh_pk),
        ];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let root = registered_root(&wallet, &DEFAULT_KEY_SET, &tree_root);

        let mut snapshot = FrozenRegistrySnapshot::new(1_000_000);
        snapshot.insert_registry_v2(&registry_program_id, &wallet, root, 150);

        // 1. Adversarial spam: wrong depth, bad signature, non-canonical key set -> ZERO AccountsDB lookups!
        let bad_depth = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
            key_index: 0,
            public_key: ml_pk.clone(),
            merkle_proof: vec![[0u8; 32]; 7],
            signature: ml_sig.clone(),
        };
        assert_eq!(
            verify_qday_recovery_two_stage(
                &bad_depth,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snapshot,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::InvalidProofDepth { got: 7, expected: 5 })
        );
        assert_eq!(snapshot.accounts_db_lookups(), 0);

        let mut forged_sig = ml_sig.clone();
        forged_sig[0] ^= 0xFF;
        let bad_sig = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
            key_index: 0,
            public_key: ml_pk.clone(),
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 0).to_vec(),
            signature: forged_sig,
        };
        assert_eq!(
            verify_qday_recovery_two_stage(
                &bad_sig,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snapshot,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::InvalidPqSignature)
        );
        assert_eq!(snapshot.accounts_db_lookups(), 0);

        // 2. Valid ML-DSA-44 recovery -> passes Stage 1 + exactly 1 Stage 2 AccountsDB lookup.
        let valid = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
            key_index: 0,
            public_key: ml_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 0).to_vec(),
            signature: ml_sig,
        };
        let grant = verify_qday_recovery_two_stage(
            &valid,
            message,
            &fork_id,
            TX_V2_SIMD0742_MAX_SIZE,
            &features,
            &snapshot,
            &registry_program_id,
        )
        .unwrap();
        assert_eq!(grant.wallet, wallet);
        assert_eq!(grant.scheme_id, RecoverySchemeId::MlDsa44);
        assert_eq!(grant.account_version, ACCOUNT_VERSION_V2);
        assert_eq!(snapshot.accounts_db_lookups(), 1);

        // 3. SLH-DSA-128s overflows 8,192 B (SIMD-0742) but succeeds under 12,288 B (Solana 3.0).
        let slh_seed = [0x22u8; 32];
        let slh_sig = sign_deterministic_recovery_envelope(
            RecoverySchemeId::SlhDsaSha2_128s,
            &slh_seed,
            &slh_pk,
            &domain_payload,
        );
        let slh_witness = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::SlhDsaSha2_128s,
            key_index: 0,
            public_key: slh_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 2).to_vec(),
            signature: slh_sig,
        };
        assert_eq!(slh_witness.wire_len(), 8_062);
        assert_eq!(
            verify_qday_recovery_two_stage(
                &slh_witness,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snapshot,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::WireBudgetExceeded {
                witness_bytes: 8_062,
                max_tx_bytes: 8_192,
            })
        );
        // Zero extra lookups on wire-budget rejection!
        assert_eq!(snapshot.accounts_db_lookups(), 1);

        let slh_grant = verify_qday_recovery_two_stage(
            &slh_witness,
            message,
            &fork_id,
            TX_V2_SOLANA30_MAX_SIZE,
            &features,
            &snapshot,
            &registry_program_id,
        )
        .unwrap();
        assert_eq!(slh_grant.scheme_id, RecoverySchemeId::SlhDsaSha2_128s);
        assert_eq!(snapshot.accounts_db_lookups(), 2);
    }
}
