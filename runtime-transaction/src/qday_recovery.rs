//! Q-Day recovery prototype for the Solana PQ key registry.
//!
//! Stage 1 checks a witness without reading accounts. The canonical key set
//! lists each scheme once, in increasing order, so its position determines
//! the Merkle leaf. Only ML-DSA-44 verification is available outside tests.
//!
//! Stage 2 compares the candidate root with a caller-supplied snapshot.
//! It accepts the current 74-byte registry and historical 114-byte accounts.
//! Both use version 1 and share the same bump, wallet, and root offsets.
//! The caller is responsible for selecting the trusted snapshot and fork.
//!
//! These helpers do not decode transactions, access Bank or AccountsDB,
//! enforce replay protection, or grant signer privileges.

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

/// Exact pq-key-registry v1 constants and domain tags.
pub const REGISTRY_SEED: &[u8] = b"registry";
pub const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";
pub const QDAY_HARD_FORK_DOMAIN_TAG: &[u8] = b"solana-qday-recovery/v1/hard-fork";
#[cfg(test)]
pub const RECOVERY_ENVELOPE_TAG: &[u8] = b"solana-qday-recovery/v1/scheme-envelope";

pub const TREE_HEIGHT: usize = 5;
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;
/// Both the current upstream 74 B layout and historical 114 B snapshots use
/// `account_version = 1`.
pub const ACCOUNT_VERSION_V1: u8 = 1;
/// Historical `solana-program/pq-key-registry` v1 layout:
/// `version(1) + bump(1) + wallet(32) + root(32) + lock_nonce(16) + lock(32) = 114` bytes.
/// This is retained only for historical snapshot-compatibility tests; current
/// registry main uses the 74 B layout below.
pub const LEGACY_ACCOUNT_LEN_V1: usize = 114;
/// Current registry main and the #67 head drop `lock_nonce` and `lock`, and
/// add `updated_slot(8)` while keeping `account_version = 1`:
/// `version(1) + bump(1) + wallet(32) + root(32) + updated_slot(8) = 74` bytes.
pub const ACCOUNT_LEN_V1: usize = 74;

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
        key_set_len + 2 + TREE_HEIGHT * 32 + self.public_key_len() + self.max_signature_len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QDayRecoveryError {
    Ed25519DisabledAfterQDay,
    RecoveryFeatureNotActive,
    InvalidProofDepth {
        got: usize,
        expected: usize,
    },
    NonCanonicalKeySet,
    KeyNotInKeySet,
    InvalidPublicKeyLength {
        got: usize,
        expected: usize,
    },
    InvalidSignatureLength {
        got: usize,
        max: usize,
    },
    WireBudgetExceeded {
        witness_bytes: usize,
        max_tx_bytes: usize,
    },
    UnsupportedScheme,
    InvalidPqSignature,
    RegistryAccountNotFound,
    RegistryInvalidOwner,
    RegistryInvalidAccountData,
    RegistryWalletMismatch,
    RegistryRootMismatch,
    RegistryUpdatedAfterSnapshot,
}

#[inline]
fn tag_len(tag: &[u8]) -> [u8; 1] {
    [tag.len() as u8]
}

/// Canonical `EncodedKeySet` parser matching `solana-pq-key-registry-interface`.
///
/// Each entry is one `scheme_id:u16le`; its position is the registered key's
/// Merkle-leaf index. ML-DSA-44 is mandatory and therefore always leaf zero.
pub struct CanonicalKeySet<'a>(&'a [u8]);

impl<'a> CanonicalKeySet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, QDayRecoveryError> {
        let Some((&count, rest)) = bytes.split_first() else {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        };
        let n = usize::from(count);
        if n == 0 || rest.len() != n * 2 {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        }
        let mut prev_id: Option<u16> = None;
        for (index, chunk) in rest.as_chunks::<2>().0.iter().enumerate() {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            if RecoverySchemeId::from_u16(id).is_none() {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            if let Some(prev) = prev_id
                && id <= prev
            {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            prev_id = Some(id);
            if index == 0 && id != RecoverySchemeId::MlDsa44.to_u16() {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    pub fn leaf_index(&self, target: RecoverySchemeId) -> Option<usize> {
        for (index, chunk) in self.0[1..].as_chunks::<2>().0.iter().enumerate() {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            if id == target.to_u16() {
                return Some(index);
            }
        }
        None
    }
}

pub fn public_key_hash(pk: &[u8]) -> Hash {
    hashv(&[pk])
}

pub fn leaf_hash(scheme: RecoverySchemeId, pk_hash: &Hash) -> Hash {
    hashv(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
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
pub fn build_merkle_tree(leaves: &[(RecoverySchemeId, &[u8])]) -> (Hash, Vec<Hash>) {
    let mut level = vec![Hash::default(); NUM_LEAVES];
    for (i, &(scheme, pk)) in leaves.iter().enumerate().take(NUM_LEAVES) {
        level[i] = leaf_hash(scheme, &public_key_hash(pk));
    }
    let leaf_hashes = level.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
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
        for pair in level.as_chunks::<2>().0 {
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

/// Binds the recovery signing payload to the supplied fork identifier and wallet.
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

/// Test-only deterministic recovery envelope for non-ML-DSA-44 wire-budget simulation
/// (FN-DSA-R3-512 752 B and SLH-DSA-128s 7,856 B). Strictly gated behind `#[cfg(test)]`
/// because it is NOT cryptographically unforgeable.
#[cfg(test)]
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

/// Test-only deterministic recovery envelope verifier for FN-DSA-R3-512 / SLH-DSA-128s.
/// Strictly gated behind `#[cfg(test)]`: non-test builds MUST reject non-ML-DSA schemes
/// with `QDayRecoveryError::UnsupportedScheme` until real NIST FIPS 205 / Falcon
/// cryptographic verifiers are wired in.
#[cfg(test)]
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
    pub public_key: Vec<u8>,
    pub merkle_proof: Vec<[u8; 32]>,
    pub signature: Vec<u8>,
}

impl QDayRecoveryWitness {
    /// Modeled witness bytes. The wallet and message belong to the outer
    /// transaction, whose minimum size is budgeted separately.
    pub fn wire_len(&self) -> usize {
        self.key_set.len()
            + 2
            + self.merkle_proof.len() * 32
            + self.public_key.len()
            + self.signature.len()
    }
}

/// Output of Stage 1 verification, passed to this prototype's snapshot check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage1VerifiedRecovery {
    pub wallet: Pubkey,
    pub expected_root: Hash,
    pub scheme_id: RecoverySchemeId,
    pub witness_bytes: usize,
}

/// Applies the modeled Ed25519 cutover policy to one signature scheme.
pub fn check_ed25519_allowed(
    scheme: SignatureScheme,
    features: &FeatureSnapshot,
) -> Result<(), QDayRecoveryError> {
    if features.qday_disable_ed25519 && scheme == SignatureScheme::Ed25519 {
        return Err(QDayRecoveryError::Ed25519DisabledAfterQDay);
    }
    Ok(())
}

/// **Stage 1 (stateless model):**
/// Verifies static bounds, canonical key set, inline PQ signature, and Merkle root
/// reconstruction without a snapshot lookup.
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
    let Some(leaf_idx) = key_set.leaf_index(witness.scheme_id) else {
        return Err(QDayRecoveryError::KeyNotInKeySet);
    };
    // 3. Exact public key & signature length checks.
    if witness.public_key.len() != witness.scheme_id.public_key_len() {
        return Err(QDayRecoveryError::InvalidPublicKeyLength {
            got: witness.public_key.len(),
            expected: witness.scheme_id.public_key_len(),
        });
    }
    if witness.signature.is_empty()
        || witness.signature.len() > witness.scheme_id.max_signature_len()
    {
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
    // 5. Cryptographic inline PQ signature verification before any snapshot lookup.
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
            // In non-test builds, FN-DSA-R3-512 and SLH-DSA-128s MUST be rejected with
            // UnsupportedScheme until real NIST FIPS 205 / Falcon cryptographic verifiers
            // are wired in. The deterministic hash envelope is test-only for wire-budget
            // and two-stage pipeline testing because deriving a tag from public key bytes
            // is trivially forgeable by anyone possessing the public key.
            #[cfg(test)]
            {
                verify_deterministic_recovery_envelope(
                    witness.scheme_id,
                    &witness.public_key,
                    &domain_payload,
                    &witness.signature,
                )
            }
            #[cfg(not(test))]
            {
                return Err(QDayRecoveryError::UnsupportedScheme);
            }
        }
        _ => return Err(QDayRecoveryError::UnsupportedScheme),
    };
    if !sig_ok {
        return Err(QDayRecoveryError::InvalidPqSignature);
    }

    // 6. Recompute expected registered root statelessly.
    let leaf = leaf_hash(witness.scheme_id, &public_key_hash(&witness.public_key));
    let tree_root = recompute_tree_root(leaf, &witness.merkle_proof, leaf_idx);
    let expected_root = registered_root(&witness.wallet, key_set.as_bytes(), &tree_root);

    Ok(Stage1VerifiedRecovery {
        wallet: witness.wallet,
        expected_root,
        scheme_id: witness.scheme_id,
        witness_bytes,
    })
}

/// Snapshot-frozen account entry used by this prototype's lookup model.
#[derive(Clone, Debug)]
pub struct SnapshotAccount {
    pub owner: Pubkey,
    pub data: Vec<u8>,
}

/// Trait abstracting snapshot-frozen lookups for the Stage 2 model.
pub trait SnapshotRegistryLookup {
    fn snapshot_slot(&self) -> u64;

    fn get_frozen_account(&self, address: &Pubkey) -> Option<&SnapshotAccount>;
}

/// In-memory snapshot-frozen registry table with atomic lookup telemetry.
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

    pub fn insert_legacy_registry_v1(
        &mut self,
        registry_program_id: &Pubkey,
        wallet: &Pubkey,
        root: Hash,
    ) -> Pubkey {
        let (pda, bump) =
            Pubkey::find_program_address(&[REGISTRY_SEED, wallet.as_ref()], registry_program_id);
        let mut data = vec![0u8; LEGACY_ACCOUNT_LEN_V1];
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

    /// Inserts a current 74-byte registry account (`account_version = 1`).
    pub fn insert_registry_v1(
        &mut self,
        registry_program_id: &Pubkey,
        wallet: &Pubkey,
        root: Hash,
        updated_slot: u64,
    ) -> Pubkey {
        let (pda, bump) =
            Pubkey::find_program_address(&[REGISTRY_SEED, wallet.as_ref()], registry_program_id);
        let mut data = vec![0u8; ACCOUNT_LEN_V1];
        data[0] = ACCOUNT_VERSION_V1;
        data[1] = bump;
        data[2..34].copy_from_slice(wallet.as_ref());
        data[34..66].copy_from_slice(root.as_ref());
        data[66..74].copy_from_slice(&updated_slot.to_le_bytes());
        self.accounts.insert(
            pda,
            SnapshotAccount {
                owner: *registry_program_id,
                data,
            },
        );
        pda
    }

    #[cfg(test)]
    pub fn insert_raw_account(&mut self, pda: Pubkey, account: SnapshotAccount) {
        self.accounts.insert(pda, account);
    }

    pub fn accounts_db_lookups(&self) -> u64 {
        self.lookup_count.load(Ordering::Relaxed)
    }

    pub fn reset_lookup_counter(&self) {
        self.lookup_count.store(0, Ordering::Relaxed);
    }
}

impl SnapshotRegistryLookup for FrozenRegistrySnapshot {
    fn snapshot_slot(&self) -> u64 {
        self.snapshot_slot
    }

    fn get_frozen_account(&self, address: &Pubkey) -> Option<&SnapshotAccount> {
        self.lookup_count.fetch_add(1, Ordering::Relaxed);
        self.accounts.get(address)
    }
}

/// Compatibility result returned by Stage 2; it does not grant any runtime privilege.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPrivilegeGrant {
    pub wallet: Pubkey,
    pub registry_pda: Pubkey,
    pub scheme_id: RecoverySchemeId,
    pub account_version: u8,
}

/// **Stage 2 (snapshot model):**
/// Runs only after Stage 1 succeeds. It checks a supplied frozen snapshot's PDA,
/// owner, version, wallet, root and current-layout `updated_slot`; it does not
/// access a Bank or AccountsDB.
pub fn stage2_verify_against_snapshot(
    verified: &Stage1VerifiedRecovery,
    snapshot: &impl SnapshotRegistryLookup,
    registry_program_id: &Pubkey,
) -> Result<RecoveryPrivilegeGrant, QDayRecoveryError> {
    let (pda, expected_bump) = Pubkey::find_program_address(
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
    if data.len() != LEGACY_ACCOUNT_LEN_V1 && data.len() != ACCOUNT_LEN_V1 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    let version = data[0];
    if version != ACCOUNT_VERSION_V1 || data[1] != expected_bump {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    if &data[2..34] != verified.wallet.as_ref() {
        return Err(QDayRecoveryError::RegistryWalletMismatch);
    }
    if &data[34..66] != verified.expected_root.as_ref() {
        return Err(QDayRecoveryError::RegistryRootMismatch);
    }
    if data.len() == ACCOUNT_LEN_V1 {
        let updated_slot = u64::from_le_bytes(data[66..74].try_into().expect("74-byte layout"));
        if updated_slot > snapshot.snapshot_slot() {
            return Err(QDayRecoveryError::RegistryUpdatedAfterSnapshot);
        }
    }
    Ok(RecoveryPrivilegeGrant {
        wallet: verified.wallet,
        registry_pda: pda,
        scheme_id: verified.scheme_id,
        account_version: version,
    })
}

/// Complete helper-model pipeline.
/// Stage 2's supplied snapshot lookup is not invoked if Stage 1 fails.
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

    const DEFAULT_KEY_SET: [u8; 7] = [3, 1, 1, 1, 2, 1, 3];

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
    fn rejects_noncanonical_registry_key_sets() {
        for bytes in [
            &[][..],
            &[0],
            &[1, 1],
            &[1, 1, 2],                      // missing ML-DSA-44
            &[2, 1, 1, 1, 1],                // duplicate
            &[3, 1, 1, 1, 3, 1, 2],          // out of order
            &[2, 1, 1, 0xff, 0xff],          // unknown scheme
            &[3, 1, 1, 1, 1, 2, 1, 1, 3, 1], // obsolete per-scheme key counts
        ] {
            assert!(matches!(
                CanonicalKeySet::parse(bytes),
                Err(QDayRecoveryError::NonCanonicalKeySet)
            ));
        }
    }

    #[test]
    fn registry_key_set_and_merkle_vectors_match_interface() {
        // Mirrors `interface/src/merkle.rs`'s
        // `hashes_use_length_prefixed_tags` compatibility vectors.
        let key_set = CanonicalKeySet::parse(&DEFAULT_KEY_SET).unwrap();
        assert_eq!(key_set.leaf_index(RecoverySchemeId::MlDsa44), Some(0));
        assert_eq!(key_set.leaf_index(RecoverySchemeId::FnDsaR3_512), Some(1));
        assert_eq!(
            key_set.leaf_index(RecoverySchemeId::SlhDsaSha2_128s),
            Some(2)
        );
        assert_eq!(key_set.leaf_index(RecoverySchemeId::MlDsa65), None);

        assert_eq!(
            node_hash(&Hash::default(), &Hash::default()),
            Hash::new_from_array([
                0x18, 0xee, 0xc2, 0x29, 0x46, 0xd4, 0x29, 0x68, 0x0b, 0x28, 0x88, 0x94, 0x82, 0x13,
                0xaf, 0x05, 0x56, 0x0b, 0xfb, 0xd6, 0x00, 0x04, 0xf0, 0xf9, 0xe6, 0x4f, 0x4d, 0x78,
                0xe3, 0xba, 0xa7, 0xdc,
            ])
        );
        assert_eq!(
            leaf_hash(
                RecoverySchemeId::FnDsaR3_512,
                &Hash::new_from_array([9u8; 32])
            ),
            Hash::new_from_array([
                0x1e, 0x0b, 0xb0, 0x1a, 0x6e, 0xc4, 0x2b, 0x84, 0x36, 0xb5, 0x70, 0x7b, 0x45, 0x4a,
                0x4e, 0x3a, 0x5b, 0xc6, 0xe2, 0x44, 0x89, 0x76, 0xf4, 0x2e, 0xfc, 0xd3, 0xea, 0xef,
                0x3e, 0x99, 0x9d, 0x9e,
            ])
        );
        assert_eq!(
            registered_root(
                &Pubkey::new_from_array([1u8; 32]),
                &DEFAULT_KEY_SET,
                &Hash::new_from_array([2u8; 32]),
            ),
            Hash::new_from_array([
                0x47, 0xf2, 0x32, 0xaa, 0x2c, 0x7c, 0x2e, 0x89, 0xa8, 0x6c, 0xff, 0x85, 0x6c, 0x4c,
                0x6d, 0xb1, 0xc0, 0x83, 0xfd, 0xf3, 0xc1, 0x2c, 0x7f, 0x94, 0x71, 0xf3, 0xd9, 0xa9,
                0x69, 0xa8, 0x6c, 0x05,
            ])
        );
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

        let leaves: Vec<(RecoverySchemeId, &[u8])> = vec![
            (RecoverySchemeId::MlDsa44, &ml_pk),
            (RecoverySchemeId::FnDsaR3_512, &fn_pk),
            (RecoverySchemeId::SlhDsaSha2_128s, &slh_pk),
        ];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let root = registered_root(&wallet, &DEFAULT_KEY_SET, &tree_root);

        let mut snapshot = FrozenRegistrySnapshot::new(1_000_000);
        snapshot.insert_registry_v1(&registry_program_id, &wallet, root, 999_500);

        // 1. Adversarial spam: wrong depth, bad signature, non-canonical key set -> ZERO AccountsDB lookups!
        let bad_depth = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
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
            Err(QDayRecoveryError::InvalidProofDepth {
                got: 7,
                expected: 5
            })
        );
        assert_eq!(snapshot.accounts_db_lookups(), 0);

        let mut forged_sig = ml_sig.clone();
        forged_sig[0] ^= 0xFF;
        let bad_sig = QDayRecoveryWitness {
            wallet,
            key_set: DEFAULT_KEY_SET.to_vec(),
            scheme_id: RecoverySchemeId::MlDsa44,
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
        assert_eq!(grant.account_version, ACCOUNT_VERSION_V1);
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
            public_key: slh_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 2).to_vec(),
            signature: slh_sig,
        };
        assert_eq!(slh_witness.wire_len(), 8_057);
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
                witness_bytes: 8_057,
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

    #[test]
    fn stage2_accepts_historical_114b_and_current_74b_layouts_and_rejects_malformed_data() {
        let features = active_qday_features();
        let registry_program_id = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let fork_id = Hash::new_unique();
        let message = b"rotate authority after q-day";

        let ml_kp = MlDsa44Keypair::from_seed(&[77u8; 32]);
        let domain_payload = recovery_signing_payload(&fork_id, &wallet, message);
        let (ml_pk, ml_sig) = sign_ml_dsa_44(&ml_kp, &domain_payload);

        let leaves: Vec<(RecoverySchemeId, &[u8])> = vec![(RecoverySchemeId::MlDsa44, &ml_pk)];
        let single_key_set = vec![1u8, 0x01, 0x01];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let root = registered_root(&wallet, &single_key_set, &tree_root);

        let witness = QDayRecoveryWitness {
            wallet,
            key_set: single_key_set,
            scheme_id: RecoverySchemeId::MlDsa44,
            public_key: ml_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 0).to_vec(),
            signature: ml_sig,
        };

        // 1. Historical 114-byte v1 snapshot layout remains readable.
        let mut snap_legacy = FrozenRegistrySnapshot::new(0);
        let pda = snap_legacy.insert_legacy_registry_v1(&registry_program_id, &wallet, root);
        let grant_legacy = verify_qday_recovery_two_stage(
            &witness,
            message,
            &fork_id,
            TX_V2_SIMD0742_MAX_SIZE,
            &features,
            &snap_legacy,
            &registry_program_id,
        )
        .unwrap();
        assert_eq!(grant_legacy.registry_pda, pda);
        assert_eq!(grant_legacy.account_version, ACCOUNT_VERSION_V1);

        // 2. Current 74-byte accounts at or before the snapshot are visible.
        for updated_slot in [999_999, 1_000_000] {
            let mut snap_current = FrozenRegistrySnapshot::new(1_000_000);
            assert_eq!(
                snap_current.insert_registry_v1(&registry_program_id, &wallet, root, updated_slot),
                pda
            );
            let data = &snap_current.accounts[&pda].data;
            assert_eq!(data.len(), ACCOUNT_LEN_V1);
            assert_eq!(&data[66..], &updated_slot.to_le_bytes());
            let grant_current = verify_qday_recovery_two_stage(
                &witness,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snap_current,
                &registry_program_id,
            )
            .unwrap();
            assert_eq!(grant_current.registry_pda, pda);
            assert_eq!(grant_current.account_version, ACCOUNT_VERSION_V1);
        }

        // 3. A state written after the frozen slot must not be used, even at u64::MAX.
        for updated_slot in [1_000_001, u64::MAX] {
            let mut snap_after = FrozenRegistrySnapshot::new(1_000_000);
            snap_after.insert_registry_v1(&registry_program_id, &wallet, root, updated_slot);
            assert_eq!(
                verify_qday_recovery_two_stage(
                    &witness,
                    message,
                    &fork_id,
                    TX_V2_SIMD0742_MAX_SIZE,
                    &features,
                    &snap_after,
                    &registry_program_id,
                ),
                Err(QDayRecoveryError::RegistryUpdatedAfterSnapshot),
                "expected current account at slot {updated_slot} to be absent"
            );
        }

        // Reject malformed lengths, including the superseded 82-byte draft.
        let (_, bump) =
            Pubkey::find_program_address(&[REGISTRY_SEED, wallet.as_ref()], &registry_program_id);
        for bad_len in [0usize, 66, 73, 75, 82, 83, 113, 115, 162] {
            let mut snap_bad = FrozenRegistrySnapshot::new(1_000_000);
            let mut data = vec![0u8; bad_len];
            if bad_len >= 66 {
                data[0] = ACCOUNT_VERSION_V1;
                data[1] = bump;
                data[2..34].copy_from_slice(wallet.as_ref());
                data[34..66].copy_from_slice(root.as_ref());
            }
            snap_bad.insert_raw_account(
                pda,
                SnapshotAccount {
                    owner: registry_program_id,
                    data,
                },
            );
            assert_eq!(
                verify_qday_recovery_two_stage(
                    &witness,
                    message,
                    &fork_id,
                    TX_V2_SIMD0742_MAX_SIZE,
                    &features,
                    &snap_bad,
                    &registry_program_id,
                ),
                Err(QDayRecoveryError::RegistryInvalidAccountData),
                "expected malformed length {bad_len} to fail"
            );
        }

        // 5. Unsupported account_version (e.g. 0 or 2) is rejected on both 74 B and 114 B.
        for (len, bad_ver) in [
            (ACCOUNT_LEN_V1, 2u8),
            (LEGACY_ACCOUNT_LEN_V1, 0u8),
            (LEGACY_ACCOUNT_LEN_V1, 2u8),
        ] {
            let mut snap_bad_ver = FrozenRegistrySnapshot::new(1_000_000);
            let mut data = vec![0u8; len];
            data[0] = bad_ver;
            data[1] = bump;
            data[2..34].copy_from_slice(wallet.as_ref());
            data[34..66].copy_from_slice(root.as_ref());
            snap_bad_ver.insert_raw_account(
                pda,
                SnapshotAccount {
                    owner: registry_program_id,
                    data,
                },
            );
            assert_eq!(
                verify_qday_recovery_two_stage(
                    &witness,
                    message,
                    &fork_id,
                    TX_V2_SIMD0742_MAX_SIZE,
                    &features,
                    &snap_bad_ver,
                    &registry_program_id,
                ),
                Err(QDayRecoveryError::RegistryInvalidAccountData)
            );
        }

        // 6. The snapshot must carry the bump of the derived registry PDA.
        // This rejects a byte layout that merely resembles a registry account.
        let mut snap_bad_bump = FrozenRegistrySnapshot::new(1_000_000);
        let mut data = vec![0u8; ACCOUNT_LEN_V1];
        data[0] = ACCOUNT_VERSION_V1;
        data[1] = bump.wrapping_add(1);
        data[2..34].copy_from_slice(wallet.as_ref());
        data[34..66].copy_from_slice(root.as_ref());
        snap_bad_bump.insert_raw_account(
            pda,
            SnapshotAccount {
                owner: registry_program_id,
                data,
            },
        );
        assert_eq!(
            verify_qday_recovery_two_stage(
                &witness,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snap_bad_bump,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::RegistryInvalidAccountData)
        );
    }

    #[test]
    fn stage1_rejects_unsupported_scheme_and_tampered_test_envelope_without_accountsdb() {
        let features = active_qday_features();
        let registry_program_id = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let fork_id = Hash::new_unique();
        let message = b"unsupported scheme test";
        let domain_payload = recovery_signing_payload(&fork_id, &wallet, message);

        let ml44_pk = vec![0x11u8; RecoverySchemeId::MlDsa44.public_key_len()];
        let ml65_pk = vec![0x33u8; RecoverySchemeId::MlDsa65.public_key_len()];
        let mut fn_pk = vec![0x44u8; RecoverySchemeId::FnDsaR3_512.public_key_len()];
        fn_pk[..32].copy_from_slice(&[0x55u8; 32]);

        // Key set with MlDsa44 (0x0101), MlDsa65 (0x0102), FnDsaR3_512 (0x0201)
        let key_set = vec![3u8, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02];
        let leaves: Vec<(RecoverySchemeId, &[u8])> = vec![
            (RecoverySchemeId::MlDsa44, &ml44_pk),
            (RecoverySchemeId::MlDsa65, &ml65_pk),
            (RecoverySchemeId::FnDsaR3_512, &fn_pk),
        ];
        let (tree_root, leaf_hashes) = build_merkle_tree(&leaves);
        let root = registered_root(&wallet, &key_set, &tree_root);

        let mut snapshot = FrozenRegistrySnapshot::new(1_000_000);
        snapshot.insert_registry_v1(&registry_program_id, &wallet, root, 100);

        // 1. Unsupported scheme (MlDsa65) fails in Stage 1 with UnsupportedScheme and 0 lookups.
        let unsupported = QDayRecoveryWitness {
            wallet,
            key_set: key_set.clone(),
            scheme_id: RecoverySchemeId::MlDsa65,
            public_key: ml65_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 1).to_vec(),
            signature: vec![0xAAu8; RecoverySchemeId::MlDsa65.max_signature_len()],
        };
        assert_eq!(
            verify_qday_recovery_two_stage(
                &unsupported,
                message,
                &fork_id,
                TX_V2_SIMD0742_MAX_SIZE,
                &features,
                &snapshot,
                &registry_program_id,
            ),
            Err(QDayRecoveryError::UnsupportedScheme)
        );
        assert_eq!(snapshot.accounts_db_lookups(), 0);

        // 2. Tampered test-only deterministic FN-DSA-R3-512 envelope fails with InvalidPqSignature
        //    and 0 lookups.
        let mut fn_sig = sign_deterministic_recovery_envelope(
            RecoverySchemeId::FnDsaR3_512,
            &[0x55u8; 32],
            &fn_pk,
            &domain_payload,
        );
        fn_sig[64] ^= 0x01;
        let bad_fn = QDayRecoveryWitness {
            wallet,
            key_set,
            scheme_id: RecoverySchemeId::FnDsaR3_512,
            public_key: fn_pk,
            merkle_proof: merkle_proof_for_leaf(&leaf_hashes, 2).to_vec(),
            signature: fn_sig,
        };
        assert_eq!(
            verify_qday_recovery_two_stage(
                &bad_fn,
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
    }
}
