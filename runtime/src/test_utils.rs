#[cfg(feature = "dev-context-only-utils")]
use {
    agave_transaction_view::transaction_version::TransactionVersion,
    rand::Rng,
    solana_account::{AccountSharedData, state_traits::StateMutWincode as _},
    solana_bls_signatures::{
        keypair::Keypair as BLSKeypair, pubkey::PubkeyCompressed as BLSPubkeyCompressed,
    },
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_message::{Message, VersionedMessage, v0, v1},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    solana_vote::vote_account::{VoteAccount, VoteAccounts},
    solana_vote_interface::{
        authorized_voters::AuthorizedVoters,
        state::{VoteStateV4, VoteStateVersions},
    },
    std::{collections::HashMap, iter::repeat_with},
};

/// Creates a vote account
/// `set_bls_pubkey`: controls whether the bls pubkey is None or Some
#[cfg(feature = "dev-context-only-utils")]
pub fn new_rand_vote_account<F>(
    lamports: u64,
    node_pubkey: Option<Pubkey>,
    set_bls_pubkey: bool,
    pending_delegator_rewards_from_account_lamports: F,
) -> AccountSharedData
where
    F: Fn(u64) -> u64,
{
    let owner = solana_sdk_ids::vote::id();
    let bls_pubkey_compressed = set_bls_pubkey.then(|| {
        let bls_pubkey: BLSPubkeyCompressed = (*BLSKeypair::new().public).into();
        let bls_pubkey_buffer = wincode::serialize(&bls_pubkey).unwrap();
        bls_pubkey_buffer.try_into().unwrap()
    });
    let vote_state = VoteStateV4 {
        node_pubkey: node_pubkey.unwrap_or(Pubkey::new_unique()),
        authorized_voters: AuthorizedVoters::new(0, Pubkey::new_unique()),
        authorized_withdrawer: Pubkey::new_unique(),
        bls_pubkey_compressed,
        pending_delegator_rewards: pending_delegator_rewards_from_account_lamports(lamports),
        ..VoteStateV4::default()
    };

    AccountSharedData::new_data_with_space(
        lamports,
        &VoteStateVersions::V4(Box::new(vote_state)),
        VoteStateV4::size_of(),
        &owner,
    )
    .unwrap()
}

#[cfg(feature = "dev-context-only-utils")]
pub fn new_rand_vote_accounts<R: Rng>(
    rng: &mut R,
    num_nodes: usize,
    max_stake_for_staked_account: u64,
) -> impl Iterator<Item = (Pubkey, (/*stake:*/ u64, VoteAccount))> + '_ {
    let nodes: Vec<_> = repeat_with(Pubkey::new_unique).take(num_nodes).collect();
    repeat_with(move || {
        let node = nodes[rng.random_range(0..nodes.len())];
        let account = new_rand_vote_account(rng.random(), Some(node), true, |_| 0);
        let stake = rng.random_range(0..max_stake_for_staked_account);
        let vote_account = VoteAccount::try_from(account).unwrap();
        (Pubkey::new_unique(), (stake, vote_account))
    })
}

/// Creates `num_nodes` random vote accounts with the specified stake.
/// The first `num_nodes_with_bls_pubkeys` have the bls_pubkeys set while the rest are unset.
/// If `stake_per_node` is specified, then each node will have that stake, otherwise a random amount
/// between `min_stake_for_staked_account` and `max_stake_for_staked_account` is chosen.
#[cfg(feature = "dev-context-only-utils")]
pub fn new_staked_vote_accounts<R: Rng, F, G, H>(
    rng: &mut R,
    num_nodes: usize,
    num_nodes_with_bls_pubkeys: usize,
    stake_per_node: Option<u64>,
    min_stake_for_staked_account: u64,
    max_stake_for_staked_account: u64,
    lamports_per_node: F,
    pending_delegator_rewards_from_account_lamports_generator: G,
) -> VoteAccounts
where
    F: Fn(usize) -> u64,
    G: Fn(usize) -> H, // generator to create a function based on index
    H: Fn(u64) -> u64, // function returned by generator to set pending rewards
{
    let mut vote_accounts = VoteAccounts::default();
    for index in 0..num_nodes {
        let pubkey = Pubkey::new_unique();
        let stake = stake_per_node.unwrap_or_else(|| {
            rng.random_range(min_stake_for_staked_account..max_stake_for_staked_account)
        });
        let node_pubkey = Pubkey::new_unique();
        let set_bls_pubkey = index < num_nodes_with_bls_pubkeys;
        let pending_delegator_rewards_fn =
            pending_delegator_rewards_from_account_lamports_generator(index);
        let account = new_rand_vote_account(
            lamports_per_node(index),
            Some(node_pubkey),
            set_bls_pubkey,
            pending_delegator_rewards_fn,
        );
        vote_accounts.insert(pubkey, VoteAccount::try_from(account).unwrap(), || stake);
    }
    vote_accounts
}

#[cfg(feature = "dev-context-only-utils")]
pub fn staked_nodes<'a, I>(vote_accounts: I) -> HashMap<Pubkey, u64>
where
    I: IntoIterator<Item = &'a (Pubkey, (u64, VoteAccount))>,
{
    let mut staked_nodes = HashMap::new();
    for (_, (stake, vote_account)) in vote_accounts
        .into_iter()
        .filter(|(_, (stake, _))| *stake != 0)
    {
        staked_nodes
            .entry(*vote_account.node_pubkey())
            .and_modify(|s: &mut u64| *s = s.saturating_add(*stake))
            .or_insert(*stake);
    }
    staked_nodes
}

/// Install a no-op builtin that accepts arbitrary instruction data for wire-size tests.
#[cfg(feature = "dev-context-only-utils")]
pub fn add_transaction_padding_program(bank: &mut crate::bank::Bank, program_id: Pubkey) {
    use solana_program_runtime::{
        declare_process_instruction, solana_sbpf::program::BuiltinFunctionDefinition,
    };
    declare_process_instruction!(PaddingProgram, 1, |_invoke_context| { Ok(()) });
    bank.add_mockup_builtin(program_id, PaddingProgram::register);
}

/// Signs a transaction with one padded instruction and the requested wire size.
/// The instruction data length must fit in a two-byte short-u16 for legacy and v0.
#[cfg(feature = "dev-context-only-utils")]
pub fn signed_transaction_with_size(
    version: TransactionVersion,
    size: usize,
    payer: &Keypair,
    program_id: Pubkey,
    blockhash: Hash,
) -> VersionedTransaction {
    let make_transaction = |data_len| {
        let instruction = Instruction {
            program_id,
            accounts: vec![],
            data: vec![0; data_len],
        };
        let payer_key = payer.pubkey();
        let message =
            match version {
                TransactionVersion::Legacy => VersionedMessage::Legacy(
                    Message::new_with_blockhash(&[instruction], Some(&payer_key), &blockhash),
                ),
                TransactionVersion::V0 => VersionedMessage::V0(
                    v0::Message::try_compile(&payer_key, &[instruction], &[], blockhash).unwrap(),
                ),
                TransactionVersion::V1 | TransactionVersion::V2 => {
                    let message = v1::Message::try_compile_with_config(
                        &payer_key,
                        &[instruction],
                        blockhash,
                        v1::TransactionConfig::empty()
                            .with_compute_unit_limit(1000)
                            .with_loaded_accounts_data_size_limit(64 * 1024),
                    )
                    .unwrap();
                    if matches!(version, TransactionVersion::V2) {
                        VersionedMessage::V2(message)
                    } else {
                        VersionedMessage::V1(message)
                    }
                }
            };
        VersionedTransaction::try_new(message, &[payer]).unwrap()
    };
    // Start with a two-byte instruction data length prefix in the legacy/v0 formats.
    let overhead = wincode::serialized_size(&make_transaction(128)).unwrap() as usize - 128;
    let tx = make_transaction(size - overhead);
    assert_eq!(wincode::serialized_size(&tx).unwrap(), size as u64);
    tx
}
