//! The `sigverify` module provides digital signature verification functions.
//! By default, signatures are verified in parallel using all available CPU
//! cores.
use {
    crate::packet::{BytesPacket, PacketBatch},
    agave_transaction_view::{
        transaction_version::TransactionVersion,
        transaction_view::{SanitizedTransactionView, TransactionView},
    },
    rayon::prelude::*,
    solana_pubkey::Pubkey,
    solana_typed_signature::TypedSignature,
};

// Empirically derived to constrain max verify latency to ~8ms at lower packet counts
pub const VERIFY_PACKET_CHUNK_SIZE: usize = 128;

/// Returns true if the packet is within `max_transaction_size` for its transaction version
/// and every signature on it verifies.
/// Caller must do packet.set_discard(true) if this returns false.
#[must_use]
fn verify_packet(
    packet: &mut BytesPacket,
    max_transaction_size: impl Fn(TransactionVersion) -> usize,
) -> bool {
    // If this packet was already marked as discard, drop it
    if packet.meta().discard() {
        return false;
    }

    let Some(data) = packet.data(..) else {
        return false;
    };

    let Ok(view) = SanitizedTransactionView::try_new_sanitized(data) else {
        return false;
    };
    let exceeds_size_limit = data.len() > max_transaction_size(view.version());
    if exceeds_size_limit {
        return false;
    }
    verify_transaction_view_signatures(&view)
}

/// Verifies each required signature against the corresponding static account key.
/// Replay retains the original view after sanitizing a clone.
pub fn verify_transaction_view_signatures<const SANITIZED: bool, D: AsRef<[u8]>>(
    view: &TransactionView<SANITIZED, D>,
) -> bool {
    let num_signers = usize::from(view.num_required_signatures());
    let Some(signers) = view.static_account_keys().get(..num_signers) else {
        return false;
    };
    if signers.is_empty() {
        return false;
    }
    verify_signatures(view.signatures(), signers, view.message_data())
}

fn verify_signatures<'a>(
    signatures: impl ExactSizeIterator<Item = TypedSignature<'a>>,
    signers: &[Pubkey],
    message: &[u8],
) -> bool {
    verify_signatures_with_qday_policy(signatures, signers, message, false)
}

/// Verifies typed signatures with optional Q-Day Ed25519 hard-disable enforcement.
/// When `disable_ed25519` is true, 100% of Ed25519 signatures are rejected statelessly.
pub fn verify_signatures_with_qday_policy<'a>(
    signatures: impl ExactSizeIterator<Item = TypedSignature<'a>>,
    signers: &[Pubkey],
    message: &[u8],
    disable_ed25519: bool,
) -> bool {
    signatures.len() == signers.len()
        && signatures.zip(signers).all(|(signature, signer)| {
            if disable_ed25519 && signature.as_ed25519().is_some() {
                return false;
            }
            signature.verify(signer, message)
        })
}

pub fn count_packets_in_batches(batches: &[PacketBatch]) -> usize {
    batches.iter().map(|batch| batch.len()).sum()
}

pub fn count_valid_packets<'a>(batches: impl IntoIterator<Item = &'a PacketBatch>) -> usize {
    batches
        .into_iter()
        .map(|batch| batch.into_iter().filter(|p| !p.meta().discard()).count())
        .sum()
}

pub fn ed25519_verify(
    thread_pool: &rayon::ThreadPool,
    batches: &mut [PacketBatch],
    packet_count: usize,
    max_transaction_size: impl Fn(TransactionVersion) -> usize + Sync,
) {
    debug!("CPU ECDSA for {packet_count}");
    thread_pool.install(|| {
        batches.par_iter_mut().flatten().for_each(|packet| {
            if !packet.meta().discard() && !verify_packet(packet, &max_transaction_size) {
                packet.meta_mut().set_discard(true);
            }
        });
    });
}

pub fn ed25519_verify_serial(
    batch: &mut PacketBatch,
    max_transaction_size: impl Fn(TransactionVersion) -> usize,
) {
    for packet in batch.iter_mut() {
        if !packet.meta().discard() && !verify_packet(packet, &max_transaction_size) {
            packet.meta_mut().set_discard(true);
        }
    }
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_tests() -> rayon::ThreadPool {
    // Four threads is sufficient for unit tests
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .thread_name(|i| format!("solSigVerTest{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_benches() -> rayon::ThreadPool {
    let num_threads = (num_cpus::get() / 2).max(1);
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(|i| format!("solSigVerBnch{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::{
            packet::{BytesPacket, BytesPacketBatch},
            sigverify::{self},
            test_tx::{test_multisig_tx, test_tx},
        },
        agave_transaction_view::result::TransactionViewError,
        bytes::Bytes,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{MESSAGE_VERSION_PREFIX, Message, MessageHeader, VersionedMessage},
        solana_ml_dsa_keypair::MlDsa44Keypair,
        solana_signature::Signature,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        solana_transaction::{Transaction, versioned::VersionedTransaction},
        solana_typed_signature::{TypedSignatures, TypedSigner},
        std::assert_matches,
        test_case::test_case,
    };

    #[test]
    fn test_verify_mixed_signatures() {
        let ed25519 = Keypair::new();
        let ml_dsa = MlDsa44Keypair::from_seed(&[7; 32]);
        let message = b"mixed signers";
        let mut signatures = TypedSignatures::new();
        ed25519.try_sign_typed(message, &mut signatures).unwrap();
        ml_dsa.try_sign_typed(message, &mut signatures).unwrap();
        let signers = [ed25519.pubkey(), ml_dsa.address()];

        assert!(verify_signatures(signatures.iter(), &signers, message));
        // Check ML-DSA independently so Ed25519 cannot short-circuit this case.
        assert!(!verify_signatures(
            signatures.iter().skip(1),
            &signers[1..],
            b"changed",
        ));
        assert!(!verify_signatures(
            signatures.iter(),
            &signers[..1],
            message
        ));
        assert!(!verify_signatures(
            signatures.iter(),
            &[ed25519.pubkey(), Pubkey::new_unique()],
            message,
        ));
    }

    fn test_tx_v1() -> VersionedTransaction {
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&payer.pubkey(), &recipient, 1);
        let message = solana_message::v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[instruction],
            Hash::new_unique(),
            solana_message::v1::TransactionConfig::empty(),
        )
        .unwrap();

        VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap()
    }

    fn test_tx_v2() -> VersionedTransaction {
        let payer = MlDsa44Keypair::from_seed(&[7; 32]);
        let sender = Keypair::new();
        let message = solana_message::v1::Message::try_compile_with_config(
            &payer.address(),
            &[system_instruction::transfer(
                &sender.pubkey(),
                &Pubkey::new_unique(),
                1,
            )],
            Hash::new_unique(),
            solana_message::v1::TransactionConfig::empty(),
        )
        .unwrap();
        VersionedTransaction::try_new_typed(VersionedMessage::V2(message), &[&payer, &sender])
            .unwrap()
    }

    fn packet_from_num_sigs(required_num_sigs: u8, actual_num_sigs: usize) -> BytesPacket {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: required_num_sigs,
                num_readonly_signed_accounts: 12,
                num_readonly_unsigned_accounts: 11,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default(); actual_num_sigs];
        BytesPacket::from_data(tx).unwrap()
    }

    #[test]
    fn test_verify_more_signers_than_static_keys() {
        let mut tx = test_tx();
        tx.message.header.num_required_signatures = 127;
        let view = TransactionView::try_new_unsanitized(wincode::serialize(&tx).unwrap()).unwrap();
        assert!(!verify_transaction_view_signatures(&view));
    }

    #[test]
    fn test_untrustworthy_sigs() {
        let required_num_sigs = 14;
        let actual_num_sigs = 5;

        let mut packet = packet_from_num_sigs(required_num_sigs, actual_num_sigs);
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_small_packet() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        data[0] = 0xff;
        data[1] = 0xff;
        data.truncate(2);

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_pubkey_too_small() {
        agave_logger::setup();
        let mut tx = test_tx();
        let sig = tx.signatures[0];
        const NUM_SIG: usize = 18;
        tx.signatures = vec![sig; NUM_SIG];
        tx.message.account_keys = vec![];
        tx.message.header.num_required_signatures = NUM_SIG as u8;
        let mut packet = BytesPacket::from_data(tx).unwrap();

        assert!(!verify_packet(&mut packet, no_size_limit));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].first().unwrap().meta().discard());
    }

    #[test]
    fn test_pubkey_len() {
        // See that the verify cannot walk off the end of the packet
        // trying to index into the account_keys to access pubkey.
        agave_logger::setup();

        const NUM_SIG: usize = 17;
        let keypair1 = Keypair::new();
        let pubkey1 = keypair1.pubkey();
        let mut message = Message::new(&[], Some(&pubkey1));
        message.account_keys.push(pubkey1);
        message.account_keys.push(pubkey1);
        message.header.num_required_signatures = NUM_SIG as u8;
        message.recent_blockhash = Hash::new_from_array(pubkey1.to_bytes());
        let mut tx = Transaction::new_unsigned(message);

        info!("message: {:?}", tx.message_data());
        info!("tx: {tx:?}");
        let sig = keypair1.try_sign_message(&tx.message_data()).unwrap();
        tx.signatures = vec![sig; NUM_SIG];

        let mut packet = BytesPacket::from_data(tx).unwrap();

        assert!(!verify_packet(&mut packet, no_size_limit));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].first().unwrap().meta().discard());
    }

    #[test]
    fn test_large_sig_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_really_large_sig_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0xff;
        data[1] = 0xff;
        data[2] = 0xff;
        data[3] = 0xff;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_invalid_pubkey_len() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // make pubkey len huge
        const PUBKEY_OFFSET: usize =
            1 + core::mem::size_of::<Signature>() + core::mem::size_of::<MessageHeader>();
        data[PUBKEY_OFFSET] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_fee_payer_is_debitable() {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default()];
        let mut packet = BytesPacket::from_data(tx).unwrap();
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_unsupported_version() {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // Legacy-framed messages only support V0.
        const MESSAGE_OFFSET: usize = 1 + core::mem::size_of::<Signature>();
        data[MESSAGE_OFFSET] = MESSAGE_VERSION_PREFIX + 3;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(&mut packet, no_size_limit));
    }

    fn generate_bytes_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<BytesPacketBatch> {
        let batches: Vec<BytesPacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn generate_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<PacketBatch> {
        // generate packet vector
        let batches: Vec<PacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch.into()
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn test_verify_n(n: usize, modify_data: bool) {
        let tx = test_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        // jumble some data to test failure
        if modify_data {
            data[20] = data[20].wrapping_add(10);
        }

        let packet = BytesPacket::from_bytes(None, Bytes::from(data));
        let mut batches = generate_packet_batches(&packet, n, 2);

        // verify packets
        ed25519_verify(&mut batches);

        // check result
        let should_discard = modify_data;
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard() == should_discard)
        );
    }

    fn no_size_limit(_version: TransactionVersion) -> usize {
        usize::MAX
    }

    fn ed25519_verify(batches: &mut [PacketBatch]) {
        let threadpool = threadpool_for_tests();
        let packet_count = sigverify::count_packets_in_batches(batches);
        sigverify::ed25519_verify(&threadpool, batches, packet_count, no_size_limit);
    }

    #[test]
    fn test_verify_tampered_sig_len() {
        let mut tx = test_tx();
        // pretend malicious leader dropped a signature...
        tx.signatures.pop();
        let packet = BytesPacket::from_data(tx).unwrap();

        let mut batches = generate_packet_batches(&packet, 1, 1);

        // verify packets
        ed25519_verify(&mut batches);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard())
        );
    }

    #[test]
    fn test_verify_zero() {
        test_verify_n(0, false);
    }

    #[test]
    fn test_verify_one() {
        test_verify_n(1, false);
    }

    #[test]
    fn test_verify_seventy_one() {
        test_verify_n(71, false);
    }

    #[test]
    fn test_verify_medium_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, false);
    }

    #[test]
    fn test_verify_large_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, false);
    }

    #[test]
    fn test_verify_medium_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, true);
    }

    #[test]
    fn test_verify_large_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, true);
    }

    #[test]
    fn test_verify_multisig() {
        agave_logger::setup();

        let tx = test_multisig_tx();
        let mut data = wincode::serialize(&tx).unwrap();

        let n = 4;
        let num_batches = 3;
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));
        let mut batches = generate_bytes_packet_batches(&packet, n, num_batches);

        data[40] = data[40].wrapping_add(8);
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));

        batches[0].push(packet);

        // verify packets
        let mut batches: Vec<PacketBatch> = batches.into_iter().map(PacketBatch::from).collect();
        ed25519_verify(&mut batches);

        // check result
        let ref_ans = 1u8;
        let mut ref_vec = vec![vec![ref_ans; n]; num_batches];
        ref_vec[0].push(0u8);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .zip(ref_vec.into_iter().flatten())
                .all(|(p, discard)| {
                    if discard == 0 {
                        p.meta().discard()
                    } else {
                        !p.meta().discard()
                    }
                })
        );
    }

    #[test]
    fn test_verify_fail() {
        test_verify_n(5, true);
    }

    #[test]
    fn test_verify_packet_tx_v1() {
        let tx = test_tx_v1();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());

        assert!(verify_packet(&mut packet, no_size_limit));
    }

    #[test]
    fn test_verify_packet_tx_v1_no_signatures() {
        let mut tx = test_tx_v1();
        let VersionedMessage::V1(message) = &mut tx.message else {
            unreachable!()
        };

        message.header.num_required_signatures = 0;
        tx.signatures.clear();
        let data = wincode::serialize(&tx).unwrap();

        let view = TransactionView::try_new_unsanitized(data.as_slice()).unwrap();
        assert!(!verify_transaction_view_signatures(&view));
        assert_matches!(
            SanitizedTransactionView::try_new_sanitized(data.as_slice()),
            Err(TransactionViewError::SanitizeError)
        );
        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!verify_packet(&mut packet, no_size_limit));
    }

    #[test_case(TransactionVersion::V2, false; "v2 at limit")]
    #[test_case(TransactionVersion::V2, true; "v2 over limit")]
    #[test_case(TransactionVersion::Legacy, false; "legacy at limit")]
    #[test_case(TransactionVersion::Legacy, true; "legacy over limit")]
    #[test_case(TransactionVersion::V1, false; "v1 at limit")]
    #[test_case(TransactionVersion::V1, true; "v1 over limit")]
    fn test_verify_packet_applies_size_limit_of_its_version(
        version: TransactionVersion,
        over_limit: bool,
    ) {
        let data = match version {
            TransactionVersion::Legacy => wincode::serialize(&test_tx()).unwrap(),
            TransactionVersion::V0 => unreachable!(),
            TransactionVersion::V1 => wincode::serialize(&test_tx_v1()).unwrap(),
            TransactionVersion::V2 => wincode::serialize(&test_tx_v2()).unwrap(),
        };
        let limit = if over_limit {
            data.len() - 1
        } else {
            data.len()
        };
        let mut packet = BytesPacket::from_bytes(None, data);
        // Other versions get a limit of 0, so a lookup by the wrong version fails.
        let max_transaction_size = |requested_version: TransactionVersion| {
            if std::mem::discriminant(&requested_version) == std::mem::discriminant(&version) {
                limit
            } else {
                0
            }
        };

        let verified = verify_packet(&mut packet, max_transaction_size);

        assert_eq!(verified, !over_limit);
    }
}
