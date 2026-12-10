use {
    super::{Error, Result},
    agave_votor::event::{CompletedBlock, VotorEvent, VotorEventSender},
    agave_votor_messages::consensus_message::BlockId,
    crossbeam_channel::{Receiver, RecvTimeoutError},
    solana_clock::Slot,
    solana_entry::{
        block_component::BlockComponent, entry::Entry, recorder_message::RecorderMessage,
    },
    solana_hash::Hash,
    solana_ledger::{
        blockstore::Blockstore,
        shred::{self, ProcessShredsStats},
    },
    solana_poh::{
        poh_recorder::WorkingBankMessage,
        record_channels::{RecordSender, RecordSenderError},
    },
    solana_runtime::bank::{Bank, BankId},
    std::{
        sync::Arc,
        time::{Duration, Instant},
    },
};

const BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone)]
pub(super) struct ReceiveResults {
    /// The channel-only SlotStart signal carries no block component.
    pub component: Option<BlockComponent>,
    pub bank: Arc<Bank>,
    pub last_tick_height: u64,
}

#[derive(Clone, Default)]
pub(super) struct ReceiveState {
    carryover: Option<ReceiveResults>,
    bank_id: Option<BankId>,
    flush_deadline: Option<Instant>,
}

struct PendingBatch {
    bank: Arc<Bank>,
    entries: Vec<Entry>,
    last_tick_height: u64,
    started_at: Instant,
}

impl PendingBatch {
    fn finish(self, stats: &mut ProcessShredsStats) -> ReceiveResults {
        stats.coalesce_elapsed = self.started_at.elapsed().as_micros() as u64;
        ReceiveResults {
            component: Some(BlockComponent::EntryBatch(self.entries)),
            bank: self.bank,
            last_tick_height: self.last_tick_height,
        }
    }
}

pub(super) fn recv_slot_components(
    receiver: &Receiver<WorkingBankMessage>,
    state: &mut ReceiveState,
    stats: &mut ProcessShredsStats,
    record_sender: Option<&RecordSender>,
) -> Result<ReceiveResults> {
    let recv_start = Instant::now();
    if let Some(result) = state.carryover.take() {
        stats.receive_elapsed = recv_start.elapsed().as_micros() as u64;
        return Ok(result);
    }

    let mut pending: Option<PendingBatch> = None;
    let result = loop {
        let (bank, (message, tick_height)) =
            match (record_sender.zip(state.bank_id), state.flush_deadline) {
                (Some(_), Some(at)) if Instant::now() < at => match receiver.recv_deadline(at) {
                    Ok(message) => message,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(err) => return Err(err.into()),
                },
                (Some((sender, bank_id)), Some(_)) => {
                    let request = sender.try_end_batch(bank_id);
                    stats.coalesce_exited_rcv_timeout += u64::from(request.is_ok());
                    // SlotStart can arrive before BCL opens record intake for the bank.
                    state.flush_deadline = matches!(
                        request,
                        Err(RecordSenderError::Full | RecordSenderError::Shutdown)
                    )
                    .then(|| Instant::now() + BATCH_FLUSH_INTERVAL);
                    continue;
                }
                _ if pending.is_some() => receiver.recv()?,
                _ => receiver.recv_timeout(Duration::from_secs(1))?,
            };
        assert!(tick_height <= bank.max_tick_height());

        let bank_id = bank.bank_id();
        if !matches!(&message, RecorderMessage::EndBatch) {
            if let Some(interrupted) = pending.take_if(|batch| batch.bank.slot() != bank.slot()) {
                warn!(
                    "Broadcast for slot: {} interrupted",
                    interrupted.bank.slot()
                );
            }
            if pending.is_none() && state.bank_id != Some(bank_id) {
                state.bank_id = Some(bank_id);
                state.flush_deadline = Some(Instant::now() + BATCH_FLUSH_INTERVAL);
            }
        }
        let component = match message {
            RecorderMessage::EndBatch => {
                if state.bank_id.is_none_or(|active| active == bank_id) {
                    state.bank_id = Some(bank_id);
                    state.flush_deadline = (tick_height < bank.max_tick_height())
                        .then(|| Instant::now() + BATCH_FLUSH_INTERVAL);
                    if let Some(batch) = pending {
                        break batch.finish(stats);
                    }
                }
                continue;
            }
            RecorderMessage::Entry(entry) => {
                let batch = pending.get_or_insert_with(|| PendingBatch {
                    bank,
                    entries: Vec::new(),
                    last_tick_height: tick_height,
                    started_at: Instant::now(),
                });
                batch.entries.push(entry);
                batch.last_tick_height = tick_height;
                continue;
            }
            RecorderMessage::SlotStart => None,
            RecorderMessage::Marker(marker) => Some(BlockComponent::BlockMarker(marker)),
        };

        let result = ReceiveResults {
            component,
            bank,
            last_tick_height: tick_height,
        };
        if state.bank_id != Some(bank_id) {
            state.bank_id = Some(bank_id);
            state.flush_deadline = Some(Instant::now() + BATCH_FLUSH_INTERVAL);
        }
        if let Some(batch) = pending {
            state.carryover = Some(result);
            break batch.finish(stats);
        }
        break result;
    };

    stats.receive_elapsed = recv_start.elapsed().as_micros() as u64;
    Ok(result)
}

// Returns the Merkle root of the last erasure batch of the parent slot.
pub(super) fn get_chained_merkle_root_from_parent(
    slot: Slot,
    parent: Slot,
    blockstore: &Blockstore,
) -> Result<Hash> {
    if slot == parent {
        debug_assert_eq!(slot, 0u64);
        return Ok(Hash::default());
    }
    debug_assert!(parent < slot, "parent: {parent} >= slot: {slot}");
    let index = blockstore
        .meta(parent)?
        .ok_or(Error::UnknownSlotMeta(parent))?
        .last_index
        .ok_or(Error::UnknownLastIndex(parent))?;
    let shred = blockstore
        .get_data_shred(parent, index)?
        .ok_or(Error::ShredNotFound {
            slot: parent,
            index,
        })?;
    shred::layout::get_merkle_root(&shred).ok_or(Error::InvalidMerkleRoot {
        slot: parent,
        index,
    })
}

/// Set the block id on the bank and send it for consideration in voting
pub(super) fn set_block_id_and_send(
    votor_event_sender: &VotorEventSender,
    bank: Arc<Bank>,
    block_id: Hash,
) -> Result<()> {
    bank.set_block_id(Some(BlockId::from(block_id)));
    if bank.is_frozen() {
        votor_event_sender.send(VotorEvent::Block(CompletedBlock {
            slot: bank.slot(),
            bank,
        }))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crossbeam_channel::bounded,
        solana_entry::recorder_message::RecorderMessage,
        solana_genesis_config::GenesisConfig,
        solana_ledger::{
            genesis_utils::{GenesisConfigInfo, create_genesis_config},
            shred::get_data_shred_bytes_per_batch_typical,
        },
        solana_runtime::bank::SlotLeader,
        solana_system_transaction as system_transaction,
        solana_transaction::Transaction,
        wincode::serialized_size,
    };

    fn setup_test() -> (GenesisConfig, Arc<Bank>, Transaction) {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(2);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis_config));
        let tx = system_transaction::transfer(
            &mint_keypair,
            &solana_pubkey::new_rand(),
            1,
            genesis_config.hash(),
        );

        (genesis_config, bank0, tx)
    }

    fn oversized_entry(last_hash: &mut Hash, tx: &Transaction) -> Entry {
        let mut num_transactions = 1;
        loop {
            let entry = Entry::new(last_hash, 1, vec![tx.clone(); num_transactions]);
            if serialized_size(&vec![entry.clone()]).unwrap()
                > 2 * get_data_shred_bytes_per_batch_typical()
            {
                *last_hash = entry.hash;
                return entry;
            }
            num_transactions *= 2;
        }
    }

    #[test]
    fn test_recv_slot_components_stops_at_end_batch_regardless_of_size() {
        let (genesis_config, bank0, tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), 1));
        let (s, r) = bounded(1024);
        let mut last_hash = genesis_config.hash();
        let entries: Vec<_> = (1..=3)
            .map(|tick_height| {
                let entry = oversized_entry(&mut last_hash, &tx);
                s.send((
                    bank1.clone(),
                    (RecorderMessage::Entry(entry.clone()), tick_height),
                ))
                .unwrap();
                if tick_height == 2 {
                    s.send((bank1.clone(), (RecorderMessage::EndBatch, tick_height)))
                        .unwrap();
                }
                entry
            })
            .collect();

        let mut receive_state = ReceiveState::default();
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();

        assert_eq!(result.last_tick_height, 2);
        assert!(matches!(
            result.component,
            Some(BlockComponent::EntryBatch(ref batch))
                if batch == &entries[..2]
        ));
        assert!(receive_state.carryover.is_none());
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn test_new_slot_discards_interrupted_entries() {
        let (genesis_config, bank0, tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), 1));
        let bank2 = Arc::new(Bank::new_from_parent(
            bank1.clone(),
            SlotLeader::default(),
            2,
        ));
        let (s, r) = bounded(3);

        let old_entry = Entry::new(&genesis_config.hash(), 1, vec![tx.clone()]);
        let new_entry = Entry::new(&old_entry.hash, 1, vec![tx]);
        s.send((bank1, (RecorderMessage::Entry(old_entry), 1)))
            .unwrap();
        s.send((
            bank2.clone(),
            (RecorderMessage::Entry(new_entry.clone()), 2),
        ))
        .unwrap();
        s.send((bank2.clone(), (RecorderMessage::EndBatch, 2)))
            .unwrap();

        let result = recv_slot_components(
            &r,
            &mut ReceiveState::default(),
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();
        assert_eq!(result.bank.bank_id(), bank2.bank_id());
        assert_eq!(result.last_tick_height, 2);
        assert_eq!(
            result.component,
            Some(BlockComponent::EntryBatch(vec![new_entry]))
        );
        assert!(r.is_empty());
    }

    #[test]
    fn test_fec_admission_matches_shreds_at_slot_limit() {
        use {
            solana_entry::block_component::{
                BlockFooterV1, BlockHeaderV1, MAX_BLOCK_USER_AGENT_LEN, UpdateParentV1,
                VersionedBlockMarker,
            },
            solana_keypair::Keypair,
            solana_ledger::shred::Shredder,
            solana_poh::{
                poh_recorder::Record,
                record_channels::{OrderedMessage, RecordBuffer, record_channels},
            },
        };

        let (genesis, parent, mut tx) = setup_test();
        let bank = Arc::new(Bank::new_from_parent(parent, SlotLeader::default(), 1));
        let small = Entry::new(&genesis.hash(), 1, vec![tx.clone()]);
        let small_size = serialized_size(&small).unwrap();
        tx.message.instructions[0].data.resize(63 * 1024, 0);
        let large_size = serialized_size(&Entry::new(&small.hash, 1, vec![tx.clone()])).unwrap();
        let padding = (64_u64 * 1024).checked_sub(large_size).unwrap();
        tx.message.instructions[0]
            .data
            .resize((63 * 1024_usize).wrapping_add(padding as usize), 0);
        let large = Entry::new(&small.hash, 1, vec![tx]);
        let large_size = serialized_size(&large).unwrap();
        assert_eq!(large_size, 64 * 1024);

        let (record_sender, mut record_receiver) = record_channels(false);
        record_receiver.restart(&bank);
        let submit = |entry: &Entry, size| match record_sender.try_send(Record::new(
            entry.hash,
            entry.transactions.clone(),
            bank.bank_id(),
            size,
        )) {
            Ok(_) => true,
            Err(RecordSenderError::FecLimitReached) => false,
            Err(err) => panic!("unexpected reservation failure: {err:?}"),
        };

        assert!(submit(&large, large_size));
        // Request the same ordered boundary used by broadcast's timeout.
        record_sender.try_end_batch(bank.bank_id()).unwrap();
        assert!(submit(&large, large_size));
        while submit(&large, large_size) {}
        record_sender.try_end_batch(bank.bank_id()).unwrap();
        // Use any sets left over after rejecting the large entry.
        while submit(&small, small_size) {
            record_sender.try_end_batch(bank.bank_id()).unwrap();
        }

        let (s, r) = crossbeam_channel::unbounded();
        let send = |message, tick_height| s.send((bank.clone(), (message, tick_height))).unwrap();
        let tick_height = bank.tick_height();
        send(
            RecorderMessage::Marker(VersionedBlockMarker::from_block_header(BlockHeaderV1 {
                parent_slot: bank.parent_slot(),
                parent_block_id: BlockId::default(),
            })),
            tick_height,
        );
        let mut update_parent = Some(VersionedBlockMarker::from_update_parent(UpdateParentV1 {
            new_parent_slot: bank.parent_slot(),
            new_parent_block_id: BlockId::new_unique(),
        }));

        record_receiver.shutdown();
        for message in RecordBuffer::default().drain_after_shutdown(&record_receiver) {
            match message {
                OrderedMessage::Record { record, ends_batch } => {
                    send(
                        RecorderMessage::Entry(Entry {
                            num_hashes: 1,
                            hash: record.mixin,
                            transactions: record.transactions,
                        }),
                        tick_height,
                    );
                    if ends_batch {
                        send(RecorderMessage::EndBatch, tick_height);
                    }
                }
                OrderedMessage::EndBatch { .. } => {
                    send(RecorderMessage::EndBatch, tick_height);
                    if let Some(marker) = update_parent.take() {
                        send(RecorderMessage::Marker(marker), tick_height);
                    }
                }
            }
        }
        send(
            RecorderMessage::Marker(VersionedBlockMarker::from_block_footer(BlockFooterV1 {
                bank_hash: Hash::default(),
                block_producer_time_nanos: 0,
                block_user_agent: vec![b'a'; MAX_BLOCK_USER_AGENT_LEN],
                block_final_cert: None,
                skip_reward_cert: None,
                notar_reward_cert: None,
            })),
            tick_height,
        );
        let final_tick_height = bank.max_tick_height();
        send(
            RecorderMessage::Entry(Entry::new(&small.hash, 1, vec![])),
            final_tick_height,
        );
        send(RecorderMessage::EndBatch, final_tick_height);

        let shredder = Shredder::new(bank.slot(), bank.parent_slot(), 0, 0).unwrap();
        let keypair = Keypair::new();
        let mut state = ReceiveState::default();
        let mut stats = ProcessShredsStats::default();
        let mut data_shreds = 0_u32;
        let mut code_shreds = 0_u32;
        let mut merkle_root = Hash::default();
        while !r.is_empty() {
            let result = recv_slot_components(&r, &mut state, &mut stats, None).unwrap();
            let is_final_tick = result.last_tick_height == final_tick_height;
            let shreds = shredder.make_merkle_shreds_from_component(
                &keypair,
                &result.component.unwrap(),
                is_final_tick,
                merkle_root,
                data_shreds,
                code_shreds,
                &mut stats,
            );
            assert_eq!(shreds.iter().any(shred::Shred::last_in_slot), is_final_tick);
            merkle_root = shreds.last().unwrap().merkle_root().unwrap();
            for shred in shreds {
                let count = if shred.is_data() {
                    &mut data_shreds
                } else {
                    &mut code_shreds
                };
                *count = count.wrapping_add(1);
            }
        }
        assert_eq!(data_shreds, bank.max_data_shreds_per_slot());
        assert_eq!(code_shreds, bank.max_code_shreds_per_slot());
    }

    #[test]
    fn test_slot_start_requests_end_batch_before_first_entry() {
        use solana_poh::record_channels::{OrderedMessage, RecordBuffer, record_channels};

        let (genesis_config, bank, tx) = setup_test();
        let (s, r) = bounded(2);
        let (record_sender, mut record_receiver) = record_channels(false);
        record_receiver.restart(&bank);
        s.send((bank.clone(), (RecorderMessage::SlotStart, 0)))
            .unwrap();

        let mut state = ReceiveState::default();
        let mut stats = ProcessShredsStats::default();
        let before = Instant::now();
        let start = recv_slot_components(&r, &mut state, &mut stats, Some(&record_sender)).unwrap();
        assert!(start.component.is_none());
        assert!(state.flush_deadline.unwrap() >= before + BATCH_FLUSH_INTERVAL);

        let entry = Entry::new(&genesis_config.hash(), 1, vec![tx]);
        let first_entry = entry.clone();
        let forward_end_batch = std::thread::spawn(move || {
            let arrival = record_receiver
                .inner()
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
            assert!(matches!(
                RecordBuffer::default().receive(&record_receiver, arrival),
                Some(OrderedMessage::EndBatch { bank_id }) if bank_id == bank.bank_id()
            ));
            s.send((bank.clone(), (RecorderMessage::Entry(first_entry), 1)))
                .unwrap();
            s.send((bank, (RecorderMessage::EndBatch, 1))).unwrap();
        });
        let batch = recv_slot_components(&r, &mut state, &mut stats, Some(&record_sender)).unwrap();
        forward_end_batch.join().unwrap();
        assert_eq!(
            batch.component,
            Some(BlockComponent::EntryBatch(vec![entry]))
        );
        assert_eq!(stats.coalesce_exited_rcv_timeout, 1);
    }

    #[test]
    fn test_timeout_waits_for_ordered_end_batch() {
        use solana_poh::record_channels::{OrderedMessage, RecordBuffer, record_channels};

        let (genesis_config, bank0, tx) = setup_test();
        let bank = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), 1));
        let (s, r) = bounded(8);
        let (record_sender, mut record_receiver) = record_channels(false);
        record_receiver.restart(&bank);
        let first = Entry::new(&genesis_config.hash(), 1, vec![tx.clone()]);
        let mut last_hash = first.hash;
        let second = oversized_entry(&mut last_hash, &tx);
        s.send((bank.clone(), (RecorderMessage::Entry(first.clone()), 1)))
            .unwrap();

        let delayed_entry = second.clone();
        let forward_end_batch = std::thread::spawn(move || {
            let arrival = record_receiver
                .inner()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            assert!(matches!(
                RecordBuffer::default().receive(&record_receiver, arrival),
                Some(OrderedMessage::EndBatch { bank_id }) if bank_id == bank.bank_id()
            ));
            s.send((bank.clone(), (RecorderMessage::Entry(delayed_entry), 2)))
                .unwrap();
            s.send((bank, (RecorderMessage::EndBatch, 2))).unwrap();
        });
        let mut receive_state = ReceiveState::default();
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            Some(&record_sender),
        )
        .unwrap();
        forward_end_batch.join().unwrap();
        assert_eq!(result.last_tick_height, 2);
        assert!(matches!(
            result.component,
            Some(BlockComponent::EntryBatch(entries)) if entries == [first, second]
        ));
        assert!(receive_state.carryover.is_none());
        assert!(r.is_empty());
    }

    #[test]
    fn test_empty_end_batch_resets_next_deadline() {
        let (_genesis_config, bank0, _tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            SlotLeader::default(),
            1,
        ));
        let (s, r) = bounded(2);
        let before = Instant::now();
        let mut receive_state = ReceiveState {
            bank_id: Some(bank1.bank_id()),
            flush_deadline: Some(before),
            ..ReceiveState::default()
        };
        s.send((bank1.clone(), (RecorderMessage::EndBatch, 0)))
            .unwrap();
        s.send((bank1.clone(), (RecorderMessage::SlotStart, 0)))
            .unwrap();

        let mut stats = ProcessShredsStats::default();
        let result = recv_slot_components(&r, &mut receive_state, &mut stats, None).unwrap();
        assert!(result.component.is_none());
        let deadline = receive_state.flush_deadline.unwrap();
        assert!(deadline >= before + BATCH_FLUSH_INTERVAL);

        s.send((bank0, (RecorderMessage::EndBatch, 0))).unwrap();
        s.send((bank1, (RecorderMessage::SlotStart, 0))).unwrap();
        let result = recv_slot_components(&r, &mut receive_state, &mut stats, None).unwrap();
        assert!(result.component.is_none());
        assert_eq!(receive_state.flush_deadline, Some(deadline));
    }

    #[test]
    fn test_end_batch_flushes_only_entries_for_its_bank() {
        let (genesis_config, bank0, tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            SlotLeader::default(),
            1,
        ));
        let (s, r) = bounded(8);
        let first = Entry::new(&genesis_config.hash(), 1, vec![tx.clone()]);
        let second = Entry::new(&first.hash, 1, vec![tx]);
        for (bank, message, tick_height) in [
            (bank1.clone(), RecorderMessage::EndBatch, 0),
            (bank1.clone(), RecorderMessage::Entry(first.clone()), 1),
            (bank0, RecorderMessage::EndBatch, 0),
            (bank1.clone(), RecorderMessage::EndBatch, 2),
            (bank1.clone(), RecorderMessage::Entry(second.clone()), 2),
            (bank1.clone(), RecorderMessage::EndBatch, 2),
        ] {
            s.send((bank, (message, tick_height))).unwrap();
        }

        let mut receive_state = ReceiveState::default();
        let mut stats = ProcessShredsStats::default();
        for (entry, tick_height) in [(first, 1), (second, 2)] {
            let result = recv_slot_components(&r, &mut receive_state, &mut stats, None).unwrap();
            assert_eq!(result.bank.bank_id(), bank1.bank_id());
            assert_eq!(result.last_tick_height, tick_height);
            assert!(receive_state.flush_deadline.is_some());
            assert!(matches!(
                result.component,
                Some(BlockComponent::EntryBatch(entries)) if entries == [entry]
            ));
        }
        assert!(receive_state.carryover.is_none());
        assert!(r.is_empty());
    }

    #[test]
    fn test_marker_preserves_entry_ordering() {
        let (genesis_config, bank0, tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), 1));
        let (s, r) = bounded(8);
        let max_tick = bank1.max_tick_height();

        let mut last_hash = genesis_config.hash();

        let entry1 = Entry::new(&last_hash, 1, vec![tx.clone()]);
        last_hash = entry1.hash;
        s.send((bank1.clone(), (RecorderMessage::Entry(entry1.clone()), 1)))
            .unwrap();

        let marker = solana_entry::block_component::VersionedBlockMarker::from_block_header(
            solana_entry::block_component::BlockHeaderV1 {
                parent_slot: 0,
                parent_block_id: BlockId::default(),
            },
        );
        s.send((bank1.clone(), (RecorderMessage::Marker(marker), max_tick)))
            .unwrap();

        let entry2 = Entry::new(&last_hash, 1, vec![tx.clone()]);
        s.send((
            bank1.clone(),
            (RecorderMessage::Entry(entry2.clone()), max_tick),
        ))
        .unwrap();
        s.send((bank1.clone(), (RecorderMessage::EndBatch, max_tick)))
            .unwrap();

        let mut receive_state = ReceiveState::default();

        // First call should return only entry1
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            result.component,
            Some(BlockComponent::EntryBatch(vec![entry1]))
        );
        assert_eq!(result.last_tick_height, 1);

        // Second call should return the marker
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();
        assert!(matches!(
            result.component,
            Some(BlockComponent::BlockMarker(_))
        ));
        assert_eq!(result.last_tick_height, max_tick);

        // Third call should return entry2
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            result.component,
            Some(BlockComponent::EntryBatch(vec![entry2]))
        );
        assert_eq!(result.last_tick_height, max_tick);
    }

    #[test]
    fn test_bank_change_then_marker_skips_empty_entry_batch() {
        let (genesis_config, bank0, tx) = setup_test();
        let bank1 = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            SlotLeader::default(),
            1,
        ));
        let bank2 = Arc::new(Bank::new_from_parent(
            bank1.clone(),
            SlotLeader::default(),
            2,
        ));
        let (s, r) = bounded(1024);

        let entry = Entry::new(&genesis_config.hash(), 1, vec![tx]);
        s.send((bank1, (RecorderMessage::Entry(entry), 5))).unwrap();

        // A marker in a new slot abandons the interrupted slot's batch.
        let marker = solana_entry::block_component::VersionedBlockMarker::from_block_header(
            solana_entry::block_component::BlockHeaderV1 {
                parent_slot: 1,
                parent_block_id: BlockId::default(),
            },
        );
        s.send((bank2.clone(), (RecorderMessage::Marker(marker), 3)))
            .unwrap();

        let mut receive_state = ReceiveState::default();
        let result = recv_slot_components(
            &r,
            &mut receive_state,
            &mut ProcessShredsStats::default(),
            None,
        )
        .unwrap();
        assert!(matches!(
            result.component,
            Some(BlockComponent::BlockMarker(_))
        ));
        assert_eq!(result.last_tick_height, 3);
        assert_eq!(result.bank.bank_id(), bank2.bank_id());
        assert!(receive_state.carryover.is_none());
    }
}
