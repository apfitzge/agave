#[cfg(feature = "shuttle-test")]
use shuttle::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
#[cfg(test)]
use solana_ledger::shred::MAX_FEC_SETS_PER_SLOT;
#[cfg(not(feature = "shuttle-test"))]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use {
    crate::poh_recorder::Record,
    crossbeam_channel::{Receiver, Sender, TryRecvError, bounded},
    solana_clock::Slot,
    solana_ledger::shred::{get_data_shred_bytes_per_batch_typical, max_fec_sets_for_shred_limits},
    solana_runtime::bank::{Bank, BankId},
};

const FEC_SET_BYTES: u64 = get_data_shred_bytes_per_batch_typical();
const FEC_BATCH_PADDING_THRESHOLD_BYTES: u64 = FEC_SET_BYTES / 20;
const ENTRY_BATCH_PREFIX_BYTES: u64 = 8; // Vec<Entry> length
// Header, optional UpdateParent, footer, and final tick.
const RESERVED_FEC_SETS: u64 = 4;

/// High bit of `active_senders`. While set, senders cannot take new snapshots.
const RESERVATIONS_BLOCKED: u64 = 1 << 63;

/// Create a channel pair for communicating [`Record`]s.
/// Transaction processing threads (workers/vote thread) send records, and
/// the block creation loop receives them.
///
/// The receiver can shutdown the channel, preventing any further sends,
/// and can restart the channel for a new bank id, re-enabling sends.
/// The sender does not wait for the receiver to pick up records, and will return
/// immediately if the channel is full, shutdown, or if the bank id has changed.
///
/// The channel has a bounded capacity based on the maximum number of allowed
/// insertions at a given time. This is for guaranteeing that once shutdown the
/// receiver can always process all sent records correctly without dropping any
/// i.e. once sent records can be guaranteed to be recorded.
pub fn record_channels(track_transaction_indexes: bool) -> (RecordSender, RecordReceiver) {
    const CAPACITY: usize = BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS as usize;
    let (sender, receiver) = bounded(CAPACITY);

    // Begin in a shutdown state.
    let bank_id_allowed_insertions = Arc::new(BankIdAllowedInsertions::new_shutdown());
    let transaction_indexes = if track_transaction_indexes {
        Some(Arc::new(Mutex::new(0)))
    } else {
        None
    };

    let active_senders = Arc::new(AtomicU64::new(0));
    (
        RecordSender {
            active_senders: active_senders.clone(),
            bank_id_allowed_insertions: bank_id_allowed_insertions.clone(),
            sender,
            transaction_indexes: transaction_indexes.clone(),
        },
        RecordReceiver {
            slot: None,
            active_senders,
            bank_id_allowed_insertions,
            receiver,
            capacity: CAPACITY as u64,
            transaction_indexes,
        },
    )
}

#[derive(Debug)]
pub enum RecordSenderError {
    /// The channel is full, the record was not sent.
    Full,
    /// The entry would exceed the slot's FEC set limit.
    FecLimitReached,
    /// The channel is in a shutdown state, it is not valid to
    /// send records for this bank anymore.
    Shutdown,
    /// The record's bank id does not match the current bank id of the channel.
    InactiveBankId,
    /// The receiver has been dropped, the channel is disconnected.
    Disconnected,
}

/// A sender for sending [`Record`]s to the block creation loop.
/// The sender does not wait for the block creation loop to pick up the records, and will return
/// immediately if the channel is full, shutdown, or if the bank id has changed.
#[derive(Clone, Debug)]
pub struct RecordSender {
    /// Senders taking a reservation snapshot or publishing a reserved record.
    active_senders: Arc<AtomicU64>,
    bank_id_allowed_insertions: Arc<BankIdAllowedInsertions>,
    sender: Sender<ReservedMessage>,
    transaction_indexes: Option<Arc<Mutex<usize>>>,
}

impl RecordSender {
    pub fn try_send(&self, record: Record) -> Result<Option<usize>, RecordSenderError> {
        let num_transactions = record.transactions.len();
        assert!(num_transactions > 0);
        let entry_bytes = record.entry_bytes();
        loop {
            // Grab lock on `transaction_indexes` here to ensure we are sending
            // sequentially, ONLY if this exists.
            let transaction_indexes = self
                .transaction_indexes
                .as_ref()
                .map(|transaction_indexes| transaction_indexes.lock().unwrap());

            let Some((sequence, ends_batch)) = self.reserve(record.bank_id, entry_bytes)? else {
                continue;
            };

            self.publish(ReservedMessage {
                sequence,
                message: OrderedMessage::Record { record, ends_batch },
            })?;
            return Ok(transaction_indexes.map(|mut transaction_indexes| {
                let transaction_starting_index = *transaction_indexes;
                *transaction_indexes += num_transactions;
                transaction_starting_index
            }));
        }
    }

    /// Request a batch boundary in reservation order, consuming one queue credit.
    pub fn try_end_batch(&self, bank_id: BankId) -> Result<(), RecordSenderError> {
        loop {
            if let Some((sequence, _)) = self.reserve_with(bank_id, |current| {
                Ok(BankIdAllowedInsertions::next_reservation(
                    current,
                    BankIdAllowedInsertions::fec_sets_remaining(current),
                    0,
                ))
            })? {
                return self.publish(ReservedMessage {
                    sequence,
                    message: OrderedMessage::EndBatch { bank_id },
                });
            }
        }
    }

    fn reserve(
        &self,
        record_bank_id: BankId,
        entry_bytes: u64,
    ) -> Result<Option<(u64, bool)>, RecordSenderError> {
        self.reserve_with(record_bank_id, |current| {
            BankIdAllowedInsertions::after_reservation(current, entry_bytes)
        })
    }

    /// A failed CAS returns `Ok(None)` so the caller can retry.
    fn reserve_with(
        &self,
        bank_id: BankId,
        update: impl FnOnce(u64) -> Result<u64, RecordSenderError>,
    ) -> Result<Option<(u64, bool)>, RecordSenderError> {
        // Pin before reading either atomic. A successful reservation keeps its pin through publish.
        let active = self.active_senders.fetch_add(1, Ordering::AcqRel);
        let result = if active & RESERVATIONS_BLOCKED == 0 {
            self.reserve_pinned(bank_id, update)
        } else {
            Err(RecordSenderError::Shutdown)
        };
        if !matches!(result, Ok(Some(_))) {
            self.active_senders.fetch_sub(1, Ordering::AcqRel);
        }
        result
    }

    fn reserve_pinned(
        &self,
        bank_id: BankId,
        update: impl FnOnce(u64) -> Result<u64, RecordSenderError>,
    ) -> Result<Option<(u64, bool)>, RecordSenderError> {
        let current = self
            .bank_id_allowed_insertions
            .packed
            .load(Ordering::Acquire);
        if BankIdAllowedInsertions::is_shutdown(current) {
            return Err(RecordSenderError::Shutdown);
        }
        // While pinned, restart cannot change the bank or reuse the packed state.
        if self
            .bank_id_allowed_insertions
            .bank_id
            .load(Ordering::Acquire)
            != u64::from(bank_id)
        {
            return Err(RecordSenderError::InactiveBankId);
        }

        let allowed_insertions = BankIdAllowedInsertions::allowed_insertions(current);
        if allowed_insertions == 0 {
            return Err(RecordSenderError::Full);
        }

        let sequence = BankIdAllowedInsertions::sequence(current);
        let next = update(current)?;

        if self
            .bank_id_allowed_insertions
            .packed
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(None);
        }

        Ok(Some((
            sequence,
            BankIdAllowedInsertions::fec_fullness(next) == 0,
        )))
    }

    fn publish(&self, message: ReservedMessage) -> Result<(), RecordSenderError> {
        match self.sender.try_send(message) {
            Ok(_) => {
                self.active_senders.fetch_sub(1, Ordering::AcqRel);
                Ok(())
            }
            Err(err) => {
                assert!(err.is_disconnected());
                self.active_senders.fetch_sub(1, Ordering::AcqRel);
                Err(RecordSenderError::Disconnected)
            }
        }
    }
}

/// An arrival that must return its reserved capacity before yielding a message.
///
/// Intentionally opaque. Keep the payload private so callers must go through
/// [`RecordBuffer`] to return the capacity credit before using the message.
pub struct ReservedMessage {
    sequence: u64,
    message: OrderedMessage,
}

/// A receiver for receiving [`Record`]s in the block creation loop.
/// The receiver can shutdown the channel, preventing any further sends,
/// and can restart the channel for a new bank id, re-enabling sends.
pub struct RecordReceiver {
    /// Slot whose remaining FEC capacity is stored in the packed state.
    slot: Option<Slot>,
    /// Maximum number of records that may be reserved for the active bank.
    capacity: u64,
    /// Senders taking a reservation snapshot or publishing a reserved record.
    active_senders: Arc<AtomicU64>,
    /// Shared active bank ID and packed reservation state.
    bank_id_allowed_insertions: Arc<BankIdAllowedInsertions>,
    /// Bounded channel carrying reserved records.
    receiver: Receiver<ReservedMessage>,
    /// Optional monotonic transaction index shared with senders.
    transaction_indexes: Option<Arc<Mutex<usize>>>,
}

impl RecordReceiver {
    /// Returns a reference to the inner receiver for use in `select!` macros.
    /// Pass the arrival to [`RecordBuffer::receive`] for delivery in reservation order.
    pub fn inner(&self) -> &Receiver<ReservedMessage> {
        &self.receiver
    }

    /// Shutdown the channel immediately.
    pub fn shutdown(&mut self) {
        self.bank_id_allowed_insertions.shutdown();
    }

    /// Check if the channel is shutdown.
    pub fn is_shutdown(&self) -> bool {
        BankIdAllowedInsertions::is_shutdown(
            self.bank_id_allowed_insertions
                .packed
                .load(Ordering::Acquire),
        )
    }

    /// Re-enable the channel after a shutdown.
    pub fn restart(&mut self, bank: &Bank) {
        let fec_limit = max_fec_sets_for_shred_limits(
            bank.max_data_shreds_per_slot(),
            bank.max_code_shreds_per_slot(),
        );
        self.restart_with_fec_limit(bank.slot(), bank.bank_id(), fec_limit);
    }

    fn restart_with_fec_limit(&mut self, slot: Slot, bank_id: BankId, fec_limit: u32) {
        assert!(self.is_shutdown_and_drained());
        assert!(self.receiver.is_empty());
        let fec_sets_remaining = if self.slot == Some(slot) {
            // The old bank's entries still occupy shreds after UpdateParent.
            BankIdAllowedInsertions::fec_sets_remaining(
                self.bank_id_allowed_insertions
                    .packed
                    .load(Ordering::Acquire),
            )
        } else {
            u64::from(fec_limit)
                .checked_sub(RESERVED_FEC_SETS)
                .expect("slot must have room for the markers and final tick")
        };

        // Reset transaction indexes if tracking them - BEFORE allowing new insertions.
        let transaction_indexes_lock =
            self.transaction_indexes
                .as_ref()
                .map(|transaction_indexes| {
                    let mut lock = transaction_indexes.lock().unwrap();
                    *lock = 0;
                    lock
                });

        // Closing admission invalidates old snapshots. Wait for their holders
        // to leave before reopening can make the same packed value valid again.
        self.active_senders
            .fetch_or(RESERVATIONS_BLOCKED, Ordering::AcqRel);
        while self.active_senders.load(Ordering::Acquire) != RESERVATIONS_BLOCKED {
            core::hint::spin_loop();
        }

        self.bank_id_allowed_insertions
            .bank_id
            .store(u64::from(bank_id), Ordering::Release);
        self.bank_id_allowed_insertions.packed.store(
            BankIdAllowedInsertions::encoded_value(self.capacity, 0, fec_sets_remaining, 0),
            Ordering::Release,
        );
        self.slot = Some(slot);

        // Sender pins acquire both new values through this release.
        self.active_senders
            .fetch_and(!RESERVATIONS_BLOCKED, Ordering::Release);

        // Index-tracking senders can enter after the new bank is visible.
        drop(transaction_indexes_lock);
    }

    /// Admission is closed and all accepted records have returned their credits.
    /// A sender holding an unreserved snapshot can still be active.
    pub fn is_shutdown_and_drained(&self) -> bool {
        let packed = self
            .bank_id_allowed_insertions
            .packed
            .load(Ordering::Acquire);
        BankIdAllowedInsertions::is_shutdown(packed)
            && BankIdAllowedInsertions::allowed_insertions(packed) == self.capacity
    }

    fn has_outstanding_records(&self) -> bool {
        BankIdAllowedInsertions::allowed_insertions(
            self.bank_id_allowed_insertions
                .packed
                .load(Ordering::Acquire),
        ) != self.capacity
    }

    /// Try to receive a record from the channel.
    ///
    /// If a sender has already reserved capacity for this bank, do not report
    /// `Empty` until that sender either enqueues its record or fails. The block creation loop uses
    /// this to avoid completing a block before processing a record that was already admitted.
    fn try_recv(&self) -> Result<ReservedMessage, TryRecvError> {
        loop {
            match self.receiver.try_recv() {
                Ok(record) => return Ok(record),

                Err(TryRecvError::Empty) => {
                    // Once closed and drained, only unreserved snapshots or
                    // already delivered records can still hold an active pin.
                    if self.active_senders.load(Ordering::Acquire) != 0
                        && (!self.is_shutdown() || self.has_outstanding_records())
                    {
                        core::hint::spin_loop();
                        continue;
                    }

                    // A sender could have enqueued after the first Empty observation
                    // and cleared its pin before we checked the count.
                    match self.receiver.try_recv() {
                        Ok(record) => return Ok(record),
                        Err(TryRecvError::Empty) => return Err(TryRecvError::Empty),
                        Err(e) => return Err(e),
                    }
                }

                Err(e) => return Err(e),
            }
        }
    }
}

/// A message delivered in reservation order.
pub enum OrderedMessage {
    Record { record: Record, ends_batch: bool },
    EndBatch { bank_id: BankId },
}

/// Delivers reserved records to block creation in reservation order.
pub struct RecordBuffer {
    pending: Box<[Option<OrderedMessage>]>,
    next_sequence: u64,
}

impl Default for RecordBuffer {
    fn default() -> Self {
        Self {
            pending: std::iter::repeat_with(|| None)
                .take(BankIdAllowedInsertions::SEQUENCE_MASK as usize + 1)
                .collect(),
            next_sequence: 0,
        }
    }
}

impl RecordBuffer {
    /// Reset the sequence after draining the previous bank.
    pub fn reset(&mut self) {
        debug_assert!(self.pending.iter().all(Option::is_none));
        self.next_sequence = 0;
    }

    pub fn is_ready(&self) -> bool {
        self.pending[self.next_sequence as usize].is_some()
    }

    /// Buffer the arrival and deliver one record if the next sequence is ready.
    pub fn receive(
        &mut self,
        receiver: &RecordReceiver,
        ReservedMessage { sequence, message }: ReservedMessage,
    ) -> Option<OrderedMessage> {
        if sequence == self.next_sequence {
            self.advance(receiver);
            return Some(message);
        }

        let pending = &mut self.pending[sequence as usize];
        assert!(pending.is_none());
        *pending = Some(message);
        self.take_ready(receiver)
    }

    /// Deliver the next buffered record and return its capacity credit.
    pub fn take_ready(&mut self, receiver: &RecordReceiver) -> Option<OrderedMessage> {
        let record = self.pending[self.next_sequence as usize].take()?;
        self.advance(receiver);
        Some(record)
    }

    fn advance(&mut self, receiver: &RecordReceiver) {
        self.next_sequence = BankIdAllowedInsertions::next_sequence(self.next_sequence);
        receiver
            .bank_id_allowed_insertions
            .packed
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Deliver all records reserved by senders before shutdown, including any
    /// records still in flight.
    pub fn drain_after_shutdown<'a>(
        &'a mut self,
        receiver: &'a RecordReceiver,
    ) -> impl Iterator<Item = OrderedMessage> + 'a {
        core::iter::from_fn(|| match self.try_recv(receiver) {
            Ok(record) => Some(record),
            Err(_) => {
                assert!(
                    !receiver.has_outstanding_records(),
                    "missing reserved record during drain"
                );
                None
            }
        })
    }

    fn try_recv(&mut self, receiver: &RecordReceiver) -> Result<OrderedMessage, TryRecvError> {
        if let Some(record) = self.take_ready(receiver) {
            return Ok(record);
        }

        loop {
            if let Some(record) = self.receive(receiver, receiver.try_recv()?) {
                return Ok(record);
            }
        }
    }
}

/// The full bank ID and the packed state used to reserve a record.
///
/// ```text
/// [ shutdown | unused      | fec_fullness | fec_sets_remaining | next_sequence | allowed_insertions ]
/// [ 63 (1)   | 62..=46 (17) | 45..=31 (15)  | 30..=20 (11)       | 19..=10 (10)   | 9..=0 (10)         ]
/// ```
///
/// FEC sets remaining excludes sets reserved for markers and the final tick.
/// FEC fullness is the number of bytes used in the current transaction FEC set.
/// Restart waits for all old snapshots to be released before reusing the word.
/// The sequence wraps after 1024 reservations.
///
/// Each [`Record`] is a separate hash in the PoH stream, so the number of allowed
/// insertions guarantees enough space for every record that is sent.
/// The allowed insertions uses 10 bits allowing up to 1023 insertions at a
/// given time. This is for messages that have been sent but not yet processed
/// by the receiver.
/// A credit is reserved before publishing and returned on delivery in order.
/// A sequence cannot be reused while a record with that sequence still holds
/// a credit, since the 1024 sequence values outnumber the 1023 credits.
#[derive(Debug)]
struct BankIdAllowedInsertions {
    packed: AtomicU64,
    bank_id: AtomicU64,
}

impl BankIdAllowedInsertions {
    /// Number of bits used to track allowed insertions.
    const ALLOWED_INSERTIONS_BITS: u64 = 10;

    const MAX_ALLOWED_INSERTIONS: u64 = (1 << Self::ALLOWED_INSERTIONS_BITS) - 1;
    const SEQUENCE_BITS: u64 = 10;
    const SEQUENCE_MASK: u64 = (1 << Self::SEQUENCE_BITS) - 1;
    const SEQUENCE_SHIFT: u64 = Self::ALLOWED_INSERTIONS_BITS;
    const FEC_SETS_BITS: u64 = 11;
    const FEC_SETS_MASK: u64 = (1 << Self::FEC_SETS_BITS) - 1;
    const FEC_SETS_SHIFT: u64 = Self::SEQUENCE_SHIFT + Self::SEQUENCE_BITS;
    const FEC_FULLNESS_BITS: u64 = 15;
    const FEC_FULLNESS_MASK: u64 = (1 << Self::FEC_FULLNESS_BITS) - 1;
    const FEC_FULLNESS_SHIFT: u64 = Self::FEC_SETS_SHIFT + Self::FEC_SETS_BITS;
    const SHUTDOWN_SHIFT: u64 = 63;
    const SHUTDOWN: u64 = 1 << Self::SHUTDOWN_SHIFT;

    fn new_shutdown() -> Self {
        Self {
            packed: AtomicU64::new(Self::SHUTDOWN | Self::MAX_ALLOWED_INSERTIONS),
            bank_id: AtomicU64::new(0),
        }
    }

    /// Disable new reservations while preserving existing reservations.
    fn shutdown(&self) {
        self.packed.fetch_or(Self::SHUTDOWN, Ordering::AcqRel);
    }

    fn is_shutdown(value: u64) -> bool {
        value & Self::SHUTDOWN != 0
    }

    /// Compute the packed word after reserving a record on an open channel with a free credit.
    fn after_reservation(current: u64, entry_bytes: u64) -> Result<u64, RecordSenderError> {
        let (additional_fec_sets, next_fec_fullness) =
            fec_charge_for_entry(Self::fec_fullness(current), entry_bytes);
        let fec_sets_remaining = Self::fec_sets_remaining(current)
            .checked_sub(additional_fec_sets)
            .ok_or(RecordSenderError::FecLimitReached)?;
        Ok(Self::next_reservation(
            current,
            fec_sets_remaining,
            next_fec_fullness,
        ))
    }

    fn next_reservation(current: u64, fec_sets_remaining: u64, next_fec_fullness: u64) -> u64 {
        Self::encoded_value(
            Self::allowed_insertions(current).wrapping_sub(1),
            Self::next_sequence(Self::sequence(current)),
            fec_sets_remaining,
            next_fec_fullness,
        )
    }

    const fn encoded_value(
        allowed_insertions: u64,
        sequence: u64,
        fec_sets_remaining: u64,
        fec_fullness: u64,
    ) -> u64 {
        assert!(allowed_insertions <= Self::MAX_ALLOWED_INSERTIONS);
        assert!(sequence <= Self::SEQUENCE_MASK);
        assert!(fec_sets_remaining <= Self::FEC_SETS_MASK);
        assert!(fec_fullness <= Self::FEC_FULLNESS_MASK);
        (fec_fullness << Self::FEC_FULLNESS_SHIFT)
            | (fec_sets_remaining << Self::FEC_SETS_SHIFT)
            | (sequence << Self::SEQUENCE_SHIFT)
            | allowed_insertions
    }

    fn fec_sets_remaining(value: u64) -> u64 {
        (value >> Self::FEC_SETS_SHIFT) & Self::FEC_SETS_MASK
    }

    fn fec_fullness(value: u64) -> u64 {
        (value >> Self::FEC_FULLNESS_SHIFT) & Self::FEC_FULLNESS_MASK
    }

    fn sequence(value: u64) -> u64 {
        (value >> Self::SEQUENCE_SHIFT) & Self::SEQUENCE_MASK
    }

    fn next_sequence(sequence: u64) -> u64 {
        sequence.wrapping_add(1) & Self::SEQUENCE_MASK
    }

    /// How many insertions/sends are allowed at this time.
    fn allowed_insertions(value: u64) -> u64 {
        value & Self::MAX_ALLOWED_INSERTIONS
    }
}

/// Return the additional FEC sets charged and the fullness carried into the next reservation.
fn fec_charge_for_entry(current_fec_fullness: u64, entry_bytes: u64) -> (u64, u64) {
    // Zero fullness starts a new batch and pays for its vector prefix.
    let (entry_offset, already_charged) = if current_fec_fullness == 0 {
        (ENTRY_BATCH_PREFIX_BYTES, 0)
    } else {
        (current_fec_fullness, 1)
    };
    let fec_bytes_after_append = entry_bytes.saturating_add(entry_offset);
    let last_fec_fullness = fec_bytes_after_append % FEC_SET_BYTES;
    // Division leaves room to round up. The positive entry offset guarantees at least one
    // set after rounding, so subtracting the zero or one set already charged is safe.
    let additional_fec_sets = (fec_bytes_after_append / FEC_SET_BYTES)
        .wrapping_add(u64::from(last_fec_fullness != 0))
        .wrapping_sub(already_charged);
    // End the batch at an exact boundary or when padding would be below the cutoff.
    let next_fec_fullness =
        if last_fec_fullness > FEC_SET_BYTES.wrapping_sub(FEC_BATCH_PADDING_THRESHOLD_BYTES) {
            0
        } else {
            last_fec_fullness
        };
    (additional_fec_sets, next_fec_fullness)
}

#[cfg(test)]
mod tests {
    use {super::*, solana_hash::Hash, solana_transaction::versioned::VersionedTransaction};

    pub(super) const TEST_ENTRY_BYTES: u64 = 256;
    const TEST_TRANSACTION_FEC_LIMIT: u64 =
        (MAX_FEC_SETS_PER_SLOT as u64).wrapping_sub(RESERVED_FEC_SETS);

    pub(super) fn restart_for_test(receiver: &mut RecordReceiver, bank_id: BankId) {
        receiver.restart_with_fec_limit(u64::from(bank_id), bank_id, MAX_FEC_SETS_PER_SLOT);
    }

    pub(super) fn test_record(bank_id: BankId, num_transactions: usize) -> Record {
        // These synthetic records exercise channel ordering and capacity.
        Record::new(
            Hash::default(),
            vec![VersionedTransaction::default(); num_transactions],
            bank_id,
            TEST_ENTRY_BYTES,
        )
    }

    #[test]
    fn test_record_channels() {
        let (sender, mut receiver) = record_channels(false);

        // Initially shutdown.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(0), 1)),
            Err(RecordSenderError::Shutdown)
        ));

        // Restart for bank_id 1.
        restart_for_test(&mut receiver, BankId::new(1));

        // Record for bank_id 0 fails.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(0), 1)),
            Err(RecordSenderError::InactiveBankId)
        ));

        // Record for bank_id 1 succeeds.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(1), 1)),
            Ok(None)
        ));

        // Fill the rest of the channel.
        for _ in 1..BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS {
            assert!(matches!(
                sender.try_send(test_record(BankId::new(1), 1)),
                Ok(None)
            ));
        }

        // Another record for bank_id 1 fails because the channel is full.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(1), 1)),
            Err(RecordSenderError::Full)
        ));
        assert!(matches!(
            sender.try_end_batch(BankId::new(1)),
            Err(RecordSenderError::Full)
        ));

        let arrival = receiver.inner().try_recv().unwrap();
        assert!(matches!(
            sender.try_send(test_record(BankId::new(1), 1)),
            Err(RecordSenderError::Full)
        ));
        let mut record_buffer = RecordBuffer::default();
        assert!(matches!(
            record_buffer
                .receive(&receiver, arrival),
            Some(OrderedMessage::Record { record, .. }) if record.bank_id == BankId::new(1)
        ));
        for _ in 1..BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS {
            assert!(record_buffer.try_recv(&receiver).is_ok());
        }
        assert!(!receiver.is_shutdown_and_drained());
        receiver.shutdown();
        assert!(receiver.is_shutdown_and_drained());
    }

    #[test]
    fn test_reservation_sequence_wraps_without_losing_credits() {
        let (sender, mut receiver) = record_channels(false);
        let bank_id = BankId::new(u64::MAX);
        restart_for_test(&mut receiver, bank_id);
        assert!(matches!(
            sender.try_send(test_record(BankId::new(u64::MAX >> 1), 1)),
            Err(RecordSenderError::InactiveBankId)
        ));
        let mut buffer = RecordBuffer::default();
        let packed = &sender.bank_id_allowed_insertions.packed;

        for sequence in 1..=BankIdAllowedInsertions::SEQUENCE_MASK + 2 {
            sender.try_send(test_record(bank_id, 1)).unwrap();
            let arrival = receiver.inner().try_recv().unwrap();
            assert_eq!(
                arrival.sequence,
                (sequence - 1) & BankIdAllowedInsertions::SEQUENCE_MASK,
            );
            assert!(matches!(
                buffer.receive(&receiver, arrival),
                Some(OrderedMessage::Record { record, .. }) if record.bank_id == bank_id
            ));
            let state = packed.load(Ordering::Acquire);
            assert_eq!(
                BankIdAllowedInsertions::sequence(state),
                sequence & BankIdAllowedInsertions::SEQUENCE_MASK,
            );
            assert_eq!(
                BankIdAllowedInsertions::allowed_insertions(state),
                BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS,
            );
        }
    }

    #[test]
    fn test_reservation_charges_fec_sets_from_entry_bytes() {
        let (sender, mut receiver) = record_channels(false);
        let bank_id = BankId::FIRST;
        restart_for_test(&mut receiver, bank_id);
        let packed = &sender.bank_id_allowed_insertions.packed;
        let cases = [
            // Keep the batch open at the cutoff. One more byte puts padding below it.
            (
                FEC_SET_BYTES - ENTRY_BATCH_PREFIX_BYTES - FEC_BATCH_PADDING_THRESHOLD_BYTES,
                1,
                FEC_SET_BYTES - FEC_BATCH_PADDING_THRESHOLD_BYTES,
            ),
            (1, 1, 0),
            // A new batch pays for its prefix. This entry spans three sets.
            (2 * FEC_SET_BYTES + 1, 4, ENTRY_BATCH_PREFIX_BYTES + 1),
            // An append can spill from a partially full set into the next one.
            (FEC_SET_BYTES, 5, ENTRY_BATCH_PREFIX_BYTES + 1),
            // An exact boundary still ends the batch.
            (FEC_SET_BYTES - ENTRY_BATCH_PREFIX_BYTES - 1, 5, 0),
            (1, 6, ENTRY_BATCH_PREFIX_BYTES + 1),
        ];
        for (entry_bytes, expected_transaction_fec_sets, expected_fec_fullness) in cases {
            let record = Record::new(
                Hash::default(),
                vec![VersionedTransaction::default()],
                bank_id,
                entry_bytes,
            );
            sender.try_send(record).unwrap();
            let state = packed.load(Ordering::Acquire);
            assert_eq!(
                BankIdAllowedInsertions::fec_sets_remaining(state),
                TEST_TRANSACTION_FEC_LIMIT.wrapping_sub(expected_transaction_fec_sets)
            );
            assert_eq!(
                BankIdAllowedInsertions::fec_fullness(state),
                expected_fec_fullness
            );
        }

        receiver.shutdown();
        let mut buffer = RecordBuffer::default();
        let first = receiver.inner().try_recv().unwrap();
        let boundary = receiver.inner().try_recv().unwrap();
        assert!(buffer.receive(&receiver, boundary).is_none());
        let first = buffer.receive(&receiver, first).unwrap();
        let ends_batch: Vec<_> = std::iter::once(first)
            .chain(buffer.drain_after_shutdown(&receiver))
            .map(|message| match message {
                OrderedMessage::Record { ends_batch, .. } => ends_batch,
                OrderedMessage::EndBatch { .. } => panic!("unexpected standalone EndBatch"),
            })
            .collect();
        assert_eq!(ends_batch, [false, true, false, false, true, false]);
        let state = packed.load(Ordering::Acquire);
        let (_, expected_transaction_fec_sets, expected_fec_fullness) = cases[cases.len() - 1];
        assert_eq!(
            BankIdAllowedInsertions::fec_sets_remaining(state),
            TEST_TRANSACTION_FEC_LIMIT.wrapping_sub(expected_transaction_fec_sets)
        );
        assert_eq!(
            BankIdAllowedInsertions::fec_fullness(state),
            expected_fec_fullness
        );
        receiver.restart_with_fec_limit(0, BankId::new(1), MAX_FEC_SETS_PER_SLOT);
        let replacement_state = packed.load(Ordering::Acquire);
        assert_eq!(
            BankIdAllowedInsertions::fec_sets_remaining(replacement_state),
            BankIdAllowedInsertions::fec_sets_remaining(state)
        );
        assert_eq!(BankIdAllowedInsertions::fec_fullness(replacement_state), 0);

        receiver.shutdown();
        restart_for_test(&mut receiver, BankId::new(2));
        let state = packed.load(Ordering::Acquire);
        assert_eq!(
            BankIdAllowedInsertions::fec_sets_remaining(state),
            TEST_TRANSACTION_FEC_LIMIT
        );
        assert_eq!(BankIdAllowedInsertions::fec_fullness(state), 0);
    }

    #[test]
    fn test_fec_limit_rejects_without_spending_a_reservation() {
        let (sender, mut receiver) = record_channels(false);
        let bank_id = BankId::FIRST;
        receiver.restart_with_fec_limit(0, bank_id, (RESERVED_FEC_SETS as u32).wrapping_add(1));
        let record = |entry_bytes| {
            Record::new(
                Hash::default(),
                vec![VersionedTransaction::default()],
                bank_id,
                entry_bytes,
            )
        };
        let packed = &sender.bank_id_allowed_insertions.packed;
        sender.try_send(record(TEST_ENTRY_BYTES)).unwrap();
        let snapshot = packed.load(Ordering::Acquire);
        assert_eq!(BankIdAllowedInsertions::fec_sets_remaining(snapshot), 0);

        assert!(matches!(
            sender.try_send(record(FEC_SET_BYTES)),
            Err(RecordSenderError::FecLimitReached)
        ));
        assert_eq!(packed.load(Ordering::Acquire), snapshot);

        // The open set still has room, and closing it doesn't charge another set.
        sender.try_send(record(TEST_ENTRY_BYTES)).unwrap();
        sender.try_end_batch(bank_id).unwrap();
        assert!(matches!(
            sender.try_send(record(TEST_ENTRY_BYTES)),
            Err(RecordSenderError::FecLimitReached)
        ));
        assert_eq!(
            BankIdAllowedInsertions::sequence(packed.load(Ordering::Acquire)),
            3
        );
        assert_eq!(receiver.inner().len(), 3);
    }

    #[test]
    fn test_end_batch_is_ordered_after_unpublished_records() {
        let (sender, mut receiver) = record_channels(false);
        let bank_id = BankId::FIRST;
        restart_for_test(&mut receiver, bank_id);

        let (sequence, ends_batch) = sender.reserve(bank_id, TEST_ENTRY_BYTES).unwrap().unwrap();
        sender.try_end_batch(bank_id).unwrap();
        let mut buffer = RecordBuffer::default();
        let boundary = receiver.inner().try_recv().unwrap();
        assert!(buffer.receive(&receiver, boundary).is_none());

        sender.try_send(test_record(bank_id, 2)).unwrap();
        sender
            .publish(ReservedMessage {
                sequence,
                message: OrderedMessage::Record {
                    record: test_record(bank_id, 1),
                    ends_batch,
                },
            })
            .unwrap();

        let packed = sender
            .bank_id_allowed_insertions
            .packed
            .load(Ordering::Acquire);
        assert_eq!(
            BankIdAllowedInsertions::fec_sets_remaining(packed),
            TEST_TRANSACTION_FEC_LIMIT.wrapping_sub(2)
        );
        assert_eq!(
            BankIdAllowedInsertions::fec_fullness(packed),
            TEST_ENTRY_BYTES + ENTRY_BATCH_PREFIX_BYTES
        );
        receiver.shutdown();
        let messages: Vec<_> = buffer.drain_after_shutdown(&receiver).collect();
        assert!(matches!(
            messages.as_slice(),
            [OrderedMessage::Record { record: first, .. }, OrderedMessage::EndBatch { bank_id: marker_bank_id }, OrderedMessage::Record { record: second, .. }]
                if first.transactions.len() == 1 && *marker_bank_id == bank_id && second.transactions.len() == 2
        ));
    }

    #[test]
    fn test_delayed_publication_at_sequence_wrap_retains_credits() {
        let (sender, mut receiver) = record_channels(false);
        let bank_id = BankId::FIRST;
        restart_for_test(&mut receiver, bank_id);
        let mut buffer = RecordBuffer::default();

        for _ in 0..BankIdAllowedInsertions::SEQUENCE_MASK {
            sender.try_send(test_record(bank_id, 1)).unwrap();
            buffer.try_recv(&receiver).unwrap();
        }

        let (sequence, ends_batch) = sender.reserve(bank_id, TEST_ENTRY_BYTES).unwrap().unwrap();
        assert_eq!(sequence, BankIdAllowedInsertions::SEQUENCE_MASK);
        for _ in 1..BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS {
            sender.try_send(test_record(bank_id, 2)).unwrap();
            let arrival = receiver.inner().try_recv().unwrap();
            assert!(buffer.receive(&receiver, arrival).is_none());
        }
        assert!(!buffer.is_ready());
        assert!(matches!(
            sender.try_send(test_record(bank_id, 1)),
            Err(RecordSenderError::Full)
        ));

        receiver.shutdown();
        assert!(!receiver.is_shutdown_and_drained());
        sender
            .publish(ReservedMessage {
                sequence,
                message: OrderedMessage::Record {
                    record: test_record(bank_id, 1),
                    ends_batch,
                },
            })
            .unwrap();

        let mut drained = buffer.drain_after_shutdown(&receiver);
        assert!(matches!(
            drained.next(),
            Some(OrderedMessage::Record { record, .. }) if record.transactions.len() == 1
        ));
        assert_eq!(
            drained
                .inspect(|message| assert!(matches!(
                    message,
                    OrderedMessage::Record { record, .. } if record.transactions.len() == 2
                )))
                .count() as u64,
            BankIdAllowedInsertions::MAX_ALLOWED_INSERTIONS - 1
        );
        assert!(receiver.is_shutdown_and_drained());
    }

    #[test]
    fn test_record_channels_track_indexes() {
        let (sender, mut receiver) = record_channels(true);

        // Initially shutdown.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(0), 1)),
            Err(RecordSenderError::Shutdown)
        ));

        // Restart for bank_id 1.
        restart_for_test(&mut receiver, BankId::new(1));

        // Record for bank_id 0 fails.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(0), 1)),
            Err(RecordSenderError::InactiveBankId)
        ));

        // Record for bank_id 1 with 1 transaction succeeds.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(1), 1)),
            Ok(Some(0))
        ));

        // Record for bank_id 1 with 3 transactions succeeds.
        assert!(matches!(
            sender.try_send(test_record(BankId::new(1), 3)),
            Ok(Some(1))
        ));

        assert!(*sender.transaction_indexes.as_ref().unwrap().lock().unwrap() == 4);
    }
}

#[cfg(all(test, feature = "shuttle-test"))]
mod shuttle_tests {
    use {
        super::{
            tests::{TEST_ENTRY_BYTES, restart_for_test, test_record},
            *,
        },
        solana_runtime::bank::BankIdGenerator,
    };

    #[test]
    fn test_restart_waits_for_old_snapshot() {
        shuttle::check_random(
            || {
                let (sender, mut receiver) = record_channels(false);
                let packed = &sender.bank_id_allowed_insertions.packed;
                restart_for_test(&mut receiver, BankId::FIRST);

                // Pause a sender after reading an open snapshot, before its CAS.
                sender.active_senders.fetch_add(1, Ordering::AcqRel);
                let snapshot = packed.load(Ordering::Acquire);
                let reserved =
                    BankIdAllowedInsertions::after_reservation(snapshot, TEST_ENTRY_BYTES).unwrap();

                receiver.shutdown();
                assert!(receiver.is_shutdown_and_drained());
                assert!(
                    RecordBuffer::default()
                        .drain_after_shutdown(&receiver)
                        .next()
                        .is_none()
                );
                let next_bank = BankId::new(1);
                let restart = shuttle::thread::spawn(move || {
                    restart_for_test(&mut receiver, next_bank);
                    receiver
                });
                while sender.active_senders.load(Ordering::Acquire) & RESERVATIONS_BLOCKED == 0 {
                    assert!(BankIdAllowedInsertions::is_shutdown(
                        packed.load(Ordering::Acquire)
                    ));
                    shuttle::thread::yield_now();
                }
                assert!(matches!(
                    sender.reserve(next_bank, TEST_ENTRY_BYTES),
                    Err(RecordSenderError::Shutdown)
                ));
                assert_eq!(
                    packed.compare_exchange(
                        snapshot,
                        reserved,
                        Ordering::AcqRel,
                        Ordering::Acquire
                    ),
                    Err(snapshot | BankIdAllowedInsertions::SHUTDOWN),
                );

                sender.active_senders.fetch_sub(1, Ordering::AcqRel);
                let _receiver = restart.join().unwrap();
                assert_eq!(packed.load(Ordering::Acquire), snapshot);
                assert!(matches!(
                    sender.try_send(test_record(BankId::FIRST, 1)),
                    Err(RecordSenderError::InactiveBankId)
                ));
                sender.try_send(test_record(next_bank, 1)).unwrap();
            },
            100,
        );
    }

    #[test]
    fn test_sender_shutdown_safety_race() {
        const NUM_TEST_RUNS: usize = 100;
        shuttle::check_random(
            || {
                let (sender, mut receiver) = record_channels(false);

                const ITERATIONS_PER_RUN: usize = 1024;

                shuttle::thread::spawn(move || {
                    let mut successful_sends = 0;
                    let bank_ids = BankIdGenerator::default();
                    let mut bank_id = bank_ids.next();
                    let mut had_successful_send = false;
                    while successful_sends < ITERATIONS_PER_RUN {
                        if sender.try_send(test_record(bank_id, 1)).is_ok() {
                            had_successful_send = true;
                            successful_sends += 1;
                        } else if had_successful_send {
                            bank_id = bank_ids.next();
                            had_successful_send = false;
                        }
                    }
                });

                // If receiver/sender interaction is buggy there is a race where
                // the receiver can receive a record after shutdown is called.
                // This can cause PoH to panic because it may receive a record
                // for a bank_id that has already been completed.
                let bank_ids = BankIdGenerator::default();
                let mut current_bank_id = bank_ids.next();
                restart_for_test(&mut receiver, current_bank_id);
                let mut receives = 0;
                let mut record_buffer = RecordBuffer::default();
                while receives < ITERATIONS_PER_RUN {
                    if receiver.is_shutdown_and_drained() {
                        current_bank_id = bank_ids.next();
                        record_buffer.reset();
                        restart_for_test(&mut receiver, current_bank_id);
                    }

                    if let Ok(message) = record_buffer.try_recv(&receiver) {
                        let OrderedMessage::Record { record, .. } = message else {
                            panic!("expected a record");
                        };
                        assert!(record.bank_id == current_bank_id, "bank_id mismatch!");
                        receives += 1;
                        receiver.shutdown();
                    }
                }
            },
            NUM_TEST_RUNS,
        )
    }

    #[test]
    fn test_try_recv_waits_active() {
        const NUM_TEST_RUNS: usize = 100_000;
        shuttle::check_random(
            || {
                let (sender, mut receiver) = record_channels(false);
                restart_for_test(&mut receiver, BankId::new(0));

                {
                    let sender = sender.clone();
                    shuttle::thread::spawn(move || {
                        let _ = sender.try_send(test_record(BankId::new(0), 1));
                    });
                }

                let active_at_start = sender.active_senders.load(Ordering::Acquire);
                let result = RecordBuffer::default().try_recv(&receiver);
                if result.is_err() && active_at_start > 0 {
                    panic!(
                        "try_recv returned Empty while a sender was active at start of call \
                         (active_senders={active_at_start})"
                    );
                }
            },
            NUM_TEST_RUNS,
        )
    }

    #[test]
    fn test_drain_shutdown_waits_active() {
        const NUM_TEST_RUNS: usize = 100_000;
        shuttle::check_random(
            || {
                let (sender, mut receiver) = record_channels(false);
                restart_for_test(&mut receiver, BankId::new(0));

                // Pause a sender between reservation and publication.
                let (sequence, ends_batch) = sender
                    .reserve(BankId::FIRST, TEST_ENTRY_BYTES)
                    .unwrap()
                    .unwrap();
                shuttle::thread::spawn(move || {
                    sender
                        .publish(ReservedMessage {
                            sequence,
                            message: OrderedMessage::Record {
                                record: test_record(BankId::FIRST, 1),
                                ends_batch,
                            },
                        })
                        .unwrap();
                });

                receiver.shutdown();
                let records: Vec<_> = RecordBuffer::default()
                    .drain_after_shutdown(&receiver)
                    .collect();
                assert!(matches!(
                    records.as_slice(),
                    [OrderedMessage::Record { record, .. }] if record.bank_id == BankId::new(0)
                ));
                assert!(receiver.is_shutdown_and_drained());
            },
            NUM_TEST_RUNS,
        )
    }
}
