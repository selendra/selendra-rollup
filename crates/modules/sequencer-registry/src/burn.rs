//! The queue of what is owed to a burn, and the burn (Phase 8 D6): what is charged to
//! `owed_burn` in true slot `T` is burned at the first rollup block whose visible slot is at
//! least `T`.
//!
//! The functions that charge `owed_burn` do not all know the true slot (the escrow of a batch
//! comes back in user space, which must not learn it), so they only grow `owed_burn`. The state
//! transition function, which knows the slot, then queues what is not queued yet
//! ([`SequencerRegistry::queue_owed_burn`]): before each block's burn and at the end of the DA
//! slot, so every charge is queued with the true slot that made it.

use selendra_interface::common::SlotNumber;
use selendra_modules_api::{Amount, PrivilegedKernelAccessor, Spec};
use selendra_state::{Kernel, StateReader, StateReaderAndWriter, VersionReader};

use crate::{RegistryState, SequencerRegistry, SequencerRegistryError, sel};

/// The most queue entries one [`SequencerRegistry::burn_owed`] pops, so one rollup block (P8-72).
/// Entries beyond it that the visible slot has reached burn in the next blocks, oldest first.
/// It bounds the work of a block, and of a burn that keeps failing (which re-reads the same
/// entries each block).
pub const MAX_BURN_ENTRIES_PER_BLOCK: u64 = 64;

impl<S: Spec> SequencerRegistry<S> {
    /// Queues, at the current true slot, what `owed_burn` holds and the queue does not: added to
    /// the newest entry if that is of this slot, else appended. Nothing to queue writes nothing.
    ///
    /// # Errors
    /// [`SequencerRegistryError::BurnQueueCorrupt`] or a read failed; nothing is written then.
    pub fn queue_owed_burn<A>(&mut self, state: &mut A) -> Result<(), SequencerRegistryError>
    where
        A: StateReaderAndWriter<Kernel> + PrivilegedKernelAccessor,
    {
        let owed = self.owed_burn(state)?;
        let queued = self.queued_burn(state)?;
        let tail = self.queue_index(&self.burn_queue_tail, state)?;
        let corrupt = || SequencerRegistryError::BurnQueueCorrupt { index: tail };
        let amount = owed.checked_sub(queued).ok_or_else(corrupt)?;
        if amount == Amount::ZERO {
            return Ok(());
        }
        let slot = state.true_slot_number();
        let head = self.queue_index(&self.burn_queue_head, state)?;
        // The newest entry, if the queue has one.
        let newest = match tail.checked_sub(1).filter(|newest| *newest >= head) {
            Some(index) => Some((index, self.queue_entry(index, state)?)),
            None => None,
        };
        match newest {
            Some((index, (newest_slot, sum))) if newest_slot == slot => {
                let sum = sum.checked_add(amount).ok_or_else(corrupt)?;
                self.burn_queue
                    .set(&index, &(slot, sum), state)
                    .map_err(SequencerRegistryError::state)?;
            }
            _ => {
                let next = tail.checked_add(1).ok_or_else(corrupt)?;
                self.burn_queue
                    .set(&tail, &(slot, amount), state)
                    .map_err(SequencerRegistryError::state)?;
                self.burn_queue_tail
                    .set(&next, state)
                    .map_err(SequencerRegistryError::state)?;
            }
        }
        self.queued_burn
            .set(&owed, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Burns the queued charges whose slot the visible slot has reached, oldest first and at most
    /// [`MAX_BURN_ENTRIES_PER_BLOCK`] of them, from the registry's account, and takes them off
    /// `owed_burn`. The work is one entry per slot that recorded a charge, each paid for at blob
    /// selection.
    ///
    /// The queue gets at most one entry per true slot, and a block burns up to
    /// [`MAX_BURN_ENTRIES_PER_BLOCK`] (64), so it keeps up while rollup blocks come at least once
    /// per 64 slots on average. Otherwise a backlog of charges, all paid for, grows and is burned
    /// later (P8-107).
    ///
    /// Every check, the bank's included, comes before the first write. On an infallible accessor
    /// (a block's state) an error therefore burns nothing and leaves the queue as it was.
    ///
    /// # Errors
    /// [`SequencerRegistryError::BurnQueueCorrupt`], the bank refuses the burn, or a state
    /// access failed.
    pub fn burn_owed<A>(&mut self, state: &mut A) -> Result<(), SequencerRegistryError>
    where
        A: RegistryState + VersionReader,
    {
        let reached = state.current_visible_slot_number().as_true();
        let head = self.queue_index(&self.burn_queue_head, state)?;
        let tail = self.queue_index(&self.burn_queue_tail, state)?;
        let mut end = head;
        let mut total = Amount::ZERO;
        let limit = head.saturating_add(MAX_BURN_ENTRIES_PER_BLOCK).min(tail);
        while end < limit {
            let (slot, amount) = self.queue_entry(end, state)?;
            if slot > reached {
                break;
            }
            let corrupt = SequencerRegistryError::BurnQueueCorrupt { index: end };
            total = total.checked_add(amount).ok_or(corrupt.clone())?;
            end = end.checked_add(1).ok_or(corrupt)?;
        }
        if end == head {
            return Ok(());
        }
        let corrupt = || SequencerRegistryError::BurnQueueCorrupt { index: head };
        let owed = self
            .owed_burn(state)?
            .checked_sub(total)
            .ok_or_else(corrupt)?;
        let queued = self
            .queued_burn(state)?
            .checked_sub(total)
            .ok_or_else(corrupt)?;
        let registry = self.account();
        self.bank
            .burn_from(registry, sel(total), state)
            .map_err(SequencerRegistryError::from_bank)?;
        for index in head..end {
            self.burn_queue
                .delete(&index, state)
                .map_err(SequencerRegistryError::state)?;
        }
        self.burn_queue_head
            .set(&end, state)
            .map_err(SequencerRegistryError::state)?;
        self.owed_burn
            .set(&owed, state)
            .map_err(SequencerRegistryError::state)?;
        self.queued_burn
            .set(&queued, state)
            .map_err(SequencerRegistryError::state)
    }

    fn queued_burn<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Result<Amount, SequencerRegistryError> {
        Ok(self
            .queued_burn
            .get(state)
            .map_err(SequencerRegistryError::state)?
            .unwrap_or(Amount::ZERO))
    }

    fn queue_index<A: StateReader<Kernel>>(
        &self,
        item: &selendra_state::KernelStateValue<u64>,
        state: &mut A,
    ) -> Result<u64, SequencerRegistryError> {
        Ok(item
            .get(state)
            .map_err(SequencerRegistryError::state)?
            .unwrap_or(0))
    }

    fn queue_entry<A: StateReader<Kernel>>(
        &self,
        index: u64,
        state: &mut A,
    ) -> Result<(SlotNumber, Amount), SequencerRegistryError> {
        self.burn_queue
            .get(&index, state)
            .map_err(SequencerRegistryError::state)?
            .ok_or(SequencerRegistryError::BurnQueueCorrupt { index })
    }
}
