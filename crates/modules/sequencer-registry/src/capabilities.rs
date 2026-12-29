//! The functions other modules call: the stake and escrow of a sequencer's blobs, rewards, and
//! slashing. Phase 8's blob storage, sequencer authorization and remuneration capabilities wire
//! them; each says which of them calls it.
//!
//! They emit no events (upstream's), take the token holders as [`TokenHolder`]s, and work on a
//! [`RegistryState`]: a transaction's state, genesis state and the block hooks' state are all
//! one. Every one checks everything before its first write: the checks include the balances the
//! bank would find short or overflowing, so a payout of two transfers never leaves one done
//! (upstream deleted the escrow entry, then `expect`ed the transfers, P6-11). A state access that
//! fails after the first write is not undone: see [`SequencerRegistry::slash_sequencer`].

use selendra_bank::{BankError, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{Amount, Spec, StateAccessor};
use selendra_state::{Kernel, StateReaderAndWriter};

use crate::{
    AddToStakeError, BalanceState, DaAddress, KnownSequencer, SequencerRegistry,
    SequencerRegistryError, sel,
};

/// An accessor of User and Kernel state, readable and writable: what the stake and escrow
/// functions run on (a transaction's state, genesis state, the block hooks' state).
pub trait RegistryState: StateAccessor + StateReaderAndWriter<Kernel> {}

impl<T: StateAccessor + StateReaderAndWriter<Kernel>> RegistryState for T {}

impl<S: Spec> SequencerRegistry<S> {
    /// Moves `amount` of a sequencer's stake to `beneficiary` (a penalty, a share of fees): the
    /// stake falls, SEL moves from the registry's account.
    ///
    /// Called by Phase 8's remuneration (the sequencer's penalties). It refuses a sequencer whose
    /// withdrawal is pending ([`SequencerRegistryError::NotActive`], upstream's); pinned by
    /// `remove_part_of_the_stake_errors_write_nothing`.
    ///
    /// # Errors
    /// Not registered, not active (a withdrawal is pending), the stake is below `amount`,
    /// `beneficiary` is the registry's own account, the bank refuses the transfer, or a state
    /// access failed; nothing is written then.
    pub fn remove_part_of_the_stake<A: RegistryState>(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        beneficiary: TokenHolder<S>,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let updated = self.stake_minus(da_address, amount, state)?;
        self.check_payouts(&[(beneficiary, amount)], state)?;
        let registry = self.account();
        self.bank
            .transfer_from(registry, beneficiary, sel(amount), state)
            .map_err(SequencerRegistryError::from_bank)?;
        self.known_sequencers
            .set(da_address, &updated, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Charges `amount` of a sequencer's stake to `owed_burn`: the stake falls and `owed_burn`
    /// grows, to be burned later. Both are kernel records: no SEL moves and the supply stays. The
    /// sequencer stays registered (it may be preferred and is still active).
    ///
    /// Called by blob storage for a blob's decoding cost, at blob selection, where user state must
    /// not depend on what the preferred sequencer has not seen. (Upstream sent it to the
    /// registry's account, where it was stranded.) It refuses a sequencer whose withdrawal is
    /// pending ([`SequencerRegistryError::NotActive`], upstream's); pinned by
    /// `charge_stake_to_owed_burn_errors_write_nothing`.
    ///
    /// # Errors
    /// Not registered, not active (a withdrawal is pending), the stake is below `amount` or
    /// `owed_burn` would overflow (nothing is written then), or a state access failed. On a
    /// fallible accessor, a failure after the first write leaves a partial write: run this on an
    /// infallible accessor (the kernel's), or in a scratchpad that is reverted on error.
    /// `amount` 0 changes no amount.
    pub fn charge_stake_to_owed_burn<A: StateReaderAndWriter<Kernel>>(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let updated = self.stake_minus(da_address, amount, state)?;
        let owed = self.owed_burn_plus(amount, state)?;
        self.owed_burn
            .set(&owed, state)
            .map_err(SequencerRegistryError::state)?;
        self.known_sequencers
            .set(da_address, &updated, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Moves `amount` of a sequencer's stake into the escrow entry of `holder` (a deferred
    /// blob's reservation). The SEL stays in the registry's account: only the records change.
    ///
    /// Called by Phase 8's blob storage when a blob is deferred. It refuses a sequencer whose
    /// withdrawal is pending ([`SequencerRegistryError::NotActive`], upstream's); pinned by
    /// `reserve_errors_write_nothing`.
    ///
    /// # Errors
    /// Not registered, not active, the stake is below `amount`, an escrow entry exists for
    /// `holder` already ([`SequencerRegistryError::EscrowHolderInUse`]: upstream `assert!`ed), or
    /// a state access failed; nothing is written then.
    pub fn reserve_part_of_the_stake<A: RegistryState>(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        holder: DerivedHolder,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let updated = self.stake_minus(da_address, amount, state)?;
        if self.escrowed(&holder, state)?.is_some() {
            return Err(SequencerRegistryError::EscrowHolderInUse {
                holder: holder.to_string(),
            });
        }
        self.escrow
            .set(&holder, &amount, state)
            .map_err(SequencerRegistryError::state)?;
        self.known_sequencers
            .set(da_address, &updated, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Settles the escrow entry of `holder` when its blob is retrieved: `needed` (the cost of the
    /// pre-execution checks) goes to `beneficiary`, the rest to `recipient`, then the entry is
    /// deleted.
    ///
    /// Called by Phase 8's blob storage when a deferred blob is selected.
    ///
    /// # Errors
    /// No entry ([`SequencerRegistryError::EscrowNotFound`]), `needed` is more than the entry
    /// holds, a payee is the registry's own account, the bank refuses a transfer (the registry's
    /// balance would be short, or a payee's would overflow), or a state access failed; nothing is
    /// written then.
    pub fn retrieve_funds_from_escrow<A: RegistryState>(
        &mut self,
        holder: &DerivedHolder,
        needed: Amount,
        recipient: TokenHolder<S>,
        beneficiary: TokenHolder<S>,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let escrowed = self.escrowed(holder, state)?.ok_or_else(|| {
            SequencerRegistryError::EscrowNotFound {
                holder: holder.to_string(),
            }
        })?;
        let refund =
            escrowed
                .checked_sub(needed)
                .ok_or_else(|| SequencerRegistryError::EscrowTooLow {
                    holder: holder.to_string(),
                    escrowed,
                    needed,
                })?;
        self.check_payouts(&[(recipient, refund), (beneficiary, needed)], state)?;
        let registry = self.account();
        self.bank
            .transfer_from(registry, recipient, sel(refund), state)
            .map_err(SequencerRegistryError::from_bank)?;
        self.bank
            .transfer_from(registry, beneficiary, sel(needed), state)
            .map_err(SequencerRegistryError::from_bank)?;
        self.escrow
            .delete(holder, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Pays the whole escrow entry of `holder` to `recipient` and deletes it (a dropped blob). No
    /// entry is a no-op (upstream's: a blob that reserved nothing).
    ///
    /// Called by Phase 8's blob storage when a deferred blob is dropped.
    ///
    /// # Errors
    /// `recipient` is the registry's own account, the bank refuses the transfer, or a state
    /// access failed; nothing is written then.
    pub fn refund_all_reserved_gas<A: RegistryState>(
        &mut self,
        holder: &DerivedHolder,
        recipient: TokenHolder<S>,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let Some(escrowed) = self.escrowed(holder, state)? else {
            return Ok(());
        };
        self.check_payouts(&[(recipient, escrowed)], state)?;
        let registry = self.account();
        self.bank
            .transfer_from(registry, recipient, sel(escrowed), state)
            .map_err(SequencerRegistryError::from_bank)?;
        self.escrow
            .delete(holder, state)
            .map_err(SequencerRegistryError::state)
    }

    /// Adds `amount` SEL of `from`'s to a sequencer's stake (a reward, a refund). The sequencer
    /// need not be active: it may be refunded from escrow while its withdrawal is pending, which
    /// is what the withdrawal delay waits for.
    ///
    /// Called by Phase 8's remuneration (rewards, including those of sequencers slashed since:
    /// cc4758a, which is why a missing sequencer is an error and not a panic).
    ///
    /// # Errors
    /// Not registered, the stake would overflow, `from` is the registry's own account, the bank
    /// refuses the transfer, or a state access failed; nothing is written then.
    pub fn add_to_stake<A: RegistryState>(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        from: TokenHolder<S>,
        state: &mut A,
    ) -> Result<(), AddToStakeError> {
        let mut sequencer = self
            .known_sequencer(da_address, state)
            .map_err(|error| AddToStakeError::state(&error))?
            .ok_or_else(|| AddToStakeError::SequencerNotRegistered {
                da_address: da_address.to_string(),
            })?;
        let registry = self.account();
        if from == registry {
            return Err(AddToStakeError::RegistryAccountAsPayer);
        }
        sequencer.balance = sequencer.balance.checked_add(amount).ok_or_else(|| {
            AddToStakeError::BalanceOverflow {
                da_address: da_address.to_string(),
                balance: sequencer.balance,
                amount,
            }
        })?;
        self.bank
            .transfer_from(from, registry, sel(amount), state)
            .map_err(AddToStakeError::from_bank)?;
        self.known_sequencers
            .set(da_address, &sequencer, state)
            .map_err(AddToStakeError::state)
    }

    /// Takes `amount` SEL of `from`'s into the registry's account for a burn that is still owed:
    /// what is left of the escrow of a batch whose sequencer is no longer registered (slashed
    /// meanwhile), where [`add_to_stake`](Self::add_to_stake) has no stake to add it to. The
    /// bank transfer is exactly `add_to_stake`'s (`from` to the registry's account), so the
    /// user state is the same whichever of the two runs; `owed_burn` grows by `amount` instead
    /// of a stake. Nothing is burned here: the supply stays (burning it would make the user
    /// state depend on whether the sequencer is registered, a kernel fact the preferred
    /// sequencer may not have seen yet). Phase 8 burns [`owed_burn`](Self::owed_burn) where the
    /// preferred sequencer and the nodes agree.
    ///
    /// Called by the fee enforcer's `return_escrowed_funds_to_sequencer`.
    ///
    /// # Errors
    /// `from` is the registry's own account, `owed_burn` would overflow, the bank refuses the
    /// transfer, or a state access failed; nothing is written then.
    pub fn absorb_unregistered_escrow<A: RegistryState>(
        &mut self,
        amount: Amount,
        from: TokenHolder<S>,
        state: &mut A,
    ) -> Result<(), AddToStakeError> {
        let registry = self.account();
        if from == registry {
            return Err(AddToStakeError::RegistryAccountAsPayer);
        }
        let owed = self
            .owed_burn(state)
            .map_err(|error| AddToStakeError::state(&error))?;
        let updated = owed
            .checked_add(amount)
            .ok_or(AddToStakeError::OwedBurnOverflow { owed, amount })?;
        self.bank
            .transfer_from(from, registry, sel(amount), state)
            .map_err(AddToStakeError::from_bank)?;
        self.owed_burn
            .set(&updated, state)
            .map_err(AddToStakeError::state)
    }

    /// Removes a sequencer (it posted an undecodable blob or an invalid batch) and bans its DA
    /// address: the stake becomes `owed_burn`, the preferred sequencer is cleared if it is this
    /// one, and the DA address is recorded in `slashed`, so that it never registers again. The
    /// sequencer's escrow entries are untouched: they belong to its deferred blobs, which Phase 8
    /// settles.
    ///
    /// Kernel records only: no SEL moves and nothing is burned here (it happens at blob selection,
    /// where user state must not depend on what the preferred sequencer has not seen). Upstream
    /// left the slashed stake in the registry's account for good (P6-18); `owed_burn` is burned
    /// later.
    ///
    /// Called by blob storage and by Phase 8's remuneration when a sequencer's batch is invalid.
    ///
    /// # Errors
    /// Not registered ([`SequencerRegistryError::NotRegistered`]) or `owed_burn` would overflow
    /// (nothing is written then), or a state access failed. On a fallible accessor, a failure
    /// after the first write leaves a partial write: run this on an infallible accessor (the
    /// kernel's), or in a scratchpad that is reverted on error.
    pub fn slash_sequencer<A: StateReaderAndWriter<Kernel>>(
        &mut self,
        da_address: &DaAddress<S>,
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let sequencer = self.known_sequencer(da_address, state)?.ok_or_else(|| {
            SequencerRegistryError::NotRegistered {
                da_address: da_address.to_string(),
            }
        })?;
        let owed = self.owed_burn_plus(sequencer.balance, state)?;
        let preferred = self
            .preferred_sequencer
            .get(state)
            .map_err(SequencerRegistryError::state)?;
        self.owed_burn
            .set(&owed, state)
            .map_err(SequencerRegistryError::state)?;
        self.known_sequencers
            .delete(da_address, state)
            .map_err(SequencerRegistryError::state)?;
        self.slashed
            .set(da_address, &(), state)
            .map_err(SequencerRegistryError::state)?;
        if preferred.as_ref() == Some(da_address) {
            self.preferred_sequencer
                .delete(state)
                .map_err(SequencerRegistryError::state)?;
        }
        Ok(())
    }

    /// `owed_burn` with `amount` added: nothing is written.
    fn owed_burn_plus<A: StateReaderAndWriter<Kernel>>(
        &self,
        amount: Amount,
        state: &mut A,
    ) -> Result<Amount, SequencerRegistryError> {
        let owed = self.owed_burn(state)?;
        owed.checked_add(amount)
            .ok_or(SequencerRegistryError::OwedBurnOverflow { owed, amount })
    }

    /// The sequencer's entry with `amount` taken off its stake: nothing is written; the caller
    /// stores the entry once it has accounted for the amount.
    fn stake_minus<A: StateReaderAndWriter<Kernel>>(
        &self,
        da_address: &DaAddress<S>,
        amount: Amount,
        state: &mut A,
    ) -> Result<KnownSequencer<S>, SequencerRegistryError> {
        let mut sequencer = self.known_sequencer(da_address, state)?.ok_or_else(|| {
            SequencerRegistryError::NotRegistered {
                da_address: da_address.to_string(),
            }
        })?;
        // Only an active sequencer's stake backs blobs.
        if sequencer.balance_state != BalanceState::Active {
            return Err(SequencerRegistryError::NotActive {
                da_address: da_address.to_string(),
            });
        }
        sequencer.balance = sequencer.balance.checked_sub(amount).ok_or_else(|| {
            SequencerRegistryError::StakeTooLow {
                da_address: da_address.to_string(),
                stake: sequencer.balance,
                amount,
            }
        })?;
        Ok(sequencer)
    }

    /// Checks that paying each `(payee, amount)` out of the registry's account, together, would
    /// succeed: no payee is the registry's own account, the registry holds the total, and no
    /// payee's balance would overflow. Reads only.
    fn check_payouts<A: RegistryState>(
        &mut self,
        payouts: &[(TokenHolder<S>, Amount)],
        state: &mut A,
    ) -> Result<(), SequencerRegistryError> {
        let registry = self.account();
        let overflow = |holder: TokenHolder<S>| {
            SequencerRegistryError::from_bank(BankError::BalanceOverflow {
                holder: holder.to_string(),
                token_id: GAS_TOKEN_ID.to_string(),
            })
        };
        let mut total = Amount::ZERO;
        for (payee, amount) in payouts {
            if *payee == registry {
                return Err(SequencerRegistryError::RegistryAccountAsHolder);
            }
            total = total.checked_add(*amount).ok_or_else(|| overflow(*payee))?;
        }
        let held = self
            .bank
            .balance_of(registry, &GAS_TOKEN_ID, state)
            .map_err(SequencerRegistryError::from_bank)?;
        if held < total {
            return Err(SequencerRegistryError::from_bank(
                BankError::InsufficientBalance {
                    holder: registry.to_string(),
                    token_id: GAS_TOKEN_ID.to_string(),
                    balance: held,
                    amount: total,
                },
            ));
        }
        for (index, (payee, _)) in payouts.iter().enumerate() {
            // Each payee once, with everything it gets.
            if payouts
                .get(..index)
                .is_some_and(|earlier| earlier.iter().any(|(other, _)| other == payee))
            {
                continue;
            }
            let incoming = payouts
                .iter()
                .filter(|(other, _)| other == payee)
                .try_fold(Amount::ZERO, |sum, (_, amount)| sum.checked_add(*amount))
                .ok_or_else(|| overflow(*payee))?;
            self.bank
                .balance_of(*payee, &GAS_TOKEN_ID, state)
                .map_err(SequencerRegistryError::from_bank)?
                .checked_add(incoming)
                .ok_or_else(|| overflow(*payee))?;
        }
        Ok(())
    }
}
