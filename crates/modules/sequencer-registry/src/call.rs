//! [`CallMessage`]: the registry's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::TokenHolder;
use selendra_modules_api::{Amount, ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{
    BalanceState, DaAddress, Event, KnownSequencer, SequencerRegistry, SequencerRegistryError,
    WITHDRAWAL_DELAY_SLOTS, sel,
};

/// The registry's calls. Tags are explicit (pinned by a known-answer test): `0` `Register`,
/// `1` `Deposit`, `2` `InitiateWithdrawal`, `3` `Withdraw`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "SequencerRegistryCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Registers a sequencer: bonds `amount` SEL of the sender's, who becomes the sequencer's
    /// rollup address. `da_address` must be the DA address of the blob that carries this call
    /// (P6-17), `amount` at least the minimum bond, and the DA address not registered yet and
    /// never slashed.
    Register {
        /// The DA address of the sequencer.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <<S as Spec>::Da as selendra_interface::da::DaSpec>::Address"
            ))
        )]
        da_address: DaAddress<S>,
        /// The bond.
        amount: Amount,
    } = 0,
    /// Adds `amount` SEL of the sender's to the stake of the sequencer (the sender must be its
    /// rollup address). Cancels a pending withdrawal, whatever the amount (0 included), and does
    /// not check the minimum bond (upstream's).
    Deposit {
        /// The DA address of the sequencer.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <<S as Spec>::Da as selendra_interface::da::DaSpec>::Address"
            ))
        )]
        da_address: DaAddress<S>,
        /// The amount to add.
        amount: Amount,
    } = 1,
    /// Starts the withdrawal of the stake (the sender must be the rollup address): the sequencer
    /// is no longer active, and may withdraw [`WITHDRAWAL_DELAY_SLOTS`] visible slots later.
    ///
    /// Not in a batch posted from `da_address` itself: the batch's charges fall on its DA
    /// address, so that one may not withdraw during the batch (upstream refused when the
    /// registration's rollup address was the batch sequencer's). The same owner's other DA
    /// registrations may: their blobs' charges are escrowed at selection (Phase 8).
    InitiateWithdrawal {
        /// The DA address of the sequencer.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <<S as Spec>::Da as selendra_interface::da::DaSpec>::Address"
            ))
        )]
        da_address: DaAddress<S>,
    } = 2,
    /// Pays the stake out to the sender (the rollup address) once the withdrawal is ready, and
    /// removes the sequencer. A preferred sequencer's `preferred_sequencer` item stays (upstream's;
    /// only a slash clears it): registering the same DA address again makes it preferred again.
    Withdraw {
        /// The DA address of the sequencer.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <<S as Spec>::Da as selendra_interface::da::DaSpec>::Address"
            ))
        )]
        da_address: DaAddress<S>,
    } = 3,
}

impl<S: Spec> SequencerRegistry<S> {
    pub(crate) fn register(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), SequencerRegistryError> {
        if da_address != context.sequencer_da_address() {
            return Err(SequencerRegistryError::DaAddressNotSender {
                da_address: da_address.to_string(),
                blob_sender: context.sequencer_da_address().to_string(),
            });
        }
        if self
            .slashed
            .get(da_address, state)
            .map_err(SequencerRegistryError::state)?
            .is_some()
        {
            return Err(SequencerRegistryError::Slashed {
                da_address: da_address.to_string(),
            });
        }
        if let Some(existing) = self.known_sequencer(da_address, state)? {
            return Err(SequencerRegistryError::AlreadyRegistered {
                da_address: da_address.to_string(),
                address: existing.address.to_string(),
            });
        }
        let minimum_bond = self.minimum_bond(state)?;
        if amount < minimum_bond {
            return Err(SequencerRegistryError::BondTooSmall {
                amount,
                minimum_bond,
            });
        }
        let sender = *context.sender();
        let registry = self.account();
        self.bank
            .transfer_from(TokenHolder::User(sender), registry, sel(amount), state)
            .map_err(SequencerRegistryError::from_bank)?;
        self.known_sequencers
            .set(
                da_address,
                &KnownSequencer {
                    address: sender,
                    balance: amount,
                    balance_state: BalanceState::Active,
                },
                state,
            )
            .map_err(SequencerRegistryError::state)?;
        self.emit_event(
            state,
            Event::Registered {
                sequencer: sender,
                amount,
            },
        )
        .map_err(SequencerRegistryError::state)
    }

    pub(crate) fn deposit(
        &mut self,
        da_address: &DaAddress<S>,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), SequencerRegistryError> {
        let mut sequencer = self.owned_by_sender(da_address, context, state)?;
        sequencer.balance = sequencer.balance.checked_add(amount).ok_or_else(|| {
            SequencerRegistryError::BalanceOverflow {
                da_address: da_address.to_string(),
                balance: sequencer.balance,
                amount,
            }
        })?;
        // A deposit re-activates a sequencer with a pending withdrawal (upstream's).
        sequencer.balance_state = BalanceState::Active;
        let registry = self.account();
        self.bank
            .transfer_from(
                TokenHolder::User(sequencer.address),
                registry,
                sel(amount),
                state,
            )
            .map_err(SequencerRegistryError::from_bank)?;
        self.known_sequencers
            .set(da_address, &sequencer, state)
            .map_err(SequencerRegistryError::state)?;
        self.emit_event(
            state,
            Event::Deposited {
                sequencer: sequencer.address,
                amount,
            },
        )
        .map_err(SequencerRegistryError::state)
    }

    /// Starts the withdrawal of `da_address`. Refuses when the blob that carries the call was
    /// posted from `da_address` itself ([`SequencerRegistryError::CannotWithdrawDuringOwnBatch`]):
    /// the batch's charges fall on that DA address. The same owner's other DA registrations may
    /// withdraw during the batch (their blobs' charges are escrowed at selection, Phase 8).
    pub(crate) fn initiate_withdrawal(
        &mut self,
        da_address: &DaAddress<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), SequencerRegistryError> {
        let mut sequencer = self.owned_by_sender(da_address, context, state)?;
        if da_address == context.sequencer_da_address() {
            return Err(SequencerRegistryError::CannotWithdrawDuringOwnBatch {
                da_address: da_address.to_string(),
            });
        }
        if sequencer.balance_state != BalanceState::Active {
            return Err(SequencerRegistryError::WithdrawalAlreadyPending {
                da_address: da_address.to_string(),
            });
        }
        // The sequencer waits until every blob it posted has been selected or dropped: at most
        // `DEFERRED_SLOTS_COUNT` slots, so until the slot after that.
        let ready_at = state
            .current_visible_slot_number()
            .checked_advance(WITHDRAWAL_DELAY_SLOTS)
            .ok_or(SequencerRegistryError::SlotOverflow)?;
        sequencer.balance_state = BalanceState::PendingWithdrawal { ready_at };
        self.known_sequencers
            .set(da_address, &sequencer, state)
            .map_err(SequencerRegistryError::state)?;
        self.emit_event(
            state,
            Event::InitiatedWithdrawal {
                sequencer: sequencer.address,
            },
        )
        .map_err(SequencerRegistryError::state)
    }

    pub(crate) fn withdraw(
        &mut self,
        da_address: &DaAddress<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), SequencerRegistryError> {
        let sequencer = self.owned_by_sender(da_address, context, state)?;
        let BalanceState::PendingWithdrawal { ready_at } = sequencer.balance_state else {
            return Err(SequencerRegistryError::NoPendingWithdrawal {
                da_address: da_address.to_string(),
            });
        };
        if ready_at > state.current_visible_slot_number() {
            return Err(SequencerRegistryError::WithdrawalNotReady {
                ready_at: ready_at.get(),
            });
        }
        // The payout first, then the delete: upstream deleted the entry and then `expect`ed the
        // payout (P6-11). A failed payout leaves the entry.
        let registry = self.account();
        self.bank
            .transfer_from(
                registry,
                TokenHolder::User(sequencer.address),
                sel(sequencer.balance),
                state,
            )
            .map_err(SequencerRegistryError::from_bank)?;
        self.known_sequencers
            .delete(da_address, state)
            .map_err(SequencerRegistryError::state)?;
        self.emit_event(
            state,
            Event::Withdrew {
                sequencer: sequencer.address,
                amount_withdrawn: sequencer.balance,
            },
        )
        .map_err(SequencerRegistryError::state)
    }

    /// The sequencer registered with `da_address`, if the sender is its rollup address.
    fn owned_by_sender(
        &self,
        da_address: &DaAddress<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<KnownSequencer<S>, SequencerRegistryError> {
        let sequencer = self.known_sequencer(da_address, state)?.ok_or_else(|| {
            SequencerRegistryError::NotRegistered {
                da_address: da_address.to_string(),
            }
        })?;
        if sequencer.address != *context.sender() {
            return Err(SequencerRegistryError::SenderMismatch {
                sender: context.sender().to_string(),
                registered: sequencer.address.to_string(),
            });
        }
        Ok(sequencer)
    }
}
