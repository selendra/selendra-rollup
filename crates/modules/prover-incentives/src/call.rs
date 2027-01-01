//! [`CallMessage`]: the module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::TokenHolder;
use selendra_modules_api::{Amount, ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{Event, ProverIncentives, ProverIncentivesError, sel};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0` `Register`,
/// `1` `Deposit`, `2` `Exit` (upstream's order; its tuple variants have named fields here).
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
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(rename = "ProverIncentivesCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage {
    /// Registers the sender as a prover: bonds `amount` SEL of the sender's, at least the minimum
    /// bond. The sender must not be registered.
    Register {
        /// The bond.
        amount: Amount,
    } = 0,
    /// Adds `amount` SEL of the sender's to the bond of the sender, a registered prover.
    Deposit {
        /// The amount to add.
        amount: Amount,
    } = 1,
    /// Pays the whole bond back to the sender and unregisters it. No delay (so the last prover
    /// can leave Zk mode without a prover: an accepted risk, see `selendra-operating-mode`).
    Exit = 2,
}

impl<S: Spec> ProverIncentives<S> {
    pub(crate) fn register(
        &mut self,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), ProverIncentivesError> {
        let prover = *context.sender();
        if self.bond_of(&prover, state)?.is_some() {
            return Err(ProverIncentivesError::AlreadyRegistered {
                prover: prover.to_string(),
            });
        }
        let minimum_bond = self.minimum_bond(state)?;
        if amount < minimum_bond {
            return Err(ProverIncentivesError::BondTooSmall {
                amount,
                minimum_bond,
            });
        }
        let count = self
            .bonded_prover_count(state)?
            .checked_add(1)
            .ok_or(ProverIncentivesError::ProverCountOverflow)?;
        let account = self.account();
        self.bank
            .transfer_from(TokenHolder::User(prover), account, sel(amount), state)
            .map_err(ProverIncentivesError::from_bank)?;
        self.bonded_provers
            .set(&prover, &amount, state)
            .map_err(ProverIncentivesError::state)?;
        self.bonded_prover_count
            .set(&count, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(state, Event::Registered { prover, amount })
            .map_err(ProverIncentivesError::state)
    }

    pub(crate) fn deposit(
        &mut self,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), ProverIncentivesError> {
        let prover = *context.sender();
        let bond =
            self.bond_of(&prover, state)?
                .ok_or_else(|| ProverIncentivesError::NotRegistered {
                    prover: prover.to_string(),
                })?;
        let new_bond =
            bond.checked_add(amount)
                .ok_or_else(|| ProverIncentivesError::BondOverflow {
                    prover: prover.to_string(),
                    bond,
                    amount,
                })?;
        let account = self.account();
        self.bank
            .transfer_from(TokenHolder::User(prover), account, sel(amount), state)
            .map_err(ProverIncentivesError::from_bank)?;
        self.bonded_provers
            .set(&prover, &new_bond, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(
            state,
            Event::Deposited {
                prover,
                deposit: amount,
            },
        )
        .map_err(ProverIncentivesError::state)
    }

    pub(crate) fn exit(
        &mut self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), ProverIncentivesError> {
        let prover = *context.sender();
        let bond =
            self.bond_of(&prover, state)?
                .ok_or_else(|| ProverIncentivesError::NotRegistered {
                    prover: prover.to_string(),
                })?;
        // Corrupt state (a bond without a count): an error, not a panic.
        let count = self
            .bonded_prover_count(state)?
            .checked_sub(1)
            .ok_or(ProverIncentivesError::ProverCountUnderflow)?;
        // The payout first, then the writes: a failed payout leaves the entry.
        let account = self.account();
        self.bank
            .transfer_from(account, TokenHolder::User(prover), sel(bond), state)
            .map_err(ProverIncentivesError::from_bank)?;
        self.bonded_provers
            .delete(&prover, state)
            .map_err(ProverIncentivesError::state)?;
        self.bonded_prover_count
            .set(&count, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(
            state,
            Event::Exited {
                prover,
                amount_withdrawn: bond,
            },
        )
        .map_err(ProverIncentivesError::state)
    }
}
