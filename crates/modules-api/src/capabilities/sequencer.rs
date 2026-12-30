//! The sequencer's capabilities: whether it is the preferred one ([`SequencerAuthorization`]),
//! and its rewards and penalties ([`SequencerRemuneration`]).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::da::DaSpec;
use serde::{Deserialize, Serialize};

use selendra_state::VersionReader;

use crate::{
    Amount, ConsensusType, InfallibleKernelStateAccessor, InfallibleKernelStateReader,
    InfallibleStateAccessor, PrivilegedKernelAccessor, Spec,
};

/// A sequencer allowed to sequence: its rollup address and staked balance.
///
/// borsh: `address`, then `balance` (`u128` LE). JSON: an object with exactly these fields. A
/// consensus type (the sequencer registry stores it, Phase 6).
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
    ConsensusType,
)]
#[serde(bound = "", deny_unknown_fields)]
pub struct AllowedSequencer<S: Spec> {
    /// The sequencer's rollup address.
    pub address: S::Address,
    /// Its staked balance.
    pub balance: Amount,
}

/// Authorizes the sequencer to submit and process batches.
///
/// It reads Kernel state (the sequencer registry's) and writes nothing.
pub trait SequencerAuthorization<S: Spec> {
    /// Whether `sequencer` is the preferred sequencer (e.g. by its current balance).
    fn is_preferred_sequencer(
        &self,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl InfallibleKernelStateReader,
    ) -> bool;
}

impl<S: Spec, T: SequencerAuthorization<S> + ?Sized> SequencerAuthorization<S> for &mut T {
    fn is_preferred_sequencer(
        &self,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut impl InfallibleKernelStateReader,
    ) -> bool {
        (**self).is_preferred_sequencer(sequencer, state)
    }
}

/// The sequencer's remuneration: which sequencer is preferred, and the burn of what
/// sequencers were charged.
///
/// This trait pays nothing (upstream's `reward_sequencer_or_refund` is removed: Selendra's
/// settlement already pays the tip). Where a transaction's tip goes: for a registered
/// sequencer, [`GasEnforcer::settle`](super::GasEnforcer::settle) returns it in the
/// [`SettleOutcome`](super::SettleOutcome), which the batch adds to its
/// [`Rewards`](super::Rewards); on the forced path (`TipTo::Payer`) `settle` refunds it to the
/// payer. Never pay a tip a second time.
///
/// Coupled with the [`GasEnforcer`](super::GasEnforcer) and the blob selector (Phase 8): they
/// move the same funds.
///
/// Its burn methods write (D6): what blob selection and the escrow returns owe to a burn is
/// queued with the true slot that charged it, and burned at the first rollup block whose visible
/// slot has reached that slot. The state transition function drops neither error on the floor: a
/// failed call leaves what is owed for later.
pub trait SequencerRemuneration<S: Spec> {
    /// Queues, at the current true slot, what was charged since the last call. The state
    /// transition function calls it before each block's burn and at the end of each DA slot.
    ///
    /// # Errors
    /// A bug or corrupt state (D8); nothing was written.
    fn queue_owed_burn<A: InfallibleKernelStateAccessor + PrivilegedKernelAccessor>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()>;

    /// Burns what was queued at slots the current block's visible slot has reached. The state
    /// transition function calls it at the start of each rollup block, before the begin hooks.
    ///
    /// # Errors
    /// A bug or corrupt state (D8); nothing was burned or written.
    fn burn_owed<A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()>;

    /// The preferred sequencer, if there is one.
    fn preferred_sequencer(
        &self,
        state: &mut impl InfallibleKernelStateReader,
    ) -> Option<<S::Da as DaSpec>::Address>;
}

impl<S: Spec, T: SequencerRemuneration<S> + ?Sized> SequencerRemuneration<S> for &mut T {
    fn queue_owed_burn<A: InfallibleKernelStateAccessor + PrivilegedKernelAccessor>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()> {
        (**self).queue_owed_burn(state)
    }

    fn burn_owed<A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader>(
        &mut self,
        state: &mut A,
    ) -> anyhow::Result<()> {
        (**self).burn_owed(state)
    }

    fn preferred_sequencer(
        &self,
        state: &mut impl InfallibleKernelStateReader,
    ) -> Option<<S::Da as DaSpec>::Address> {
        (**self).preferred_sequencer(state)
    }
}

#[cfg(test)]
mod tests {
    use selendra_primitives::{Address, MultiAddressEvm};

    use super::*;
    use crate::test_utils::TestSpec;

    /// Known answer: the address (a `Standard` tag `0` and its 28 bytes), then the balance.
    #[test]
    fn allowed_sequencer_encodings() {
        let sequencer = AllowedSequencer::<TestSpec> {
            address: MultiAddressEvm::Standard(Address::new([7; 28])),
            balance: Amount::new(0x0102),
        };
        let bytes = borsh::to_vec(&sequencer).unwrap();
        let address = borsh::to_vec(&sequencer.address).unwrap();
        let mut expected = address.clone();
        expected.extend([2, 1]);
        expected.extend([0; 14]);
        assert_eq!(bytes, expected);
        assert_eq!(
            borsh::from_slice::<AllowedSequencer<TestSpec>>(&bytes).unwrap(),
            sequencer
        );
        let json = serde_json::to_string(&sequencer).unwrap();
        assert_eq!(
            serde_json::from_str::<AllowedSequencer<TestSpec>>(&json).unwrap(),
            sequencer
        );
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value["extra"] = 1.into();
        assert!(serde_json::from_value::<AllowedSequencer<TestSpec>>(value).is_err());
        assert_eq!(value_balance(&json), "258");
    }

    fn value_balance(json: &str) -> String {
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        value["balance"].as_str().unwrap().to_owned()
    }
}
