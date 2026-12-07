//! [`Event`]: what the registry's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{Amount, ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

/// The registry's events (keys `sequencer_registry/Registered` and so on). The functions other
/// modules call (the stake and escrow functions, slashing) emit none (upstream's).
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
    ModuleEvent,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "SequencerRegistryEvent")]
pub enum Event<S: Spec> {
    /// A sequencer was registered.
    Registered {
        /// The rollup address of the sequencer.
        sequencer: S::Address,
        /// The amount of the initial bond.
        amount: Amount,
    },
    /// A sequencer initiated a withdrawal.
    InitiatedWithdrawal {
        /// The rollup address of the sequencer.
        sequencer: S::Address,
    },
    /// A sequencer withdrew its stake and left.
    Withdrew {
        /// The rollup address of the sequencer.
        sequencer: S::Address,
        /// The amount that was withdrawn.
        amount_withdrawn: Amount,
    },
    /// A sequencer deposited to its stake.
    Deposited {
        /// The rollup address of the sequencer.
        sequencer: S::Address,
        /// The amount of the deposit (upstream: a bare `u128`).
        amount: Amount,
    },
}
