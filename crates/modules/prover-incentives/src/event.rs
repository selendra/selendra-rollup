//! [`Event`]: what the module's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{Amount, ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

/// The module's events (keys `prover_incentives/Registered` and so on).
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
#[schemars(bound = "S: Spec", rename = "ProverIncentivesEvent")]
pub enum Event<S: Spec> {
    /// A prover was registered.
    Registered {
        /// The prover's address.
        prover: S::Address,
        /// The amount of the initial bond.
        amount: Amount,
    },
    /// A prover added to its bond.
    Deposited {
        /// The prover's address.
        prover: S::Address,
        /// The amount added.
        deposit: Amount,
    },
    /// A prover left and took its whole bond back.
    Exited {
        /// The prover's address.
        prover: S::Address,
        /// The bond that was paid back.
        amount_withdrawn: Amount,
    },
}
