//! [`Event`]: what the module's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::SlotNumber;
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
    /// A prover submitted a wrong proof: its bond was burned and it was unregistered.
    ProverSlashed {
        /// The prover's address.
        prover: S::Address,
        /// The bond that was burned.
        amount: Amount,
    },
    /// A prover proved only slots already rewarded: the penalty was burned from its bond.
    ProverPenalized {
        /// The prover's address.
        prover: S::Address,
        /// The amount burned.
        amount: Amount,
    },
    /// A prover was paid for the slots of its proof that nobody had proved yet.
    ProverRewarded {
        /// The prover's address.
        prover: S::Address,
        /// The reward.
        amount: Amount,
        /// The first slot paid for.
        #[schemars(with = "u64")]
        start: SlotNumber,
        /// The last slot paid for.
        #[schemars(with = "u64")]
        r#final: SlotNumber,
    },
}
