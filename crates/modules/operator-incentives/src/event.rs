//! [`Event`]: what the module's call did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

/// The module's events (keys `operator_incentives/RewardAddressUpdated` and `…/RewardAddressSetByAdmin`). Upstream emitted none.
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
#[schemars(bound = "S: Spec", rename = "OperatorIncentivesEvent")]
pub enum Event<S: Spec> {
    /// The reward address changed.
    RewardAddressUpdated {
        /// The address before.
        old: S::Address,
        /// The address from now on.
        new: S::Address,
    },
    /// The governance admin set the reward address (the override).
    RewardAddressSetByAdmin {
        /// The admin who set it.
        admin: S::Address,
        /// The address before (`None`: it was unset).
        old: Option<S::Address>,
        /// The address from now on.
        new: S::Address,
    },
}
