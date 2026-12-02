//! [`Event`]: what the governance module's calls did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

/// The governance module's events (keys `governance/AdminProposed` and so on).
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
#[schemars(bound = "S: Spec", rename = "GovernanceEvent")]
pub enum Event<S: Spec> {
    /// `admin` proposed `proposed` as the admin (replacing any earlier proposal).
    AdminProposed {
        /// The admin.
        admin: S::Address,
        /// The proposed admin.
        proposed: S::Address,
    },
    /// `admin` accepted the proposal: it is the admin, instead of `previous`.
    AdminChanged {
        /// The admin before.
        previous: S::Address,
        /// The admin now.
        admin: S::Address,
    },
    /// The admin withdrew the proposal of `proposed`.
    AdminProposalCancelled {
        /// The address that was proposed.
        proposed: S::Address,
    },
}
