//! [`Event`]: what the module's calls did. One per call; `reserve` and `refund` emit none (the
//! enforcer's state has no event container).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::SafeVec;
use selendra_modules_api::{
    Amount, CallTarget, ConsensusType, ModuleEvent, Spec, SponsorshipId, TokenId,
};
use serde::{Deserialize, Serialize};

use crate::{MAX_ENTRIES_PER_CALL, MAX_MANAGERS, Terms};

/// The module's events (keys `fee_sponsor/SponsorshipCreated` and so on). Borsh tags `0` to
/// `11`, in the order below.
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
#[schemars(bound = "S: Spec", rename = "FeeSponsorEvent")]
pub enum Event<S: Spec> {
    /// A sponsorship was created.
    SponsorshipCreated {
        /// Its id.
        sponsorship_id: SponsorshipId,
        /// Its owner.
        owner: S::Address,
        /// Its token (`null`: SEL).
        token: Option<TokenId>,
        /// Its terms.
        terms: Terms<S>,
        /// Its targets.
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
        /// Its managers.
        managers: SafeVec<S::Address, MAX_MANAGERS>,
        /// The budget (the deposit).
        budget: Amount,
    },
    /// Payees were added.
    PayeesAdded {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The payees named (some may have been listed already).
        payees: SafeVec<S::Address, MAX_ENTRIES_PER_CALL>,
    },
    /// Payees were removed.
    PayeesRemoved {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The payees named (some may not have been listed).
        payees: SafeVec<S::Address, MAX_ENTRIES_PER_CALL>,
    },
    /// Targets were added.
    TargetsAdded {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The targets named (some may have been listed already).
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
    },
    /// Targets were removed.
    TargetsRemoved {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The targets named (some may not have been listed).
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
    },
    /// The terms were replaced.
    TermsUpdated {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The new terms.
        terms: Terms<S>,
    },
    /// The managers were replaced.
    ManagersSet {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The new managers.
        managers: SafeVec<S::Address, MAX_MANAGERS>,
    },
    /// Tokens were added to the budget.
    Deposited {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// Who paid.
        depositor: S::Address,
        /// The amount.
        amount: Amount,
        /// The budget now.
        budget: Amount,
    },
    /// The owner took tokens out of the budget.
    Withdrawn {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The amount, paid to the owner.
        amount: Amount,
        /// The budget now.
        budget: Amount,
    },
    /// The sponsorship was paused.
    Paused {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
    },
    /// The sponsorship was resumed.
    Resumed {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
    },
    /// The owner closed the sponsorship.
    SponsorshipClosed {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The budget paid to the owner (the budget is now zero).
        refunded: Amount,
    },
}
