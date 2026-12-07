//! [`Event`]: what the fee-parameter call did.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ConsensusType, ModuleEvent, Spec};
use serde::{Deserialize, Serialize};

use crate::FeeParams;

/// The module's events (key `fee_params/FeeParamsScheduled`).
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
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeParamsEvent")]
pub enum Event<S: Spec> {
    /// The admin scheduled new fee parameters.
    FeeParamsScheduled {
        /// The parameters.
        params: FeeParams<S::Gas>,
        /// The first rollup height at which they are in effect.
        activate_at: RollupHeight,
        /// The activation height of the pending change this one replaced, if any.
        replaced: Option<RollupHeight>,
    },
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Spec> arbitrary::Arbitrary<'a> for Event<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::FeeParamsScheduled {
            params: u.arbitrary()?,
            activate_at: RollupHeight::new(u.arbitrary()?),
            replaced: if u.arbitrary()? {
                Some(RollupHeight::new(u.arbitrary()?))
            } else {
                None
            },
        })
    }
}
