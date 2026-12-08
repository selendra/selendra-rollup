//! The module's genesis: the first reward address ([`OperatorIncentivesConfig`]).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::OperatorIncentives;

/// The module's genesis configuration (strict JSON: unknown fields are rejected).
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
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "OperatorIncentivesConfig")]
pub struct OperatorIncentivesConfig<S: Spec> {
    /// The address the operator's rewards are paid to.
    pub reward_address: S::Address,
}

impl<S: Spec> OperatorIncentives<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &OperatorIncentivesConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.reward_address.set(&config.reward_address, state)?;
        Ok(())
    }
}
