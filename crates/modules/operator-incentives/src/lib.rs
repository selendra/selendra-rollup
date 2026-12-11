//! Selendra's operator incentives module (discriminant 7, `operator_incentives`, holds governance):
//! the address the operator's rewards are paid to.
//!
//! - **The reward address** ([`OperatorIncentives::reward_address`]): set at genesis
//!   ([`OperatorIncentivesConfig`]). In Operator mode `FeeEnforcer::settle`
//!   (`selendra-capabilities`) already pays the operator's share of the base fee to it; Phase 8
//!   must not pay it again.
//! - **Changing it** ([`CallMessage::UpdateRewardAddress`]): in one step, by its current holder
//!   (upstream's; unlike the admin, which changes in two). The new address is not checked: that
//!   it can receive and spend is the holder's responsibility.
//! - **The admin's override** ([`CallMessage::SetRewardAddress`]): the governance admin can set
//!   the address whoever holds it (a lost or stolen key, a typo), also when it is unset.
//!
//! The module holds no tokens. Reading the address never panics (upstream `unwrap`ped it,
//! P6-09): a missing one is [`OperatorIncentivesError::RewardAddressUnset`].
//!
//! Ported from upstream `sov-operator-incentives` (42d8e5c, not c7046e2): `docs/provenance.md`
//! lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod genesis;
#[cfg(test)]
mod tests;

pub use call::CallMessage;
pub use error::OperatorIncentivesError;
pub use event::Event;
pub use genesis::OperatorIncentivesConfig;
use selendra_governance::Governance;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState};
use selendra_state::{StateReader, StateValue, User};

/// The operator incentives module: the operator's reward address.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 7, name = "operator_incentives")]
pub struct OperatorIncentives<S: Spec> {
    #[id]
    id: ModuleId,
    /// The admin's override is checked with `ensure_admin`.
    #[module]
    governance: Governance<S>,
    /// The address the operator's rewards are paid to.
    #[state(item = 0)]
    reward_address: StateValue<S::Address>,
}

impl<S: Spec> Module for OperatorIncentives<S> {
    type Config = OperatorIncentivesConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = OperatorIncentivesError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &OperatorIncentivesConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatorIncentivesError> {
        match message {
            CallMessage::UpdateRewardAddress { new_reward_address } => {
                self.update_reward_address(new_reward_address, context, state)
            }
            CallMessage::SetRewardAddress { new_reward_address } => {
                self.set_reward_address(new_reward_address, context, state)
            }
        }
    }
}

impl<S: Spec> OperatorIncentives<S> {
    /// The address the operator's rewards are paid to.
    ///
    /// # Errors
    /// It is not set ([`OperatorIncentivesError::RewardAddressUnset`]: genesis sets it, so the
    /// state is corrupt), or the read failed.
    pub fn reward_address<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<S::Address, OperatorIncentivesError> {
        self.reward_address
            .get(state)
            .map_err(OperatorIncentivesError::state)?
            .ok_or(OperatorIncentivesError::RewardAddressUnset)
    }
}
