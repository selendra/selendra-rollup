//! Selendra's fee-parameters module (discriminant 5, `fee_params`): the EIP-1559 fee parameters
//! in kernel state, and the pure base-fee functions.
//!
//! - **The parameters** ([`FeeParams`]): the block gas limit, the most gas a transaction (and a
//!   forced transaction) may use, the base-fee floor, the base fee's change denominator and
//!   elasticity, and the share of the base fee that is burned. They replace upstream's
//!   compile-time `constants.toml` values. Validated whenever one is built (every way of
//!   decoding one included): a call carrying invalid parameters never reaches the module.
//! - **Changing them** ([`CallMessage::SetFeeParams`]): the governance admin schedules new
//!   parameters at a rollup height at least [`MIN_ACTIVATION_LEAD`] blocks ahead
//!   ([`Scheduled`]), so a block never sees two values. A new
//!   call replaces the pending one.
//! - **Kernel state.** The parameters and the initial base fee are kernel state: Phase 8's
//!   kernel reads them before a block's transactions, and the admin's call writes them through
//!   the transaction's kernel write right (`TxRights`).
//! - **The base fee** ([`next_base_fee`], [`base_fee_after_empty_slots`]): chain-state calls
//!   [`next_base_fee`] with the parameters in effect at the new block's height.
//!   [`base_fee_after_empty_slots`] is unused since the 2026-12-29 decision: no gap decay with a
//!   rollup block per preferred batch. Both are exact for every input and never panic
//!   (upstream's asserted and panicked: P6-01, P6-03), and the catch-up over empty slots is
//!   bounded (P6-02).
//!
//! # The gas dimensions
//!
//! Dimension 0 is native execution and dimension 1 zk proving, as upstream's charges imply. But
//! upstream charges EVM gas only to dimension 0 (`DEFAULT_GAS_TO_CHARGE_PER_EVM_GAS = [1, 0]`),
//! which conflicts with that reading: flagged for Phase 7, to be measured in the Phase 12
//! benchmark.
//!
//! Selendra's own module: the base-fee functions are ported from upstream's `sov-chain-state`
//! (c7046e2); `docs/provenance.md` lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod base_fee;
mod call;
mod error;
mod event;
mod genesis;
mod params;

pub use base_fee::{base_fee_after_empty_slots, next_base_fee, next_base_fee_per_dimension};
pub use call::CallMessage;
pub use error::FeeParamsError;
pub use event::Event;
pub use genesis::FeeParamsConfig;
pub use params::{
    FeeParams, InvalidFeeParams, MAX_MIN_BASE_FEE_PER_GAS, MIN_MAX_FORCED_TX_GAS, MIN_MAX_TX_GAS,
};
use selendra_governance::{Activation, Governance, Scheduled};
use selendra_interface::common::RollupHeight;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Context, Gas, GenesisState, MAX_ROLLUP_BLOCKS_PER_SLOT, Module, ModuleId, ModuleInfo, Spec,
    TxState,
};
use selendra_state::{Kernel, KernelStateValue, StateReader};

/// How many blocks ahead of the current one a change of the parameters must be scheduled
/// (`activate_at ≥ height + 66`): more than the blocks one DA slot makes
/// ([`MAX_ROLLUP_BLOCKS_PER_SLOT`]), so a change scheduled by a transaction of a slot takes
/// effect after the slot, and blob selection has seen every change its blocks run under.
pub const MIN_ACTIVATION_LEAD: u64 = MAX_ROLLUP_BLOCKS_PER_SLOT + 1;

/// The fee-parameters module: the parameters, and the initial base fee.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 5, name = "fee_params")]
pub struct FeeParamsModule<S: Spec> {
    #[id]
    id: ModuleId,
    /// The change of parameters is the admin's (`ensure_admin`).
    #[module]
    governance: Governance<S>,
    /// The parameters: the current ones, and the next with its activation height.
    #[state(item = 0)]
    params: KernelStateValue<Scheduled<FeeParams<S::Gas>>>,
    /// The base fee per unit of gas of the first block (Phase 8's first `BlockGasInfo`).
    #[state(item = 1)]
    initial_base_fee_per_gas: KernelStateValue<<S::Gas as Gas>::Price>,
}

impl<S: Spec> Module for FeeParamsModule<S> {
    type Config = FeeParamsConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = FeeParamsError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &FeeParamsConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeParamsError> {
        match message {
            CallMessage::SetFeeParams {
                params,
                activate_at,
            } => self.set_fee_params(params, activate_at, context, state),
        }
    }
}

impl<S: Spec> FeeParamsModule<S> {
    /// The parameters in effect at `height`: the next ones from their activation height on.
    ///
    /// # Errors
    /// The parameters are not set ([`FeeParamsError::ParamsUnset`]: genesis sets them, so the
    /// state is corrupt), or the read failed.
    pub fn params_at<A: StateReader<Kernel>>(
        &self,
        height: RollupHeight,
        state: &mut A,
    ) -> Result<FeeParams<S::Gas>, FeeParamsError> {
        Ok(self.scheduled(state)?.get_at(height).clone())
    }

    /// The change scheduled after `height` (not yet in effect at `height`), if any.
    ///
    /// # Errors
    /// As [`params_at`](Self::params_at).
    pub fn pending_params<A: StateReader<Kernel>>(
        &self,
        height: RollupHeight,
        state: &mut A,
    ) -> Result<Option<Activation<FeeParams<S::Gas>>>, FeeParamsError> {
        Ok(self.scheduled(state)?.pending_at(height).cloned())
    }

    /// The base fee per unit of gas of the first block.
    ///
    /// # Errors
    /// It is not set ([`FeeParamsError::InitialBaseFeeUnset`]: genesis sets it, so the state is
    /// corrupt), or the read failed.
    pub fn initial_base_fee_per_gas<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Result<<S::Gas as Gas>::Price, FeeParamsError> {
        self.initial_base_fee_per_gas
            .get(state)
            .map_err(FeeParamsError::state)?
            .ok_or(FeeParamsError::InitialBaseFeeUnset)
    }

    fn scheduled<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Result<Scheduled<FeeParams<S::Gas>>, FeeParamsError> {
        self.params
            .get(state)
            .map_err(FeeParamsError::state)?
            .ok_or(FeeParamsError::ParamsUnset)
    }
}
