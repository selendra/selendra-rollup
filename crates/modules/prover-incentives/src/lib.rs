//! Selendra's prover incentives module (discriminant 8, `prover_incentives`, holds `bank`):
//! the registration half. Provers bond SEL, top the bond up and exit. Proof processing, rewards
//! and penalties are Phase 8's.
//!
//! - **Registering** ([`CallMessage::Register`]): a prover bonds at least the minimum
//!   ([`ProverIncentives::minimum_bond`], in SEL; upstream let a prover bond less and checked a
//!   gas-price-converted minimum when it submitted a proof, so ours is checked here). Every
//!   counted prover was therefore bonded at least the minimum when it registered.
//! - **Topping up** ([`CallMessage::Deposit`]) and **leaving** ([`CallMessage::Exit`]): the whole
//!   bond is paid back at once. There is no delay (upstream's); Phase 8's proof processing must
//!   reject a proof from a prover that is no longer bonded.
//! - **The count** ([`ProverIncentives::bonded_prover_count`]): kept apart so that the
//!   operating-mode switch's check that a prover is bonded is O(1).
//! - **Every mode.** The calls work in Operator mode as well as in Zk mode (upstream rejected
//!   them unless Zk): provers must bond while the rollup is in Operator mode for the switch's
//!   check to pass. This module cannot read the mode anyway (`operating_mode` holds it, and
//!   holds this module).
//!
//! All bonds are SEL held in this module's own bank account (`TokenHolder::Module(<its id>)`):
//! its SEL balance is exactly the sum of `bonded_provers`. Every operation checks everything
//! before its first write, and none panics.
//!
//! Ported from upstream `sov-prover-incentives` (42d8e5c, not c7046e2): `docs/provenance.md`
//! lists what changed. Upstream's `StakeRegistration` trait (`registration_lib`) is not ported:
//! its only other implementor was the attester's, so the three operations are written here
//! directly, with a flat error.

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
pub use error::ProverIncentivesError;
pub use event::Event;
pub use genesis::ProverIncentivesConfig;
use selendra_bank::{Bank, Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Amount, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState,
};
use selendra_state::{StateMap, StateReader, StateValue, User};

/// SEL `amount`.
pub(crate) const fn sel(amount: Amount) -> Coins {
    Coins {
        amount,
        token_id: GAS_TOKEN_ID,
    }
}

/// The prover incentives module: the bonded provers, their count and the minimum bond.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 8, name = "prover_incentives")]
pub struct ProverIncentives<S: Spec> {
    #[id]
    id: ModuleId,
    /// Holds the bonds (SEL).
    #[module]
    bank: Bank<S>,
    /// The bonded provers and their bonds.
    #[state(item = 0)]
    bonded_provers: StateMap<S::Address, Amount>,
    /// The least a prover bonds when it registers (SEL; upstream's was gas, D8).
    #[state(item = 1)]
    minimum_bond: StateValue<Amount>,
    // Items 2 to 7 are reserved for Phase 8's proof processing (never reuse them, and keep their
    // ids): 2 `last_claimed_reward`, 3 `proving_penalty`, 4 `latest_proof_successfully_verified`,
    // 5 `admin`, 6 `admin_upgrades`, 7 `latest_admin_upgrade_slot` (upstream's items, in its
    // order).
    /// How many provers are bonded: the number of entries of `bonded_provers`, kept apart so the
    /// operating-mode switch need not count them.
    #[state(item = 8)]
    bonded_prover_count: StateValue<u32>,
}

impl<S: Spec> Module for ProverIncentives<S> {
    type Config = ProverIncentivesConfig<S>;
    type CallMessage = CallMessage;
    type Event = Event<S>;
    type Error = ProverIncentivesError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &ProverIncentivesConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call(
        &mut self,
        message: CallMessage,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), ProverIncentivesError> {
        match message {
            CallMessage::Register { amount } => self.register(amount, context, state),
            CallMessage::Deposit { amount } => self.deposit(amount, context, state),
            CallMessage::Exit => self.exit(context, state),
        }
    }
}

/// The reads. They fail only on a failed state access, or a value genesis must have set that is
/// missing (corrupt state); none panics.
impl<S: Spec> ProverIncentives<S> {
    /// The module's own bank account, where the bonds are held.
    #[must_use]
    pub fn account(&self) -> TokenHolder<S> {
        TokenHolder::Module(*self.id())
    }

    /// How many provers are bonded.
    ///
    /// # Errors
    /// It is not set ([`ProverIncentivesError::ProverCountUnset`]: genesis sets it, so the state
    /// is corrupt), or the read failed.
    pub fn bonded_prover_count<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<u32, ProverIncentivesError> {
        self.bonded_prover_count
            .get(state)
            .map_err(ProverIncentivesError::state)?
            .ok_or(ProverIncentivesError::ProverCountUnset)
    }

    /// The bond of `prover`, if it is registered.
    ///
    /// # Errors
    /// The read failed.
    pub fn bond_of<A: StateReader<User>>(
        &self,
        prover: &S::Address,
        state: &mut A,
    ) -> Result<Option<Amount>, ProverIncentivesError> {
        self.bonded_provers
            .get(prover, state)
            .map_err(ProverIncentivesError::state)
    }

    /// The least a prover bonds when it registers.
    ///
    /// # Errors
    /// It is not set ([`ProverIncentivesError::MinimumBondUnset`]: genesis sets it, so the state
    /// is corrupt), or the read failed.
    pub fn minimum_bond<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Amount, ProverIncentivesError> {
        self.minimum_bond
            .get(state)
            .map_err(ProverIncentivesError::state)?
            .ok_or(ProverIncentivesError::MinimumBondUnset)
    }
}
