//! Selendra's governance module (discriminant 1, `governance`): who governs the chain, and how
//! governed values change.
//!
//! - **The admin.** One address, set at genesis ([`GovernanceConfig`]): a team key while
//!   testing, then the address of a multisig credential (Phase 5's Version1 transactions), later
//!   the timelock's. It is handed over in two steps ([`CallMessage::ProposeAdmin`], then
//!   [`CallMessage::AcceptAdmin`] by the proposed admin), so an address nobody controls never
//!   becomes the admin.
//! - **The admin check.** A governance-gated module (the fee parameters, the operating mode,
//!   SEL's mint, the fee tokens…) holds this module and calls
//!   [`Governance::ensure_admin`]: there is one admin for the whole chain, and handing it over
//!   hands over every gated call. No module keeps an admin of its own.
//! - **Scheduled values.** [`Scheduled`]: a governed value that changes at a rollup height
//!   chosen in advance (fee parameters, sequencing parameters).
//!
//! Selendra's own module (upstream had an admin per module: chain-state's, prover-incentives',
//! each token's).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod scheduled;

use std::marker::PhantomData;

pub use call::CallMessage;
pub use error::GovernanceError;
pub use event::Event;
pub use scheduled::{Activation, ScheduleError, Scheduled};
use selendra_interface::da::DaSpec;
use selendra_modules_api::{Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState};
use selendra_state::{StateReader, StateValue, User};
use serde::{Deserialize, Serialize};

/// The governance module: the admin, and a proposed admin while a handover is in progress.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 1, name = "governance")]
pub struct Governance<S: Spec> {
    #[id]
    id: ModuleId,
    /// The admin. Set at genesis, never removed.
    #[state(item = 0)]
    admin: StateValue<S::Address>,
    /// The proposed admin, while a handover is in progress.
    #[state(item = 1)]
    pending_admin: StateValue<S::Address>,
    #[phantom]
    spec: PhantomData<S>,
}

/// The governance module's genesis configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "GovernanceConfig")]
pub struct GovernanceConfig<S: Spec> {
    /// The admin at genesis.
    pub admin: S::Address,
}

impl<S: Spec> Module for Governance<S> {
    type Config = GovernanceConfig<S>;
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = GovernanceError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &GovernanceConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.admin.set(&config.admin, state)?;
        Ok(())
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), GovernanceError> {
        match message {
            CallMessage::ProposeAdmin { new_admin } => {
                self.propose_admin(new_admin, context, state)
            }
            CallMessage::AcceptAdmin => self.accept_admin(context, state),
            CallMessage::CancelAdminProposal => self.cancel_admin_proposal(context, state),
        }
    }
}

impl<S: Spec> Governance<S> {
    /// The admin.
    ///
    /// # Errors
    /// The admin is not set ([`GovernanceError::MissingAdmin`]: genesis sets it, so the state
    /// is corrupt), or the read failed.
    pub fn admin<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<S::Address, GovernanceError> {
        self.admin
            .get(state)
            .map_err(GovernanceError::state)?
            .ok_or(GovernanceError::MissingAdmin)
    }

    /// The proposed admin, while a handover is in progress.
    ///
    /// # Errors
    /// The read failed.
    pub fn pending_admin<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Option<S::Address>, GovernanceError> {
        self.pending_admin
            .get(state)
            .map_err(GovernanceError::state)
    }

    /// Checks that `sender` is the admin, and returns the admin: what a governance-gated call
    /// does first (through a held `governance` module).
    ///
    /// # Errors
    /// `sender` is not the admin ([`GovernanceError::NotAdmin`]), or as [`admin`](Self::admin).
    pub fn ensure_admin<A: StateReader<User>>(
        &self,
        sender: &S::Address,
        state: &mut A,
    ) -> Result<S::Address, GovernanceError> {
        let admin = self.admin(state)?;
        if *sender != admin {
            return Err(GovernanceError::not_admin(sender));
        }
        Ok(admin)
    }
}
