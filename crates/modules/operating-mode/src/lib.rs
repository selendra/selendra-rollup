//! Selendra's operating mode module (discriminant 9, `operating_mode`, holds `governance` and
//! `prover_incentives`): how the rollup is secured, and the switch from one mode to the other.
//!
//! - **The mode** ([`OperatingMode`]): the rollup starts in Operator mode (genesis takes no
//!   choice) and goes to Zk mode once, when provers are bonded.
//! - **Scheduling the switch** ([`CallMessage::ScheduleSwitch`]): the governance admin
//!   schedules it at a rollup height at least [`MIN_MODE_SWITCH_LEAD`] blocks ahead, while at
//!   least one prover is bonded. The lead is the time to cancel a mistaken switch
//!   ([`CallMessage::CancelSwitch`]), which is otherwise permanent. A new schedule replaces the
//!   pending one.
//! - **Applying it**: the begin-block hook applies a pending switch when the block's height
//!   reaches its activation height, if a prover is still bonded then (else the switch is
//!   dropped and stays Operator). The hook is unmetered, O(1) (at most three reads and three
//!   writes) and never panics. It cannot emit events (block hooks cannot in this framework, as
//!   upstream's): its outcome is the `last_outcome` item ([`SwitchOutcome`]), where Phase 8's
//!   node and clients read it. Phase 8: if block receipts gain events, emit it there too.
//! - **Reading** ([`OperatingModeModule::mode`] and the others): the mode changes only between
//!   blocks (the hook runs before a block's transactions), so a block never sees two modes,
//!   provided this module's begin-block hook runs before anything else in the block reads the
//!   mode (the begin hooks of modules ordered before it, the kernel). Phase 8 must guarantee
//!   that order (`TODO.md`).
//! - **Accepted risk: the last prover can leave.** The prover check holds only when the hook
//!   runs. The only bonded prover can `Exit` right after the switch (prover incentives has no
//!   exit delay and its calls are not gated by mode), leaving Zk mode without a prover until
//!   someone bonds (anyone can; blocks continue, proving stalls). It can also make a pending
//!   switch abort by exiting before `at` (the admin reschedules). The team runs its own prover
//!   at the switch. Phase 8 decides an exit delay (`TODO.md`).
//!
//! Zk to Operator is impossible here: the only target of a switch is Zk, and
//! [`CallMessage::ScheduleSwitch`] needs the Operator mode ([`OperatingModeError::NotInOperatorMode`]).
//! Going back needs a runtime upgrade. No operator rewards are settled at the switch (plan §0).
//!
//! Selendra's own module: `docs/provenance.md` lists the upstream pieces it replaces (the
//! chain-state genesis mode).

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
mod hook;
#[cfg(test)]
mod tests;

use borsh::{BorshDeserialize, BorshSerialize};
pub use call::CallMessage;
pub use error::OperatingModeError;
pub use event::Event;
use selendra_governance::{Activation, Governance};
use selendra_interface::common::RollupHeight;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    ConsensusType, Context, GenesisState, Module, ModuleId, ModuleInfo, OperatingMode, Spec,
    TxState,
};
use selendra_prover_incentives::ProverIncentives;
use selendra_state::{StateReader, StateValue, User};
use serde::{Deserialize, Serialize};

/// How many blocks ahead of the current one a switch must be scheduled: about an hour at one
/// second a block. Time to cancel a mistaken switch, which is otherwise permanent (Zk to
/// Operator needs a runtime upgrade). A placeholder, like the fee parameters' bounds.
pub const MIN_MODE_SWITCH_LEAD: u64 = 3600;

/// What the begin-block hook did with a pending switch the last time one came due.
///
/// borsh: a tag (`0` `Applied`, `1` `Aborted`), then `at` (`u64` LE) and `mode` (one byte, the
/// [`OperatingMode`] tag). JSON: `{"applied": {"at": …, "mode": "zk"}}` and so on.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SwitchOutcome {
    /// The switch was applied: the mode is `mode` from rollup height `at` on.
    Applied {
        /// The rollup height of the block that applied it.
        at: RollupHeight,
        /// The mode switched to.
        mode: OperatingMode,
    } = 0,
    /// The switch was due at rollup height `at` but dropped: no prover was bonded. The mode is
    /// unchanged.
    Aborted {
        /// The rollup height of the block that dropped it.
        at: RollupHeight,
        /// The mode the switch was for.
        mode: OperatingMode,
    } = 1,
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for SwitchOutcome {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let at = RollupHeight::new(u.arbitrary()?);
        let mode = u.arbitrary()?;
        Ok(if u.arbitrary()? {
            Self::Applied { at, mode }
        } else {
            Self::Aborted { at, mode }
        })
    }
}

/// The operating mode module: the mode, the switch pending, and the outcome of the last one.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 9, name = "operating_mode")]
pub struct OperatingModeModule<S: Spec> {
    #[id]
    id: ModuleId,
    /// The switch is the admin's (`ensure_admin`).
    #[module]
    governance: Governance<S>,
    /// A switch needs a bonded prover, now and when it applies.
    #[module]
    prover_incentives: ProverIncentives<S>,
    /// The mode in effect.
    #[state(item = 0)]
    mode: StateValue<OperatingMode>,
    /// The switch scheduled, if any: the mode to switch to, and the height it takes effect at.
    #[state(item = 1)]
    pending: StateValue<Activation<OperatingMode>>,
    /// What the hook did the last time a switch came due.
    #[state(item = 2)]
    last_outcome: StateValue<SwitchOutcome>,
}

impl<S: Spec> Module for OperatingModeModule<S> {
    type Config = ();
    type CallMessage = CallMessage;
    type Event = Event;
    type Error = OperatingModeError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        _config: &(),
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(state)
    }

    fn call(
        &mut self,
        message: CallMessage,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatingModeError> {
        match message {
            CallMessage::ScheduleSwitch { activate_at } => {
                self.schedule_switch(activate_at, context, state)
            }
            CallMessage::CancelSwitch => self.cancel_switch(context, state),
        }
    }

    fn begin_rollup_block_hook(
        &mut self,
        _visible_hash: &<<S as Spec>::Storage as selendra_state::Storage>::Root,
        state: &mut selendra_modules_api::BlockState<'_, S>,
    ) {
        self.apply_due_switch(state);
    }
}

/// The reads. They fail only on a failed state access, or the mode (genesis sets it) missing
/// (corrupt state); none panics.
impl<S: Spec> OperatingModeModule<S> {
    /// The mode in effect.
    ///
    /// # Errors
    /// It is not set ([`OperatingModeError::ModeUnset`]: genesis sets it, so the state is
    /// corrupt), or the read failed.
    pub fn mode<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<OperatingMode, OperatingModeError> {
        self.mode
            .get(state)
            .map_err(OperatingModeError::state)?
            .ok_or(OperatingModeError::ModeUnset)
    }

    /// The switch scheduled, if any (one that came due was applied or dropped by the hook).
    ///
    /// # Errors
    /// The read failed.
    pub fn pending_switch<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Option<Activation<OperatingMode>>, OperatingModeError> {
        self.pending.get(state).map_err(OperatingModeError::state)
    }

    /// What the hook did the last time a switch came due, if one ever did.
    ///
    /// # Errors
    /// The read failed.
    pub fn last_outcome<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Option<SwitchOutcome>, OperatingModeError> {
        self.last_outcome
            .get(state)
            .map_err(OperatingModeError::state)
    }
}
