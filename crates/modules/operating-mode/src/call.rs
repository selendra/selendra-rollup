//! [`CallMessage`]: the module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_governance::{Activation, ScheduleError};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ConsensusType, Context, EventEmitter, OperatingMode, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{Event, MIN_MODE_SWITCH_LEAD, OperatingModeError, OperatingModeModule};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0` `ScheduleSwitch`,
/// `1` `CancelSwitch`.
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(rename = "OperatingModeCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage {
    /// Schedules the switch from Operator to Zk mode at `activate_at` (the governance admin
    /// only). The rollup must be in Operator mode, at least one prover must be bonded, and the
    /// height must be at least [`MIN_MODE_SWITCH_LEAD`] blocks after the current one. Replaces
    /// the switch pending, if any.
    ScheduleSwitch {
        /// The first rollup height at which the rollup is in Zk mode.
        activate_at: RollupHeight,
    } = 0,
    /// Cancels the switch pending (the governance admin only).
    CancelSwitch = 1,
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for CallMessage {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary()? {
            Self::ScheduleSwitch {
                activate_at: RollupHeight::new(u.arbitrary()?),
            }
        } else {
            Self::CancelSwitch
        })
    }
}

impl<S: Spec> OperatingModeModule<S> {
    pub(crate) fn schedule_switch(
        &mut self,
        activate_at: RollupHeight,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatingModeError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map_err(OperatingModeError::from_governance)?;
        // Zk is the only target, so this is also the answer to a Zk to Operator switch.
        if self.mode(state)? != OperatingMode::Operator {
            return Err(OperatingModeError::NotInOperatorMode);
        }
        let provers = self
            .prover_incentives
            .bonded_prover_count(state)
            .map_err(OperatingModeError::from_provers)?;
        if provers == 0 {
            return Err(OperatingModeError::NoBondedProver);
        }
        check_lead(state.rollup_height_to_access(), activate_at)
            .map_err(OperatingModeError::Schedule)?;
        let replaced = self
            .pending
            .get(state)
            .map_err(OperatingModeError::state)?
            .map(|pending| pending.at);
        self.pending
            .set(
                &Activation {
                    at: activate_at,
                    value: OperatingMode::Zk,
                },
                state,
            )
            .map_err(OperatingModeError::state)?;
        self.emit_event(
            state,
            Event::SwitchScheduled {
                mode: OperatingMode::Zk,
                activate_at,
                replaced,
            },
        )
        .map_err(OperatingModeError::state)
    }

    pub(crate) fn cancel_switch(
        &mut self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatingModeError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map_err(OperatingModeError::from_governance)?;
        let pending = self
            .pending
            .get(state)
            .map_err(OperatingModeError::state)?
            .ok_or(OperatingModeError::NoPendingSwitch)?;
        self.pending
            .delete(state)
            .map_err(OperatingModeError::state)?;
        self.emit_event(
            state,
            Event::SwitchCancelled {
                activate_at: pending.at,
            },
        )
        .map_err(OperatingModeError::state)
    }
}

/// `activate_at` must be at least [`MIN_MODE_SWITCH_LEAD`] blocks after `height`, the current
/// one.
pub(crate) fn check_lead(
    height: RollupHeight,
    activate_at: RollupHeight,
) -> Result<(), ScheduleError> {
    let earliest = height
        .checked_add(MIN_MODE_SWITCH_LEAD)
        .ok_or(ScheduleError::NoHeightLeft {
            height: height.get(),
        })?;
    if activate_at < earliest {
        return Err(ScheduleError::TooEarly {
            at: activate_at.get(),
            earliest: earliest.get(),
        });
    }
    Ok(())
}
