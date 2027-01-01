//! [`CallMessage`]: the module's call, and what it does.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{Event, FeeParams, FeeParamsError, FeeParamsModule, MIN_ACTIVATION_LEAD};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0` `SetFeeParams`.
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
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeParamsCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Schedules `params` to take effect at `activate_at` (the governance admin only). The
    /// height must be at least [`MIN_ACTIVATION_LEAD`] blocks after the current one. Replaces
    /// the change pending, if any (how a scheduled mistake is undone before it activates).
    SetFeeParams {
        /// The new parameters (valid: checked when the call was decoded).
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <S as Spec>::Gas, S => <<S as Spec>::Gas as selendra_modules_api::Gas>::Price"
            ))
        )]
        params: FeeParams<<S as Spec>::Gas>,
        /// The first rollup height at which they are in effect.
        activate_at: RollupHeight,
    } = 0,
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Spec> arbitrary::Arbitrary<'a> for CallMessage<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::SetFeeParams {
            params: u.arbitrary()?,
            activate_at: RollupHeight::new(u.arbitrary()?),
        })
    }
}

impl<S: Spec> FeeParamsModule<S> {
    pub(crate) fn set_fee_params(
        &mut self,
        params: FeeParams<S::Gas>,
        activate_at: RollupHeight,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeParamsError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map_err(FeeParamsError::from_governance)?;
        let height = state.rollup_height_to_access();
        let mut scheduled = self
            .params
            .get(state)
            .map_err(FeeParamsError::state)?
            .ok_or(FeeParamsError::ParamsUnset)?;
        let replaced = scheduled
            .schedule(params.clone(), activate_at, height, MIN_ACTIVATION_LEAD)
            .map_err(FeeParamsError::Schedule)?
            .map(|pending| pending.at);
        self.params
            .set(&scheduled, state)
            .map_err(FeeParamsError::state)?;
        self.emit_event(
            state,
            Event::FeeParamsScheduled {
                params,
                activate_at,
                replaced,
            },
        )
        .map_err(FeeParamsError::state)
    }
}
