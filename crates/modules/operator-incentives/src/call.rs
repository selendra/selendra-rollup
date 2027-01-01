//! [`CallMessage`]: the module's call, and what it does.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{Event, OperatorIncentives, OperatorIncentivesError};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0`
/// `UpdateRewardAddress`, `1` `SetRewardAddress`.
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
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "OperatorIncentivesCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Changes the reward address, in one step (the current reward address only; the governance
    /// admin can override it with [`SetRewardAddress`](Self::SetRewardAddress)). The new address
    /// is not checked: it may be the same one, and that it can receive and spend is the holder's
    /// responsibility.
    UpdateRewardAddress {
        /// The address the operator's rewards are paid to from now on.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        new_reward_address: <S as Spec>::Address,
    } = 0,
    /// Sets the reward address whoever holds it (the governance admin only: the override for a
    /// lost or stolen key, or a typo). It also works when the address is unset. The holder
    /// changes it with [`UpdateRewardAddress`](Self::UpdateRewardAddress).
    SetRewardAddress {
        /// The address the operator's rewards are paid to from now on.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        new_reward_address: <S as Spec>::Address,
    } = 1,
}

impl<S: Spec> OperatorIncentives<S> {
    pub(crate) fn update_reward_address(
        &mut self,
        new_reward_address: S::Address,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatorIncentivesError> {
        let old = self.reward_address(state)?;
        if *context.sender() != old {
            return Err(OperatorIncentivesError::NotRewardAddress {
                sender: context.sender().to_string(),
            });
        }
        self.reward_address
            .set(&new_reward_address, state)
            .map_err(OperatorIncentivesError::state)?;
        self.emit_event(
            state,
            Event::RewardAddressUpdated {
                old,
                new: new_reward_address,
            },
        )
        .map_err(OperatorIncentivesError::state)
    }

    pub(crate) fn set_reward_address(
        &mut self,
        new_reward_address: S::Address,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), OperatorIncentivesError> {
        self.governance
            .ensure_admin(context.sender(), state)
            .map_err(OperatorIncentivesError::from_governance)?;
        // Unset is not an error here: the override also recovers a corrupt state.
        let old = self
            .reward_address
            .get(state)
            .map_err(OperatorIncentivesError::state)?;
        self.reward_address
            .set(&new_reward_address, state)
            .map_err(OperatorIncentivesError::state)?;
        self.emit_event(
            state,
            Event::RewardAddressSetByAdmin {
                admin: *context.sender(),
                old,
                new: new_reward_address,
            },
        )
        .map_err(OperatorIncentivesError::state)
    }
}
