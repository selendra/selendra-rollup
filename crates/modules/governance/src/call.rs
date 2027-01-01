//! [`CallMessage`]: the governance module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, Context, EventEmitter, Spec, TxState};
use serde::{Deserialize, Serialize};

use crate::{Event, Governance, GovernanceError};

/// The governance module's calls. Tags are explicit (pinned by a known-answer test): `0`
/// `ProposeAdmin`, `1` `AcceptAdmin`, `2` `CancelAdminProposal`.
///
/// The admin is handed over in two steps: the admin proposes a new admin, and the new admin
/// accepts, so an address mistyped in the proposal (one nobody controls) never becomes the admin.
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
#[schemars(bound = "S: Spec", rename = "GovernanceCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Proposes `new_admin` as the admin (the admin only). Replaces an earlier proposal.
    ProposeAdmin {
        /// The proposed admin: an address (a key's, a multisig's, later the timelock's).
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        new_admin: <S as Spec>::Address,
    } = 0,
    /// Accepts the proposal (the proposed admin only): the sender becomes the admin.
    AcceptAdmin = 1,
    /// Withdraws the proposal (the admin only).
    CancelAdminProposal = 2,
}

impl<S: Spec> Governance<S> {
    pub(crate) fn propose_admin(
        &mut self,
        new_admin: S::Address,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), GovernanceError> {
        let admin = self.ensure_admin(context.sender(), state)?;
        if new_admin == admin {
            return Err(GovernanceError::AlreadyAdmin {
                address: new_admin.to_string(),
            });
        }
        self.pending_admin
            .set(&new_admin, state)
            .map_err(GovernanceError::state)?;
        self.emit_event(
            state,
            Event::AdminProposed {
                admin,
                proposed: new_admin,
            },
        )
        .map_err(GovernanceError::state)
    }

    pub(crate) fn accept_admin(
        &mut self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), GovernanceError> {
        let sender = *context.sender();
        let proposed = self
            .pending_admin(state)?
            .ok_or(GovernanceError::NoProposal)?;
        if sender != proposed {
            return Err(GovernanceError::NotProposedAdmin {
                sender: sender.to_string(),
            });
        }
        let previous = self.admin(state)?;
        self.admin
            .set(&sender, state)
            .map_err(GovernanceError::state)?;
        self.pending_admin
            .delete(state)
            .map_err(GovernanceError::state)?;
        self.emit_event(
            state,
            Event::AdminChanged {
                previous,
                admin: sender,
            },
        )
        .map_err(GovernanceError::state)
    }

    pub(crate) fn cancel_admin_proposal(
        &mut self,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), GovernanceError> {
        self.ensure_admin(context.sender(), state)?;
        let proposed = self
            .pending_admin(state)?
            .ok_or(GovernanceError::NoProposal)?;
        self.pending_admin
            .delete(state)
            .map_err(GovernanceError::state)?;
        self.emit_event(state, Event::AdminProposalCancelled { proposed })
            .map_err(GovernanceError::state)
    }
}
