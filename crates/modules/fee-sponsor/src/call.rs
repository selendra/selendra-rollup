//! [`CallMessage`]: the module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::{Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_interface::common::SafeVec;
use selendra_modules_api::{
    Amount, CallTarget, ConsensusType, Context, EventEmitter, ModuleInfo, Spec, SponsorshipId,
    TokenId, TxState, required_option,
};
use serde::{Deserialize, Serialize};

use crate::id::sponsorship_id_metered;
use crate::{
    Event, FeeSponsor, FeeSponsorError, MAX_ENTRIES_PER_CALL, MAX_MANAGERS, Sponsorship,
    SponsorshipAccountKey, SponsorshipTargetKey, Terms,
};

/// The module's calls. Tags are explicit (pinned by a known-answer test): `0`
/// `CreateSponsorship`, `1` `AddPayees`, `2` `RemovePayees`, `3` `AddTargets`, `4`
/// `RemoveTargets`, `5` `UpdateTerms`, `6` `SetManagers`, `7` `Deposit`, `8` `Withdraw`, `9`
/// `Pause`, `10` `Resume`, `11` `Close`.
///
/// Every call on an unknown sponsorship fails `unknown_sponsorship`, on a closed one `closed`.
/// The owner and the managers (at most 8) change payees and targets, and pause and resume; only
/// the owner changes the terms and the managers, withdraws and closes. Managers choose who is
/// sponsored and for what, within the owner's terms: they can let the budget be spent on fees,
/// but they never move it. What bounds a manager is the budget, the per-transaction policy and
/// the account limits; the tip cap bounds only the tips. A manager colluding with the operator
/// (or whoever controls its reward address) can direct the budget to it: besides the tips the
/// cap allows (none with a cap of 0), in Operator mode the operator earns the unburned base
/// share of every sponsored fee. A manager can resume a
/// sponsorship the owner paused; `SetManagers` is what stops a manager. Targets are `CallTarget::Module`, which is
/// module-wide (a module that dispatches nested calls must not be listed), or `CallTarget::Contract`,
/// one EVM contract's address.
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
#[schemars(bound = "S: Spec", rename = "FeeSponsorCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Creates a sponsorship owned by the sender, with the budget `deposit` (zero is allowed)
    /// moved from the sender. Its id is [`sponsorship_id`](crate::sponsorship_id) of the sender
    /// and the sender's own counter. Refused for `Some(SEL's id)` (`sel_is_implicit`: SEL is
    /// `null`), a token not listed in `fee_tokens` (`not_a_fee_token`), bad terms, duplicate
    /// managers, a balance below the deposit.
    CreateSponsorship {
        /// The budget's token: `null` (SEL) or a listed fee token. Fixed.
        #[serde(deserialize_with = "required_option")]
        token: Option<TokenId>,
        /// The terms.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <S as Spec>::Gas, S => <<S as Spec>::Gas as selendra_modules_api::Gas>::Price"
            ))
        )]
        terms: Terms<S>,
        /// The targets paid for (at most 32; more are added with `AddTargets`).
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
        /// The managers (at most 8, no duplicates).
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        managers: SafeVec<<S as Spec>::Address, MAX_MANAGERS>,
        /// The first deposit.
        deposit: Amount,
    } = 0,
    /// Lists payees (the owner or a manager). Idempotent per entry.
    AddPayees {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The accounts.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        payees: SafeVec<<S as Spec>::Address, MAX_ENTRIES_PER_CALL>,
    } = 1,
    /// Unlists payees (the owner or a manager). Idempotent per entry.
    RemovePayees {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The accounts.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        payees: SafeVec<<S as Spec>::Address, MAX_ENTRIES_PER_CALL>,
    } = 2,
    /// Lists targets (the owner or a manager). Idempotent per entry.
    AddTargets {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The targets.
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
    } = 3,
    /// Unlists targets (the owner or a manager). Idempotent per entry.
    RemoveTargets {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The targets.
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
    } = 4,
    /// Replaces the terms (the owner only: they bound the tips and fees); the accounts' usage is
    /// kept.
    UpdateTerms {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The new terms (the same checks as at creation).
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(
                params = "S => <S as Spec>::Gas, S => <<S as Spec>::Gas as selendra_modules_api::Gas>::Price"
            ))
        )]
        terms: Terms<S>,
    } = 5,
    /// Replaces the managers (the owner); duplicates are refused.
    SetManagers {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The new managers.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        managers: SafeVec<<S as Spec>::Address, MAX_MANAGERS>,
    } = 6,
    /// Adds `amount` (at least 1) to the budget, from the sender (anyone). The deposit becomes
    /// the owner's to withdraw.
    Deposit {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The amount, in the sponsorship's token.
        amount: Amount,
    } = 7,
    /// Takes `amount` (at least 1) of the unreserved budget out, to the owner (the owner), also
    /// while the sponsorship is paused or expired.
    Withdraw {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
        /// The amount.
        amount: Amount,
    } = 8,
    /// Pauses the sponsorship (the owner or a manager); `already_paused` when it changes
    /// nothing.
    Pause {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
    } = 9,
    /// Resumes the sponsorship (the owner or a manager); `not_paused` when it changes nothing.
    Resume {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
    } = 10,
    /// Pays the whole budget to the owner and closes the sponsorship for good (the owner). The
    /// record stays; a refund of a transaction it paid goes to the owner.
    Close {
        /// The sponsorship.
        sponsorship_id: SponsorshipId,
    } = 11,
}

/// The fields of `CreateSponsorship`.
pub(crate) struct NewSponsorship<S: Spec> {
    pub(crate) token: Option<TokenId>,
    pub(crate) terms: Terms<S>,
    pub(crate) targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
    pub(crate) managers: SafeVec<S::Address, MAX_MANAGERS>,
    pub(crate) deposit: Amount,
}

impl<S: Spec> FeeSponsor<S> {
    /// The module's own bank account, where the budgets' tokens sit.
    pub(crate) fn account(&self) -> TokenHolder<S> {
        TokenHolder::Module(*self.id())
    }

    /// The sponsorship, which must exist and be open.
    fn open(
        &self,
        sponsorship_id: SponsorshipId,
        state: &mut impl TxState<S>,
    ) -> Result<Sponsorship<S>, FeeSponsorError> {
        let sponsorship = self
            .sponsorship(&sponsorship_id, state)?
            .ok_or(FeeSponsorError::UnknownSponsorship { sponsorship_id })?;
        if sponsorship.closed {
            return Err(FeeSponsorError::Closed { sponsorship_id });
        }
        Ok(sponsorship)
    }

    fn ensure_owner(
        sponsorship: &Sponsorship<S>,
        context: &Context<S>,
    ) -> Result<(), FeeSponsorError> {
        if sponsorship.owner != *context.sender() {
            return Err(FeeSponsorError::NotOwner {
                sender: context.sender().to_string(),
            });
        }
        Ok(())
    }

    fn ensure_owner_or_manager(
        &self,
        sponsorship_id: SponsorshipId,
        sponsorship: &Sponsorship<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sender = context.sender();
        if sponsorship.owner == *sender
            || self
                .managers(&sponsorship_id, state)?
                .iter()
                .any(|manager| manager == sender)
        {
            return Ok(());
        }
        Err(FeeSponsorError::NotOwnerOrManager {
            sender: sender.to_string(),
        })
    }

    fn check_managers(managers: &[S::Address]) -> Result<(), FeeSponsorError> {
        for (index, manager) in managers.iter().enumerate() {
            if managers
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other == manager)
            {
                return Err(FeeSponsorError::DuplicateManager {
                    manager: manager.to_string(),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn create_sponsorship(
        &mut self,
        new: NewSponsorship<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let NewSponsorship {
            token,
            terms,
            targets,
            managers,
            deposit,
        } = new;
        let owner = *context.sender();
        if let Some(token_id) = token {
            if token_id == GAS_TOKEN_ID {
                return Err(FeeSponsorError::SelIsImplicit);
            }
            if self
                .fee_tokens
                .fee_token(&token_id, state)
                .map_err(FeeSponsorError::from_fee_tokens)?
                .is_none()
            {
                return Err(FeeSponsorError::NotAFeeToken { token_id });
            }
        }
        terms.validate(state.rollup_height_to_access())?;
        Self::check_managers(&managers)?;
        let index = self.next_index(&owner, state)?;
        let next = index.checked_add(1).ok_or(FeeSponsorError::IndexOverflow)?;
        let sponsorship_id =
            sponsorship_id_metered::<S, _>(&owner, index, state).map_err(FeeSponsorError::state)?;
        if self.sponsorship(&sponsorship_id, state)?.is_some() {
            return Err(FeeSponsorError::IdTaken { sponsorship_id });
        }
        // The deposit is the first write: it fails with nothing written if the balance is short.
        self.move_in(owner, token, deposit, state)?;
        let record = Sponsorship {
            owner,
            token,
            terms: terms.clone(),
            paused: false,
            closed: false,
        };
        self.sponsorships
            .set(&sponsorship_id, &record, state)
            .map_err(FeeSponsorError::state)?;
        self.budgets
            .set(&sponsorship_id, &deposit, state)
            .map_err(FeeSponsorError::state)?;
        if !managers.is_empty() {
            self.managers
                .set(&sponsorship_id, &managers, state)
                .map_err(FeeSponsorError::state)?;
        }
        for target in &targets {
            self.targets
                .set(
                    &SponsorshipTargetKey::new(sponsorship_id, *target),
                    &(),
                    state,
                )
                .map_err(FeeSponsorError::state)?;
        }
        self.next_index
            .set(&owner, &next, state)
            .map_err(FeeSponsorError::state)?;
        self.emit_event(
            state,
            Event::SponsorshipCreated {
                sponsorship_id,
                owner,
                token,
                terms,
                targets,
                managers,
                budget: deposit,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    /// Moves `amount` of the sponsorship's token from `payer` into the module's account.
    fn move_in(
        &mut self,
        payer: S::Address,
        token: Option<TokenId>,
        amount: Amount,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let account = self.account();
        self.bank
            .transfer_from(
                TokenHolder::User(payer),
                account,
                Coins {
                    amount,
                    token_id: token.unwrap_or(GAS_TOKEN_ID),
                },
                state,
            )
            .map_err(FeeSponsorError::from_bank)
    }

    /// Moves `amount` of the sponsorship's token from the module's account to `to`.
    fn move_out(
        &mut self,
        to: S::Address,
        token: Option<TokenId>,
        amount: Amount,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let account = self.account();
        self.bank
            .transfer_from(
                account,
                TokenHolder::User(to),
                Coins {
                    amount,
                    token_id: token.unwrap_or(GAS_TOKEN_ID),
                },
                state,
            )
            .map_err(FeeSponsorError::from_bank)
    }

    pub(crate) fn add_payees(
        &mut self,
        sponsorship_id: SponsorshipId,
        payees: SafeVec<S::Address, MAX_ENTRIES_PER_CALL>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        self.ensure_owner_or_manager(sponsorship_id, &sponsorship, context, state)?;
        for payee in &payees {
            self.payees
                .set(
                    &SponsorshipAccountKey::new(sponsorship_id, *payee),
                    &(),
                    state,
                )
                .map_err(FeeSponsorError::state)?;
        }
        self.emit_event(
            state,
            Event::PayeesAdded {
                sponsorship_id,
                payees,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn remove_payees(
        &mut self,
        sponsorship_id: SponsorshipId,
        payees: SafeVec<S::Address, MAX_ENTRIES_PER_CALL>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        self.ensure_owner_or_manager(sponsorship_id, &sponsorship, context, state)?;
        for payee in &payees {
            self.payees
                .remove(&SponsorshipAccountKey::new(sponsorship_id, *payee), state)
                .map_err(FeeSponsorError::state)?;
        }
        self.emit_event(
            state,
            Event::PayeesRemoved {
                sponsorship_id,
                payees,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn add_targets(
        &mut self,
        sponsorship_id: SponsorshipId,
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        self.ensure_owner_or_manager(sponsorship_id, &sponsorship, context, state)?;
        for target in &targets {
            self.targets
                .set(
                    &SponsorshipTargetKey::new(sponsorship_id, *target),
                    &(),
                    state,
                )
                .map_err(FeeSponsorError::state)?;
        }
        self.emit_event(
            state,
            Event::TargetsAdded {
                sponsorship_id,
                targets,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn remove_targets(
        &mut self,
        sponsorship_id: SponsorshipId,
        targets: SafeVec<CallTarget, MAX_ENTRIES_PER_CALL>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        self.ensure_owner_or_manager(sponsorship_id, &sponsorship, context, state)?;
        for target in &targets {
            self.targets
                .remove(&SponsorshipTargetKey::new(sponsorship_id, *target), state)
                .map_err(FeeSponsorError::state)?;
        }
        self.emit_event(
            state,
            Event::TargetsRemoved {
                sponsorship_id,
                targets,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn update_terms(
        &mut self,
        sponsorship_id: SponsorshipId,
        terms: Terms<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let mut sponsorship = self.open(sponsorship_id, state)?;
        Self::ensure_owner(&sponsorship, context)?;
        terms.validate(state.rollup_height_to_access())?;
        sponsorship.terms = terms.clone();
        self.sponsorships
            .set(&sponsorship_id, &sponsorship, state)
            .map_err(FeeSponsorError::state)?;
        self.emit_event(
            state,
            Event::TermsUpdated {
                sponsorship_id,
                terms,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn set_managers(
        &mut self,
        sponsorship_id: SponsorshipId,
        managers: SafeVec<S::Address, MAX_MANAGERS>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        Self::ensure_owner(&sponsorship, context)?;
        Self::check_managers(&managers)?;
        if managers.is_empty() {
            self.managers
                .remove(&sponsorship_id, state)
                .map_err(FeeSponsorError::state)?;
        } else {
            self.managers
                .set(&sponsorship_id, &managers, state)
                .map_err(FeeSponsorError::state)?;
        }
        self.emit_event(
            state,
            Event::ManagersSet {
                sponsorship_id,
                managers,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn deposit(
        &mut self,
        sponsorship_id: SponsorshipId,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        if amount == Amount::ZERO {
            return Err(FeeSponsorError::ZeroAmount);
        }
        let budget = self
            .budget(&sponsorship_id, state)?
            .ok_or(FeeSponsorError::BudgetMissing { sponsorship_id })?
            .checked_add(amount)
            .ok_or(FeeSponsorError::BudgetOverflow)?;
        let depositor = *context.sender();
        self.move_in(depositor, sponsorship.token, amount, state)?;
        self.budgets
            .set(&sponsorship_id, &budget, state)
            .map_err(FeeSponsorError::state)?;
        self.emit_event(
            state,
            Event::Deposited {
                sponsorship_id,
                depositor,
                amount,
                budget,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn withdraw(
        &mut self,
        sponsorship_id: SponsorshipId,
        amount: Amount,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let sponsorship = self.open(sponsorship_id, state)?;
        Self::ensure_owner(&sponsorship, context)?;
        if amount == Amount::ZERO {
            return Err(FeeSponsorError::ZeroAmount);
        }
        let current = self
            .budget(&sponsorship_id, state)?
            .ok_or(FeeSponsorError::BudgetMissing { sponsorship_id })?;
        let budget = current
            .checked_sub(amount)
            .ok_or(FeeSponsorError::InsufficientBudget {
                budget: current,
                amount,
            })?;
        self.move_out(sponsorship.owner, sponsorship.token, amount, state)?;
        self.budgets
            .set(&sponsorship_id, &budget, state)
            .map_err(FeeSponsorError::state)?;
        self.emit_event(
            state,
            Event::Withdrawn {
                sponsorship_id,
                amount,
                budget,
            },
        )
        .map_err(FeeSponsorError::state)
    }

    pub(crate) fn set_paused(
        &mut self,
        sponsorship_id: SponsorshipId,
        paused: bool,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let mut sponsorship = self.open(sponsorship_id, state)?;
        self.ensure_owner_or_manager(sponsorship_id, &sponsorship, context, state)?;
        if sponsorship.paused == paused {
            return Err(if paused {
                FeeSponsorError::AlreadyPaused { sponsorship_id }
            } else {
                FeeSponsorError::NotPaused { sponsorship_id }
            });
        }
        sponsorship.paused = paused;
        self.sponsorships
            .set(&sponsorship_id, &sponsorship, state)
            .map_err(FeeSponsorError::state)?;
        let event = if paused {
            Event::Paused { sponsorship_id }
        } else {
            Event::Resumed { sponsorship_id }
        };
        self.emit_event(state, event)
            .map_err(FeeSponsorError::state)
    }

    pub(crate) fn close(
        &mut self,
        sponsorship_id: SponsorshipId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        let mut sponsorship = self.open(sponsorship_id, state)?;
        Self::ensure_owner(&sponsorship, context)?;
        let refunded = self
            .budget(&sponsorship_id, state)?
            .ok_or(FeeSponsorError::BudgetMissing { sponsorship_id })?;
        self.move_out(sponsorship.owner, sponsorship.token, refunded, state)?;
        sponsorship.closed = true;
        self.sponsorships
            .set(&sponsorship_id, &sponsorship, state)
            .map_err(FeeSponsorError::state)?;
        self.budgets
            .set(&sponsorship_id, &Amount::ZERO, state)
            .map_err(FeeSponsorError::state)?;
        self.emit_event(
            state,
            Event::SponsorshipClosed {
                sponsorship_id,
                refunded,
            },
        )
        .map_err(FeeSponsorError::state)
    }
}
