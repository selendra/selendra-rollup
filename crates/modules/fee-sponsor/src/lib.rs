//! Selendra's fee-sponsor module (discriminant 12, `fee_sponsor`, holds `bank` and
//! `fee_tokens`): many concurrent sponsorships, each a deposited budget that pays the fees of
//! the transactions it covers.
//!
//! - **A sponsorship** ([`Sponsorship`]) has an owner, one token fixed at creation (SEL, or a
//!   token listed in `fee_tokens`), [`Terms`], a budget, and lists of managers, payees and
//!   targets. A transaction names it (`TxDetails::fee_sponsorship`) and pays in its token.
//!   There is no fallback to the sender: a transaction it does not cover is refused.
//! - **Terms:** who is paid for ([`PayeeRule`]: all accounts, or the listed ones); a
//!   per-transaction policy ([`TxPolicy`]: `max_fee`, a cap on the tip, `max_gas_price`,
//!   `gas_limit`, all inclusive); per-account limits per period ([`AccountLimits`]); and an
//!   expiry (usable while `height < expires_at`). Targets are always listed, one state entry
//!   each, looked up by key.
//! - **Roles:** the owner and the managers (at most [`MAX_MANAGERS`]) change payees and
//!   targets, and pause and resume. Only the owner changes the terms and the managers, withdraws
//!   and closes. Managers choose who is sponsored and for what, within the owner's terms: they
//!   can let the budget be spent on fees, but they never move it. What bounds a manager is the
//!   budget, the per-transaction policy and the account limits; the tip cap bounds only the
//!   tips. A manager colluding with the operator (or whoever controls its reward address) can
//!   direct the budget to it: besides the tips the cap allows (none with a cap of 0), in
//!   Operator mode the operator earns the unburned base share of every sponsored fee. A manager can resume a sponsorship the owner paused; `SetManagers` is what
//!   stops a manager. Anyone may deposit, and the deposit becomes the owner's to withdraw.
//! - **The budget** sits in the module's own bank account, [`TokenHolder::Module`](selendra_bank::TokenHolder::Module). Invariant: for
//!   each token, that account's balance is the sum of the budgets in that token. The fees
//!   reserved for a transaction leave it for the bank's account until the settlement.
//! - **Close** pays the budget to the owner and marks the sponsorship closed; the record stays.
//!   The transaction that closes a sponsorship may itself be paid by it, so a refund can arrive
//!   after the close: it goes straight to the owner.
//! - **For the gas enforcer:** [`FeeSponsor::reserve`] before the transaction, and
//!   [`FeeSponsor::refund`] after it. Only the fee enforcer calls them: no transaction reaches
//!   them. They emit no events.
//! - **Reads:** [`FeeSponsor::sponsorship`], [`budget`](FeeSponsor::budget),
//!   [`managers`](FeeSponsor::managers), [`is_payee`](FeeSponsor::is_payee),
//!   [`is_target`](FeeSponsor::is_target), [`usage`](FeeSponsor::usage).
//!
//! Account usage counts reserved fees (a refund corrects it), so an account can never exceed
//! its limit, even within a block. A reserved transaction that later reverts still counts; one
//! whose reservation is refused does not.
//!
//! Things to know when using it:
//! - [`CallTarget::Module`](selendra_modules_api::CallTarget) is module-wide: a module that
//!   dispatches nested calls (governance, a future batch module) must not be listed.
//! - [`CallTarget::Contract`](selendra_modules_api::CallTarget) (Phase 7 S6) is one EVM
//!   contract's address: a sponsorship pays for calls to the contracts it lists, and for no other
//!   direct call. **`Module(15)` (the EVM) is any EVM work, not a limit:** it covers creations and
//!   the administration directly and, through a creation's init code (which can `CALL` any
//!   contract), any contract's code. A dApp that wants to pay only for its own contracts lists
//!   only `Contract(..)` targets and never `Module(15)`. A plain transfer to an address is a
//!   `Contract` call too.
//! - With [`PayeeRule::All`] an attacker can use many accounts, so the budget is the only real
//!   bound.
//! - The tip is capped by the policy (`max_priority_fee_bips`, at most
//!   [`MAX_SPONSORED_TIP_BIPS`]); `0` means no tips. Without it a payee colluding with a
//!   sequencer could turn `max_fee` into a tip.
//!
//! Ported from upstream `sov-paymaster` (c7046e2): the checks of `PayeePolicy` (`policies.rs`);
//! the rest is Selendra's own (`docs/provenance.md`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod call;
mod error;
mod event;
mod id;
mod sponsor;
mod types;

pub use call::CallMessage;
pub use error::FeeSponsorError;
pub use event::Event;
pub use id::{SPONSORSHIP_ID_DOMAIN, sponsorship_id};
use selendra_bank::Bank;
use selendra_fee_tokens::FeeTokens;
use selendra_interface::common::SafeVec;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    Amount, CallTarget, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, SponsorshipId,
    TxState,
};
use selendra_state::{StateMap, StateReader, User};
pub use sponsor::SponsoredTx;
pub use types::{
    AccountLimits, MAX_ENTRIES_PER_CALL, MAX_MANAGERS, MAX_SPONSORED_TIP_BIPS,
    ParseSponsorshipKeyError, PayeeRule, Sponsorship, SponsorshipAccountKey, SponsorshipTargetKey,
    Terms, TxPolicy, Usage,
};

/// The fee-sponsor module.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 12, name = "fee_sponsor")]
pub struct FeeSponsor<S: Spec> {
    #[id]
    id: ModuleId,
    /// The budgets' tokens sit in this module's bank account and move through the bank only.
    #[module]
    bank: Bank<S>,
    /// Only a listed fee token may back a sponsorship.
    #[module]
    fee_tokens: FeeTokens<S>,
    /// The sponsorships.
    #[state(item = 0)]
    sponsorships: StateMap<SponsorshipId, Sponsorship<S>>,
    /// Each sponsorship's budget: its own item, since it is written twice per transaction while
    /// the record is only read.
    #[state(item = 1)]
    budgets: StateMap<SponsorshipId, Amount>,
    /// Each sponsorship's managers (not read per transaction); a missing entry is none.
    #[state(item = 2)]
    managers: StateMap<SponsorshipId, SafeVec<S::Address, MAX_MANAGERS>>,
    /// The listed payees, one entry each (the value is a unit).
    #[state(item = 3)]
    payees: StateMap<SponsorshipAccountKey<S>, ()>,
    /// The listed targets, one entry each (the value is a unit).
    #[state(item = 4)]
    targets: StateMap<SponsorshipTargetKey, ()>,
    /// What each account used of a sponsorship, in its current period.
    #[state(item = 5)]
    usage: StateMap<SponsorshipAccountKey<S>, Usage>,
    /// How many sponsorships each owner created: the index of the next one's id.
    #[state(item = 6)]
    next_index: StateMap<S::Address, u64>,
}

impl<S: Spec> Module for FeeSponsor<S> {
    type Config = ();
    type CallMessage = CallMessage<S>;
    type Event = Event<S>;
    type Error = FeeSponsorError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        _config: &(),
        _state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn call(
        &mut self,
        message: CallMessage<S>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), FeeSponsorError> {
        match message {
            CallMessage::CreateSponsorship {
                token,
                terms,
                targets,
                managers,
                deposit,
            } => self.create_sponsorship(
                call::NewSponsorship {
                    token,
                    terms,
                    targets,
                    managers,
                    deposit,
                },
                context,
                state,
            ),
            CallMessage::AddPayees {
                sponsorship_id,
                payees,
            } => self.add_payees(sponsorship_id, payees, context, state),
            CallMessage::RemovePayees {
                sponsorship_id,
                payees,
            } => self.remove_payees(sponsorship_id, payees, context, state),
            CallMessage::AddTargets {
                sponsorship_id,
                targets,
            } => self.add_targets(sponsorship_id, targets, context, state),
            CallMessage::RemoveTargets {
                sponsorship_id,
                targets,
            } => self.remove_targets(sponsorship_id, targets, context, state),
            CallMessage::UpdateTerms {
                sponsorship_id,
                terms,
            } => self.update_terms(sponsorship_id, terms, context, state),
            CallMessage::SetManagers {
                sponsorship_id,
                managers,
            } => self.set_managers(sponsorship_id, managers, context, state),
            CallMessage::Deposit {
                sponsorship_id,
                amount,
            } => self.deposit(sponsorship_id, amount, context, state),
            CallMessage::Withdraw {
                sponsorship_id,
                amount,
            } => self.withdraw(sponsorship_id, amount, context, state),
            CallMessage::Pause { sponsorship_id } => {
                self.set_paused(sponsorship_id, true, context, state)
            }
            CallMessage::Resume { sponsorship_id } => {
                self.set_paused(sponsorship_id, false, context, state)
            }
            CallMessage::Close { sponsorship_id } => self.close(sponsorship_id, context, state),
        }
    }
}

/// The reads. They fail only on a failed state access; none panics.
impl<S: Spec> FeeSponsor<S> {
    /// The sponsorship's record, if it exists (a closed one too).
    ///
    /// # Errors
    /// The read failed.
    pub fn sponsorship<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        state: &mut A,
    ) -> Result<Option<Sponsorship<S>>, FeeSponsorError> {
        self.sponsorships
            .get(sponsorship_id, state)
            .map_err(FeeSponsorError::state)
    }

    /// The sponsorship's budget: what is deposited and not reserved (zero once closed). `None`
    /// if the sponsorship does not exist.
    ///
    /// # Errors
    /// The read failed.
    pub fn budget<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        state: &mut A,
    ) -> Result<Option<Amount>, FeeSponsorError> {
        self.budgets
            .get(sponsorship_id, state)
            .map_err(FeeSponsorError::state)
    }

    /// The sponsorship's managers (none if it has none, or does not exist).
    ///
    /// # Errors
    /// The read failed.
    pub fn managers<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        state: &mut A,
    ) -> Result<SafeVec<S::Address, MAX_MANAGERS>, FeeSponsorError> {
        Ok(self
            .managers
            .get(sponsorship_id, state)
            .map_err(FeeSponsorError::state)?
            .unwrap_or_default())
    }

    /// Whether `account` is a listed payee (whatever the sponsorship's [`PayeeRule`]).
    ///
    /// # Errors
    /// The read failed.
    pub fn is_payee<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        account: &S::Address,
        state: &mut A,
    ) -> Result<bool, FeeSponsorError> {
        Ok(self
            .payees
            .get(
                &SponsorshipAccountKey::<S>::new(*sponsorship_id, *account),
                state,
            )
            .map_err(FeeSponsorError::state)?
            .is_some())
    }

    /// Whether `target` is listed.
    ///
    /// # Errors
    /// The read failed.
    pub fn is_target<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        target: CallTarget,
        state: &mut A,
    ) -> Result<bool, FeeSponsorError> {
        Ok(self
            .targets
            .get(&SponsorshipTargetKey::new(*sponsorship_id, target), state)
            .map_err(FeeSponsorError::state)?
            .is_some())
    }

    /// What `account` used of the sponsorship in its current period (`None`: nothing yet).
    ///
    /// # Errors
    /// The read failed.
    pub fn usage<A: StateReader<User>>(
        &self,
        sponsorship_id: &SponsorshipId,
        account: &S::Address,
        state: &mut A,
    ) -> Result<Option<Usage>, FeeSponsorError> {
        self.usage
            .get(
                &SponsorshipAccountKey::<S>::new(*sponsorship_id, *account),
                state,
            )
            .map_err(FeeSponsorError::state)
    }

    /// How many sponsorships `owner` created: the index of the id of the next one.
    ///
    /// # Errors
    /// The read failed.
    pub fn next_index<A: StateReader<User>>(
        &self,
        owner: &S::Address,
        state: &mut A,
    ) -> Result<u64, FeeSponsorError> {
        Ok(self
            .next_index
            .get(owner, state)
            .map_err(FeeSponsorError::state)?
            .unwrap_or(0))
    }
}
