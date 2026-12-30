//! [`FeeEnforcer`]: the gas enforcer over the bank, the fee tokens, the sponsorships, the fee
//! parameters and the incentive modules.

use selendra_bank::{Bank, BankError, Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_fee_params::{FeeParamsError, FeeParamsModule};
use selendra_fee_sponsor::{FeeSponsor, FeeSponsorError, SponsoredTx};
use selendra_fee_tokens::{FeeTokenError, FeeTokens};
use selendra_interface::da::DaSpec;
use selendra_modules_api::capabilities::{
    FeePayer, GasEnforcer, GasReservation, Rewards, SettleOutcome, TipTo,
};
use selendra_modules_api::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use selendra_modules_api::{
    Amount, CallTarget, Context, Gas, InfallibleKernelStateAccessor, InfallibleKernelStateReader,
    InfallibleStateAccessor, OperatingMode, Spec, StateAccessor, TokenId, TxDetails,
};
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesError};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesError};
use selendra_sequencer_registry::{AddToStakeError, SequencerRegistry};
use selendra_state::VersionReader;

/// Why the [`FeeEnforcer`] refused or failed. It reaches the caller inside an
/// [`anyhow::Error`] (the capability's signature): downcast to tell the cases.
///
/// For `try_reserve_gas` and `try_reserve_gas_for_proof` every variant means "the transaction
/// cannot pay": it is not run, and nothing was taken. For `settle` and
/// `reward_prover_from_sequencer_balance` a variant means a bug or corrupt state (the reserved
/// funds are not where the reservation put them, a value genesis must have set is missing).
/// Every error found by their checks, which come before the first write, wrote nothing. A
/// [`Bank`](Self::Bank) error after the checks (a supply below the burn, a recipient's balance
/// overflowing) or a [`ProverIncentives`](Self::ProverIncentives) one (the reward pool's income
/// overflowing) means corrupt state and may leave earlier writes: the caller must drop the
/// scratchpad it settled on. The state transition function decides what to do with the
/// reservation (Phase 8). For `return_escrowed_funds_to_sequencer`, nothing was written either.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeeEnforcerError {
    /// The fee token has no usable rate (not listed, disabled, an unusable price, SEL's own id),
    /// or the treasury is missing.
    #[error("fee tokens: {0}")]
    FeeToken(#[from] FeeTokenError),
    /// The sponsorship does not cover the transaction (no fallback to the sender), or its refund
    /// failed.
    #[error("fee sponsor: {0}")]
    Sponsorship(#[from] FeeSponsorError),
    /// The bank refused a transfer or a burn (the payer cannot pay, for one), or a read failed.
    #[error("bank: {0}")]
    Bank(#[from] BankError),
    /// The fee parameters could not be read at the transaction's height.
    #[error("fee parameters: {0}")]
    FeeParams(#[from] FeeParamsError),
    /// What went to the reward pool could not be added to its income.
    #[error("prover incentives: {0}")]
    ProverIncentives(#[from] ProverIncentivesError),
    /// The operator's reward address could not be read.
    #[error("operator incentives: {0}")]
    OperatorIncentives(#[from] OperatorIncentivesError),
    /// The sequencer registry refused to add to a stake, or to absorb an escrow (not
    /// `SequencerNotRegistered`: that absorbs the escrow instead).
    #[error("sequencer registry: {0}")]
    SequencerRegistry(#[from] AddToStakeError),
    /// `max_fee` converted to SEL overflows (or SEL's rate is not one): no reservation exists.
    #[error("{reserved} converted to SEL overflows")]
    CreditOverflow {
        /// The `max_fee`.
        reserved: Amount,
    },
    /// The gas limit at the gas price costs more than the reserved funds (`gas_value` is `None`
    /// when the product overflows).
    #[error("the gas limit costs {gas_value:?} at the gas price, above the funds {funds}")]
    GasLimitAboveMaxFee {
        /// The gas limit's value at the gas price, in SEL.
        gas_value: Option<Amount>,
        /// The SEL funds of the reservation (the `max_fee` converted at the rate, rounded down).
        funds: Amount,
    },
    /// A proof pays in SEL from its sender: it names no fee token and no sponsorship.
    #[error("a proof pays in SEL from its sender: no fee token, no sponsorship")]
    FeeFieldsOnProof,
    /// The consumption is not from a meter built on the reservation.
    #[error("the consumption is not from a meter built on the reservation")]
    ForeignConsumption,
    /// The bank's account holds less than the settlement or the payment needs.
    #[error("the bank's account holds {held}, below the {needed} the payment needs")]
    BankAccountShort {
        /// What the account holds, in the token.
        held: Amount,
        /// What it must pay.
        needed: Amount,
        /// The token: `None` is SEL.
        token: Option<TokenId>,
    },
    /// The penalties of the batch are above its escrow and rewards: nothing is returned.
    #[error("the penalties {penalty} are above the escrow {escrow} and the rewards {reward}")]
    PenaltiesAboveEscrow {
        /// The sequencer's initial escrow.
        escrow: Amount,
        /// The batch's rewards.
        reward: Amount,
        /// The batch's penalties.
        penalty: Amount,
    },
    /// The escrow and the rewards add up to more than an amount can hold.
    #[error("the escrow {escrow} and the rewards {reward} overflow")]
    EscrowOverflow {
        /// The sequencer's initial escrow.
        escrow: Amount,
        /// The batch's rewards.
        reward: Amount,
    },
    /// A split of an amount overflowed (not for a consistent state).
    #[error("an amount overflowed")]
    AmountOverflow,
}

/// The base share of a SEL fee, split by the burn percentage: what is burned and what is paid.
/// The fee parameters give the percentage, and the operating mode the recipient.
#[derive(Debug, Clone, Copy)]
struct SelSplit<S: Spec> {
    burned: Amount,
    reward: Amount,
    recipient: TokenHolder<S>,
}

/// `token` as the bank's token id (`None` is SEL).
fn token_id(token: Option<TokenId>) -> TokenId {
    token.unwrap_or(GAS_TOKEN_ID)
}

fn coins(token: Option<TokenId>, amount: Amount) -> Coins {
    Coins {
        amount,
        token_id: token_id(token),
    }
}

/// The gas enforcer over the modules: it reserves a transaction's maximum fee, in SEL or a fee
/// token, from the sender or a sponsorship, and settles it: the refund to the payer, the base
/// share, the tip.
///
/// - **Reserving** ([`try_reserve_gas`](GasEnforcer::try_reserve_gas)) reads the fee token's
///   rate once, at the block's time ([`Context::block_timestamp`], [`FeeTokens::rate_for`]: it
///   refuses SEL by id and a token that is unlisted, disabled or without a usable price), locks
///   it in the
///   [`GasReservation`], checks the gas limit against the funds, and takes `max_fee` from the
///   sponsorship ([`FeeSponsor::reserve`], never falling back to the sender) or from the sender
///   into the bank's account. Every check comes before the first write, and the last step that
///   can fail is the one that takes the funds.
/// - **Settling** ([`settle`](GasEnforcer::settle)) uses only the rate locked in the
///   reservation: it never reads a rate and never checks a token's listing, because the
///   transaction itself may have disabled or removed its fee token or changed its price. The
///   refund goes back to the payer in the same token (to the sponsorship, through
///   [`FeeSponsor::refund`], first: it checks everything before it writes). Then the base share:
///   - **SEL**: split by the fee parameters' burn percentage at the transaction's height,
///     `reward = burn.complement().apply(base)` and `burned = base - reward` (the rounding unit
///     is burned). The burn happens here: the supply falls at once, and Phase 8's prover
///     rewards must not burn again. The reward is paid to the operator's reward address
///     (Operator mode) or to the provers' reward pool (Zk mode:
///     [`ProverIncentives::reward_pool`], apart from the bonds' account, and counted in the
///     pool's income, which the proof rewards are computed from).
///   - **A fee token**: all of it to the treasury ([`FeeTokens::treasury`]). Nothing is burned,
///     and no SEL moves.
///
///   The tip stays in the bank's account in SEL, for the batch's [`Rewards`] (the registry's
///   escrow returns it), and goes to the [`TipTo::Sequencer`] address in the token for a fee
///   token. Every check, the balance of the bank's account and the recipients included, comes
///   before the first write, so an error they find wrote nothing; a [`FeeEnforcerError::Bank`]
///   or [`FeeEnforcerError::ProverIncentives`] after them means corrupt state and may be partial
///   (the caller drops the scratchpad).
///   `settle` reads kernel state only (the fee parameters), so it runs on a transaction's
///   scratchpad.
/// - **The bank's account** holds the reserved fees, and, during a batch, the sequencer's bond
///   and its SEL tips. A settlement changes it, compared with before the reservation, by exactly
///   the SEL tip owed to the sequencer, and by nothing in any other token. That the account
///   holds at least the reserved amount does not prove a reservation was not settled before:
///   settling it once is the caller's duty ([`GasReservation`] is consumed).
/// - **Escrow**
///   ([`return_escrowed_funds_to_sequencer`](GasEnforcer::return_escrowed_funds_to_sequencer)):
///   `initial_escrow + rewards - penalties` goes from the bank's account to the sequencer's
///   stake. A sequencer slashed since is not registered any more: the remainder goes to the
///   registry's account all the same, into its `owed_burn` instead of a stake
///   ([`SequencerRegistry::absorb_unregistered_escrow`]), with the very same bank transfer, so
///   the user state does not depend on whether the sequencer is registered (the preferred
///   sequencer may run a batch before it sees the slash). Nothing is burned here: Phase 8 burns
///   `owed_burn`.
/// - **`reward_prover_from_sequencer_balance`** pays from the bank's account, where the batch's
///   bond sits, and checks only that this shared account holds the amount, not whose bond it is
///   (the test mock debits the sequencer's own balance instead): the caller caps each penalty at
///   what is left of its batch's bond.
///
/// Errors are [`FeeEnforcerError`]s inside the `anyhow::Error`; the modules' own errors are
/// inside them.
///
/// Not ported from upstream: its `expect`s and panics (a shortfall is an error), and the burn at
/// proof rewards (it happens at settlement).
pub struct FeeEnforcer<'a, S: Spec> {
    bank: &'a mut Bank<S>,
    fee_tokens: &'a FeeTokens<S>,
    fee_sponsor: &'a mut FeeSponsor<S>,
    fee_params: &'a FeeParamsModule<S>,
    operator_incentives: &'a OperatorIncentives<S>,
    prover_incentives: &'a mut ProverIncentives<S>,
    sequencer_registry: &'a mut SequencerRegistry<S>,
}

impl<'a, S: Spec> FeeEnforcer<'a, S> {
    /// An enforcer over the modules: the bank, the sponsorships, the prover incentives (the
    /// reward pool's income) and the registry are written, the others read.
    pub fn new(
        bank: &'a mut Bank<S>,
        fee_tokens: &'a FeeTokens<S>,
        fee_sponsor: &'a mut FeeSponsor<S>,
        fee_params: &'a FeeParamsModule<S>,
        operator_incentives: &'a OperatorIncentives<S>,
        prover_incentives: &'a mut ProverIncentives<S>,
        sequencer_registry: &'a mut SequencerRegistry<S>,
    ) -> Self {
        Self {
            bank,
            fee_tokens,
            fee_sponsor,
            fee_params,
            operator_incentives,
            prover_incentives,
            sequencer_registry,
        }
    }

    /// The gas limit's value at `gas_price` must be at most `funds`.
    fn check_gas_limit(
        details: &TxDetails<S>,
        gas_price: <S::Gas as Gas>::Price,
        funds: Amount,
    ) -> Result<(), FeeEnforcerError> {
        let Some(gas_limit) = details.gas_limit else {
            return Ok(());
        };
        let gas_value = gas_limit.checked_value(gas_price);
        match gas_value {
            Some(value) if value <= funds => Ok(()),
            _ => Err(FeeEnforcerError::GasLimitAboveMaxFee { gas_value, funds }),
        }
    }

    fn reserve(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut (impl StateAccessor + VersionReader),
    ) -> Result<GasReservation<S>, FeeEnforcerError> {
        let details = &tx.0;
        let sender = *context.sender();
        let height = state.rollup_height_to_access();
        // 1. The rate: refuses SEL by id and unlisted, disabled and unusable tokens.
        let rate = self
            .fee_tokens
            .rate_for(details.fee_token, context.block_timestamp(), state)?;
        // 2. The payer: the named sponsorship, else the resolved sender.
        let payer = match details.fee_sponsorship {
            Some(id) => FeePayer::Sponsorship { id, sender },
            None => FeePayer::Account(sender),
        };
        // 3. The reservation: its credit must not overflow.
        let reservation =
            GasReservation::new(payer, details.fee_token, details.max_fee, rate, gas_price).ok_or(
                FeeEnforcerError::CreditOverflow {
                    reserved: details.max_fee,
                },
            )?;
        // 4. The gas limit must be paid for by the funds.
        Self::check_gas_limit(details, gas_price, reservation.funds())?;
        // 5. Taking the funds is the last step that can fail, and checks before it writes.
        match details.fee_sponsorship {
            Some(sponsorship) => self.fee_sponsor.reserve(
                &SponsoredTx {
                    sponsorship,
                    sender: &sender,
                    target,
                    details,
                    gas_price: &gas_price,
                    height,
                },
                state,
            )?,
            None => self.bank.reserve_from(
                TokenHolder::User(sender),
                coins(details.fee_token, details.max_fee),
                state,
            )?,
        }
        Ok(reservation)
    }

    fn reserve_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        state: &mut impl StateAccessor,
    ) -> Result<GasReservation<S>, FeeEnforcerError> {
        let details = &tx.0;
        if details.fee_token.is_some() || details.fee_sponsorship.is_some() {
            return Err(FeeEnforcerError::FeeFieldsOnProof);
        }
        let reservation = GasReservation::new(
            FeePayer::Account(*sender),
            None,
            details.max_fee,
            selendra_modules_api::ConversionRate::ONE,
            gas_price,
        )
        .ok_or(FeeEnforcerError::CreditOverflow {
            reserved: details.max_fee,
        })?;
        Self::check_gas_limit(details, gas_price, reservation.funds())?;
        self.bank.reserve_from(
            TokenHolder::User(*sender),
            coins(None, details.max_fee),
            state,
        )?;
        Ok(reservation)
    }

    /// What the bank's account holds of `token`, which must be at least `needed`.
    fn check_bank_account<A: InfallibleStateAccessor>(
        &self,
        token: Option<TokenId>,
        needed: Amount,
        state: &mut A,
    ) -> Result<(), FeeEnforcerError> {
        let held = self
            .bank
            .balance_of(self.bank.module_account(), &token_id(token), state)?;
        if held < needed {
            return Err(FeeEnforcerError::BankAccountShort {
                held,
                needed,
                token,
            });
        }
        Ok(())
    }

    /// How the SEL `base` is split at `height`, and who is paid. Reads only.
    fn sel_split<A: InfallibleStateAccessor + InfallibleKernelStateReader>(
        &self,
        base: Amount,
        height: selendra_interface::common::RollupHeight,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> Result<SelSplit<S>, FeeEnforcerError> {
        let burn = self
            .fee_params
            .params_at(height, state)?
            .percent_base_fee_to_burn();
        let reward = burn.complement().apply(base);
        let burned = base
            .checked_sub(reward)
            .ok_or(FeeEnforcerError::AmountOverflow)?;
        let recipient = match operating_mode {
            OperatingMode::Operator => {
                TokenHolder::User(self.operator_incentives.reward_address(state)?)
            }
            OperatingMode::Zk => self.prover_incentives.reward_pool(),
        };
        Ok(SelSplit {
            burned,
            reward,
            recipient,
        })
    }

    /// Burns and pays a SEL base share from the bank's account. The caller checked that the
    /// account holds it.
    fn pay_sel_split<A: InfallibleStateAccessor>(
        &mut self,
        split: SelSplit<S>,
        state: &mut A,
    ) -> Result<(), FeeEnforcerError> {
        if split.burned != Amount::ZERO {
            self.bank
                .burn_from_module(coins(None, split.burned), state)?;
        }
        if split.reward != Amount::ZERO {
            let to_pool = split.recipient == self.prover_incentives.reward_pool();
            self.bank
                .release_to(split.recipient, coins(None, split.reward), state)?;
            if to_pool {
                // The proof rewards are computed from what the pool took in.
                self.prover_incentives
                    .add_reward_pool_income(split.reward, state)?;
            }
        }
        Ok(())
    }

    fn settle_reservation<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> Result<SettleOutcome, FeeEnforcerError> {
        // 1. The amounts, from the locked rate.
        let settlement = reservation
            .settlement(consumption, matches!(tip_to, TipTo::Sequencer(_)))
            .ok_or(FeeEnforcerError::ForeignConsumption)?;
        let token = settlement.token();
        let height = state.rollup_height_to_access();

        // 2. Everything the writes need, read and checked: the funds, and the recipients.
        self.check_bank_account(token, reservation.reserved(), state)?;
        let (sel_split, treasury) = match token {
            None => (
                Some(self.sel_split(settlement.base(), height, operating_mode, state)?),
                None,
            ),
            Some(_) => (None, Some(self.fee_tokens.treasury(state)?)),
        };

        // 3. The refund first: a sponsorship's refund checks its own state before it writes.
        if settlement.refund() != Amount::ZERO {
            match reservation.payer() {
                FeePayer::Account(payer) => self.bank.release_to(
                    TokenHolder::User(*payer),
                    coins(token, settlement.refund()),
                    state,
                )?,
                FeePayer::Sponsorship { id, sender } => {
                    self.fee_sponsor
                        .refund(*id, sender, settlement.refund(), state)?;
                }
            }
        }

        // 4. The base share.
        if let Some(split) = sel_split {
            self.pay_sel_split(split, state)?;
        }
        if let Some(treasury) = treasury
            && settlement.base() != Amount::ZERO
        {
            self.bank.release_to(
                TokenHolder::User(treasury),
                coins(token, settlement.base()),
                state,
            )?;
        }

        // 5. The tip: SEL stays for the batch's rewards, a fee token is paid now.
        if let (TipTo::Sequencer(sequencer), Some(_)) = (tip_to, token)
            && settlement.tip() != Amount::ZERO
        {
            self.bank.release_to(
                TokenHolder::User(*sequencer),
                coins(token, settlement.tip()),
                state,
            )?;
        }

        // 6. What the batch accumulates.
        Ok(settlement.outcome())
    }

    fn reward_prover<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        funds_used: Amount,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> Result<(), FeeEnforcerError> {
        let height = state.rollup_height_to_access();
        self.check_bank_account(None, funds_used, state)?;
        let split = self.sel_split(funds_used, height, operating_mode, state)?;
        self.pay_sel_split(split, state)
    }

    fn return_escrow<A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader>(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    ) -> Result<(), FeeEnforcerError> {
        let (reward, penalty) = (rewards.accumulated_reward(), rewards.accumulated_penalty());
        let gross = initial_escrow
            .checked_add(reward)
            .ok_or(FeeEnforcerError::EscrowOverflow {
                escrow: initial_escrow,
                reward,
            })?;
        let net = gross
            .checked_sub(penalty)
            .ok_or(FeeEnforcerError::PenaltiesAboveEscrow {
                escrow: initial_escrow,
                reward,
                penalty,
            })?;
        if net == Amount::ZERO {
            return Ok(());
        }
        let bank_account = self.bank.module_account();
        match self
            .sequencer_registry
            .add_to_stake(sequencer, net, bank_account, state)
        {
            Ok(()) => Ok(()),
            // A sequencer slashed since its batch was queued: nobody can move what is left of
            // its bond. It goes to the registry's account, as for a registered sequencer (the
            // same bank transfer: the user state does not depend on kernel state), and is owed
            // to a burn that Phase 8 makes where all sides agree.
            Err(AddToStakeError::SequencerNotRegistered { .. }) => Ok(self
                .sequencer_registry
                .absorb_unregistered_escrow(net, bank_account, state)?),
            Err(error) => Err(error.into()),
        }
    }
}

impl<S: Spec> GasEnforcer<S> for FeeEnforcer<'_, S> {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut (impl StateAccessor + VersionReader),
    ) -> anyhow::Result<GasReservation<S>> {
        Ok(self.reserve(tx, target, gas_price, context, state)?)
    }

    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        Ok(self.reserve_for_proof(tx, gas_price, sender, state)?)
    }

    fn settle<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<SettleOutcome> {
        Ok(self.settle_reservation(reservation, consumption, tip_to, operating_mode, state)?)
    }

    fn reward_prover_from_sequencer_balance<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        funds_used: Amount,
        _sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(self.reward_prover(funds_used, operating_mode, state)?)
    }

    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    ) -> anyhow::Result<()> {
        Ok(self.return_escrow(initial_escrow, rewards, sequencer, state)?)
    }
}
