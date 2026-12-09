//! [`GasEnforcer`]: reserving a transaction's gas and settling it, and [`Rewards`], what a
//! sequencer accumulates over a batch.

use selendra_interface::da::DaSpec;
use selendra_state::VersionReader;

use super::{GasReservation, SettleOutcome, TipTo};
use crate::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use crate::{
    Amount, CallTarget, Context, Gas, InfallibleKernelStateAccessor, InfallibleStateAccessor,
    OperatingMode, Spec, StateAccessor,
};

/// What a sequencer accumulated over a batch: rewards for the transactions it included, and
/// penalties for those it should not have (each charged from its escrow).
///
/// Built by the state transition function (Phase 8; upstream `batch.rs`), passed to
/// [`GasEnforcer::return_escrowed_funds_to_sequencer`]. The fields are private: it is built with
/// [`new`](Self::new) or accumulated from [`ZERO`](Self::ZERO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rewards {
    accumulated_reward: Amount,
    accumulated_penalty: Amount,
}

impl Rewards {
    /// No reward and no penalty.
    pub const ZERO: Self = Self::new(Amount::ZERO, Amount::ZERO);

    /// `accumulated_reward` and `accumulated_penalty`.
    pub const fn new(accumulated_reward: Amount, accumulated_penalty: Amount) -> Self {
        Self {
            accumulated_reward,
            accumulated_penalty,
        }
    }

    /// The rewards accumulated.
    pub const fn accumulated_reward(&self) -> Amount {
        self.accumulated_reward
    }

    /// The penalties accumulated.
    pub const fn accumulated_penalty(&self) -> Amount {
        self.accumulated_penalty
    }

    /// Adds `reward` to the rewards, or `None` on overflow (nothing changes then).
    #[must_use = "`None` means nothing was added"]
    pub const fn checked_add_reward(&mut self, reward: Amount) -> Option<()> {
        match self.accumulated_reward.checked_add(reward) {
            Some(total) => {
                self.accumulated_reward = total;
                Some(())
            }
            None => None,
        }
    }

    /// Adds `penalty` to the penalties, or `None` on overflow (nothing changes then).
    #[must_use = "`None` means nothing was added"]
    pub const fn checked_add_penalty(&mut self, penalty: Amount) -> Option<()> {
        match self.accumulated_penalty.checked_add(penalty) {
            Some(total) => {
                self.accumulated_penalty = total;
                Some(())
            }
            None => None,
        }
    }
}

/// The net reward: `reward - penalty`, with a `-` sign when the penalties are larger.
impl core::fmt::Display for Rewards {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.accumulated_reward >= self.accumulated_penalty {
            write!(
                f,
                "{}",
                self.accumulated_reward
                    .saturating_sub(self.accumulated_penalty)
            )
        } else {
            write!(
                f,
                "-{}",
                self.accumulated_penalty
                    .saturating_sub(self.accumulated_reward)
            )
        }
    }
}

/// Enforces gas limits and settles gas: reserves a transaction's fees before it runs
/// ([`GasReservation`]), and settles the reservation after: the refund, the base share and the
/// tip.
///
/// Its implementation is coupled with [`SequencerRemuneration`](super::SequencerRemuneration)
/// and the blob selector (Phase 8), which may reserve gas for a blob's decoding: they move the
/// same funds.
pub trait GasEnforcer<S: Spec> {
    /// Checks that the transaction can pay for its gas (`tx.0.fee_token`, `tx.0.fee_sponsorship`)
    /// and reserves the funds, returning the reservation: whose funds were taken, in which token,
    /// and the SEL credit the transaction's meter starts with
    /// ([`AuthenticatedTransactionData::gas_meter`]). `target` is what the transaction calls
    /// (a sponsorship may only pay for some targets).
    ///
    /// It must reserve at least the cost of the pre-execution checks, and fail if the funds do
    /// not cover them. It takes the reserved funds from the payer now: the payer's balance may
    /// change while the transaction runs. It refuses a fee token that is SEL's own id
    /// (`Some(SEL)`: SEL is `None`), and a named sponsorship that does not cover the transaction
    /// (no fallback to the sender).
    ///
    /// # Errors
    /// The transaction cannot pay: it is not run, and nothing was taken.
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>>;

    /// Like [`try_reserve_gas`](Self::try_reserve_gas), for a proof submitted by `sender`: SEL
    /// only, from the sender's account, at rate [`ConversionRate::ONE`](crate::ConversionRate::ONE)
    /// (provers and sequencers pay in SEL). The state transition function settles the
    /// reservation with [`TipTo::Payer`].
    ///
    /// # Errors
    /// The sender cannot pay, or `tx` names a `fee_token` or a `fee_sponsorship`: the proof is
    /// not processed, and nothing was taken.
    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>>;

    /// Settles `reservation` after the transaction ran with `consumption` (computed from the
    /// meter built on the reservation): refunds what was not used to the payer, pays the base
    /// share (burned, and to the prover or the operator, per the operating mode), and pays the
    /// tip to `tip_to`: with [`TipTo::Sequencer`] a SEL tip is returned in the outcome, for the
    /// batch's [`Rewards`], and a fee-token tip is paid to that address in the token; with
    /// [`TipTo::Payer`] the tip goes back to the payer. The reservation is consumed, so it
    /// cannot be settled twice by accident.
    ///
    /// Compute the amounts with [`GasReservation::settlement`] and return its
    /// [`outcome`](super::Settlement::outcome). Check everything before the first write.
    ///
    /// # Errors
    /// The reserved funds are not where the reservation put them, or `consumption` is not from a
    /// meter built on it: a bug or corrupt state (upstream panicked). Phase 8's state transition
    /// function decides how to treat it.
    fn settle(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut impl InfallibleStateAccessor,
    ) -> anyhow::Result<SettleOutcome>;

    /// Pays the prover `funds_used` from the sequencer's balance: the authentication of a
    /// transaction that did not pay for itself.
    ///
    /// Unmetered: keep it cheap (a transfer between known accounts). Coupled with
    /// [`SequencerRemuneration`](super::SequencerRemuneration).
    ///
    /// # Errors
    /// The sequencer cannot pay.
    fn reward_prover_from_sequencer_balance(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut impl InfallibleStateAccessor,
    ) -> anyhow::Result<()>;

    /// Returns what is left of the sequencer's escrow, `initial_escrow` plus its batch's
    /// `rewards` minus their penalties, to `sequencer`.
    ///
    /// Unmetered: keep it cheap. Coupled with
    /// [`SequencerRemuneration`](super::SequencerRemuneration).
    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    );
}

impl<S: Spec, T: GasEnforcer<S> + ?Sized> GasEnforcer<S> for &mut T {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        (**self).try_reserve_gas(tx, target, gas_price, context, state)
    }

    fn try_reserve_gas_for_proof(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        gas_price: <S::Gas as Gas>::Price,
        sender: &S::Address,
        state: &mut impl StateAccessor,
    ) -> anyhow::Result<GasReservation<S>> {
        (**self).try_reserve_gas_for_proof(tx, gas_price, sender, state)
    }

    fn settle(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut impl InfallibleStateAccessor,
    ) -> anyhow::Result<SettleOutcome> {
        (**self).settle(reservation, consumption, tip_to, operating_mode, state)
    }

    fn reward_prover_from_sequencer_balance(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut impl InfallibleStateAccessor,
    ) -> anyhow::Result<()> {
        (**self).reward_prover_from_sequencer_balance(funds_used, sequencer, operating_mode, state)
    }

    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    ) {
        (**self).return_escrowed_funds_to_sequencer(initial_escrow, rewards, sequencer, state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewards_accumulate_checked_and_display_the_net() {
        let mut rewards = Rewards::ZERO;
        assert_eq!(rewards, Rewards::default());
        assert_eq!(rewards.checked_add_reward(Amount::new(7)), Some(()));
        assert_eq!(rewards.checked_add_penalty(Amount::new(3)), Some(()));
        assert_eq!(rewards.accumulated_reward(), Amount::new(7));
        assert_eq!(rewards.accumulated_penalty(), Amount::new(3));
        assert_eq!(rewards.to_string(), "4");
        assert_eq!(
            Rewards::new(Amount::new(1), Amount::new(5)).to_string(),
            "-4"
        );
        assert_eq!(Rewards::ZERO.to_string(), "0");

        // An overflow changes nothing.
        let mut full = Rewards::new(Amount::MAX, Amount::MAX);
        assert_eq!(full.checked_add_reward(Amount::new(1)), None);
        assert_eq!(full.checked_add_penalty(Amount::new(1)), None);
        assert_eq!(full, Rewards::new(Amount::MAX, Amount::MAX));
        assert_eq!(full.to_string(), "0");
    }
}
