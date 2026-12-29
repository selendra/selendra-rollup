//! [`GasEnforcer`]: reserving a transaction's gas and settling it, and [`Rewards`], what a
//! sequencer accumulates over a batch.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::da::DaSpec;
use selendra_state::VersionReader;
use serde::{Deserialize, Serialize};

use super::{GasReservation, SettleOutcome, TipTo};
use crate::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use crate::{
    Amount, CallTarget, ConsensusType, Context, Gas, InfallibleKernelStateAccessor,
    InfallibleKernelStateReader, InfallibleStateAccessor, OperatingMode, Spec, StateAccessor,
};

/// What a sequencer accumulated over a batch: rewards for the transactions it included, and
/// penalties for those it should not have (each charged from its escrow).
///
/// Built by the state transition function (Phase 8; upstream `batch.rs`), passed to
/// [`GasEnforcer::return_escrowed_funds_to_sequencer`]. The fields are private: it is built with
/// [`new`](Self::new) or accumulated from [`ZERO`](Self::ZERO).
///
/// It is part of a batch receipt. Borsh: the reward, then the penalty (two [`Amount`]s, 32
/// bytes). Serde: an object with `accumulated_reward` and `accumulated_penalty`, no unknown
/// fields. A consensus type.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[serde(deny_unknown_fields)]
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
    /// It takes the reserved funds from the payer now: the payer's balance may change while the
    /// transaction runs. It refuses a fee token that is SEL's own id (`Some(SEL)`: SEL is
    /// `None`), and a named sponsorship that does not cover the transaction (no fallback to the
    /// sender).
    ///
    /// It refuses a gas limit (`tx.0.gas_limit`) whose value at `gas_price` is above
    /// [`reservation.funds()`](GasReservation::funds) (or overflows): the funds could not pay for
    /// the gas the transaction may use. The mock refuses it too.
    ///
    /// The enforcer does not know what the pre-execution checks cost. The state transition
    /// function charges them to the meter built on the reservation
    /// ([`AuthenticatedTransactionData::gas_meter`]), and fails the transaction if
    /// [`reservation.funds()`](GasReservation::funds) does not cover them.
    ///
    /// `state` is the pre-execution state: its [`VersionReader`] gives the rollup height a
    /// sponsorship's expiry is read at (it cannot read kernel state). The fee token's rate is
    /// read at `context`'s block time.
    ///
    /// # Errors
    /// The transaction cannot pay: it is not run, and nothing was taken.
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut (impl StateAccessor + VersionReader),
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
    /// share, and pays the tip to `tip_to`. A SEL base share is split by the fee parameters'
    /// burn percentage: the burned part leaves the supply now (nobody burns it again later), the
    /// rest goes to the operator or the prover, per the operating mode. A fee-token base share
    /// goes whole to the treasury: no SEL moves or burns. With [`TipTo::Sequencer`] a SEL tip is
    /// returned in the outcome, for the batch's [`Rewards`], and a fee-token tip is paid to that
    /// address in the token; with [`TipTo::Payer`] the tip goes back to the payer.
    ///
    /// The reservation is consumed, so it cannot be settled twice by accident; settling it once
    /// is the caller's duty. The funds' presence in the bank's account does not prove the
    /// reservation was not settled before: a batch's bond sits in the same account.
    ///
    /// Compute the amounts with [`GasReservation::settlement`] and return its
    /// [`outcome`](super::Settlement::outcome). Check everything before the first write.
    ///
    /// `state` reads kernel state (the fee parameters at its rollup height) but never writes it,
    /// so a transaction's [`TxScratchpad`](selendra_state::TxScratchpad) is one: the state
    /// transition function settles on it, before committing it.
    ///
    /// # Errors
    /// The reserved funds are not where the reservation put them, a value genesis must have set
    /// is missing, or `consumption` is not from a meter built on it: a bug or corrupt state
    /// (upstream panicked). Every error found by the checks, which come before the first write,
    /// wrote nothing. A bank error after the checks (a supply below the burn, a recipient's
    /// balance overflowing) means corrupt state and may leave earlier writes: the caller must
    /// then drop the scratchpad it settled on. Phase 8's state transition function decides what
    /// to do with the transaction.
    fn settle<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<SettleOutcome>;

    /// Pays the prover `funds_used` from the sequencer's balance: the authentication of a
    /// transaction that did not pay for itself.
    ///
    /// Unmetered: keep it cheap (a transfer between known accounts). Coupled with
    /// [`SequencerRemuneration`](super::SequencerRemuneration).
    ///
    /// The funds come from the bank's account, where the batch's bond sits, not from the
    /// sequencer's own balance (the test mock debits that instead). The implementation checks
    /// only that this shared account holds `funds_used`, not whose bond it is: the caller must
    /// cap each penalty at what is left of that batch's bond.
    ///
    /// # Errors
    /// The bank's account cannot pay, or a value genesis must have set is missing: nothing was
    /// written. As for [`settle`](Self::settle), a bank error after the checks means corrupt
    /// state and may be partial: the caller must drop the state it ran on.
    fn reward_prover_from_sequencer_balance<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<()>;

    /// Returns what is left of the sequencer's escrow, `initial_escrow` plus its batch's
    /// `rewards` minus their penalties, to `sequencer`.
    ///
    /// Unmetered: keep it cheap. Coupled with
    /// [`SequencerRemuneration`](super::SequencerRemuneration).
    ///
    /// # Errors
    /// The penalties are above the escrow and the rewards, the bank's account cannot pay, or a
    /// state access failed: nothing was written, and the caller decides what to do with the
    /// escrow.
    fn return_escrowed_funds_to_sequencer<
        A: InfallibleStateAccessor + InfallibleKernelStateAccessor + VersionReader,
    >(
        &mut self,
        initial_escrow: Amount,
        rewards: Rewards,
        sequencer: &<S::Da as DaSpec>::Address,
        state: &mut A,
    ) -> anyhow::Result<()>;
}

impl<S: Spec, T: GasEnforcer<S> + ?Sized> GasEnforcer<S> for &mut T {
    fn try_reserve_gas(
        &mut self,
        tx: &AuthenticatedTransactionData<S>,
        target: CallTarget,
        gas_price: <S::Gas as Gas>::Price,
        context: &Context<S>,
        state: &mut (impl StateAccessor + VersionReader),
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

    fn settle<A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader>(
        &mut self,
        reservation: GasReservation<S>,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        state: &mut A,
    ) -> anyhow::Result<SettleOutcome> {
        (**self).settle(reservation, consumption, tip_to, operating_mode, state)
    }

    fn reward_prover_from_sequencer_balance<
        A: InfallibleStateAccessor + InfallibleKernelStateReader + VersionReader,
    >(
        &mut self,
        funds_used: Amount,
        sequencer: &S::Address,
        operating_mode: OperatingMode,
        state: &mut A,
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
    ) -> anyhow::Result<()> {
        (**self).return_escrowed_funds_to_sequencer(initial_escrow, rewards, sequencer, state)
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

    /// P8-02: the reward, then the penalty, each a little-endian `u128`.
    #[test]
    fn rewards_borsh_is_two_amounts() {
        let mut expected = [0; 32];
        expected[0] = 1;
        expected[16] = 2;
        let ordered = Rewards::new(Amount::new(1), Amount::new(2));
        assert_eq!(borsh::to_vec(&ordered).unwrap(), expected);

        for rewards in [
            Rewards::ZERO,
            Rewards::new(Amount::MAX, Amount::ZERO),
            Rewards::new(Amount::ZERO, Amount::MAX),
            Rewards::new(Amount::MAX, Amount::MAX),
        ] {
            let mut bytes = borsh::to_vec(&rewards).unwrap();
            assert_eq!(bytes.len(), 32);
            assert_eq!(borsh::from_slice::<Rewards>(&bytes).unwrap(), rewards);
            bytes.push(0);
            assert!(borsh::from_slice::<Rewards>(&bytes).is_err());
        }
    }

    #[test]
    fn rewards_json_is_strict() {
        let rewards = Rewards::new(Amount::new(1), Amount::MAX);
        let mut value = serde_json::to_value(rewards).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "accumulated_reward": "1",
                "accumulated_penalty": Amount::MAX.to_string(),
            })
        );
        assert_eq!(
            serde_json::from_value::<Rewards>(value.clone()).unwrap(),
            rewards
        );
        value["extra"] = serde_json::json!("0");
        assert!(serde_json::from_value::<Rewards>(value).is_err());
    }
}
