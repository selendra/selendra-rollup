//! [`GasReservation`]: the funds a transaction's fees reserved and how they settle, with the
//! amounts of the settlement ([`Settlement`]) and its outcome ([`SettleOutcome`]), and where the
//! tip goes ([`TipTo`]).
//!
//! The values here move tokens, so (like the reward types in
//! [`transaction`](crate::transaction)) they cannot be built or decoded outside the crate other
//! than through [`GasReservation::new`], which is for [`GasEnforcer`](super::GasEnforcer)
//! implementations. None of these compiles:
//!
//! ```compile_fail,E0451
//! use selendra_modules_api::Amount;
//! use selendra_modules_api::capabilities::Settlement;
//!
//! let _settlement = Settlement {
//!     token: None,
//!     charge: Amount::ZERO,
//!     refund: Amount::ZERO,
//!     tip: Amount::ZERO,
//!     base: Amount::ZERO,
//!     tip_sel: Amount::ZERO,
//!     base_sel: Amount::ZERO,
//!     sequencer_reward: selendra_modules_api::transaction::SequencerReward::ZERO,
//! };
//! ```
//!
//! ```compile_fail,E0451
//! use selendra_modules_api::capabilities::{FeePayer, GasReservation};
//! use selendra_modules_api::test_utils::TestSpec;
//! use selendra_modules_api::{Amount, ConversionRate};
//! use selendra_primitives::{Address, MultiAddressEvm};
//!
//! let _reservation = GasReservation::<TestSpec> {
//!     payer: FeePayer::Sponsorship {
//!         id: selendra_modules_api::SponsorshipId::new([0; 32]),
//!         sender: MultiAddressEvm::Standard(Address::new([1; 28])),
//!     },
//!     token: None,
//!     reserved: Amount::ZERO,
//!     rate: ConversionRate::ONE,
//!     funds: Amount::MAX,
//!     gas_price: selendra_modules_api::GasPrice::from([Amount::ZERO; 2]),
//! };
//! ```
//!
//! ```compile_fail,E0277
//! use selendra_modules_api::capabilities::SettleOutcome;
//!
//! let _outcome: SettleOutcome = serde_json::from_str("{}").unwrap();
//! ```
//!
//! An enforcer can only return the outcome its settlement computed
//! ([`Settlement::outcome`]), because `SettleOutcome::new` is private to the crate:
//!
//! ```compile_fail,E0624
//! use selendra_modules_api::capabilities::SettleOutcome;
//! use selendra_modules_api::transaction::SequencerReward;
//!
//! let _outcome = SettleOutcome::new(SequencerReward::ZERO);
//! ```
//!
//! ```compile_fail,E0277
//! use selendra_modules_api::capabilities::Settlement;
//!
//! let _settlement: Settlement = borsh::from_slice(&[0; 64]).unwrap();
//! ```

use crate::transaction::{SequencerReward, TransactionConsumption};
use crate::{Amount, ConversionRate, Gas, Spec, SponsorshipId, TokenId};

/// Where the tip of a settled reservation goes.
///
/// `Sequencer` is the registered path: the tip is the batch's sequencer's. `Payer` is the forced
/// (unregistered) path and proofs, where there is no sequencer to tip: the tip goes back to
/// whoever paid. (Upstream refunded the unregistered tip to `gas_refund_recipient`, which a
/// paymaster had set to itself; the sender must never receive a sponsor's tip.)
#[derive(Debug)]
pub enum TipTo<'a, S: Spec> {
    /// The sequencer of the batch (its rollup address, for a tip paid in a fee token).
    Sequencer(&'a S::Address),
    /// The payer: the tip is refunded with the rest.
    Payer,
}

impl<S: Spec> Clone for TipTo<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Spec> Copy for TipTo<'_, S> {}

/// Whose funds a [`GasReservation`] took: an account's, or a sponsorship's (held by the
/// sponsorship module, not by an address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeePayer<S: Spec> {
    /// An account paid: the sender, or the account the transaction's fee token was taken from.
    Account(S::Address),
    /// A sponsorship paid, for a transaction of `sender` (the resolved sender, an address
    /// override included): the one whose usage the sponsorship counted, and so the one its refund
    /// is counted for.
    Sponsorship {
        /// The sponsorship.
        id: SponsorshipId,
        /// The transaction's sender.
        sender: S::Address,
    },
}

/// The funds a transaction's fees reserved before it ran: who paid, in which token, how much,
/// at which rate and gas price, and the SEL credit its meter starts with.
///
/// Built by a [`GasEnforcer`](super::GasEnforcer) when it reserves the gas
/// ([`try_reserve_gas`](super::GasEnforcer::try_reserve_gas)), kept by the state transition
/// function while the transaction runs, and consumed once by
/// [`settle`](super::GasEnforcer::settle). Neither `Clone` nor `Copy`, and it has no serde or
/// borsh form, so an accidental second settlement is impossible. A deliberate copy, built with
/// [`new`](Self::new) from the getters, is the responsibility of the enforcer and the state
/// transition function: the holder of the `GasEnforcer` is trusted, as the callers of
/// `Bank::transfer_from` are.
///
/// Settle it on every path unless the state it was reserved on was reverted: a failed
/// pre-execution charge whose writes were kept (the reservation's too) still needs its
/// settlement, while one whose phase was reverted took no funds, so there is nothing to settle.
#[must_use = "settle the reservation unless the state it was reserved on was reverted"]
#[derive(Debug, PartialEq, Eq)]
pub struct GasReservation<S: Spec> {
    payer: FeePayer<S>,
    token: Option<TokenId>,
    reserved: Amount,
    rate: ConversionRate,
    funds: Amount,
    gas_price: <S::Gas as Gas>::Price,
}

impl<S: Spec> GasReservation<S> {
    /// A reservation of `reserved` base units of `token` (`None`: SEL) taken from `payer`, at
    /// `rate` (token units per SEL unit), checked against `gas_price`. The meter's funds are
    /// `rate.token_to_sel_floor(reserved)`: `None` if that overflows, and `None` if `token` is
    /// `None` (SEL) and `rate` is not [`ConversionRate::ONE`] (SEL is 1 to 1).
    ///
    /// For [`GasEnforcer`](super::GasEnforcer) implementations; the state transition function
    /// only gets one from `try_reserve_gas`.
    #[must_use]
    pub fn new(
        payer: FeePayer<S>,
        token: Option<TokenId>,
        reserved: Amount,
        rate: ConversionRate,
        gas_price: <S::Gas as Gas>::Price,
    ) -> Option<Self> {
        if token.is_none() && rate != ConversionRate::ONE {
            return None;
        }
        let funds = Amount::new(rate.token_to_sel_floor(reserved.get())?);
        Some(Self {
            payer,
            token,
            reserved,
            rate,
            funds,
            gas_price,
        })
    }

    /// Whose funds were taken.
    pub const fn payer(&self) -> &FeePayer<S> {
        &self.payer
    }

    /// The token reserved: `None` is SEL.
    pub const fn token(&self) -> Option<TokenId> {
        self.token
    }

    /// The amount reserved, in the token's base units.
    pub const fn reserved(&self) -> Amount {
        self.reserved
    }

    /// The token's rate in SEL ([`ConversionRate::ONE`] for SEL).
    pub const fn rate(&self) -> ConversionRate {
        self.rate
    }

    /// The gas price `try_reserve_gas` checked the transaction against: the meter's price.
    pub const fn gas_price(&self) -> <S::Gas as Gas>::Price {
        self.gas_price
    }

    /// The SEL credit the transaction's meter starts with: the reserved amount converted to SEL,
    /// rounded down.
    pub const fn funds(&self) -> Amount {
        self.funds
    }

    /// What `consumption` costs and who gets what, in the token. The cost is the SEL used (the
    /// base fee's value plus the tip) converted at the rate and rounded up; the tip is the SEL
    /// tip converted and rounded down, and the base share is the cost beyond the tip. Every
    /// rounding is against the payer.
    ///
    /// With `tip_to_sequencer` (the registered path) the tip is paid to the sequencer: the
    /// charge is the cost and the refund is the rest of the reservation. Without it
    /// ([`TipTo::Payer`]) the tip is zero and goes back to the payer: the charge is the base
    /// share only. Either way `refund + base + tip` is the amount reserved, and `charge`
    /// (`base + tip`) is at most that.
    ///
    /// `None` if `consumption` is not from a meter built on this reservation (the SEL used is
    /// not the funds minus the funds remaining), or on overflow (not for a consumption of a
    /// meter built on it).
    #[must_use]
    pub fn settlement(
        &self,
        consumption: &TransactionConsumption<S::Gas>,
        tip_to_sequencer: bool,
    ) -> Option<Settlement> {
        let base_sel = consumption.base_fee_value().amount();
        let tip_sel = consumption.priority_fee().amount();
        let used = base_sel.checked_add(tip_sel)?;
        let remaining = consumption.remaining_funds().amount();
        if self.funds.checked_sub(remaining)? != used {
            return None;
        }
        let cost = Amount::new(self.rate.sel_to_token_ceil(used.get())?);
        let tip_raw = Amount::new(self.rate.sel_to_token_floor(tip_sel.get())?);
        let base = cost.checked_sub(tip_raw)?;
        let (tip, refund) = if tip_to_sequencer {
            (tip_raw, self.reserved.checked_sub(cost)?)
        } else {
            (Amount::ZERO, self.reserved.checked_sub(base)?)
        };
        let sequencer_reward = if tip_to_sequencer && self.token.is_none() {
            consumption.priority_fee()
        } else {
            SequencerReward::ZERO
        };
        Some(Settlement {
            token: self.token,
            charge: base.checked_add(tip)?,
            refund,
            tip,
            base,
            tip_sel,
            base_sel,
            sequencer_reward,
        })
    }
}

/// How a [`GasReservation`] settles ([`GasReservation::settlement`]): the amounts in the
/// reservation's token, and the SEL values of the tip and base share.
///
/// `refund + base + tip` is the amount reserved, and `charge` is `base + tip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settlement {
    token: Option<TokenId>,
    charge: Amount,
    refund: Amount,
    tip: Amount,
    base: Amount,
    tip_sel: Amount,
    base_sel: Amount,
    sequencer_reward: SequencerReward,
}

impl Settlement {
    /// The token of the amounts: `None` is SEL.
    pub const fn token(&self) -> Option<TokenId> {
        self.token
    }

    /// What the payer actually pays, in the token: `base + tip`.
    pub const fn charge(&self) -> Amount {
        self.charge
    }

    /// What goes back to the payer, in the token.
    pub const fn refund(&self) -> Amount {
        self.refund
    }

    /// The sequencer's tip, in the token; zero with [`TipTo::Payer`] (the tip is refunded). For
    /// SEL with [`TipTo::Sequencer`] it is not paid at settle: it reaches the sequencer through
    /// [`Rewards`](super::Rewards) and `return_escrowed_funds_to_sequencer`, so it stays where
    /// that pays from. For a fee token it is paid to the sequencer at settle.
    pub const fn tip(&self) -> Amount {
        self.tip
    }

    /// The base share (what the prover or operator and the burn share), in the token.
    pub const fn base(&self) -> Amount {
        self.base
    }

    /// The tip's value in SEL: information for a fee-token settlement, never paid in SEL.
    pub const fn tip_sel(&self) -> Amount {
        self.tip_sel
    }

    /// The base fee's value in SEL: information for a fee-token settlement, never paid in SEL.
    pub const fn base_sel(&self) -> Amount {
        self.base_sel
    }

    /// What this settlement leaves for the batch: the SEL tip for [`TipTo::Sequencer`], zero
    /// otherwise (a fee-token tip is paid in the token to the sequencer at settle, and a
    /// [`TipTo::Payer`] tip is refunded). The only way to get a [`SettleOutcome`].
    pub const fn outcome(&self) -> SettleOutcome {
        SettleOutcome::new(self.sequencer_reward)
    }
}

/// What settling a reservation leaves for the batch: the SEL tip its [`Rewards`](super::Rewards)
/// accumulate.
///
/// A tip paid in a fee token goes to the sequencer in that token when the reservation settles,
/// so it is not in this reward (it cannot be netted against the SEL penalties).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleOutcome {
    sequencer_reward: SequencerReward,
}

impl SettleOutcome {
    /// An outcome with `sequencer_reward` (only [`Settlement::outcome`] builds one).
    pub(crate) const fn new(sequencer_reward: SequencerReward) -> Self {
        Self { sequencer_reward }
    }

    /// The SEL tip to accumulate into the batch's rewards (zero for a fee-token transaction).
    pub const fn sequencer_reward(&self) -> SequencerReward {
        self.sequencer_reward
    }
}

#[cfg(test)]
mod tests {
    use proptest::{prop_assert_eq, prop_assume};
    use selendra_primitives::{Address, MultiAddressEvm};
    use test_strategy::proptest;

    use super::*;
    use crate::test_utils::TestSpec;
    use crate::transaction::AuthenticatedTransactionData;
    use crate::{GasPrice, GasUnit, PriorityFeeBips, TxDetails};

    type S = TestSpec;

    fn payer() -> FeePayer<S> {
        FeePayer::Account(MultiAddressEvm::Standard(Address::new([1; 28])))
    }

    fn price(price: [u32; 2]) -> GasPrice<2> {
        GasPrice::from(price.map(|p| Amount::new(u128::from(p))))
    }

    /// A reservation at gas price `[1, 1]`.
    fn reservation(
        token: Option<TokenId>,
        reserved: u128,
        rate: ConversionRate,
    ) -> Option<GasReservation<S>> {
        GasReservation::<S>::new(payer(), token, Amount::new(reserved), rate, price([1, 1]))
    }

    fn tx(max_fee: u128) -> AuthenticatedTransactionData<S> {
        TxDetails {
            max_priority_fee_bips: PriorityFeeBips::ZERO,
            max_fee: Amount::new(max_fee),
            gas_limit: None,
            fee_token: None,
            fee_sponsorship: None,
            runtime_version: 0,
        }
        .into()
    }

    /// The consumption of a meter built on `reservation` after charging `gas` (a charge the
    /// meter refuses changes nothing, like a transaction that runs out of gas).
    fn consume(
        reservation: &GasReservation<S>,
        gas: [u32; 2],
        bips: u64,
    ) -> TransactionConsumption<GasUnit<2>> {
        let mut meter =
            tx(reservation.reserved().get()).gas_meter(reservation, GasUnit::from([u64::MAX; 2]));
        let _ = meter.charge_gas(GasUnit::from(gas.map(u64::from)));
        TransactionConsumption::from_meter(&meter, PriorityFeeBips(bips))
    }

    /// The invariants of a settlement, for both destinations of the tip.
    fn check_settlement(
        reservation: &GasReservation<S>,
        consumption: &TransactionConsumption<GasUnit<2>>,
        rate: ConversionRate,
        to_sequencer: bool,
    ) {
        let settlement = reservation.settlement(consumption, to_sequencer).unwrap();
        let reserved = reservation.reserved();
        assert!(settlement.charge() <= reserved);
        assert_eq!(
            settlement.base().checked_add(settlement.tip()),
            Some(settlement.charge())
        );
        assert_eq!(
            settlement.charge().checked_add(settlement.refund()),
            Some(reserved)
        );
        assert_eq!(settlement.token(), reservation.token());
        assert_eq!(settlement.tip_sel(), consumption.priority_fee().amount());
        assert_eq!(settlement.base_sel(), consumption.base_fee_value().amount());
        let used = settlement.tip_sel().get() + settlement.base_sel().get();
        let cost = rate.sel_to_token_ceil(used).unwrap();
        let tip_raw = rate.sel_to_token_floor(settlement.tip_sel().get()).unwrap();
        assert_eq!(settlement.base().get(), cost - tip_raw);
        if to_sequencer {
            assert_eq!(settlement.tip().get(), tip_raw);
            assert_eq!(settlement.charge().get(), cost);
            let expected = if reservation.token().is_none() {
                consumption.priority_fee()
            } else {
                SequencerReward::ZERO
            };
            assert_eq!(settlement.outcome().sequencer_reward(), expected);
        } else {
            assert_eq!(settlement.tip(), Amount::ZERO);
            assert_eq!(settlement.charge(), settlement.base());
            assert_eq!(
                settlement.outcome().sequencer_reward(),
                SequencerReward::ZERO
            );
        }
    }

    /// The settlement's amounts add up and favour the protocol: whatever the rate, the
    /// reservation, the price, the gas used, the priority fee and the tip's destination.
    #[proptest]
    fn settlement_adds_up(
        #[strategy(1u64..)] num: u64,
        #[strategy(1u64..)] den: u64,
        reserved: u64,
        gas: [u32; 2],
        bips: u16,
        to_sequencer: bool,
    ) {
        let rate = ConversionRate::new(u128::from(num), u128::from(den)).unwrap();
        let token = Some(TokenId::new([7; 32]));
        let reservation = reservation(token, u128::from(reserved), rate).unwrap();
        let consumption = consume(&reservation, gas, u64::from(bips));
        check_settlement(&reservation, &consumption, rate, to_sequencer);
    }

    /// The same at the top of the range: `u128` reservations and rates far from 1 in both
    /// directions (a reservation whose credit overflows is halved until it does not).
    #[proptest]
    fn settlement_adds_up_at_the_top_of_the_range(
        reserved: u128,
        #[strategy(1u128..)] num: u128,
        #[strategy(1u128..)] den: u128,
        gas: [u32; 2],
        bips: u16,
        to_sequencer: bool,
    ) {
        let rate = ConversionRate::new(num, den).unwrap();
        let token = Some(TokenId::new([7; 32]));
        // Halve the reservation until its credit does not overflow (zero never does), so no
        // input is rejected: `reservation_refuses_a_credit_that_overflows` covers the refusal.
        let mut reserved = reserved;
        let reservation = loop {
            if let Some(reservation) = reservation(token, reserved, rate) {
                break reservation;
            }
            reserved /= 2;
        };
        let consumption = consume(&reservation, gas, u64::from(bips));
        check_settlement(&reservation, &consumption, rate, to_sequencer);
    }

    /// A consumption of another meter (other funds) is not accepted.
    #[proptest]
    fn settlement_refuses_another_meter(
        #[strategy(1u64..)] num: u64,
        #[strategy(1u64..)] den: u64,
        reserved: u64,
        gas: [u32; 2],
        to_sequencer: bool,
    ) {
        let rate = ConversionRate::new(u128::from(num), u128::from(den)).unwrap();
        let token = Some(TokenId::new([7; 32]));
        let reservation = reservation(token, u128::from(reserved), rate).unwrap();
        let other =
            self::reservation(token, u128::from(reserved) + 1_000_000_000_000, rate).unwrap();
        // The two credits differ unless the rate rounds the extra 10^12 tokens to nothing, which
        // needs `num / den < 10^-12`; with `u64` terms that is a vanishing share of the inputs.
        prop_assume!(other.funds() != reservation.funds());
        let consumption = consume(&other, gas, 0);
        prop_assert_eq!(reservation.settlement(&consumption, to_sequencer), None);
    }

    /// SEL reproduces upstream: at `ONE` with `reserved = max_fee`, the meter's funds are
    /// `max_fee`, the charge is the base fee's value plus the tip, the refund is the funds the
    /// consumption leaves, the tip is the priority fee and the base share the base fee's value
    /// (with `Sequencer`; the outcome is the priority fee).
    #[proptest]
    fn sel_settlement_is_upstreams(reserved: u64, gas: [u32; 2], bips: u16) {
        let max_fee = Amount::new(u128::from(reserved));
        let reservation = reservation(None, u128::from(reserved), ConversionRate::ONE).unwrap();
        assert_eq!(reservation.funds(), max_fee);
        let consumption = consume(&reservation, gas, u64::from(bips));
        let settlement = reservation.settlement(&consumption, true).unwrap();
        let base = consumption.base_fee_value().amount();
        let tip = consumption.priority_fee().amount();
        assert_eq!(settlement.charge(), base.checked_add(tip).unwrap());
        assert_eq!(settlement.refund(), consumption.remaining_funds().amount());
        assert_eq!(settlement.tip(), tip);
        assert_eq!(settlement.base(), base);
        assert_eq!(
            settlement.outcome().sequencer_reward(),
            consumption.priority_fee()
        );
    }

    /// With `Payer` the tip goes back: the refund is the reservation less the base share.
    #[proptest]
    fn sel_settlement_to_the_payer_refunds_the_tip(reserved: u64, gas: [u32; 2], bips: u16) {
        let reservation = reservation(None, u128::from(reserved), ConversionRate::ONE).unwrap();
        let consumption = consume(&reservation, gas, u64::from(bips));
        let settlement = reservation.settlement(&consumption, false).unwrap();
        let base = consumption.base_fee_value().amount();
        let tip = consumption.priority_fee().amount();
        assert_eq!(settlement.tip(), Amount::ZERO);
        assert_eq!(settlement.charge(), base);
        assert_eq!(
            settlement.refund(),
            consumption
                .remaining_funds()
                .amount()
                .checked_add(tip)
                .unwrap()
        );
    }

    /// A rate that credits more than a `u128` has no reservation.
    #[test]
    fn reservation_refuses_a_credit_that_overflows() {
        let rate = ConversionRate::new(1, u128::MAX).unwrap();
        let token = Some(TokenId::new([7; 32]));
        assert!(reservation(token, 3, rate).is_none());
        assert!(reservation(token, 1, rate).is_some());
        assert!(reservation(None, u128::MAX, ConversionRate::ONE).is_some());
    }

    /// SEL has rate 1/1 (finding V5): another rate for `None` has no reservation.
    #[test]
    fn sel_reservation_refuses_a_rate_other_than_one() {
        let rate = ConversionRate::new(2, 1).unwrap();
        assert!(reservation(None, 100, rate).is_none());
        assert!(reservation(Some(TokenId::new([7; 32])), 100, rate).is_some());
        assert!(reservation(None, 100, ConversionRate::ONE).is_some());
    }

    #[test]
    fn reservation_getters_and_known_settlement() {
        // 3 tokens per 2 SEL units; 100 tokens reserved is 66 SEL units of funds.
        let rate = ConversionRate::new(3, 2).unwrap();
        let token = TokenId::new([7; 32]);
        let reservation = reservation(Some(token), 100, rate).unwrap();
        assert_eq!(reservation.payer(), &payer());
        assert_eq!(reservation.token(), Some(token));
        assert_eq!(reservation.reserved(), Amount::new(100));
        assert_eq!(reservation.rate(), rate);
        assert_eq!(reservation.funds(), Amount::new(66));
        assert_eq!(reservation.gas_price(), price([1, 1]));
        // Gas 10 + 20 at price 1 is 30 SEL units; a 10% tip is 3 of them, taken from the
        // funds left.
        let consumption = consume(&reservation, [10, 20], 1_000);
        let settlement = reservation.settlement(&consumption, true).unwrap();
        assert_eq!(settlement.base_sel(), Amount::new(30));
        assert_eq!(settlement.tip_sel(), Amount::new(3));
        // 33 SEL units used = ceil(33 * 3 / 2) = 50 tokens; the tip floor(3 * 3 / 2) = 4.
        assert_eq!(settlement.charge(), Amount::new(50));
        assert_eq!(settlement.refund(), Amount::new(50));
        assert_eq!(settlement.tip(), Amount::new(4));
        assert_eq!(settlement.base(), Amount::new(46));
        // A fee-token tip is not in the outcome (it is paid in the token).
        assert_eq!(
            settlement.outcome().sequencer_reward(),
            SequencerReward::ZERO
        );

        // To the payer: no tip, the 4 tokens come back.
        let settlement = reservation.settlement(&consumption, false).unwrap();
        assert_eq!(settlement.tip(), Amount::ZERO);
        assert_eq!(settlement.base(), Amount::new(46));
        assert_eq!(settlement.charge(), Amount::new(46));
        assert_eq!(settlement.refund(), Amount::new(54));
    }

    #[test]
    fn settle_outcome_getter() {
        let reservation = reservation(None, 100, ConversionRate::ONE).unwrap();
        let consumption = consume(&reservation, [10, 10], 1_000);
        let outcome = reservation
            .settlement(&consumption, true)
            .unwrap()
            .outcome();
        assert_eq!(outcome.sequencer_reward(), consumption.priority_fee());
        assert_eq!(
            SettleOutcome::new(SequencerReward::ZERO).sequencer_reward(),
            SequencerReward::ZERO
        );
    }
}
