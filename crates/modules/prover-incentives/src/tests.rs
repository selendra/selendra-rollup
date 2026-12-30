//! In-crate tests: what no call can reach, because it needs state the module never writes (a
//! bond near `Amount::MAX`, a missing count or minimum, a count at the limit), or a private item
//! (the error mapping).

use selendra_bank::{Bank, BankConfig, BankError, GAS_TOKEN_ID, TokenHolder};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::SlotNumber;
use selendra_modules_api::test_utils::{TestRunner, TestSpec, context, standard_address};
use selendra_modules_api::{Amount, DispatchCall, Gas, Genesis, Hooks, MessageCodec, Spec};

use crate::{ProverIncentives, ProverIncentivesConfig, ProverIncentivesError};

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    prover_incentives: ProverIncentives<S>,
}

type Address = <S as Spec>::Address;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

/// Governance admin 1; SEL: user 1 holds 1500 and bonds 1000 as the prover, user 2 holds 5000.
/// The minimum bond is 500.
fn runner() -> TestRunner<S, Rt<S>> {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(1) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(1), Amount::new(1500)), (addr(2), Amount::new(5000))],
            tokens: Vec::new(),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: Amount::new(500),
            initial_provers: vec![(addr(1), Amount::new(1000))],
        },
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

/// A missing minimum bond or count (genesis sets them) is an error and not a panic, for the
/// readers and for the calls; nothing is written.
#[test]
fn missing_count_and_minimum_are_errors() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let provers = &mut rt.prover_incentives;
        let before = rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap();

        provers.minimum_bond.delete(state).unwrap();
        assert_eq!(
            provers.minimum_bond(state),
            Err(ProverIncentivesError::MinimumBondUnset)
        );
        assert_eq!(
            provers.register(Amount::new(600), &context::<S>(addr(2)), state),
            Err(ProverIncentivesError::MinimumBondUnset)
        );

        provers.minimum_bond.set(&Amount::new(500), state).unwrap();
        provers.bonded_prover_count.delete(state).unwrap();
        assert_eq!(
            provers.bonded_prover_count(state),
            Err(ProverIncentivesError::ProverCountUnset)
        );
        assert_eq!(
            provers.register(Amount::new(600), &context::<S>(addr(2)), state),
            Err(ProverIncentivesError::ProverCountUnset)
        );
        assert_eq!(
            provers.exit(&context::<S>(addr(1)), state),
            Err(ProverIncentivesError::ProverCountUnset)
        );
        assert_eq!(provers.bond_of(&addr(2), state), Ok(None));
        assert_eq!(
            provers.bond_of(&addr(1), state),
            Ok(Some(Amount::new(1000)))
        );
        assert_eq!(
            rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap(),
            before
        );
    });
}

/// A bond with a count of zero (corrupt state) makes `Exit` an error, not a panic or a wrapped
/// count; nothing is paid or deleted.
#[test]
fn count_underflow_is_an_error() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let provers = &mut rt.prover_incentives;
        provers.bonded_prover_count.set(&0, state).unwrap();
        assert_eq!(
            provers.exit(&context::<S>(addr(1)), state),
            Err(ProverIncentivesError::ProverCountUnderflow)
        );
        assert_eq!(
            provers.bond_of(&addr(1), state),
            Ok(Some(Amount::new(1000)))
        );
        assert_eq!(
            rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(500)
        );
    });
}

/// One more prover than the count's type holds is an error; nothing is written.
#[test]
fn count_overflow_is_an_error() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let provers = &mut rt.prover_incentives;
        provers.bonded_prover_count.set(&u32::MAX, state).unwrap();
        assert_eq!(
            provers.register(Amount::new(600), &context::<S>(addr(2)), state),
            Err(ProverIncentivesError::ProverCountOverflow)
        );
        assert_eq!(provers.bond_of(&addr(2), state), Ok(None));
        assert_eq!(
            rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(5000)
        );
    });
}

/// A deposit that would overflow the bond is `BondOverflow` (no call reaches it: the bonds sum to
/// at most the supply, which fits); nothing is written.
#[test]
fn deposit_overflow_is_rejected() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let provers = &mut rt.prover_incentives;
        provers
            .bonded_provers
            .set(&addr(1), &Amount::new(u128::MAX - 10), state)
            .unwrap();
        assert_eq!(
            provers.deposit(Amount::new(11), &context::<S>(addr(1)), state),
            Err(ProverIncentivesError::BondOverflow {
                prover: addr(1).to_string(),
                bond: Amount::new(u128::MAX - 10),
                amount: Amount::new(11),
            })
        );
        assert_eq!(
            rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(500)
        );
        // At the limit it works.
        assert_eq!(
            provers.deposit(Amount::new(10), &context::<S>(addr(1)), state),
            Ok(())
        );
        assert_eq!(
            provers.bond_of(&addr(1), state),
            Ok(Some(Amount::new(u128::MAX)))
        );
    });
}

/// A failed state access stays a state error, the bank's other errors keep their cause (P5-58).
#[test]
fn a_bank_state_error_stays_a_state_error() {
    let out_of_gas = BankError::State {
        message: "out of gas".to_owned(),
    };
    assert_eq!(
        ProverIncentivesError::from_bank(out_of_gas),
        ProverIncentivesError::State {
            message: "out of gas".to_owned()
        }
    );
    let cause = BankError::EmptyNameOrSymbol;
    assert_eq!(
        ProverIncentivesError::from_bank(cause.clone()),
        ProverIncentivesError::Bank { error: cause }
    );
}

/// P5-58: a failed state access inside the bond transfer (here: out of gas) is `State` in
/// `register`'s result, not a `Bank` error wrapping it. The gas limit is what a call that fails
/// just before the transfer (a bond below the minimum) uses, so the transfer's first access runs
/// out. Fails if `register` mapped the bank error without `from_bank`.
#[test]
fn register_maps_a_failed_bank_access_to_state() {
    let mut runner = runner();
    let early = runner.call_module::<ProverIncentives<S>>(
        crate::CallMessage::Register {
            amount: Amount::new(499),
        },
        &context::<S>(addr(2)),
    );
    let used: [u64; 2] = early.gas_used.into();
    runner.set_gas(
        <S as Spec>::Gas::from(used),
        <<S as Spec>::Gas as Gas>::Price::from([Amount::new(1); 2]),
    );
    let result = runner.query(|rt, state| {
        rt.prover_incentives
            .register(Amount::new(600), &context::<S>(addr(2)), state)
    });
    assert!(
        matches!(result, Err(ProverIncentivesError::State { .. })),
        "{result:?}"
    );
}

/// S11b: `record_slot_income` records the reward pool's income at the end of each slot; slot 0's
/// is 0, and an unrecorded slot has none.
#[test]
fn record_slot_income_keeps_the_running_total() {
    let mut runner = runner();
    runner.with_block_state(|rt, state| {
        let provers = &mut rt.prover_incentives;
        let slot = SlotNumber::new;
        provers.record_slot_income(slot(1), state).unwrap();
        provers
            .add_reward_pool_income(Amount::new(7), state)
            .unwrap();
        provers
            .add_reward_pool_income(Amount::new(5), state)
            .unwrap();
        provers.record_slot_income(slot(2), state).unwrap();
        provers.record_slot_income(slot(3), state).unwrap();
        for (at, income) in [
            (0, Some(0)),
            (1, Some(0)),
            (2, Some(12)),
            (3, Some(12)),
            (4, None),
        ] {
            assert_eq!(
                provers.income_through(slot(at), state).unwrap(),
                income.map(Amount::new),
                "slot {at}"
            );
        }
        assert_eq!(
            provers.add_reward_pool_income(Amount::MAX, state),
            Err(ProverIncentivesError::RewardPoolIncomeOverflow)
        );
        assert_eq!(provers.reward_pool_income(state), Ok(Amount::new(12)));
        assert_eq!(provers.last_claimed_reward(state), Ok(SlotNumber::GENESIS));
    });
}
