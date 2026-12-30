//! In-crate tests: what no call or runner can reach: a height near `u64::MAX`, and corrupt state
//! the hook and the calls must survive.

use selendra_bank::{Bank, BankConfig};
use selendra_governance::{Activation, Governance, GovernanceConfig, ScheduleError};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::test_utils::{TestRunner, TestSpec, context, standard_address};
use selendra_modules_api::{
    Amount, DispatchCall, Genesis, Hooks, MessageCodec, OperatingMode, Spec,
};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_state::{BorshCodec, Prefix, StateValue};

use crate::call::check_lead;
use crate::{MIN_MODE_SWITCH_LEAD, OperatingModeError, OperatingModeModule, SwitchOutcome};

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    prover_incentives: ProverIncentives<S>,
    operating_mode: OperatingModeModule<S>,
}

fn addr(byte: u8) -> <S as Spec>::Address {
    standard_address::<S>(byte)
}

/// The prover incentives module's `bonded_prover_count` (discriminant 8, item 8), which its
/// readers do not let a test write.
fn count_item() -> StateValue<u32> {
    StateValue::with_codec(Prefix::new(8, 8), BorshCodec)
}

fn h(height: u64) -> RollupHeight {
    RollupHeight::new(height)
}

/// Governance admin 1; user 2 holds 1500 and bonds 1000 as the prover.
fn runner() -> TestRunner<S, Rt<S>> {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(1) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(2), Amount::new(1500))],
            tokens: Vec::new(),
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: Amount::new(500),
            initial_provers: vec![(addr(2), Amount::new(1000))],
        },
        operating_mode: (),
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

/// The lead check: the height plus the lead does not fit a `u64` near the end (`NoHeightLeft`,
/// not an overflow); exactly the earliest height passes and one less is `TooEarly`.
#[test]
fn the_lead_near_the_end_of_the_heights() {
    let last_fit = u64::MAX - MIN_MODE_SWITCH_LEAD;
    assert_eq!(check_lead(h(last_fit), h(u64::MAX)), Ok(()));
    assert_eq!(
        check_lead(h(last_fit), h(u64::MAX - 1)),
        Err(ScheduleError::TooEarly {
            at: u64::MAX - 1,
            earliest: u64::MAX
        })
    );
    for height in [last_fit + 1, u64::MAX] {
        assert_eq!(
            check_lead(h(height), h(u64::MAX)),
            Err(ScheduleError::NoHeightLeft { height })
        );
    }
}

/// Sets a switch due at the next block, with the count `count` (`None`: missing), runs the hook
/// by starting the next block, and returns the state after.
fn hook_with_count(
    count: Option<u32>,
) -> (
    OperatingMode,
    Option<Activation<OperatingMode>>,
    Option<SwitchOutcome>,
) {
    let mut runner = runner();
    let due = runner.height().get() + 1;
    runner
        .transact(|rt, state| -> Result<(), ()> {
            rt.operating_mode
                .pending
                .set(
                    &Activation {
                        at: h(due),
                        value: OperatingMode::Zk,
                    },
                    state,
                )
                .map_err(|_| ())?;
            match count {
                Some(count) => count_item().set(&count, state).map_err(|_| ()),
                None => count_item().delete(state).map_err(|_| ()),
            }
        })
        .unwrap();
    runner.next_block();
    runner.query(|rt, state| {
        (
            rt.operating_mode.mode(state).unwrap(),
            rt.operating_mode.pending_switch(state).unwrap(),
            rt.operating_mode.last_outcome(state).unwrap(),
        )
    })
}

/// A missing count counts as no prover: the hook drops the switch and never panics.
#[test]
fn the_hook_counts_a_missing_count_as_no_prover() {
    let (mode, pending, outcome) = hook_with_count(None);
    assert_eq!(mode, OperatingMode::Operator);
    assert_eq!(pending, None);
    assert_eq!(
        outcome,
        Some(SwitchOutcome::Aborted {
            at: h(2),
            mode: OperatingMode::Zk
        })
    );
    // Counts of zero and of one, for contrast.
    assert_eq!(hook_with_count(Some(0)).0, OperatingMode::Operator);
    assert_eq!(hook_with_count(Some(1)).0, OperatingMode::Zk);
}

/// A missing mode (genesis sets it) is an error for the reader and for `ScheduleSwitch`, not a
/// panic; nothing is written.
#[test]
fn a_missing_mode_is_an_error() {
    let mut runner = runner();
    let (read, scheduled, pending) = runner.query(|rt, state| {
        rt.operating_mode.mode.delete(state).unwrap();
        let read = rt.operating_mode.mode(state);
        let scheduled = rt
            .operating_mode
            .schedule_switch(h(10_000), &context::<S>(addr(1)), state);
        (
            read,
            scheduled,
            rt.operating_mode.pending_switch(state).unwrap(),
        )
    });
    assert_eq!(read, Err(OperatingModeError::ModeUnset));
    assert_eq!(scheduled, Err(OperatingModeError::ModeUnset));
    assert_eq!(pending, None);
}

/// A missing prover count in a call is `prover_incentives`, not a panic or "no prover".
#[test]
fn a_missing_count_in_a_call_is_an_error() {
    let mut runner = runner();
    let (scheduled, pending) = runner.query(|rt, state| {
        count_item().delete(state).unwrap();
        let scheduled = rt
            .operating_mode
            .schedule_switch(h(10_000), &context::<S>(addr(1)), state);
        (scheduled, rt.operating_mode.pending_switch(state).unwrap())
    });
    assert!(
        matches!(scheduled, Err(OperatingModeError::ProverIncentives { .. })),
        "{scheduled:?}"
    );
    assert_eq!(pending, None);
}
