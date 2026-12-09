//! Registration and deposits: the bond moves, the DA-address binding (P6-17), the bank's cause
//! kept (P5-58), gas.
//!
//! Upstream's `registration_mechanism.rs` (`sov-sequencer-registry/tests/integration`, 42d8e5c)
//! runs every case through the STF (batches, a transaction runner); the parts that test the module
//! alone are ported here: `test_new_sequencer_registration` (`register_moves_the_bond`; upstream
//! registered the sequencer inside the default sequencer's batch, which P6-17 forbids: the new
//! sequencer posts its own), `test_registration_bond_too_small`
//! (`register_bond_below_minimum_is_rejected`), `test_registration_not_enough_funds`
//! (`register_with_too_little_keeps_the_bank_error`), `test_registration_second_time`
//! (`register_twice_is_rejected`), `test_deposit_resets_balance_state`
//! (`deposit_cancels_a_pending_withdrawal`), `test_balance_increase_fails_if_insufficient_funds`
//! (`deposit_without_funds_keeps_the_bank_error`) and
//! `test_balance_increase_fails_for_unknown_sequencer`
//! (`deposit_by_another_sender_or_to_an_unknown_address_is_rejected`). Phase 8's (batches and the
//! STF): `test_default_sequencer`, `test_non_registered_sequencer_cannot_send_batches`
//! (`docs/provenance.md`).

mod common;

use common::*;
use selendra_modules_api::{GAS_DIMENSIONS, Gas, Spec};
use selendra_sequencer_registry::{BalanceState, CallMessage, SequencerRegistryError};
use selendra_state::metered::{PhaseOutcome, RevertReason, StateAccessError};

/// The bond moves from the sender to the registry's account, the stake is written (active, the
/// sender its rollup address), the supply is unchanged.
#[test]
fn register_moves_the_bond() {
    let mut runner = runner();
    register(&mut runner, U, 5, 600).expect_committed();
    assert_eq!(balance(&mut runner, user(U)), 10_000 - 600);
    assert_eq!(held(&mut runner), GENESIS_BOND + 600);
    assert_eq!(known(&mut runner, 5), Some(active(addr(U), 600)));
    assert_eq!(supply(&mut runner), SUPPLY);
    runner.query(|rt, state| {
        let registry = &rt.sequencer_registry;
        assert!(registry.is_sender_known(&da(5), state).unwrap());
        assert_eq!(
            registry.sender_balance(&da(5), state).unwrap(),
            Some(amount(600))
        );
        assert_eq!(
            registry.sequencer_address(&da(5), state).unwrap(),
            Some(addr(U))
        );
        assert_eq!(registry.is_sender_allowed(&da(5), state), Ok(()));
        // Not the preferred one.
        assert_eq!(
            registry.preferred_sequencer(state).unwrap(),
            Some((da(0), addr(SEQ)))
        );
    });
}

#[cfg(feature = "native")]
#[test]
fn register_emits_registered() {
    use selendra_sequencer_registry::Event;
    let mut runner = runner();
    let result = register(&mut runner, U, 5, 600).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::Registered {
            sequencer: addr(U),
            amount: amount(600)
        }]
    );
}

/// P6-17: `da_address` must be the DA address of the blob that carries the call. Upstream took
/// any address, so anyone could register someone else's DA address with their own rollup address
/// and bond. Fails without the check: the call below would register `da(6)` for `U`.
#[test]
fn register_requires_own_da_address() {
    let mut runner = runner();
    let before = (balance(&mut runner, user(U)), held(&mut runner));
    // `U` posts in the blob of `da(5)` and names `da(6)`.
    let result = call(
        &mut runner,
        U,
        5,
        CallMessage::Register {
            da_address: da(6),
            amount: amount(600),
        },
    );
    assert_rejected(
        &result,
        SequencerRegistryError::DaAddressNotSender {
            da_address: da(6).to_string(),
            blob_sender: da(5).to_string(),
        },
    );
    assert_eq!(known(&mut runner, 6), None);
    assert_eq!(known(&mut runner, 5), None);
    assert_eq!((balance(&mut runner, user(U)), held(&mut runner)), before);
    // The owner of `da(6)` registers it in its own blob, as nobody squatted it.
    register(&mut runner, V, 6, 700).expect_committed();
    assert_eq!(known(&mut runner, 6), Some(active(addr(V), 700)));
}

#[test]
fn register_twice_is_rejected() {
    let mut runner = runner();
    register(&mut runner, U, 5, 600).expect_committed();
    let before = (balance(&mut runner, user(V)), held(&mut runner));
    // Registered again, by another rollup address, in the same DA address's blob.
    let result = register(&mut runner, V, 5, 700);
    assert_rejected(
        &result,
        SequencerRegistryError::AlreadyRegistered {
            da_address: da(5).to_string(),
            address: addr(U).to_string(),
        },
    );
    assert_eq!((balance(&mut runner, user(V)), held(&mut runner)), before);
    assert_eq!(known(&mut runner, 5), Some(active(addr(U), 600)));
    // The genesis sequencer too.
    let result = register(&mut runner, V, 0, 700);
    assert_eq!(code(&result), "already_registered");
}

/// The bond must be at least the minimum: the minimum itself passes, one less does not.
#[test]
fn register_bond_below_minimum_is_rejected() {
    let mut runner = runner();
    let result = register(&mut runner, U, 5, MINIMUM_BOND - 1);
    assert_rejected(
        &result,
        SequencerRegistryError::BondTooSmall {
            amount: amount(MINIMUM_BOND - 1),
            minimum_bond: amount(MINIMUM_BOND),
        },
    );
    assert_eq!(known(&mut runner, 5), None);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
    register(&mut runner, U, 5, MINIMUM_BOND).expect_committed();
    assert_eq!(stake(&mut runner, 5), Some(MINIMUM_BOND));
}

/// Without the funds the bank's error stays inside (`InsufficientBalance`, with the holder and the
/// amounts): upstream reported every transfer failure as "insufficient funds" (P5-58).
#[test]
fn register_with_too_little_keeps_the_bank_error() {
    let mut runner = runner();
    let result = register(&mut runner, U, 5, 10_001);
    assert_rejected(&result, insufficient(user(U), 10_000, 10_001));
    let detail = rejected(&result);
    assert_eq!(detail["error_code"], "bank");
    assert_eq!(detail["error"]["error_code"], "insufficient_balance");
    assert_eq!(known(&mut runner, 5), None);
    assert_eq!(balance(&mut runner, user(U)), 10_000);
    assert_eq!(held(&mut runner), GENESIS_BOND);
}

/// A gas limit that runs out in the call makes it fail out of gas (a failed state access poisons
/// the phase), not with a registry error. The limit is what a call that fails just before the bond
/// transfer (a bond below the minimum) uses; with its own gas the call commits.
///
/// This does not guard the P5-58 mapping of a bank access error to `State`: the outcome is
/// poisoned whichever error `register` returns. That mapping is pinned by
/// `register_maps_a_failed_bank_access_to_state` (in-crate `tests.rs`).
#[test]
fn register_out_of_gas_is_out_of_gas() {
    let rejected_early = register(&mut runner(), U, 5, MINIMUM_BOND - 1);
    assert_eq!(code(&rejected_early), "bond_too_small");
    let used: [u64; GAS_DIMENSIONS] = rejected_early.gas_used.into();

    let mut tight = runner();
    tight.set_gas(
        <S as Spec>::Gas::from(used),
        <<S as Spec>::Gas as Gas>::Price::from([amount(1); GAS_DIMENSIONS]),
    );
    let result = register(&mut tight, U, 5, 600);
    assert!(
        matches!(
            result.outcome,
            PhaseOutcome::Reverted(RevertReason::Poisoned(StateAccessError::OutOfGas { .. }))
        ),
        "{:?}",
        result.outcome
    );
    // Reads need gas too: the reads below have plenty.
    tight.set_gas(
        <S as Spec>::Gas::from([Runner::DEFAULT_GAS_LIMIT; GAS_DIMENSIONS]),
        <<S as Spec>::Gas as Gas>::Price::from([amount(1); GAS_DIMENSIONS]),
    );
    assert_eq!(known(&mut tight, 5), None);
    assert_eq!(balance(&mut tight, user(U)), 10_000);
    assert_eq!(held(&mut tight), GENESIS_BOND);

    // With plenty of gas the same call commits.
    register(&mut runner(), U, 5, 600).expect_committed();
}

/// The forced path runs a `Register` under `max_forced_tx_gas`, at least
/// `MIN_MAX_FORCED_TX_GAS`: the call itself uses at most half of that floor in every dimension
/// (the other half is for authentication and pre-execution; Phase 8's forced-path test measures
/// the whole).
#[test]
fn register_fits_in_the_forced_gas_floor() {
    let result = register(&mut runner(), U, 5, 600).expect_committed();
    let used: [u64; GAS_DIMENSIONS] = result.gas_used.into();
    for (dimension, (used, floor)) in used
        .into_iter()
        .zip(selendra_fee_params::MIN_MAX_FORCED_TX_GAS)
        .enumerate()
    {
        assert!(
            used <= floor / 2,
            "dimension {dimension}: {used} gas, more than half of {floor}"
        );
        assert!(used > 0, "dimension {dimension}: no gas used");
    }
}

/// The stake grows by the deposit, which `SEQ` pays from its own balance.
#[test]
fn deposit_adds_to_the_stake() {
    let mut runner = runner();
    call(
        &mut runner,
        SEQ,
        0,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(200),
        },
    )
    .expect_committed();
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND + 200));
    assert_eq!(balance(&mut runner, user(SEQ)), 1500 - GENESIS_BOND - 200);
    assert_eq!(held(&mut runner), GENESIS_BOND + 200);
    assert_eq!(supply(&mut runner), SUPPLY);
}

#[cfg(feature = "native")]
#[test]
fn deposit_emits_deposited() {
    use selendra_sequencer_registry::Event;
    let mut runner = runner();
    let result = call(
        &mut runner,
        SEQ,
        0,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(200),
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::Deposited {
            sequencer: addr(SEQ),
            amount: amount(200)
        }]
    );
}

#[test]
fn deposit_by_another_sender_or_to_an_unknown_address_is_rejected() {
    let mut runner = runner();
    let deposit = |da_address: u8| CallMessage::Deposit {
        da_address: da(da_address),
        amount: amount(10),
    };
    // `U` is not the rollup address of `da(0)`.
    let result = call(&mut runner, U, 0, deposit(0));
    assert_rejected(
        &result,
        SequencerRegistryError::SenderMismatch {
            sender: addr(U).to_string(),
            registered: addr(SEQ).to_string(),
        },
    );
    // Nobody registered `da(9)`.
    let result = call(&mut runner, U, 0, deposit(9));
    assert_rejected(
        &result,
        SequencerRegistryError::NotRegistered {
            da_address: da(9).to_string(),
        },
    );
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND));
    assert_eq!(balance(&mut runner, user(U)), 10_000);
}

/// A deposit without the funds keeps the bank's error and changes nothing.
#[test]
fn deposit_without_funds_keeps_the_bank_error() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        SEQ,
        0,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(501),
        },
    );
    assert_rejected(&result, insufficient(user(SEQ), 500, 501));
    assert_eq!(stake(&mut runner, 0), Some(GENESIS_BOND));
    assert_eq!(balance(&mut runner, user(SEQ)), 500);
}

/// A deposit re-activates a sequencer whose withdrawal is pending (upstream's), cancelling it.
#[test]
fn deposit_cancels_a_pending_withdrawal() {
    let mut runner = runner();
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::InitiateWithdrawal { da_address: da(0) },
    )
    .expect_committed();
    assert!(matches!(
        known(&mut runner, 0).unwrap().balance_state,
        BalanceState::PendingWithdrawal { .. }
    ));
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(1),
        },
    )
    .expect_committed();
    assert_eq!(
        known(&mut runner, 0),
        Some(active(addr(SEQ), GENESIS_BOND + 1))
    );
    // A withdrawal can start again.
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::InitiateWithdrawal { da_address: da(0) },
    )
    .expect_committed();
}

/// A deposit of zero re-activates a sequencer whose withdrawal is pending, and the minimum bond
/// is not checked (WA finding C1-F2, upstream's behaviour).
#[test]
fn deposit_of_zero_cancels_a_pending_withdrawal() {
    let mut runner = runner();
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::InitiateWithdrawal { da_address: da(0) },
    )
    .expect_committed();
    call(
        &mut runner,
        SEQ,
        7,
        CallMessage::Deposit {
            da_address: da(0),
            amount: amount(0),
        },
    )
    .expect_committed();
    assert_eq!(known(&mut runner, 0), Some(active(addr(SEQ), GENESIS_BOND)));
}
