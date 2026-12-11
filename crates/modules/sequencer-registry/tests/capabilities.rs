//! The functions Phase 8's capabilities call: the stake and escrow of a sequencer's blobs,
//! rewards, slashing. Error cases run inside one working set and read the state back there, which
//! shows that nothing was written before the error.
//!
//! Upstream's `reward_mechanism.rs` (42d8e5c) runs every case through the STF and the gas enforcer
//! (`test_reward_sequencer_max_fee_high_enough` and `_not_high_enough`,
//! `test_reward_sequencer_registry`, `test_penalize_sequencer`,
//! `test_authentication_out_of_gas_error`): Phase 8's (`docs/provenance.md`). The module-level
//! parts are tested here with the functions called directly: `add_to_stake_adds_to_the_stake`
//! (the reward), `slash_burns_the_stake` (the penalty), and for cc4758a's rewards of slashed
//! sequencers `add_to_stake_for_a_slashed_sequencer_is_an_error`, and for what Phase 8 burns later
//! `absorb_unregistered_escrow_takes_what_add_to_stake_takes`. In-crate (`tests.rs`): the
//! stake overflows, which need state no call can reach.

mod common;

use common::*;
use selendra_bank::{BankError, Coins, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::WorkingSet;
use selendra_sequencer_registry::{AddToStakeError, NotAllowed, SequencerRegistryError};

fn holder(byte: u8) -> DerivedHolder {
    DerivedHolder::new([byte; 32])
}

fn bank_account() -> TokenHolder<S> {
    selendra_bank::Bank::<S>::default().module_account()
}

/// A runner where `U` registered `da(5)` with 600: the registry holds 1600 (1000 + 600).
fn with_u() -> Runner {
    let mut runner = runner();
    register(&mut runner, U, 5, 600).expect_committed();
    runner
}

/// What the capability functions may change: the stakes of `da(0)` and `da(5)`, the SEL of the
/// registry's account, `V`, the bank's module account, the supply, the escrow of `holder(1)` and
/// `holder(2)`, and the preferred sequencer.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    stakes: [Option<u128>; 2],
    registry: u128,
    v: u128,
    bank_account: u128,
    supply: u128,
    escrow: [Option<u128>; 2],
    preferred: Option<Da>,
}

fn snapshot(rt: &Rt<S>, state: &mut WorkingSet<S>) -> Snapshot {
    let registry = &rt.sequencer_registry;
    let sel = |holder: TokenHolder<S>, state: &mut WorkingSet<S>| {
        rt.bank
            .balance_of(holder, &GAS_TOKEN_ID, state)
            .unwrap()
            .get()
    };
    Snapshot {
        stakes: [0, 5].map(|byte| {
            registry
                .sender_balance(&da(byte), state)
                .unwrap()
                .map(|a| a.get())
        }),
        registry: sel(registry_account(), state),
        v: sel(user(V), state),
        bank_account: sel(bank_account(), state),
        supply: rt
            .bank
            .total_supply(&GAS_TOKEN_ID, state)
            .unwrap()
            .unwrap()
            .get(),
        escrow: [1, 2].map(|byte| {
            registry
                .escrowed(&holder(byte), state)
                .unwrap()
                .map(|a| a.get())
        }),
        preferred: registry
            .preferred_sequencer(state)
            .unwrap()
            .map(|(da, _)| da),
    }
}

fn snap(runner: &mut Runner) -> Snapshot {
    runner.query(|rt, state| snapshot(rt, state))
}

/// Runs `f` (a capability function that must fail) and checks that it changed nothing.
#[track_caller]
fn fails_cleanly<E: std::fmt::Debug + PartialEq>(
    runner: &mut Runner,
    expected: E,
    f: impl FnOnce(&mut Rt<S>, &mut WorkingSet<S>) -> Result<(), E>,
) {
    runner.query(|rt, state| {
        let before = snapshot(rt, state);
        assert_eq!(f(rt, state), Err(expected));
        assert_eq!(snapshot(rt, state), before, "the failed call wrote");
    });
}

fn not_registered(byte: u8) -> SequencerRegistryError {
    SequencerRegistryError::NotRegistered {
        da_address: da(byte).to_string(),
    }
}

fn start_withdrawal(runner: &mut Runner, target: u8) {
    call(
        runner,
        if target == 0 { SEQ } else { U },
        7,
        selendra_sequencer_registry::CallMessage::InitiateWithdrawal {
            da_address: da(target),
        },
    )
    .expect_committed();
}

// -------------------------------------------------------------------------------------------
// remove_part_of_the_stake

#[test]
fn remove_part_of_the_stake_pays_the_beneficiary() {
    let mut runner = with_u();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .remove_part_of_the_stake(&da(5), amount(100), user(V), state)
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.stakes, [Some(GENESIS_BOND), Some(500)]);
    assert_eq!(after.registry, before.registry - 100);
    assert_eq!(after.v, before.v + 100);
    assert_eq!(after.supply, before.supply);
    // The whole stake, down to zero, is allowed.
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .remove_part_of_the_stake(&da(5), amount(500), user(V), state)
        })
        .unwrap();
    assert_eq!(snap(&mut runner).stakes[1], Some(0));
}

#[test]
fn remove_part_of_the_stake_errors_write_nothing() {
    let mut runner = with_u();
    fails_cleanly(&mut runner, not_registered(9), |rt, state| {
        rt.sequencer_registry
            .remove_part_of_the_stake(&da(9), amount(1), user(V), state)
    });
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::StakeTooLow {
            da_address: da(5).to_string(),
            stake: amount(600),
            amount: amount(601),
        },
        |rt, state| {
            rt.sequencer_registry
                .remove_part_of_the_stake(&da(5), amount(601), user(V), state)
        },
    );
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::RegistryAccountAsHolder,
        |rt, state| {
            rt.sequencer_registry.remove_part_of_the_stake(
                &da(5),
                amount(1),
                registry_account(),
                state,
            )
        },
    );
    start_withdrawal(&mut runner, 5);
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::NotActive {
            da_address: da(5).to_string(),
        },
        |rt, state| {
            rt.sequencer_registry
                .remove_part_of_the_stake(&da(5), amount(1), user(V), state)
        },
    );
}

// -------------------------------------------------------------------------------------------
// reserve_part_of_the_stake, retrieve_funds_from_escrow, refund_all_reserved_gas

/// The reservation moves stake into the escrow entry, and no SEL (the registry's account keeps
/// it all).
#[test]
fn reserve_moves_stake_into_escrow_without_a_transfer() {
    let mut runner = with_u();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.stakes[1], Some(400));
    assert_eq!(after.escrow, [Some(200), None]);
    assert_eq!(after.registry, before.registry);
    assert_eq!(after.supply, before.supply);
}

#[test]
fn reserve_errors_write_nothing() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    fails_cleanly(&mut runner, not_registered(9), |rt, state| {
        rt.sequencer_registry
            .reserve_part_of_the_stake(&da(9), amount(1), holder(2), state)
    });
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::StakeTooLow {
            da_address: da(5).to_string(),
            stake: amount(400),
            amount: amount(401),
        },
        |rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(401), holder(2), state)
        },
    );
    // A holder that has an entry already: upstream `assert!`ed.
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::EscrowHolderInUse {
            holder: holder(1).to_string(),
        },
        |rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(1), holder(1), state)
        },
    );
    start_withdrawal(&mut runner, 5);
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::NotActive {
            da_address: da(5).to_string(),
        },
        |rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(1), holder(2), state)
        },
    );
}

/// Reserve, then retrieve: `needed` to the beneficiary (the bank's module account), the rest to
/// the recipient, the entry deleted; the registry's account pays both.
#[test]
fn reserve_then_retrieve_splits_the_escrow() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(1),
                amount(50),
                user(V),
                bank_account(),
                state,
            )
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.escrow, [None, None]);
    assert_eq!(after.v, before.v + 150);
    assert_eq!(after.bank_account, before.bank_account + 50);
    assert_eq!(after.registry, before.registry - 200);
    assert_eq!(after.stakes, before.stakes);
    assert_eq!(after.supply, before.supply);
}

/// Everything needed (the recipient gets nothing), nothing needed (the beneficiary gets nothing),
/// and one holder as both payees.
#[test]
fn retrieve_edges() {
    let mut runner = with_u();
    for (index, (needed, recipient, beneficiary)) in [(100, 0, 100), (0, 100, 0), (40, 60, 40)]
        .into_iter()
        .enumerate()
    {
        let byte = u8::try_from(index + 1).unwrap();
        runner
            .transact(|rt, state| {
                rt.sequencer_registry.reserve_part_of_the_stake(
                    &da(5),
                    amount(100),
                    holder(byte),
                    state,
                )?;
                let v_before = rt.bank.balance_of(user(V), &GAS_TOKEN_ID, state).unwrap();
                let b_before = rt
                    .bank
                    .balance_of(bank_account(), &GAS_TOKEN_ID, state)
                    .unwrap();
                rt.sequencer_registry.retrieve_funds_from_escrow(
                    &holder(byte),
                    amount(needed),
                    user(V),
                    bank_account(),
                    state,
                )?;
                let v_after = rt.bank.balance_of(user(V), &GAS_TOKEN_ID, state).unwrap();
                let b_after = rt
                    .bank
                    .balance_of(bank_account(), &GAS_TOKEN_ID, state)
                    .unwrap();
                assert_eq!(v_after.get() - v_before.get(), recipient);
                assert_eq!(b_after.get() - b_before.get(), beneficiary);
                Ok::<_, SequencerRegistryError>(())
            })
            .unwrap();
    }
    // The same holder as recipient and beneficiary gets it all.
    runner
        .transact(|rt, state| {
            rt.sequencer_registry.reserve_part_of_the_stake(
                &da(5),
                amount(100),
                holder(9),
                state,
            )?;
            let before = rt.bank.balance_of(user(V), &GAS_TOKEN_ID, state).unwrap();
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(9),
                amount(30),
                user(V),
                user(V),
                state,
            )?;
            let after = rt.bank.balance_of(user(V), &GAS_TOKEN_ID, state).unwrap();
            assert_eq!(after.get() - before.get(), 100);
            Ok::<_, SequencerRegistryError>(())
        })
        .unwrap();
}

#[test]
fn retrieve_errors_write_nothing() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::EscrowNotFound {
            holder: holder(2).to_string(),
        },
        |rt, state| {
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(2),
                amount(1),
                user(V),
                bank_account(),
                state,
            )
        },
    );
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::EscrowTooLow {
            holder: holder(1).to_string(),
            escrowed: amount(200),
            needed: amount(201),
        },
        |rt, state| {
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(1),
                amount(201),
                user(V),
                bank_account(),
                state,
            )
        },
    );
    for (recipient, beneficiary) in [
        (registry_account(), bank_account()),
        (user(V), registry_account()),
    ] {
        fails_cleanly(
            &mut runner,
            SequencerRegistryError::RegistryAccountAsHolder,
            |rt, state| {
                rt.sequencer_registry.retrieve_funds_from_escrow(
                    &holder(1),
                    amount(10),
                    recipient,
                    beneficiary,
                    state,
                )
            },
        );
    }
}

/// The registry's account is short of what the entry says (a corrupt state): the call fails with
/// the bank's error before it moves anything, also when the second of the two transfers is the
/// one that would fail (P6-11: upstream deleted the entry first, then `expect`ed both).
#[test]
fn retrieve_with_a_short_registry_writes_nothing() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry.reserve_part_of_the_stake(
                &da(5),
                amount(200),
                holder(1),
                state,
            )?;
            // Drain the registry's account down to 150, less than the entry's 200.
            let drain = Coins {
                amount: amount(1600 - 150),
                token_id: GAS_TOKEN_ID,
            };
            rt.bank
                .transfer_from(registry_account(), user(V), drain, state)
                .unwrap();
            Ok::<_, SequencerRegistryError>(())
        })
        .unwrap();
    fails_cleanly(
        &mut runner,
        insufficient(registry_account(), 150, 200),
        |rt, state| {
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(1),
                amount(120),
                user(V),
                bank_account(),
                state,
            )
        },
    );
    fails_cleanly(
        &mut runner,
        insufficient(registry_account(), 150, 200),
        |rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(1), user(V), state)
        },
    );
}

#[test]
fn refund_all_pays_the_whole_entry() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(1), user(V), state)
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.escrow, [None, None]);
    assert_eq!(after.v, before.v + 200);
    assert_eq!(after.registry, before.registry - 200);
    assert_eq!(after.stakes, before.stakes);
    assert_eq!(after.supply, before.supply);
    // No entry: nothing to refund, nothing happens (upstream's).
    fails_cleanly_ok(&mut runner, |rt, state| {
        rt.sequencer_registry
            .refund_all_reserved_gas(&holder(1), user(V), state)
    });
}

/// `f` succeeds and changes nothing.
#[track_caller]
fn fails_cleanly_ok(
    runner: &mut Runner,
    f: impl FnOnce(&mut Rt<S>, &mut WorkingSet<S>) -> Result<(), SequencerRegistryError>,
) {
    runner.query(|rt, state| {
        let before = snapshot(rt, state);
        assert_eq!(f(rt, state), Ok(()));
        assert_eq!(snapshot(rt, state), before);
    });
}

#[test]
fn refund_all_to_the_registry_account_is_rejected() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::RegistryAccountAsHolder,
        |rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(1), registry_account(), state)
        },
    );
}

// -------------------------------------------------------------------------------------------
// add_to_stake

/// Upstream's `test_reward`: a reward, paid by a holder, adds to the stake.
#[test]
fn add_to_stake_adds_to_the_stake() {
    let mut runner = with_u();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(70), user(V), state)
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.stakes[1], Some(670));
    assert_eq!(after.v, before.v - 70);
    assert_eq!(after.registry, before.registry + 70);
    assert_eq!(after.supply, before.supply);
    // From the bank's module account (a reward from collected fees): the account holds fees.
    runner
        .transact(|rt, state| {
            rt.bank.reserve_from(
                user(V),
                Coins {
                    amount: amount(30),
                    token_id: GAS_TOKEN_ID,
                },
                state,
            )?;
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(30), bank_account(), state)
                .map_err(|e| BankError::State {
                    message: e.to_string(),
                })
        })
        .unwrap();
    let rewarded = snap(&mut runner);
    assert_eq!(rewarded.stakes[1], Some(700));
    assert_eq!(rewarded.bank_account, 0);
}

/// A pending withdrawal does not stop a refund into the stake (that is what the withdrawal delay
/// waits for).
#[test]
fn add_to_stake_works_during_a_pending_withdrawal() {
    let mut runner = with_u();
    start_withdrawal(&mut runner, 5);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(5), user(V), state)
        })
        .unwrap();
    assert_eq!(snap(&mut runner).stakes[1], Some(605));
}

/// cc4758a, upstream's `test_reward_for_slashed_sequencer`: the sequencer was slashed after its
/// blob was queued, so the reward finds no one: an error, not a panic.
#[test]
fn add_to_stake_for_a_slashed_sequencer_is_an_error() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(5), state))
        .unwrap();
    runner.query(|rt, state| {
        let before = snapshot(rt, state);
        assert_eq!(
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(1), user(V), state),
            Err(AddToStakeError::SequencerNotRegistered {
                da_address: da(5).to_string()
            })
        );
        assert_eq!(snapshot(rt, state), before);
    });
}

#[test]
fn add_to_stake_errors_write_nothing() {
    let mut runner = with_u();
    runner.query(|rt, state| {
        let before = snapshot(rt, state);
        // The registry cannot pay into its own stake: no SEL would move.
        assert_eq!(
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(1), registry_account(), state),
            Err(AddToStakeError::RegistryAccountAsPayer)
        );
        // `V` has 10 000.
        assert_eq!(
            rt.sequencer_registry
                .add_to_stake(&da(5), amount(10_001), user(V), state),
            Err(AddToStakeError::Bank {
                error: BankError::InsufficientBalance {
                    holder: user(V).to_string(),
                    token_id: GAS_TOKEN_ID.to_string(),
                    balance: amount(10_000),
                    amount: amount(10_001),
                }
            })
        );
        assert_eq!(snapshot(rt, state), before);
    });
}

/// S13 review V1: `absorb_unregistered_escrow` makes exactly the bank transfer `add_to_stake`
/// makes (the payer's, the registry's and the bank's balances and the supply move alike), so the
/// user state does not depend on whether the sequencer is registered; `owed_burn` counts the
/// amount instead of a stake, and nothing is burned. Fails if it burned (the supply would fall)
/// or moved SEL elsewhere.
#[test]
fn absorb_unregistered_escrow_takes_what_add_to_stake_takes() {
    let moved = |absorb: bool| {
        let mut runner = with_u();
        let before = snap(&mut runner);
        assert_eq!(
            runner.query(|rt, state| rt.sequencer_registry.owed_burn(state).unwrap()),
            amount(0)
        );
        runner
            .transact(|rt, state| {
                if absorb {
                    rt.sequencer_registry
                        .absorb_unregistered_escrow(amount(70), user(V), state)
                } else {
                    rt.sequencer_registry
                        .add_to_stake(&da(5), amount(70), user(V), state)
                }
            })
            .unwrap();
        let after = snap(&mut runner);
        let owed = runner.query(|rt, state| rt.sequencer_registry.owed_burn(state).unwrap());
        (before, after, owed)
    };
    let (before, staked, owed) = moved(false);
    assert_eq!(owed, amount(0));
    let (_, absorbed, owed) = moved(true);
    assert_eq!(owed, amount(70));
    // Every balance and the supply are as `add_to_stake` leaves them.
    assert_eq!(absorbed.registry, staked.registry);
    assert_eq!(absorbed.v, staked.v);
    assert_eq!(absorbed.bank_account, staked.bank_account);
    assert_eq!(absorbed.supply, staked.supply);
    assert_eq!(absorbed.supply, before.supply);
    // No stake grew.
    assert_eq!(absorbed.stakes, before.stakes);

    // It adds up, and also takes from the bank's account.
    let mut runner = with_u();
    for (payer, value) in [(user(V), 5), (user(V), 7)] {
        runner
            .transact(|rt, state| {
                rt.sequencer_registry
                    .absorb_unregistered_escrow(amount(value), payer, state)
            })
            .unwrap();
    }
    runner
        .transact(|rt, state| {
            rt.bank.reserve_from(
                user(V),
                Coins {
                    amount: amount(30),
                    token_id: GAS_TOKEN_ID,
                },
                state,
            )?;
            rt.sequencer_registry
                .absorb_unregistered_escrow(amount(30), bank_account(), state)
                .map_err(|e| BankError::State {
                    message: e.to_string(),
                })
        })
        .unwrap();
    assert_eq!(
        runner.query(|rt, state| rt.sequencer_registry.owed_burn(state).unwrap()),
        amount(42)
    );
    // The registry's account holds the stakes, the escrow and `owed_burn`.
    assert_eq!(snap(&mut runner).registry, GENESIS_BOND + 600 + 42);
}

/// S13 review V1: the errors of `absorb_unregistered_escrow` write nothing.
#[test]
fn absorb_unregistered_escrow_errors_write_nothing() {
    let mut runner = with_u();
    runner.query(|rt, state| {
        let before = snapshot(rt, state);
        assert_eq!(
            rt.sequencer_registry
                .absorb_unregistered_escrow(amount(1), registry_account(), state),
            Err(AddToStakeError::RegistryAccountAsPayer)
        );
        // `V` has 10 000.
        assert_eq!(
            rt.sequencer_registry
                .absorb_unregistered_escrow(amount(10_001), user(V), state),
            Err(AddToStakeError::Bank {
                error: BankError::InsufficientBalance {
                    holder: user(V).to_string(),
                    token_id: GAS_TOKEN_ID.to_string(),
                    balance: amount(10_000),
                    amount: amount(10_001),
                }
            })
        );
        assert_eq!(snapshot(rt, state), before);
        assert_eq!(rt.sequencer_registry.owed_burn(state), Ok(amount(0)));
    });
}

// -------------------------------------------------------------------------------------------
// slash_sequencer

/// P6-18: the slashed stake is burned: the supply falls by the stake, the registry's account
/// keeps only what is still owed (the other stakes), and the bank's module account ends where it
/// began. Fails without the burn: the supply and the registry's account would keep the 600.
#[test]
fn slash_burns_the_stake() {
    let mut runner = with_u();
    let before = snap(&mut runner);
    assert_eq!(before.registry, GENESIS_BOND + 600);
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(5), state))
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.supply, before.supply - 600);
    assert_eq!(after.registry, GENESIS_BOND);
    assert_eq!(after.bank_account, 0);
    assert_eq!(after.stakes, [Some(GENESIS_BOND), None]);
    // The preferred sequencer is not this one.
    assert_eq!(after.preferred, Some(da(0)));
    assert_eq!(known(&mut runner, 5), None);
    assert_eq!(balance(&mut runner, user(U)), 10_000 - 600);

    // The preferred sequencer, slashed: counts as none (that the raw item is deleted too is
    // checked in `src/tests.rs`: the reader filters unknown sequencers anyway).
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(0), state))
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.supply, before.supply - 600 - GENESIS_BOND);
    assert_eq!(after.registry, 0);
    assert_eq!(after.bank_account, 0);
    assert_eq!(after.stakes, [None, None]);
    assert_eq!(after.preferred, None);
    runner.query(|rt, state| {
        assert_eq!(
            rt.sequencer_registry.is_sender_allowed(&da(0), state),
            Err(NotAllowed::NotRegistered)
        );
    });
}

/// Money the bank's module account already holds (reserved fees) is not burned with the stake.
#[test]
fn slash_leaves_the_bank_accounts_other_balance() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.bank.reserve_from(
                user(V),
                Coins {
                    amount: amount(40),
                    token_id: GAS_TOKEN_ID,
                },
                state,
            )
        })
        .unwrap();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(5), state))
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.bank_account, 40);
    assert_eq!(after.supply, before.supply - 600);
}

/// A sequencer with a pending withdrawal is slashed too, and the escrow of its deferred blobs is
/// left for Phase 8 to settle (the registry's account still holds it).
#[test]
fn slash_applies_to_a_pending_withdrawal_and_leaves_the_escrow() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(200), holder(1), state)
        })
        .unwrap();
    start_withdrawal(&mut runner, 5);
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(5), state))
        .unwrap();
    let after = snap(&mut runner);
    // The stake (400) was burned; the escrow (200) is still there and still held.
    assert_eq!(after.supply, before.supply - 400);
    assert_eq!(after.registry, before.registry - 400);
    assert_eq!(after.escrow, [Some(200), None]);
    assert_eq!(after.stakes[1], None);
    // The blob's settlement still works.
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(1), user(V), state)
        })
        .unwrap();
    assert_eq!(snap(&mut runner).registry, GENESIS_BOND);
}

#[test]
fn slash_of_an_unknown_sequencer_is_an_error() {
    let mut runner = with_u();
    fails_cleanly(&mut runner, not_registered(9), |rt, state| {
        rt.sequencer_registry.slash_sequencer(&da(9), state)
    });
}

// -------------------------------------------------------------------------------------------
// burn_part_of_the_stake

/// Review finding 6 (S8): the stake, the registry's account and the SEL supply fall by exactly
/// `amount`; the bank's module account ends where it began, other stakes are untouched, and the
/// registry's account still holds the sum of the stakes and the escrow. Fails without the burn
/// (a payment to the registry's account instead): the registry's balance and supply would stay.
#[test]
fn burn_part_of_the_stake_burns_exactly_the_amount() {
    let mut runner = with_u();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(5), amount(100), holder(1), state)
        })
        .unwrap();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .burn_part_of_the_stake(&da(5), amount(150), state)
        })
        .unwrap();
    let after = snap(&mut runner);
    assert_eq!(after.stakes, [Some(GENESIS_BOND), Some(350)]);
    assert_eq!(after.registry, before.registry - 150);
    assert_eq!(after.supply, before.supply - 150);
    assert_eq!(after.bank_account, before.bank_account);
    assert_eq!(after.escrow, [Some(100), None]);
    assert_eq!(after.preferred, Some(da(0)));
    // The registry's account holds the stakes and the escrow, exactly.
    assert_eq!(after.registry, GENESIS_BOND + 350 + 100);
    // The whole remaining stake, down to zero, may be burned.
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .burn_part_of_the_stake(&da(5), amount(350), state)
        })
        .unwrap();
    assert_eq!(snap(&mut runner).stakes[1], Some(0));
}

/// Review finding 6 (S8): `amount` 0 succeeds and changes nothing (as `remove_part_of_the_stake`).
#[test]
fn burn_part_of_the_stake_of_zero_changes_nothing() {
    let mut runner = with_u();
    let before = snap(&mut runner);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .burn_part_of_the_stake(&da(5), amount(0), state)
        })
        .unwrap();
    assert_eq!(snap(&mut runner), before);
}

/// Review finding 6 (S8): an unknown sequencer, a pending withdrawal and a stake below the amount
/// are errors that write nothing.
#[test]
fn burn_part_of_the_stake_errors_write_nothing() {
    let mut runner = with_u();
    fails_cleanly(&mut runner, not_registered(9), |rt, state| {
        rt.sequencer_registry
            .burn_part_of_the_stake(&da(9), amount(1), state)
    });
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::StakeTooLow {
            da_address: da(5).to_string(),
            stake: amount(600),
            amount: amount(601),
        },
        |rt, state| {
            rt.sequencer_registry
                .burn_part_of_the_stake(&da(5), amount(601), state)
        },
    );
    start_withdrawal(&mut runner, 5);
    fails_cleanly(
        &mut runner,
        SequencerRegistryError::NotActive {
            da_address: da(5).to_string(),
        },
        |rt, state| {
            rt.sequencer_registry
                .burn_part_of_the_stake(&da(5), amount(1), state)
        },
    );
}

// -------------------------------------------------------------------------------------------
// The supply invariant

/// Over a sequence of calls and capability functions the SEL adds up: the balances of every
/// holder sum to the supply (less what slashing burned), and the registry's account holds exactly
/// the stakes, the escrow and `owed_burn`.
#[test]
fn the_registry_account_matches_the_stakes_and_the_escrow() {
    let mut runner = runner();
    let mut burned = 0;
    let check = |runner: &mut Runner, burned: u128| {
        let (registry, stakes, escrow, owed, total, supply_now) = runner.query(|rt, state| {
            let registry = &rt.sequencer_registry;
            let stakes: u128 = [0, 5, 6]
                .iter()
                .filter_map(|byte| registry.sender_balance(&da(*byte), state).unwrap())
                .map(|a| a.get())
                .sum();
            let escrow: u128 = [1, 2, 3]
                .iter()
                .filter_map(|byte| registry.escrowed(&holder(*byte), state).unwrap())
                .map(|a| a.get())
                .sum();
            let owed = registry.owed_burn(state).unwrap().get();
            let balance_of = |holder: TokenHolder<S>, state: &mut WorkingSet<S>| {
                rt.bank
                    .balance_of(holder, &GAS_TOKEN_ID, state)
                    .unwrap()
                    .get()
            };
            let total: u128 = [A, U, V, SEQ]
                .iter()
                .map(|byte| balance_of(user(*byte), state))
                .sum::<u128>()
                + balance_of(registry_account(), state)
                + balance_of(bank_account(), state);
            let supply = rt
                .bank
                .total_supply(&GAS_TOKEN_ID, state)
                .unwrap()
                .unwrap()
                .get();
            (
                balance_of(registry_account(), state),
                stakes,
                escrow,
                owed,
                total,
                supply,
            )
        });
        assert_eq!(registry, stakes + escrow + owed, "the registry's account");
        assert_eq!(total, supply_now, "the balances sum to the supply");
        assert_eq!(supply_now, SUPPLY - burned, "only slashing burns");
    };
    check(&mut runner, burned);

    register(&mut runner, U, 5, 600).expect_committed();
    check(&mut runner, burned);
    register(&mut runner, V, 6, 700).expect_committed();
    check(&mut runner, burned);
    call(
        &mut runner,
        U,
        5,
        selendra_sequencer_registry::CallMessage::Deposit {
            da_address: da(5),
            amount: amount(50),
        },
    )
    .expect_committed();
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry.reserve_part_of_the_stake(
                &da(5),
                amount(300),
                holder(1),
                state,
            )?;
            rt.sequencer_registry.reserve_part_of_the_stake(
                &da(6),
                amount(100),
                holder(2),
                state,
            )?;
            rt.sequencer_registry
                .reserve_part_of_the_stake(&da(0), amount(10), holder(3), state)
        })
        .unwrap();
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry.retrieve_funds_from_escrow(
                &holder(1),
                amount(120),
                user(A),
                bank_account(),
                state,
            )
        })
        .unwrap();
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(2), user(V), state)
        })
        .unwrap();
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .absorb_unregistered_escrow(amount(35), user(U), state)
        })
        .unwrap();
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .remove_part_of_the_stake(&da(6), amount(40), user(A), state)?;
            rt.sequencer_registry
                .add_to_stake(&da(0), amount(25), user(U), state)
                .map_err(|e| SequencerRegistryError::State {
                    message: e.to_string(),
                })
        })
        .unwrap();
    check(&mut runner, burned);
    // `da(6)` leaves; `da(5)` is slashed with an escrow entry (holder 3 is `da(0)`'s).
    call(
        &mut runner,
        V,
        7,
        selendra_sequencer_registry::CallMessage::InitiateWithdrawal { da_address: da(6) },
    )
    .expect_committed();
    runner.advance_blocks(121);
    call(
        &mut runner,
        V,
        7,
        selendra_sequencer_registry::CallMessage::Withdraw { da_address: da(6) },
    )
    .expect_committed();
    check(&mut runner, burned);
    let slashed_stake = stake(&mut runner, 5).unwrap();
    runner
        .transact(|rt, state| rt.sequencer_registry.slash_sequencer(&da(5), state))
        .unwrap();
    burned += slashed_stake;
    check(&mut runner, burned);
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .refund_all_reserved_gas(&holder(3), user(SEQ), state)
        })
        .unwrap();
    check(&mut runner, burned);
}
