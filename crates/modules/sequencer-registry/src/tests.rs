//! In-crate tests: what no call (or public function) can reach, because it needs state the
//! module never writes (a stake near `Amount::MAX`, a missing minimum bond, a visible slot near
//! `u64::MAX`), or a private item (the error mapping).

use selendra_bank::{Bank, BankConfig, BankError, Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::crypto::CredentialId;
use selendra_interface::stf::ExecutionContext;
use selendra_mock_da::MockAddress;
use selendra_modules_api::test_utils::{
    MockKernel, TestRunner, TestSpec, UNDISPATCHED_TIMESTAMP, standard_address,
};
use selendra_modules_api::{
    Amount, BasicGasMeter, Context, Credential, DispatchCall, Gas, Genesis, Hooks, MessageCodec,
    PrivilegedKernelAccessor, SequencerType, Spec, WorkingSet,
};
use selendra_state::test_storage::TestStorage;
use selendra_state::{
    ArrayWitness, CheckpointVersions, Kernel, StateReader, TxScratchpad, VersionReader,
};

use crate::{
    AddToStakeError, BalanceState, KnownSequencer, MAX_BURN_ENTRIES_PER_BLOCK, SequencerRegistry,
    SequencerRegistryConfig, SequencerRegistryError,
};

type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    governance: Governance<S>,
    bank: Bank<S>,
    sequencer_registry: SequencerRegistry<S>,
}

type Address = <S as Spec>::Address;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

fn ctx(sender: u8, da_address: u8) -> Context<S> {
    Context::new(
        addr(sender),
        Credential::Multisig(CredentialId::from_bytes([0; 32])),
        addr(1),
        da(da_address),
        ExecutionContext::Node,
        SequencerType::NonPreferred,
        // The runner sets its clock.
        UNDISPATCHED_TIMESTAMP,
    )
}

/// Governance admin 1; SEL: user 1 holds 1500 and bonds 1000 as the sequencer `da(0)`, user 2
/// holds 5000.
fn runner() -> TestRunner<S, Rt<S>> {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(1) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(1), Amount::new(1500)), (addr(2), Amount::new(5000))],
            tokens: Vec::new(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(1),
            seq_da_address: da(0),
            seq_bond: Amount::new(1000),
            minimum_bond: Amount::new(500),
            is_preferred_sequencer: true,
        },
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

fn sel(amount: u128) -> Coins {
    Coins {
        amount: Amount::new(amount),
        token_id: GAS_TOKEN_ID,
    }
}

/// A missing minimum bond (genesis sets it) is an error and not a panic, for `register` and for
/// its reader; nothing is written.
#[test]
fn minimum_bond_unset_is_an_error() {
    let mut runner = runner();
    runner.query(|rt, state| {
        rt.sequencer_registry.minimum_bond.delete(state).unwrap();
        assert_eq!(
            rt.sequencer_registry.minimum_bond(state),
            Err(SequencerRegistryError::MinimumBondUnset)
        );
        let before = rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap();
        assert_eq!(
            rt.sequencer_registry
                .register(&da(5), Amount::new(600), &ctx(2, 5), state),
            Err(SequencerRegistryError::MinimumBondUnset)
        );
        assert_eq!(
            rt.sequencer_registry.known_sequencer(&da(5), state),
            Ok(None)
        );
        assert_eq!(
            rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap(),
            before
        );
    });
}

/// P6-11: a withdrawal whose payout fails leaves the entry: the transfer comes before the delete
/// (upstream deleted the entry, then `expect`ed the transfer). The registry's account is made
/// short, which the bank reports as an insufficient balance; the same working set reads the entry
/// back. Fails without the fix: the entry would be gone.
#[test]
fn withdraw_failure_writes_nothing() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let ready = state.current_visible_slot_number();
        let pending = KnownSequencer::<S> {
            address: addr(1),
            balance: Amount::new(1000),
            balance_state: BalanceState::PendingWithdrawal { ready_at: ready },
        };
        rt.sequencer_registry
            .known_sequencers
            .set(&da(0), &pending, state)
            .unwrap();
        // The registry's account holds 1000: take 600 away.
        let registry = rt.sequencer_registry.account();
        rt.bank
            .transfer_from(registry, user(2), sel(600), state)
            .unwrap();
        let before = rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap();

        let error = rt
            .sequencer_registry
            .withdraw(&da(0), &ctx(1, 7), state)
            .unwrap_err();
        assert_eq!(
            error,
            SequencerRegistryError::Bank {
                error: BankError::InsufficientBalance {
                    holder: registry.to_string(),
                    token_id: GAS_TOKEN_ID.to_string(),
                    balance: Amount::new(400),
                    amount: Amount::new(1000),
                }
            }
        );
        assert_eq!(
            rt.sequencer_registry.known_sequencer(&da(0), state),
            Ok(Some(pending))
        );
        assert_eq!(
            rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap(),
            before
        );
    });
}

/// `f` runs on a fresh working set at the visible slot `slot`.
fn at_visible_slot<T>(
    slot: u64,
    f: impl FnOnce(&mut SequencerRegistry<S>, &mut WorkingSet<S>) -> T,
) -> T {
    let mut checkpoint = MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default());
    MockKernel::advance(
        &mut checkpoint,
        CheckpointVersions {
            true_slot_number: SlotNumber::new(slot),
            visible_slot_number: VisibleSlotNumber::new_dangerous(slot),
            rollup_height: RollupHeight::ONE,
        },
    );
    let meter = BasicGasMeter::<S>::new_with_gas(
        <S as Spec>::Gas::from([1_000_000_000; 2]),
        <<S as Spec>::Gas as Gas>::Price::from([Amount::new(1); 2]),
    );
    let mut state = WorkingSet::<S>::new(TxScratchpad::new(checkpoint), meter);
    let mut registry = SequencerRegistry::<S>::default();
    f(&mut registry, &mut state)
}

/// Upstream's `advance` panicked when the visible slot plus the delay overflowed; here it
/// is `SlotOverflow` and the entry is untouched. At the last slot that fits it works, and
/// `ready_at` is `u64::MAX`.
#[test]
fn ready_at_overflow_is_an_error() {
    let active = KnownSequencer::<S> {
        address: addr(1),
        balance: Amount::new(1000),
        balance_state: BalanceState::Active,
    };
    let delay = crate::WITHDRAWAL_DELAY_SLOTS;
    at_visible_slot(u64::MAX - delay + 1, |registry, state| {
        registry
            .known_sequencers
            .set(&da(0), &active, state)
            .unwrap();
        assert_eq!(
            registry.initiate_withdrawal(&da(0), &ctx(1, 7), state),
            Err(SequencerRegistryError::SlotOverflow)
        );
        assert_eq!(
            registry.known_sequencer(&da(0), state),
            Ok(Some(active.clone()))
        );
    });
    at_visible_slot(u64::MAX - delay, |registry, state| {
        registry
            .known_sequencers
            .set(&da(0), &active, state)
            .unwrap();
        assert_eq!(
            registry.initiate_withdrawal(&da(0), &ctx(1, 7), state),
            Ok(())
        );
        assert_eq!(
            registry
                .known_sequencer(&da(0), state)
                .unwrap()
                .unwrap()
                .balance_state,
            BalanceState::PendingWithdrawal {
                ready_at: VisibleSlotNumber::MAX
            }
        );
    });
}

/// A deposit that would overflow the stake is `BalanceOverflow`, and `add_to_stake` likewise;
/// nothing is written (the funds stay with the payer).
#[test]
fn stake_overflow_is_an_error() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let near_max = KnownSequencer::<S> {
            address: addr(1),
            balance: Amount::MAX.checked_sub(Amount::new(5)).unwrap(),
            balance_state: BalanceState::Active,
        };
        rt.sequencer_registry
            .known_sequencers
            .set(&da(0), &near_max, state)
            .unwrap();
        let before = rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap();

        assert_eq!(
            rt.sequencer_registry
                .deposit(&da(0), Amount::new(6), &ctx(1, 7), state),
            Err(SequencerRegistryError::BalanceOverflow {
                da_address: da(0).to_string(),
                balance: near_max.balance,
                amount: Amount::new(6),
            })
        );
        assert_eq!(
            rt.sequencer_registry
                .add_to_stake(&da(0), Amount::new(6), user(2), state),
            Err(AddToStakeError::BalanceOverflow {
                da_address: da(0).to_string(),
                balance: near_max.balance,
                amount: Amount::new(6),
            })
        );
        assert_eq!(
            rt.sequencer_registry.known_sequencer(&da(0), state),
            Ok(Some(near_max.clone()))
        );
        assert_eq!(
            rt.bank.balance_of(user(1), &GAS_TOKEN_ID, state).unwrap(),
            before
        );
        assert_eq!(
            rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(5000)
        );
        // 5 still fits.
        rt.sequencer_registry
            .add_to_stake(&da(0), Amount::new(5), user(2), state)
            .unwrap();
        assert_eq!(
            rt.sequencer_registry.sender_balance(&da(0), state),
            Ok(Some(Amount::MAX))
        );
    });
}

/// A failed state access stays a state error (the transaction then fails out of gas, as the
/// outcome shows in `tests/registration.rs`); the bank's other errors keep their cause.
#[test]
fn a_bank_state_error_stays_a_state_error() {
    let out_of_gas = BankError::State {
        message: "out of gas".to_owned(),
    };
    assert_eq!(
        SequencerRegistryError::from_bank(out_of_gas.clone()),
        SequencerRegistryError::State {
            message: "out of gas".to_owned()
        }
    );
    assert_eq!(
        AddToStakeError::from_bank(out_of_gas),
        AddToStakeError::State {
            message: "out of gas".to_owned()
        }
    );
    let cause = BankError::EmptyNameOrSymbol;
    assert_eq!(
        SequencerRegistryError::from_bank(cause.clone()),
        SequencerRegistryError::Bank {
            error: cause.clone()
        }
    );
    assert_eq!(
        AddToStakeError::from_bank(cause.clone()),
        AddToStakeError::Bank { error: cause }
    );
}

/// Review finding 1 (S8): slashing the preferred sequencer deletes the raw `preferred_sequencer`
/// item. `preferred_sequencer()` filters unknown sequencers, so only the item itself shows the
/// delete. Fails without it: the item would still name the slashed sequencer.
#[test]
fn slashing_the_preferred_sequencer_clears_the_raw_item() {
    let mut runner = runner();
    runner
        .transact(|rt, state| {
            assert_eq!(
                rt.sequencer_registry
                    .preferred_sequencer
                    .get(state)
                    .unwrap(),
                Some(da(0))
            );
            rt.sequencer_registry.slash_sequencer(&da(0), state)?;
            assert_eq!(
                rt.sequencer_registry
                    .preferred_sequencer
                    .get(state)
                    .unwrap(),
                None
            );
            Ok::<_, SequencerRegistryError>(())
        })
        .unwrap();
}

/// Review finding 1 (S8): slashing another sequencer leaves the raw `preferred_sequencer` item.
#[test]
fn slashing_another_sequencer_leaves_the_raw_preferred_item() {
    let mut runner = runner();
    runner
        .transact(|rt, state| {
            rt.sequencer_registry
                .register(&da(5), Amount::new(600), &ctx(2, 5), state)?;
            rt.sequencer_registry.slash_sequencer(&da(5), state)?;
            assert_eq!(
                rt.sequencer_registry
                    .preferred_sequencer
                    .get(state)
                    .unwrap(),
                Some(da(0))
            );
            Ok::<_, SequencerRegistryError>(())
        })
        .unwrap();
}

/// Review finding 2 (S8): a failed state access inside the bond transfer (here: out of gas) is
/// `State` in `register`'s result, not a `Bank` error wrapping it (P5-58). The gas limit is what a
/// call that fails just before the transfer (a bond below the minimum) uses, so the transfer's
/// first access runs out. Fails if `register` mapped the bank error without `from_bank`.
#[test]
fn register_maps_a_failed_bank_access_to_state() {
    let mut runner = runner();
    let early = runner.call_module::<SequencerRegistry<S>>(
        crate::CallMessage::Register {
            da_address: da(5),
            amount: Amount::new(499),
        },
        &ctx(2, 5),
    );
    let used: [u64; 2] = early.gas_used.into();
    runner.set_gas(
        <S as Spec>::Gas::from(used),
        <<S as Spec>::Gas as Gas>::Price::from([Amount::new(1); 2]),
    );
    let result = runner.query(|rt, state| {
        rt.sequencer_registry
            .register(&da(5), Amount::new(600), &ctx(2, 5), state)
    });
    assert!(
        matches!(result, Err(SequencerRegistryError::State { .. })),
        "{result:?}"
    );
}

/// S13 review V1: `absorb_unregistered_escrow` refuses an `owed_burn` that would overflow, and
/// nothing is written (the funds stay with the payer).
#[test]
fn owed_burn_overflow_is_an_error() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let near_max = Amount::MAX.checked_sub(Amount::new(5)).unwrap();
        rt.sequencer_registry
            .owed_burn
            .set(&near_max, state)
            .unwrap();
        let before = rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap();
        assert_eq!(
            rt.sequencer_registry
                .absorb_unregistered_escrow(Amount::new(6), user(2), state),
            Err(AddToStakeError::OwedBurnOverflow {
                owed: near_max,
                amount: Amount::new(6),
            })
        );
        assert_eq!(rt.sequencer_registry.owed_burn(state), Ok(near_max));
        assert_eq!(
            rt.bank.balance_of(user(2), &GAS_TOKEN_ID, state).unwrap(),
            before
        );
        // 5 still fits.
        rt.sequencer_registry
            .absorb_unregistered_escrow(Amount::new(5), user(2), state)
            .unwrap();
        assert_eq!(rt.sequencer_registry.owed_burn(state), Ok(Amount::MAX));
    });
}

/// The preferred sequencer is kernel state (a slash at blob selection clears it).
#[test]
fn the_preferred_sequencer_is_a_kernel_value() {
    let registry = SequencerRegistry::<S>::default();
    let _: &selendra_state::KernelStateValue<MockAddress> = &registry.preferred_sequencer;
}

/// A slash and a decoding charge that would overflow `owed_burn` are errors that write nothing:
/// the sequencer keeps its stake and is not banned.
#[test]
fn a_slash_or_charge_that_overflows_owed_burn_writes_nothing() {
    let mut runner = runner();
    runner.query(|rt, state| {
        let registry = &mut rt.sequencer_registry;
        registry.owed_burn.set(&Amount::MAX, state).unwrap();
        let overflow = |amount| {
            Err(SequencerRegistryError::OwedBurnOverflow {
                owed: Amount::MAX,
                amount,
            })
        };
        assert_eq!(
            registry.slash_sequencer(&da(0), state),
            overflow(Amount::new(1000))
        );
        assert_eq!(
            registry.charge_stake_to_owed_burn(&da(0), Amount::new(1), state),
            overflow(Amount::new(1))
        );
        assert_eq!(
            registry.sender_balance(&da(0), state),
            Ok(Some(Amount::new(1000)))
        );
        assert_eq!(registry.slashed.get(&da(0), state).unwrap(), None);
        assert_eq!(
            registry.preferred_sequencer.get(state).unwrap(),
            Some(da(0))
        );
    });
}

/// The queue's entries, oldest first.
fn queue<A: StateReader<Kernel>>(
    registry: &SequencerRegistry<S>,
    state: &mut A,
) -> Vec<(SlotNumber, Amount)> {
    let head = registry.burn_queue_head.get(state).unwrap().unwrap_or(0);
    let tail = registry.burn_queue_tail.get(state).unwrap().unwrap_or(0);
    (head..tail)
        .map(|index| registry.burn_queue.get(&index, state).unwrap().unwrap())
        .collect()
}

/// D6: charges are queued with their slot, merged within one, and popped up to the visible slot.
#[test]
fn the_burn_queue_appends_merges_and_pops_up_to_the_visible_slot() {
    let mut runner = runner();
    runner.next_block();
    let queued = |runner: &mut TestRunner<S, Rt<S>>| {
        runner.with_kernel_state(|rt, state| {
            (
                queue(&rt.sequencer_registry, state),
                state.true_slot_number(),
            )
        })
    };
    let charge = |runner: &mut TestRunner<S, Rt<S>>, amount| {
        runner.with_kernel_state(|rt, state| {
            let registry = &mut rt.sequencer_registry;
            registry
                .charge_stake_to_owed_burn(&da(0), Amount::new(amount), state)
                .unwrap();
            registry.queue_owed_burn(state).unwrap();
        });
    };
    let burn = |runner: &mut TestRunner<S, Rt<S>>| {
        runner.with_block_state(|rt, state| rt.sequencer_registry.burn_owed(state))
    };
    let owed = |runner: &mut TestRunner<S, Rt<S>>| {
        runner.with_kernel_state(|rt, state| rt.sequencer_registry.owed_burn(state).unwrap().0)
    };

    // Empty: nothing to queue, nothing to burn.
    runner.with_kernel_state(|rt, state| rt.sequencer_registry.queue_owed_burn(state).unwrap());
    assert_eq!(queued(&mut runner).0, []);
    assert_eq!(burn(&mut runner), Ok(()));

    charge(&mut runner, 10);
    charge(&mut runner, 5);
    let (entries, slot) = queued(&mut runner);
    assert_eq!(entries, [(slot, Amount::new(15))]);

    // An entry of a slot the visible slot has not reached stays.
    let later = slot.saturating_add(100);
    runner.with_kernel_state(|rt, state| {
        let registry = &mut rt.sequencer_registry;
        let Ok(()) = registry.burn_queue.set(&1, &(later, Amount::new(7)), state);
        let Ok(()) = registry.burn_queue_tail.set(&2, state);
        let Ok(()) = registry.queued_burn.set(&Amount::new(22), state);
        let Ok(()) = registry.owed_burn.set(&Amount::new(22), state);
    });
    assert_eq!(burn(&mut runner), Ok(()));
    assert_eq!(queued(&mut runner).0, [(later, Amount::new(7))]);
    assert_eq!(owed(&mut runner), 7);

    // A missing entry is corrupt state: nothing is burned.
    runner.with_kernel_state(|rt, state| {
        let Ok(()) = rt.sequencer_registry.burn_queue_head.set(&0, state);
    });
    assert_eq!(
        burn(&mut runner),
        Err(SequencerRegistryError::BurnQueueCorrupt { index: 0 })
    );
    assert_eq!(owed(&mut runner), 7);
}

/// P8-72: one block pops at most [`MAX_BURN_ENTRIES_PER_BLOCK`] entries, oldest first; the rest
/// burn in the next blocks. A burn that keeps failing reads no entry beyond that bound and
/// writes nothing.
#[test]
fn one_block_burns_at_most_the_capped_number_of_entries() {
    const ENTRIES: u64 = 2 * MAX_BURN_ENTRIES_PER_BLOCK + 3;
    let mut runner = runner();
    runner.next_block();
    // Entry `i` is `i % 5 + 1`, so each block's total tells which entries it popped.
    let amount = |index: u64| Amount::new(u128::from(index % 5 + 1));
    let sum = |range: std::ops::Range<u64>| range.map(|index| amount(index).0).sum::<u128>();
    let total = sum(0..ENTRIES);
    runner.with_kernel_state(|rt, state| {
        let registry = &mut rt.sequencer_registry;
        registry
            .charge_stake_to_owed_burn(&da(0), Amount::new(total), state)
            .unwrap();
        for index in 0..ENTRIES {
            let Ok(()) =
                registry
                    .burn_queue
                    .set(&index, &(SlotNumber::new(0), amount(index)), state);
        }
        let Ok(()) = registry.burn_queue_tail.set(&ENTRIES, state);
        let Ok(()) = registry.queued_burn.set(&Amount::new(total), state);
    });
    let burn = |runner: &mut TestRunner<S, Rt<S>>| {
        runner.with_block_state(|rt, state| rt.sequencer_registry.burn_owed(state))
    };
    let left = |runner: &mut TestRunner<S, Rt<S>>| {
        runner.with_kernel_state(|rt, state| {
            (
                queue_head(&rt.sequencer_registry, state),
                rt.sequencer_registry.owed_burn(state).unwrap().0,
            )
        })
    };

    // A failing burn: the first 64 entries add up to more than the registry holds, and the 65th
    // is missing, so reading it would be a `BurnQueueCorrupt` instead of the bank's error.
    runner.with_kernel_state(|rt, state| {
        let registry = &mut rt.sequencer_registry;
        let Ok(()) = registry
            .burn_queue
            .delete(&MAX_BURN_ENTRIES_PER_BLOCK, state);
        let huge = Amount::new(1_000_000);
        let Ok(()) = registry
            .burn_queue
            .set(&0, &(SlotNumber::new(0), huge), state);
        let Ok(()) = registry.queued_burn.set(&Amount::new(2_000_000), state);
        let Ok(()) = registry.owed_burn.set(&Amount::new(2_000_000), state);
    });
    for _ in 0..2 {
        assert!(matches!(
            burn(&mut runner),
            Err(SequencerRegistryError::Bank { .. })
        ));
        assert_eq!(left(&mut runner), (0, 2_000_000));
    }

    // Restored, the queue burns 64 entries a block, in order.
    runner.with_kernel_state(|rt, state| {
        let registry = &mut rt.sequencer_registry;
        for index in [0, MAX_BURN_ENTRIES_PER_BLOCK] {
            let Ok(()) =
                registry
                    .burn_queue
                    .set(&index, &(SlotNumber::new(0), amount(index)), state);
        }
        let Ok(()) = registry.queued_burn.set(&Amount::new(total), state);
        let Ok(()) = registry.owed_burn.set(&Amount::new(total), state);
    });
    for end in [
        MAX_BURN_ENTRIES_PER_BLOCK,
        2 * MAX_BURN_ENTRIES_PER_BLOCK,
        ENTRIES,
    ] {
        assert_eq!(burn(&mut runner), Ok(()));
        assert_eq!(left(&mut runner), (end, total - sum(0..end)));
    }
}

fn queue_head<A: StateReader<Kernel>>(registry: &SequencerRegistry<S>, state: &mut A) -> u64 {
    registry.burn_queue_head.get(state).unwrap().unwrap_or(0)
}
