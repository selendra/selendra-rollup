//! The per-block cache and uncharged access: gas known answers, revert and commit through the
//! layers, poison, the size bound, and a prover/verifier replay.

use proptest::collection::vec as prop_vec;
use proptest::prelude::any;

use super::*;
use crate::test_state::UnwrapInfallible;
use crate::{CacheSize, ScopeEnd, SlotKey, StateWriter};

/// A key of 3 bytes (a 2-byte prefix and one byte).
fn key(k: u8) -> SlotKey {
    SlotKey::from_parts(&Prefix::new(7, 1), &[k])
}

/// A value whose reported cache size is chosen by the test.
#[derive(Debug, PartialEq)]
struct Reported(u64);

impl CacheSize for Reported {
    fn cache_size(&self) -> u64 {
        self.0
    }
}

fn unc(tx: &mut Tx) -> UnchargedRef<'_, TestStorage, Meter, PricedByEvmGas> {
    tx.metered().uncharged::<PricedByEvmGas>()
}

/// The `T` under `key`, through the metered accessor.
fn get<T: std::any::Any + Send + Sync + Copy>(
    tx: &mut Tx,
    key: &SlotKey,
) -> Result<Option<T>, Error> {
    tx.metered().cache_get::<T>(key).map(|value| value.copied())
}

/// The same, through the checkpoint's and journal's lookup (no gas, no checks).
fn peek<T: std::any::Any + Copy>(tx: &mut Tx, key: &SlotKey) -> Option<T> {
    tx.metered().tx.scratchpad.cache_get::<T>(key).copied()
}

// -------------------------------------------------------------------------------------------
// Per-block cache: visibility and revert

#[test]
fn cache_put_then_get_in_one_phase() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(None));
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(7)));
    assert_eq!(get::<u64>(&mut tx, &key(2)), Ok(None));
    // Overwriting replaces.
    tx.metered().cache_put(&key(1), 8u64).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(8)));
}

#[test]
fn cache_put_is_visible_to_the_next_transaction_after_commit() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    let finalized = tx.finalize(Ok::<(), &str>(()));
    assert_eq!(finalized.outcome, PhaseOutcome::Committed);
    // Still only in the journal.
    let checkpoint = finalized.scratchpad.commit();
    assert_eq!(checkpoint.per_block.len(), 1);
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&7));
    // The next transaction of the block sees it, through the metered accessor too.
    let mut next: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(1000), COSTS);
    assert_eq!(get::<u64>(&mut next, &key(1)), Ok(Some(7)));
}

#[test]
fn cache_put_is_gone_after_scratchpad_revert() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    let finalized = tx.finalize(Ok::<(), &str>(()));
    assert_eq!(finalized.outcome, PhaseOutcome::Committed);
    let checkpoint = finalized.scratchpad.revert();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);
    assert_eq!(checkpoint.per_block.len(), 0);
}

#[test]
fn cache_put_is_gone_after_finalize_err_and_a_poisoned_phase() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    let finalized = tx.finalize(Err("module"));
    assert!(matches!(finalized.outcome, PhaseOutcome::Reverted(_)));
    assert_eq!(finalized.scratchpad.journal().cache_len(), 0);
    let checkpoint = finalized.scratchpad.commit();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);

    // A module that swallows the failure and returns `Ok`.
    let mut tx: Tx = new_tx(storage(), 1000);
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    tx.metered().charge(u64::MAX).unwrap_err();
    let finalized = tx.finalize(Ok::<(), &str>(()));
    assert!(matches!(
        finalized.outcome,
        PhaseOutcome::Reverted(RevertReason::Poisoned(_))
    ));
    assert_eq!(finalized.scratchpad.commit().per_block.len(), 0);
}

#[test]
fn a_scope_revert_drops_a_put_and_its_commit_keeps_it() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let reverted = tx.metered().open_scope();
    tx.metered()
        .scoped(&reverted)
        .cache_put(&key(1), 1u64)
        .unwrap();
    assert_eq!(
        tx.metered().scoped(&reverted).cache_get::<u64>(&key(1)),
        Ok(Some(&1))
    );
    tx.metered()
        .close_scope(reverted, ScopeEnd::Revert)
        .unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(None));

    let kept = tx.metered().open_scope();
    tx.metered().scoped(&kept).cache_put(&key(2), 2u64).unwrap();
    tx.metered().close_scope(kept, ScopeEnd::Commit).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(2)), Ok(Some(2)));
    let checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(checkpoint.cache_get::<u64>(&key(2)), Some(&2));
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);
}

/// A scope committed into its parent is still reverted with the parent.
#[test]
fn a_committed_scope_put_is_reverted_with_its_parent() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let outer = tx.metered().open_scope();
    let inner = tx.metered().scoped(&outer).open_scope();
    tx.metered()
        .scoped(&inner)
        .cache_put(&key(1), 1u64)
        .unwrap();
    tx.metered()
        .scoped(&outer)
        .close_scope(inner, ScopeEnd::Commit)
        .unwrap();
    assert_eq!(
        tx.metered().scoped(&outer).cache_get::<u64>(&key(1)),
        Ok(Some(&1))
    );
    tx.metered().close_scope(outer, ScopeEnd::Revert).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(None));
}

#[test]
fn a_leaked_scopes_put_is_reverted() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let leaked = ManuallyDrop::new(tx.metered().open_scope());
    tx.metered()
        .scoped(&leaked)
        .cache_put(&key(1), 1u64)
        .unwrap();
    // The next access through the enclosing accessor reverts the leaked scope.
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(None));

    // Also at finalize.
    let leaked = ManuallyDrop::new(tx.metered().open_scope());
    tx.metered()
        .scoped(&leaked)
        .cache_put(&key(2), 2u64)
        .unwrap();
    let checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(checkpoint.per_block.len(), 0);
}

#[test]
fn overwrite_then_revert_restores_the_previous_value() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 1u64).unwrap();
    let scope = tx.metered().open_scope();
    tx.metered()
        .scoped(&scope)
        .cache_put(&key(1), 2u64)
        .unwrap();
    tx.metered()
        .scoped(&scope)
        .cache_put(&key(1), 3u64)
        .unwrap();
    assert_eq!(
        tx.metered().scoped(&scope).cache_get::<u64>(&key(1)),
        Ok(Some(&3))
    );
    tx.metered().close_scope(scope, ScopeEnd::Revert).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(1)));

    // Over a committed value of an earlier transaction too.
    let checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    let mut next: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(10_000), COSTS);
    let scope = next.metered().open_scope();
    next.metered()
        .scoped(&scope)
        .cache_put(&key(1), 9u64)
        .unwrap();
    next.metered().close_scope(scope, ScopeEnd::Revert).unwrap();
    assert_eq!(get::<u64>(&mut next, &key(1)), Ok(Some(1)));
}

#[test]
fn one_key_with_two_types_gives_two_entries() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 7u64).unwrap();
    tx.metered().cache_put(&key(1), 7u32).unwrap();
    tx.metered().cache_put(&key(1), vec![1u8]).unwrap();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(7)));
    assert_eq!(get::<u32>(&mut tx, &key(1)), Ok(Some(7)));
    assert_eq!(get::<i64>(&mut tx, &key(1)), Ok(None));
    assert_eq!(tx.journal_cache_len(), 3);
    let checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(checkpoint.per_block.len(), 3);
    assert_eq!(checkpoint.cache_get::<Vec<u8>>(&key(1)), Some(&vec![1u8]));
}

/// The unmetered accessors (state transition function, block hooks).
#[test]
fn unmetered_checkpoint_cache_put_and_get() {
    let mut checkpoint = StateCheckpoint::new(storage());
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);
    checkpoint.cache_put(&key(1), 5u64);
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&5));
    let mut tx: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(1000), COSTS);
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(5)));
}

#[test]
fn journal_debug_prints_counts_not_values() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(&key(1), 123_456_789u64).unwrap();
    let debug = format!("{:?}", tx.metered().tx.scratchpad.journal());
    assert!(debug.contains("cache_entries: 1"), "{debug}");
    assert!(!debug.contains("123456789"), "{debug}");
}

/// The checkpoint, a scratchpad and a phase stay `Send` with the cache in them.
#[cfg(target_has_atomic = "ptr")]
#[test]
fn checkpoint_scratchpad_and_phase_are_send() {
    fn send<T: Send>() {}
    send::<StateCheckpoint<TestStorage>>();
    send::<TxScratchpad<TestStorage>>();
    send::<Tx>();
    send::<crate::PerBlockCache>();
}

impl<St: crate::Storage, M: StateGasMeter, R: AccessRights> MeteredTx<St, M, R> {
    fn journal_cache_len(&mut self) -> usize {
        self.metered().tx.scratchpad.journal().cache_len()
    }
}

// -------------------------------------------------------------------------------------------
// Per-block cache: gas

/// Known answers with [`COSTS`] (cache_get 29, cache_put 31, cache_put_per_byte 37), computed
/// by hand from the formulas: `key(1)` is 3 bytes.
#[test]
fn cache_gas_known_answers() {
    assert_eq!(key(1).len(), 3);
    // put of a `u8` (1 byte): 31 + 37·(3 + 1).
    let (gas, _) = gas_of(|state| state.tx.cache_put(state.level, &key(1), 0u8));
    assert_eq!(gas, 31 + 37 * 4);
    // get: cache_get.
    let metered_get = |tx: &mut Tx| tx.metered().cache_get::<u8>(&key(1)).map(drop);
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    metered_get(&mut tx).unwrap();
    assert_eq!(tx.metered_view().meter().used, 29);
    // put of a `u64`: 31 + 37·11 = 438; of a `Vec<u8>` of 4 bytes (size 12): 31 + 37·15 = 586.
    assert_eq!(
        gas_of(|state| state.cache_put(&key(1), 7u64).unwrap()).0,
        438
    );
    assert_eq!(
        gas_of(|state| state.cache_put(&key(1), vec![0u8; 4]).unwrap()).0,
        586
    );
    // The same through the uncharged accessor: a put is charged, a get is not.
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    unc(&mut tx).cache_put(&key(1), 7u64).unwrap();
    assert_eq!(tx.metered_view().meter().used, 438);
    assert_eq!(unc(&mut tx).cache_get::<u64>(&key(1)), Ok(Some(&7)));
    assert_eq!(unc(&mut tx).cache_get::<u64>(&key(2)), Ok(None));
    assert_eq!(tx.metered_view().meter().used, 438);
    assert!(!tx.metered_view().is_poisoned());
}

#[test]
fn cache_put_out_of_gas_stores_nothing_and_poisons() {
    for through_uncharged in [false, true] {
        // One short of the cost of a `u64` put (438).
        let mut tx: Tx = new_tx(storage(), 437);
        let err = if through_uncharged {
            unc(&mut tx).cache_put(&key(1), 7u64)
        } else {
            tx.metered().cache_put(&key(1), 7u64)
        };
        assert!(
            matches!(
                err,
                Err(StateAccessError::OutOfGas {
                    op: StateOp::CachePut { .. },
                    ..
                })
            ),
            "{err:?}"
        );
        assert!(tx.metered_view().is_poisoned());
        assert_eq!(tx.metered_view().meter().used, 0);
        assert_eq!(tx.journal_cache_len(), 0);
        assert_eq!(peek::<u64>(&mut tx, &key(1)), None);
    }
    // A get that cannot be paid for poisons too.
    let mut tx: Tx = new_tx(storage(), 28);
    assert!(matches!(
        get::<u64>(&mut tx, &key(1)),
        Err(StateAccessError::OutOfGas {
            op: StateOp::CacheGet { .. },
            ..
        })
    ));
    assert!(tx.metered_view().is_poisoned());
}

#[test]
fn cache_put_above_the_bound_is_value_too_large_and_poisons() {
    let over = MAX_STATE_VALUE_SIZE as u64 + 1;
    for size in [over, u64::MAX] {
        for through_uncharged in [false, true] {
            let mut tx: Tx = new_tx(storage(), u64::MAX);
            let value = Reported(size);
            let err = if through_uncharged {
                unc(&mut tx).cache_put(&key(1), value)
            } else {
                tx.metered().cache_put(&key(1), value)
            };
            // The exact size, on every platform (P7-12).
            assert_eq!(
                err,
                Err(StateAccessError::ValueTooLarge {
                    op: StateOp::CachePut { key: key(1) },
                    len: size,
                })
            );
            assert!(tx.metered_view().is_poisoned());
            assert_eq!(tx.metered_view().meter().used, 0);
            assert_eq!(tx.journal_cache_len(), 0);
        }
    }
    // The bound itself is allowed (and paid for).
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered()
        .cache_put(&key(1), Reported(MAX_STATE_VALUE_SIZE as u64))
        .unwrap();
    assert_eq!(
        tx.metered_view().meter().used,
        31 + 37 * (3 + MAX_STATE_VALUE_SIZE as u64)
    );
}

/// A size whose gas overflows `u32` units is a gas overflow, not a wrap.
#[test]
fn cache_put_gas_overflow_poisons() {
    let max = StateAccessCosts {
        cache_put_per_byte: u64::MAX,
        ..COSTS
    };
    let mut tx = MeteredTx::<_, _, TxRights>::new(scratchpad(storage()), Meter::new(u64::MAX), max);
    // Only the per-byte cost overflows here: "more than `u32::MAX` units" (the other way to a
    // `GasOverflow`) is unreachable today, since the size is at most `MAX_STATE_VALUE_SIZE`
    // (1 MiB) and the key at most `MAX_CACHE_KEY_LEN` (256 bytes).
    let err = tx.metered().cache_put(&key(1), 1u8).unwrap_err();
    assert!(
        matches!(
            err,
            StateAccessError::GasOverflow {
                op: StateOp::CachePut { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(tx.metered_view().meter().used, 0);
    assert_eq!(tx.metered().cache_put(&key(1), 1u8), Err(Error::Poisoned));
}

#[test]
fn a_poisoned_phase_refuses_cache_access_and_charges_nothing() {
    let mut tx: Tx = new_tx(storage(), 1000);
    tx.metered().charge(2000).unwrap_err();
    let used = tx.metered_view().meter().clone();
    assert_eq!(get::<u64>(&mut tx, &key(1)), Err(Error::Poisoned));
    assert_eq!(tx.metered().cache_put(&key(1), 1u64), Err(Error::Poisoned));
    assert_eq!(
        unc(&mut tx).cache_get::<u64>(&key(1)).map(drop),
        Err(Error::Poisoned)
    );
    assert_eq!(unc(&mut tx).cache_put(&key(1), 1u64), Err(Error::Poisoned));
    assert_eq!(tx.metered_view().meter(), &used);
    assert_eq!(tx.journal_cache_len(), 0);
}

// -------------------------------------------------------------------------------------------
// CacheSize

#[test]
fn cache_size_known_answers() {
    assert_eq!(true.cache_size(), 1);
    assert_eq!(0u8.cache_size(), 1);
    assert_eq!(0i8.cache_size(), 1);
    assert_eq!(0u16.cache_size(), 2);
    assert_eq!(0i16.cache_size(), 2);
    assert_eq!(0u32.cache_size(), 4);
    assert_eq!(0i32.cache_size(), 4);
    assert_eq!(0u64.cache_size(), 8);
    assert_eq!(0i64.cache_size(), 8);
    // `usize` counts 8 bytes on every target (`make test32` runs this on 32 bits).
    assert_eq!(0usize.cache_size(), 8);
    assert_eq!(0isize.cache_size(), 8);
    assert_eq!(0u128.cache_size(), 16);
    assert_eq!(0i128.cache_size(), 16);
    assert_eq!([0u8; 0].cache_size(), 0);
    assert_eq!([0u8; 32].cache_size(), 32);
    assert_eq!(Vec::<u8>::new().cache_size(), 8);
    assert_eq!(vec![0u8; 5].cache_size(), 13);
    assert_eq!(String::new().cache_size(), 8);
    assert_eq!(String::from("héllo").cache_size(), 8 + 6);
    let boxed = Box::new(7u32);
    assert_eq!(boxed.cache_size(), 4);
    assert_eq!(Some(7u32).cache_size(), 5);
    assert_eq!(None::<u32>.cache_size(), 1);
    assert_eq!(Some(vec![0u8; 2]).cache_size(), 1 + 10);
    let nested = Box::new(Some(Box::new(1u8)));
    assert_eq!(nested.cache_size(), 2);
    // Sums saturate.
    assert_eq!(Some(Reported(u64::MAX)).cache_size(), u64::MAX);
}

// -------------------------------------------------------------------------------------------
// Uncharged access

/// The gas used by `f` through the uncharged accessor on a fresh phase.
fn unc_gas_of<T>(
    f: impl FnOnce(&mut UnchargedRef<'_, TestStorage, Meter, PricedByEvmGas>) -> T,
) -> (u64, T) {
    let mut tx = new_tx::<TxRights>(storage(), u64::MAX);
    let result = f(&mut unc(&mut tx));
    (tx.metered_view().meter().used, result)
}

#[test]
fn uncharged_user_access_charges_zero_and_metered_the_formula() {
    let value_key = value().slot_key();
    // The same operations as `state_access_gas_known_answers`.
    assert_eq!(gas_of(|s| StateReader::<User>::get(s, &value_key)).0, 145);
    assert_eq!(unc_gas_of(|s| StateReader::<User>::get(s, &value_key)).0, 0);
    assert_eq!(gas_of(|s| value().get(s)).0, 197);
    assert_eq!(unc_gas_of(|s| value().get(s)).0, 0);
    assert_eq!(gas_of(|s| map().set(&1, &9, s)).0, 183);
    assert_eq!(unc_gas_of(|s| map().set(&1, &9, s)).0, 0);
    assert_eq!(gas_of(|s| value().delete(s)).0, 89);
    assert_eq!(unc_gas_of(|s| value().delete(s)).0, 0);
    // Values come back the same.
    assert_eq!(unc_gas_of(|s| map().get(&1, s)).1, Ok(Some(10)));
    assert_eq!(unc_gas_of(|s| map().get(&3, s)).1, Ok(None));
    // `charge` and `charge_linear` charge like the metered accessor's.
    assert_eq!(unc_gas_of(|s| s.charge(5)).0, 5);
    assert_eq!(unc_gas_of(|s| s.charge_linear(5, 3, 4)).0, 17);
    assert_eq!(gas_of(|s| s.charge_linear(5, 3, 4)).0, 17);
}

#[test]
fn uncharged_writes_are_seen_by_a_later_metered_read() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    map().set(&1, &77, &mut unc(&mut tx)).unwrap();
    map().delete(&2, &mut unc(&mut tx)).unwrap();
    assert_eq!(map().get(&1, &mut tx.metered()), Ok(Some(77)));
    assert_eq!(map().get(&2, &mut tx.metered()), Ok(None));
    // And the other way round.
    map().set(&3, &5, &mut tx.metered()).unwrap();
    assert_eq!(map().get(&3, &mut unc(&mut tx)), Ok(Some(5)));
}

#[test]
fn uncharged_writes_are_kept_on_ok_and_reverted_otherwise() {
    let write = |tx: &mut Tx| map().set(&5, &50, &mut unc(tx)).unwrap();

    let mut tx: Tx = new_tx(storage(), u64::MAX);
    write(&mut tx);
    let mut checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(map().get(&5, &mut checkpoint).unwrap_infallible(), Some(50));

    // `finalize(Err)`.
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    write(&mut tx);
    let mut checkpoint = tx.finalize(Err("module")).scratchpad.commit();
    assert_eq!(map().get(&5, &mut checkpoint).unwrap_infallible(), None);

    // A poisoned phase.
    let mut tx: Tx = new_tx(storage(), 100);
    write(&mut tx);
    tx.metered().charge(u64::MAX).unwrap_err();
    let mut checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(map().get(&5, &mut checkpoint).unwrap_infallible(), None);

    // A scope revert, from an uncharged accessor of the scoped one.
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let token = tx.metered().open_scope();
    map()
        .set(
            &5,
            &50,
            &mut tx.metered().scoped(&token).uncharged::<PricedByEvmGas>(),
        )
        .unwrap();
    assert_eq!(
        map().get(
            &5,
            &mut tx.metered().scoped(&token).uncharged::<PricedByEvmGas>()
        ),
        Ok(Some(50))
    );
    tx.metered().close_scope(token, ScopeEnd::Revert).unwrap();
    assert_eq!(map().get(&5, &mut unc(&mut tx)), Ok(None));
    // Committed instead, it stays.
    let token = tx.metered().open_scope();
    map()
        .set(
            &5,
            &50,
            &mut tx.metered().scoped(&token).uncharged::<PricedByEvmGas>(),
        )
        .unwrap();
    tx.metered().close_scope(token, ScopeEnd::Commit).unwrap();
    assert_eq!(map().get(&5, &mut unc(&mut tx)), Ok(Some(50)));

    // `TxScratchpad::revert`.
    let finalized = tx.finalize(Ok::<(), &str>(()));
    let mut checkpoint = finalized.scratchpad.revert();
    assert_eq!(map().get(&5, &mut checkpoint).unwrap_infallible(), None);
}

#[test]
fn uncharged_access_on_a_poisoned_phase_is_poisoned_and_adds_no_hint() {
    let mut tx: Tx = new_tx(storage(), 10);
    tx.metered().charge(11).unwrap_err();
    assert_eq!(map().get(&1, &mut unc(&mut tx)), Err(Error::Poisoned));
    assert_eq!(map().set(&1, &1, &mut unc(&mut tx)), Err(Error::Poisoned));
    assert_eq!(map().delete(&1, &mut unc(&mut tx)), Err(Error::Poisoned));
    assert_eq!(tx.journal_len(), 0);
    let (_, accesses, _, witness) = finalize_and_freeze(tx, Ok(()));
    assert!(accesses.user.ordered_reads.is_empty());
    assert_eq!(witness.len(), 0);

    // An unpoisoned read is recorded (uncharged does not mean unrecorded).
    let mut tx: Tx = new_tx(storage(), 10);
    assert_eq!(map().get(&1, &mut unc(&mut tx)), Ok(Some(10)));
    assert_eq!(tx.metered_view().meter().used, 0);
    let (_, accesses, _, witness) = finalize_and_freeze(tx, Ok(()));
    assert_eq!(accesses.user.ordered_reads.len(), 1);
    assert!(!witness.is_empty());
}

#[test]
fn uncharged_value_too_large_poisons() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let too_large = SlotValue::from(vec![0u8; MAX_STATE_VALUE_SIZE + 1]);
    let key = map().slot_key(&1);
    let err = StateWriter::<User>::set(&mut unc(&mut tx), &key, too_large).unwrap_err();
    assert_eq!(
        err,
        StateAccessError::ValueTooLarge {
            op: StateOp::Write {
                namespace: Namespace::User,
                key: key.clone()
            },
            len: MAX_STATE_VALUE_SIZE as u64 + 1
        }
    );
    assert!(tx.metered_view().is_poisoned());
    assert_eq!(tx.journal_len(), 0);
    assert_eq!(map().get(&1, &mut unc(&mut tx)), Err(Error::Poisoned));
    // The bound itself is fine.
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let at_bound = SlotValue::from(vec![0u8; MAX_STATE_VALUE_SIZE]);
    StateWriter::<User>::set(&mut unc(&mut tx), &key, at_bound).unwrap();
    assert_eq!(tx.metered_view().meter().used, 0);
}

#[test]
fn uncharged_access_through_a_stale_scope_is_scope_misuse() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let token = tx.metered().open_scope();
    // An access through the enclosing accessor reverts the leaked scope.
    value().get(&mut tx.metered()).unwrap();
    let mut stale = tx.metered().scoped(&token).uncharged::<PricedByEvmGas>();
    assert_eq!(map().get(&1, &mut stale), Err(Error::ScopeMisuse));
    assert!(tx.metered_view().is_poisoned());
    assert_eq!(tx.metered_view().meter().used, 197 + COSTS.scope_open);
}

// -------------------------------------------------------------------------------------------
// Replay

/// One step of a phase over the uncharged accessor and the cache.
#[derive(Debug, Clone, test_strategy::Arbitrary)]
enum UOp {
    UncharedSet(#[strategy(0u8..4)] u8, u8),
    UncharedGet(#[strategy(0u8..4)] u8),
    UncharedDelete(#[strategy(0u8..4)] u8),
    MeteredSet(#[strategy(0u8..4)] u8, u8),
    MeteredGet(#[strategy(0u8..4)] u8),
    CachePut(#[strategy(0u8..3)] u8, u64),
    CacheGet(#[strategy(0u8..3)] u8),
    UncharedCachePut(#[strategy(0u8..3)] u8, Vec<u8>),
    UncharedCacheGet(#[strategy(0u8..3)] u8),
    Open,
    Close(bool),
    Charge(#[strategy(0u64..300)] u64),
}

fn run_uops(ops: &[UOp], tx: &mut Tx) -> Vec<String> {
    let mut tokens: Vec<ScopeToken> = Vec::new();
    ops.iter()
        .map(|op| {
            let mut state = innermost(tx, &tokens);
            match op {
                UOp::UncharedSet(k, v) => {
                    let mut free = state.uncharged::<PricedByEvmGas>();
                    format!("{:?}", map().set(k, &u32::from(*v), &mut free))
                }
                UOp::UncharedGet(k) => {
                    let mut free = state.uncharged::<PricedByEvmGas>();
                    format!("{:?}", map().get(k, &mut free))
                }
                UOp::UncharedDelete(k) => {
                    let mut free = state.uncharged::<PricedByEvmGas>();
                    format!("{:?}", map().delete(k, &mut free))
                }
                UOp::MeteredSet(k, v) => {
                    format!("{:?}", map().set(k, &u32::from(*v), &mut state))
                }
                UOp::MeteredGet(k) => format!("{:?}", map().get(k, &mut state)),
                UOp::CachePut(k, v) => format!("{:?}", state.cache_put(&key(*k), *v)),
                UOp::CacheGet(k) => format!("{:?}", state.cache_get::<u64>(&key(*k))),
                UOp::UncharedCachePut(k, v) => {
                    let mut free = state.uncharged::<PricedByEvmGas>();
                    format!("{:?}", free.cache_put(&key(*k), v.clone()))
                }
                UOp::UncharedCacheGet(k) => {
                    let mut free = state.uncharged::<PricedByEvmGas>();
                    format!("{:?}", free.cache_get::<Vec<u8>>(&key(*k)))
                }
                UOp::Open => {
                    let token = state.open_scope();
                    tokens.push(token);
                    "open".into()
                }
                UOp::Close(commit) => {
                    let end = if *commit {
                        ScopeEnd::Commit
                    } else {
                        ScopeEnd::Revert
                    };
                    match tokens.pop() {
                        Some(token) => {
                            format!("{:?}", innermost(tx, &tokens).close_scope(token, end))
                        }
                        None => "no scope".into(),
                    }
                }
                UOp::Charge(gas) => format!("{:?}", state.charge(*gas)),
            }
        })
        .collect()
}

/// Random phases of uncharged reads and writes, metered ones, cache puts and gets, scopes and
/// charges, with random budgets: the prover and the verifier (which has only the witness) agree
/// on the results, the gas, the outcome, the root and the cache.
#[test_strategy::proptest]
fn verifier_replays_uncharged_and_cache_phases(
    #[strategy(prop_vec(any::<UOp>(), 0..40))] ops: Vec<UOp>,
    #[strategy(0u64..6_000)] budget: u64,
    module_ok: bool,
    commit_scratchpad: bool,
) {
    let storage = storage();
    let prev_root = storage.root();
    let replay = |checkpoint: StateCheckpoint<TestStorage>| {
        let mut tx: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(budget), COSTS);
        let results = run_uops(&ops, &mut tx);
        let result = if module_ok { Ok(()) } else { Err("module") };
        let finalized = tx.finalize(result);
        let checkpoint = if commit_scratchpad {
            finalized.scratchpad.commit()
        } else {
            finalized.scratchpad.revert()
        };
        let cached: Vec<_> = (0..3)
            .map(|k| {
                (
                    checkpoint.cache_get::<u64>(&key(k)).copied(),
                    checkpoint.cache_get::<Vec<u8>>(&key(k)).cloned(),
                )
            })
            .collect();
        let (root, _, accessory, witness, _) = checkpoint.materialize_update(prev_root);
        (
            results,
            finalized.meter,
            finalized.outcome,
            cached,
            root,
            accessory.freeze(),
            witness,
        )
    };
    let (results, meter, outcome, cached, root, accessory, witness) =
        replay(StateCheckpoint::new(storage.clone()));
    let verifier = StateCheckpoint::with_witness(
        TestStorage::Verifier,
        crate::test_utils::borsh_roundtrip(&witness),
    );
    let (v_results, v_meter, v_outcome, v_cached, v_root, v_accessory, v_witness) =
        replay(verifier);
    assert_eq!(v_results, results);
    assert_eq!(v_meter, meter);
    assert_eq!(v_outcome, outcome);
    assert_eq!(v_cached, cached);
    assert_eq!(v_root, root);
    assert_eq!(v_accessory, accessory);
    v_witness.ensure_consumed().unwrap();
    assert!(meter.used <= budget);
    if outcome != PhaseOutcome::Committed || !commit_scratchpad {
        assert!(cached.iter().all(|(a, b)| a.is_none() && b.is_none()));
    }
}

// -------------------------------------------------------------------------------------------
// Per-block cache: the revertable part (P7-10)

/// A checkpoint whose cache holds `put`, put through a transaction's scratchpad commit.
fn checkpoint_with_tx_put(key: &SlotKey, value: u64) -> StateCheckpoint<TestStorage> {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    tx.metered().cache_put(key, value).unwrap();
    tx.finalize(Ok::<(), &str>(())).scratchpad.commit()
}

/// P7-10: a transaction's cache put, moved into the checkpoint by the scratchpad's commit, is
/// dropped by `discard_revertable_storage_cache` like the transaction's writes.
#[test]
fn discard_drops_the_cache_puts_of_a_committed_transaction() {
    let mut checkpoint = checkpoint_with_tx_put(&key(1), 7);
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&7));
    checkpoint.discard_revertable_storage_cache();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);
    assert_eq!(checkpoint.per_block.len(), 0);
    // A later transaction sees nothing, through the metered accessor too.
    let mut next: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(1000), COSTS);
    assert_eq!(get::<u64>(&mut next, &key(1)), Ok(None));
}

/// P7-10: after `commit_revertable_storage_cache` a discard keeps the entry; a later put is
/// dropped alone, and a discarded overwrite shows the committed value again.
#[test]
fn commit_then_discard_keeps_the_cache_put() {
    let mut checkpoint = checkpoint_with_tx_put(&key(1), 7);
    checkpoint.commit_revertable_storage_cache();
    assert_eq!(checkpoint.per_block.revertable_len(), 0);
    checkpoint.discard_revertable_storage_cache();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&7));

    // A transaction after the commit point overwrites and adds, then is dropped.
    let mut tx: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(10_000), COSTS);
    tx.metered().cache_put(&key(1), 8u64).unwrap();
    tx.metered().cache_put(&key(2), 9u64).unwrap();
    let mut checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.commit();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&8));
    assert_eq!(checkpoint.cache_get::<u64>(&key(2)), Some(&9));
    checkpoint.discard_revertable_storage_cache();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&7));
    assert_eq!(checkpoint.cache_get::<u64>(&key(2)), None);
}

/// P7-10: lookups see the revertable part, shadowing the committed one, and
/// `refresh_versions` commits it like the storage caches.
#[test]
fn lookups_see_the_revertable_part_and_refresh_commits_it() {
    let mut checkpoint = StateCheckpoint::new(storage());
    checkpoint.cache_put(&key(1), 1u64);
    checkpoint.commit_revertable_storage_cache();
    checkpoint.cache_put(&key(1), 2u64);
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&2));
    let mut tx: Tx = MeteredTx::new(TxScratchpad::new(checkpoint), Meter::new(1000), COSTS);
    assert_eq!(get::<u64>(&mut tx, &key(1)), Ok(Some(2)));
    assert_eq!(peek::<u64>(&mut tx, &key(1)), Some(2));
    let mut checkpoint = tx.finalize(Ok::<(), &str>(())).scratchpad.revert();
    checkpoint.refresh_versions(|_| crate::CheckpointVersions::GENESIS);
    checkpoint.discard_revertable_storage_cache();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), Some(&2));
}

/// P7-10: the unmetered `cache_put` (block hooks) is revertable like a hook's state writes.
#[test]
fn unmetered_cache_put_is_dropped_by_discard() {
    let mut checkpoint = StateCheckpoint::new(storage());
    checkpoint.cache_put(&key(1), 5u64);
    checkpoint.discard_revertable_storage_cache();
    assert_eq!(checkpoint.cache_get::<u64>(&key(1)), None);
}

// -------------------------------------------------------------------------------------------
// Per-block cache: the key bound (P7-14)

/// A key of `len` bytes in total (`SlotKey::len`, prefix included).
fn key_of_len(len: usize) -> SlotKey {
    let prefix = Prefix::new(7, 1);
    let probe = SlotKey::from_parts(&prefix, &[]);
    let key = SlotKey::from_parts(&prefix, &vec![0u8; len - probe.len()]);
    assert_eq!(key.len(), len);
    key
}

/// P7-14: a key of `MAX_CACHE_KEY_LEN` bytes is accepted by every cache get and put; one more
/// byte is `CacheKeyTooLong`, poisons the phase, charges nothing and stores nothing.
#[test]
fn a_cache_key_above_the_bound_is_refused_and_poisons() {
    let ok = key_of_len(MAX_CACHE_KEY_LEN);
    let long = key_of_len(MAX_CACHE_KEY_LEN + 1);
    let too_long = Err(StateAccessError::CacheKeyTooLong {
        len: MAX_CACHE_KEY_LEN as u64 + 1,
    });
    for through_uncharged in [false, true] {
        let new = || -> Tx { new_tx(storage(), u64::MAX) };
        // The bound itself.
        let mut tx = new();
        if through_uncharged {
            unc(&mut tx).cache_put(&ok, 1u64).unwrap();
            assert_eq!(unc(&mut tx).cache_get::<u64>(&ok), Ok(Some(&1)));
        } else {
            tx.metered().cache_put(&ok, 1u64).unwrap();
            assert_eq!(get::<u64>(&mut tx, &ok), Ok(Some(1)));
        }
        assert!(!tx.metered_view().is_poisoned());

        // One byte more: a put.
        let mut tx = new();
        let put = if through_uncharged {
            unc(&mut tx).cache_put(&long, 1u64)
        } else {
            tx.metered().cache_put(&long, 1u64)
        };
        assert_eq!(put, too_long.clone());
        assert!(tx.metered_view().is_poisoned());
        assert_eq!(tx.metered_view().meter().used, 0);
        assert_eq!(tx.journal_cache_len(), 0);
        assert_eq!(peek::<u64>(&mut tx, &long), None);

        // A get.
        let mut tx = new();
        let got = if through_uncharged {
            unc(&mut tx).cache_get::<u64>(&long).map(drop)
        } else {
            get::<u64>(&mut tx, &long).map(drop)
        };
        assert_eq!(got, too_long.clone().map(drop));
        assert!(tx.metered_view().is_poisoned());
        assert_eq!(tx.metered_view().meter().used, 0);
        assert_eq!(get::<u64>(&mut tx, &ok), Err(Error::Poisoned));
    }
}

/// P7-14: the key is checked before the size: a long key with a huge value reports the key.
#[test]
fn the_key_bound_is_checked_before_the_size() {
    let mut tx: Tx = new_tx(storage(), u64::MAX);
    let err = tx
        .metered()
        .cache_put(&key_of_len(MAX_CACHE_KEY_LEN + 1), Reported(u64::MAX));
    assert!(
        matches!(err, Err(StateAccessError::CacheKeyTooLong { .. })),
        "{err:?}"
    );
}
