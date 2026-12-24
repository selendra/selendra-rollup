//! Oversized unmetered writes are refused and recorded, one test per writer. Debug builds run
//! these too, so no assertion is left on the path. Each test allocates the large buffers once
//! and clones them (a `SlotValue` is reference counted).

use crate::metered::MAX_STATE_VALUE_SIZE;
use crate::test_state::UnwrapInfallible;
use crate::test_storage::TestStorage;
use crate::{
    Accessory, CacheSize, CheckpointVersions, Kernel, Namespace, Prefix, RefusedWrite, SlotKey,
    SlotValue, StateCheckpoint, StateReader, StateVec, StateWriter, Storage, TxScratchpad,
    UnmeteredTarget, User,
};

fn key(k: u8) -> SlotKey {
    SlotKey::new(&Prefix::new(7, 0), &k, &crate::BorshCodec)
}

fn small(v: u8) -> SlotValue {
    SlotValue::from(vec![v])
}

/// A value of exactly the bound, and one a byte over it.
fn at_and_over_the_bound() -> (SlotValue, SlotValue) {
    (
        SlotValue::from(vec![1; MAX_STATE_VALUE_SIZE]),
        SlotValue::from(vec![2; MAX_STATE_VALUE_SIZE + 1]),
    )
}

/// `checkpoint`'s record is `count` refusals, the first of them `target`'s write to `key(1)`,
/// one byte over the bound.
fn assert_record(checkpoint: &StateCheckpoint<TestStorage>, target: UnmeteredTarget, count: u64) {
    let refused = checkpoint.refused_writes().expect("a refused write");
    assert_eq!(
        refused.first(),
        &RefusedWrite {
            target,
            key: key(1),
            size: MAX_STATE_VALUE_SIZE as u64 + 1,
        }
    );
    assert_eq!(refused.count(), count);
}

/// A storage holding `small(9)` under `key(1)` and `key(3)` in User and Kernel state.
fn storage() -> TestStorage {
    TestStorage::default().commit_with(|state| {
        for k in [1, 3] {
            StateWriter::<User>::set(state, &key(k), small(9)).unwrap_infallible();
            StateWriter::<Kernel>::set(state, &key(k), small(9)).unwrap_infallible();
        }
    })
}

/// The checkpoint writer of the provable namespace `N`: `key(1)` holds a value, `key(2)` is
/// absent.
macro_rules! provable_writer_test {
    ($name:ident, $namespace:ty, $target:expr) => {
        #[test]
        fn $name() {
            let (limit, over) = at_and_over_the_bound();
            let mut state = StateCheckpoint::new(storage());
            let target = UnmeteredTarget::State($target);

            StateWriter::<$namespace>::set(&mut state, &key(1), over.clone()).unwrap_infallible();
            StateWriter::<$namespace>::set(&mut state, &key(2), over.clone()).unwrap_infallible();
            assert_eq!(
                StateReader::<$namespace>::get(&mut state, &key(1)).unwrap_infallible(),
                Some(small(9))
            );
            assert_eq!(
                StateReader::<$namespace>::get(&mut state, &key(2)).unwrap_infallible(),
                None
            );
            assert_record(&state, target.clone(), 2);

            StateWriter::<$namespace>::set(&mut state, &key(3), limit.clone()).unwrap_infallible();
            assert_eq!(
                StateReader::<$namespace>::get(&mut state, &key(3)).unwrap_infallible(),
                Some(limit)
            );
            assert_record(&state, target.clone(), 2);

            state.discard_revertable_storage_cache();
            state.refresh_versions(|_| CheckpointVersions::GENESIS);
            assert_record(&state, target, 2);

            assert_eq!(state.take_refused_writes().map(|r| r.count()), Some(2));
            assert_eq!(state.refused_writes(), None);
            assert_eq!(state.take_refused_writes(), None);
        }
    };
}

provable_writer_test!(checkpoint_user_writer, User, Namespace::User);
provable_writer_test!(checkpoint_kernel_writer, Kernel, Namespace::Kernel);

#[test]
fn checkpoint_accessory_writer() {
    let (limit, over) = at_and_over_the_bound();
    let mut state = StateCheckpoint::new(TestStorage::default());
    let target = UnmeteredTarget::State(Namespace::Accessory);
    let set = |state: &mut StateCheckpoint<TestStorage>, k: u8, value: SlotValue| {
        StateWriter::<Accessory>::set(state, &key(k), value).unwrap_infallible();
    };

    set(&mut state, 1, small(9));
    set(&mut state, 1, over.clone());
    set(&mut state, 2, over);
    set(&mut state, 3, limit.clone());
    assert_record(&state, target.clone(), 2);
    state.discard_revertable_storage_cache();
    state.refresh_versions(|_| CheckpointVersions::GENESIS);
    assert_record(&state, target, 2);
    assert!(state.take_refused_writes().is_some());
    assert_eq!(state.refused_writes(), None);

    let (_, accessory, _) = state.freeze();
    assert_eq!(
        accessory.freeze(),
        [(key(1), Some(small(9))), (key(3), Some(limit))]
    );
}

#[test]
fn scratchpad_user_writer() {
    let (limit, over) = at_and_over_the_bound();
    let target = UnmeteredTarget::State(Namespace::User);
    let mut tx = TxScratchpad::new(StateCheckpoint::new(storage()));
    assert_eq!(tx.refused_writes(), None);

    StateWriter::<User>::set(&mut tx, &key(1), over.clone()).unwrap_infallible();
    StateWriter::<User>::set(&mut tx, &key(2), over.clone()).unwrap_infallible();
    // Checked before journaling.
    assert!(tx.journal().get(Namespace::User, &key(1)).is_none());
    assert!(tx.journal().get(Namespace::User, &key(2)).is_none());
    assert_eq!(
        StateReader::<User>::get(&mut tx, &key(1)).unwrap_infallible(),
        Some(small(9))
    );
    assert_eq!(
        StateReader::<User>::get(&mut tx, &key(2)).unwrap_infallible(),
        None
    );
    assert_eq!(tx.refused_writes().map(|r| r.count()), Some(2));
    StateWriter::<User>::set(&mut tx, &key(3), limit.clone()).unwrap_infallible();

    // The record survives a revert, the writes do not.
    let checkpoint = tx.revert();
    assert_record(&checkpoint, target.clone(), 2);

    let mut tx = TxScratchpad::new(checkpoint);
    StateWriter::<User>::set(&mut tx, &key(3), limit.clone()).unwrap_infallible();
    StateWriter::<User>::set(&mut tx, &key(1), over).unwrap_infallible();
    assert_eq!(tx.refused_writes().map(|r| r.count()), Some(1));
    let mut state = tx.commit();
    assert_record(&state, target, 3);
    assert_eq!(
        StateReader::<User>::get(&mut state, &key(3)).unwrap_infallible(),
        Some(limit)
    );
    assert_eq!(
        StateReader::<User>::get(&mut state, &key(1)).unwrap_infallible(),
        Some(small(9))
    );
}

/// P8-09: a scratchpad reports only the refusals of writes made through it, not an earlier
/// hook's or an earlier (reverted) transaction's, which would make its settlement look refused.
/// The checkpoint's record keeps them all, with its own first write.
#[test]
fn a_scratchpad_reports_only_its_own_refused_writes() {
    let (_, over) = at_and_over_the_bound();
    let mut state = StateCheckpoint::new(storage());
    StateWriter::<Kernel>::set(&mut state, &key(1), over.clone()).unwrap_infallible();

    let mut tx = TxScratchpad::new(state);
    assert_eq!(tx.refused_writes(), None);
    StateWriter::<User>::set(&mut tx, &key(2), over.clone()).unwrap_infallible();
    assert_eq!(
        tx.refused_writes().map(|r| r.first().key.clone()),
        Some(key(2))
    );
    let state = tx.revert();
    assert_record(&state, UnmeteredTarget::State(Namespace::Kernel), 2);

    let tx = TxScratchpad::new(state);
    assert_eq!(tx.refused_writes(), None);
    let mut tx = TxScratchpad::new(tx.commit());
    StateWriter::<User>::set(&mut tx, &key(3), over).unwrap_infallible();
    assert_eq!(tx.refused_writes().map(|r| r.count()), Some(1));
    let state = tx.commit();
    assert_record(&state, UnmeteredTarget::State(Namespace::Kernel), 3);
}

/// P8-11: a refused push leaves a hole in a `StateVec`; `pop` drops it, so a loop popping
/// until the vector is empty ends.
#[test]
fn pop_drops_the_hole_a_refused_push_left() {
    let mut state = StateCheckpoint::new(TestStorage::default());
    let mut vec = StateVec::<Vec<u8>>::with_codec(Prefix::new(7, 1), crate::BorshCodec);
    let big = vec![0; MAX_STATE_VALUE_SIZE];
    for value in [&big, &vec![1], &big] {
        vec.push(value, &mut state).unwrap_infallible();
    }
    assert_eq!(vec.len(&mut state).unwrap_infallible(), 3);

    for (popped, len) in [(None, 2), (Some(vec![1]), 1), (None, 0), (None, 0)] {
        assert_eq!(vec.pop(&mut state).unwrap_infallible(), popped);
        assert_eq!(vec.len(&mut state).unwrap_infallible(), len);
    }
}

/// A cache value of a reported size.
#[derive(Debug, PartialEq)]
struct Reported(u64);

impl CacheSize for Reported {
    fn cache_size(&self) -> u64 {
        self.0
    }
}

#[test]
fn cache_put() {
    let limit = MAX_STATE_VALUE_SIZE as u64;
    let mut state = StateCheckpoint::new(TestStorage::default());
    state.cache_put(&key(1), Reported(1));

    state.cache_put(&key(1), Reported(limit + 1));
    state.cache_put(&key(2), Reported(u64::MAX));
    assert_eq!(state.cache_get::<Reported>(&key(1)), Some(&Reported(1)));
    assert_eq!(state.cache_get::<Reported>(&key(2)), None);
    assert_record(&state, UnmeteredTarget::PerBlockCache, 2);

    state.cache_put(&key(3), Reported(limit));
    assert_eq!(state.cache_get::<Reported>(&key(3)), Some(&Reported(limit)));

    state.discard_revertable_storage_cache();
    state.refresh_versions(|_| CheckpointVersions::GENESIS);
    let state = TxScratchpad::new(state).revert();
    assert_record(&state, UnmeteredTarget::PerBlockCache, 2);
}

/// A refused write leaves no trace in the block: the same accesses, witness and root as the
/// block without it.
#[test]
fn a_refused_write_does_not_change_the_block() {
    let (_, over) = at_and_over_the_bound();
    let storage = storage();
    let prev_root = storage.root();
    let block = |refused: Option<&SlotValue>| {
        let mut state = StateCheckpoint::new(storage.clone());
        StateWriter::<User>::set(&mut state, &key(2), small(1)).unwrap_infallible();
        if let Some(over) = refused {
            for k in [1, 4] {
                StateWriter::<User>::set(&mut state, &key(k), over.clone()).unwrap_infallible();
                StateWriter::<Kernel>::set(&mut state, &key(k), over.clone()).unwrap_infallible();
                StateWriter::<Accessory>::set(&mut state, &key(k), over.clone())
                    .unwrap_infallible();
            }
            let mut tx = TxScratchpad::new(state);
            StateWriter::<User>::set(&mut tx, &key(3), over.clone()).unwrap_infallible();
            state = tx.commit();
        }
        let (accesses, accessory, witness) = state.freeze();
        let hints = witness.len();
        let (root, _) = storage
            .compute_state_update(accesses.clone(), &witness, prev_root)
            .unwrap();
        (accesses, accessory.freeze(), hints, root)
    };
    assert_eq!(block(Some(&over)), block(None));
}
