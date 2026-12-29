//! The invariants over random sequences of the kernel's calls.

mod common;

use std::collections::BTreeMap;

use common::*;
use proptest::prelude::*;
use selendra_modules_api::{ChainState, KernelStateAccessor};

#[derive(Debug, Clone)]
enum Step {
    Sync {
        da_millis: i64,
        root: u8,
    },
    Begin {
        increase: u64,
        timestamp: Option<u64>,
    },
    End {
        used: u64,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (prop_oneof![-5_000i64..50_000, any::<i64>()], any::<u8>())
            .prop_map(|(da_millis, root)| Step::Sync { da_millis, root }),
        (
            prop_oneof![0u64..4, any::<u64>()],
            proptest::option::of(prop_oneof![0u64..60, any::<u64>()]),
        )
            .prop_map(|(increase, timestamp)| Step::Begin {
                increase,
                timestamp
            }),
        any::<u64>().prop_map(|used| Step::End { used }),
    ]
}

proptest! {
    #[test]
    fn invariants_hold(
        genesis_millis in -5_000i64..50_000,
        steps in proptest::collection::vec(step(), 0..40),
    ) {
        let (mut runtime, mut checkpoint) = genesis_at(genesis_millis);
        let state = &mut KernelStateAccessor::new(&mut checkpoint);
        let chain_state = &mut runtime.chain_state;
        let secs = |millis: i64| u64::try_from(millis.max(0) / 1000).unwrap();
        let mut time = secs(genesis_millis);
        // By true slot; slot 0 is genesis.
        let mut da_times = BTreeMap::from([(0, time)]);
        let mut blocks = 0;
        let mut slot = 0;
        let mut roots = BTreeMap::new();
        for step in steps {
            match step {
                Step::Sync { da_millis, root: byte } => {
                    chain_state.synchronize_chain(&header(da_millis), &root(byte), state);
                    slot += 1;
                    da_times.insert(slot, secs(da_millis));
                    roots.insert(slot, root(byte));
                }
                Step::Begin { increase, timestamp } => {
                    chain_state.begin_rollup_block(&block(increase, timestamp), state);
                    blocks += 1;
                    let new_time = block_time(state).unwrap();
                    prop_assert!(new_time >= time);
                    // P8-31: the visible slot's DA time is a floor.
                    let visible_da = da_times[&visible_slot(state).unwrap().get()];
                    prop_assert!(new_time >= visible_da);
                    prop_assert!(new_time <= time.max(visible_da).max(da_times[&slot]));
                    time = new_time;
                }
                Step::End { used } => chain_state.end_rollup_block(&gas(used), state),
            }
            let visible = visible_slot(state).map_or(0, |visible| visible.get());
            prop_assert!(visible <= slot);
            prop_assert_eq!(chain_state.true_slot_number(state).get(), slot);
            prop_assert_eq!(height(state).map_or(0, |height| height.get()), blocks);
            let expected = roots.get(&visible.max(1)).copied().unwrap_or_else(zero_root);
            prop_assert_eq!(chain_state.visible_hash(state), expected);
        }
    }
}
