//! No blob makes the kernel panic or breaks its invariant.

mod common;

use common::*;
use proptest::prelude::*;

/// Random bytes, a valid batch, proof or registration, or one past the size budget.
fn data() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => proptest::collection::vec(any::<u8>(), 0..1100),
        4 => (0..4usize).prop_map(batch),
        4 => (0..40usize).prop_map(proof),
        4 => Just(registration()),
        1 => Just(vec![0; BUDGET + 1]),
    ]
}

/// A slot's blobs as `(sender, is a proof, bytes)`: the preferred sequencer, another one or a
/// stranger.
fn slot() -> impl Strategy<Value = Vec<(u8, bool, Vec<u8>)>> {
    let sender = prop_oneof![Just(0u8), Just(5), Just(9)];
    proptest::collection::vec((sender, any::<bool>(), data()), 0..8)
}

/// The bond of `da(5)`: often short of a decoding charge (20 a byte) or of the escrow (2e10 per
/// transaction or proof), else plenty.
fn bond() -> impl Strategy<Value = u128> {
    prop_oneof![
        MINIMUM_BOND..25_000,
        20_000_000_000..100_000_000_000u128,
        MINIMUM_BOND..BOND,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn every_slot_keeps_visible_true_and_height_equal(
        slots in proptest::collection::vec(slot(), 1..8),
        bond in bond(),
    ) {
        let mut runner = runner();
        register(&mut runner, bond);
        for (input, number) in slots.into_iter().zip(1..) {
            let (mut batches, mut proofs) = (Vec::new(), Vec::new());
            let count = input.len();
            for ((sender, is_proof, data), id) in input.into_iter().zip(0..) {
                let into = if is_proof { &mut proofs } else { &mut batches };
                into.push(blob(id, sender, data));
            }
            let done = run_slot(&mut runner, root(1), batches, proofs);
            prop_assert_eq!(done.output.blocks.len(), 1);
            prop_assert_eq!(done.block().blobs.len() + done.discarded.len(), count);
            prop_assert_eq!(done.true_slot.get(), number);
            prop_assert_eq!(done.visible.get(), number);
            prop_assert_eq!(done.height.get(), number);
        }
    }
}
