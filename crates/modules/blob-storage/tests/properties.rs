//! No blob makes selection panic or lose SEL.

mod common;

use common::*;
use proptest::prelude::*;

/// Random bytes, or a valid encoding with its end cut or changed.
fn data() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..1100),
        (0..4usize).prop_map(batch),
        (0..40usize).prop_map(proof),
        (0..40usize).prop_map(|len| borsh::to_vec(&tx(len)).unwrap()),
        ((1..4usize), any::<proptest::sample::Index>(), any::<u8>()).prop_map(
            |(count, at, byte)| {
                let mut data = batch(count);
                let at = at.index(data.len());
                data[at] = byte;
                data
            }
        ),
    ]
}

/// `(sender, is a proof, bytes)`: the preferred sequencer, another one or a stranger.
fn blobs() -> impl Strategy<Value = Vec<(u8, bool, Vec<u8>)>> {
    let sender = prop_oneof![Just(0u8), Just(5), Just(9)];
    proptest::collection::vec((sender, any::<bool>(), data()), 0..12)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn selection_accounts_for_every_blob(input in blobs(), bond in MINIMUM_BOND..3 * CHECK) {
        let mut runner = runner();
        register(&mut runner, bond);
        let before = funds(&mut runner);
        let (mut batches, mut proofs) = (Vec::new(), Vec::new());
        let count = input.len();
        for ((sender, is_proof, data), id) in input.into_iter().zip(0..) {
            let into = if is_proof { &mut proofs } else { &mut batches };
            into.push(blob(id, sender, data));
        }
        let (selected, discarded) = select(&mut runner, batches, proofs);
        prop_assert_eq!(selected.len() + discarded.len(), count);

        let escrowed: u128 = selected
            .iter()
            .filter_map(|blob| blob.reserved_gas_tokens)
            .map(|amount| amount.get())
            .sum();
        let after = funds(&mut runner);
        prop_assert_eq!(after.supply, before.supply);
        prop_assert_eq!(after.bank_account, before.bank_account + escrowed);
        prop_assert_eq!(after.registry, before.registry - escrowed);
        prop_assert_eq!(
            after.registry,
            after.seq.unwrap_or(0) + after.u.unwrap_or(0) + after.owed_burn
        );
    }
}
