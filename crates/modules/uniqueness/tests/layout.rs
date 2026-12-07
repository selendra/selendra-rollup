//! The module's identity, its state layout, and its stored types' encodings.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use selendra_interface::TxHash;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{assert_consensus_roundtrip, assert_module_layout};
use selendra_uniqueness::{
    MAX_STORED_TX_HASHES_PER_CREDENTIAL, PAST_TRANSACTION_GENERATIONS, PAST_TRANSACTIONS_WINDOW,
    Uniqueness, WINDOW_BYTES, Window,
};

/// Discriminant 4, name `uniqueness`, three state items in upstream's order, no dependencies.
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<Uniqueness<S>>(
        4,
        "uniqueness",
        &[
            StateItem::new(0, "generations"),
            StateItem::new(1, "nonces"),
            StateItem::new(2, "window"),
        ],
        &[],
    );
}

/// The constants are upstream's (`constants.toml`), and the largest stored value is far below
/// the state's value limit.
#[test]
fn constants_known_answer() {
    assert_eq!(PAST_TRANSACTION_GENERATIONS, 5000);
    assert_eq!(PAST_TRANSACTIONS_WINDOW, 1000);
    assert_eq!(WINDOW_BYTES, 125);
    assert_eq!(MAX_STORED_TX_HASHES_PER_CREDENTIAL, 1700);
    // Worst case: one hash per generation, each with its `u64` key and `u32` length, and the
    // map's own `u32` length.
    let worst: u64 = MAX_STORED_TX_HASHES_PER_CREDENTIAL * (8 + 4 + 32) + 4;
    assert!(worst < 1 << 20);
}

/// The window's bytes: `start_nonce` (`u64` LE), then the bitmap as a `u32` length and the bytes,
/// the same as upstream's `VecDeque<u8>`; the stored values round-trip.
#[test]
fn window_encoding_known_answer() {
    let window = Window {
        start_nonce: 0x0102,
        bits: vec![0xaa, 0x01],
    };
    assert_eq!(
        borsh::to_vec(&window).unwrap(),
        [0x02, 0x01, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0x01]
    );
    assert_consensus_roundtrip(&window);
    assert_consensus_roundtrip(&Window::default());
    assert_eq!(
        borsh::to_vec(&Window::default()).unwrap(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
}

/// The generations value: a map length, then per generation its `u64` LE key and a set (a
/// length, then the sorted 32-byte hashes).
#[test]
fn generations_encoding_known_answer() {
    let hash = |byte: u8| TxHash::new([byte; 32]);
    let value: BTreeMap<u64, BTreeSet<TxHash>> = BTreeMap::from([
        (7, BTreeSet::from([hash(2), hash(1)])),
        (1, BTreeSet::new()),
    ]);
    let mut expected = vec![2, 0, 0, 0];
    expected.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend([7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    expected.extend([1; 32]);
    expected.extend([2; 32]);
    assert_eq!(borsh::to_vec(&value).unwrap(), expected);
    assert_consensus_roundtrip(&value);
    // An unsorted or repeated set is rejected on decoding (`de_strict_order`): one encoding.
    let mut unsorted = vec![1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0];
    unsorted.extend([2; 32]);
    unsorted.extend([1; 32]);
    assert!(borsh::from_slice::<BTreeMap<u64, BTreeSet<TxHash>>>(&unsorted).is_err());
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    window_round_trips: Window,
    generations_round_trip: BTreeMap<u64, BTreeSet<TxHash>>,
}
