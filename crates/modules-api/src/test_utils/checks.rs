//! The checks every module crate runs on its own types (`crates/modules/README.md`, "Writing a
//! module"): its identity and state layout ([`assert_module_layout`]), its call tags
//! ([`assert_call_tags`]), and the round trip of its consensus types
//! ([`assert_consensus_roundtrip`], [`consensus_roundtrip_tests!`](crate::consensus_roundtrip_tests)
//! with the `arbitrary` feature).

use std::collections::BTreeMap;
use std::fmt::Debug;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::ConsensusType;

use crate::{ModuleId, ModuleInfo, StateItem};

/// Asserts `M`'s identity and state layout, the known answers a module pins: its
/// `discriminant` and `name`, its id (`ModuleId::from_name(name)`), its state items
/// (`state_layout`, in item-id order) and the `(discriminant, name)` of the modules it holds
/// (`dependencies`, in field order). Renumbering, renaming or dropping an item, or holding
/// another module, then fails a test.
///
/// # Panics
/// If any of them differs.
#[track_caller]
pub fn assert_module_layout<M: ModuleInfo + Default>(
    discriminant: u8,
    name: &str,
    state_layout: &[StateItem],
    dependencies: &[(u8, &str)],
) {
    assert_eq!(M::DISCRIMINANT, discriminant, "discriminant of {}", M::NAME);
    assert_eq!(M::NAME, name, "name of the module {discriminant}");
    assert_eq!(M::STATE_LAYOUT, state_layout, "state layout of {name}");
    let held: Vec<(u8, &str)> = M::DEPENDENCIES
        .iter()
        .map(|dependency| (dependency.key().discriminant, dependency.key().name))
        .collect();
    assert_eq!(held, dependencies, "dependencies of {name}");
    assert_eq!(
        M::default().id(),
        &ModuleId::from_name(name),
        "id of {name}"
    );
}

/// Asserts each call message's borsh tag: the first byte of each `(tag, message)`'s encoding is
/// `tag`, and no two tags are equal. List one message per variant: the variants' tags are
/// explicit (`#[borsh(use_discriminant = true)]`), and this pins them, so reordering variants
/// (which would renumber derived tags) or reusing a tag fails a test.
///
/// # Panics
/// If a message does not encode with its tag, or two tags are equal.
#[track_caller]
pub fn assert_call_tags<C: BorshSerialize + Debug>(cases: &[(u8, C)]) {
    let mut seen: BTreeMap<u8, &C> = BTreeMap::new();
    for (tag, message) in cases {
        let bytes = borsh::to_vec(message)
            .unwrap_or_else(|error| panic!("{message:?} does not encode: {error}"));
        assert_eq!(bytes.first(), Some(tag), "the tag of {message:?}");
        if let Some(other) = seen.insert(*tag, message) {
            panic!("{other:?} and {message:?} both have the tag {tag}");
        }
    }
}

/// Asserts that `value` round-trips through borsh: it decodes from its encoding to itself (the
/// decoder is no stricter than the encoder: what no trait can check), and that decoding reads the
/// whole encoding and re-encodes to the same bytes (one encoding per value).
///
/// # Panics
/// If the value does not encode, does not decode from its encoding, or decodes to another value.
#[track_caller]
pub fn assert_consensus_roundtrip<T>(value: &T)
where
    T: ConsensusType + BorshSerialize + BorshDeserialize + PartialEq + Debug,
{
    let bytes =
        borsh::to_vec(value).unwrap_or_else(|error| panic!("{value:?} does not encode: {error}"));
    let decoded: T = borsh::from_slice(&bytes)
        .unwrap_or_else(|error| panic!("{value:?} does not decode from {bytes:?}: {error}"));
    assert_eq!(&decoded, value, "{value:?} decodes to another value");
    let again = borsh::to_vec(&decoded)
        .unwrap_or_else(|error| panic!("{decoded:?} does not encode: {error}"));
    assert_eq!(again, bytes, "{value:?} re-encodes to other bytes");
}

/// One proptest per type, `name: Type`, each checking [`assert_consensus_roundtrip`] on values
/// built from random bytes by `arbitrary::Arbitrary` (the fuzzing trait, which every address
/// type implements with the `arbitrary` features, so module types that hold addresses can derive
/// it; a spec-generic type derives it with `#[arbitrary(bound = "S: Spec")]`). With this crate's
/// `arbitrary` and `test-utils` features; `make test32` runs them with a 32-bit `usize`, like the
/// zk guest.
///
/// ```
/// use selendra_modules_api::Amount;
///
/// selendra_modules_api::consensus_roundtrip_tests! {
///     amount_round_trips: Amount,
///     amounts_round_trip: (Amount, u64),
/// }
/// # fn main() {}
/// ```
#[cfg(feature = "arbitrary")]
#[macro_export]
macro_rules! consensus_roundtrip_tests {
    ($($name:ident: $ty:ty),+ $(,)?) => {
        $crate::__private::proptest::proptest! {
            $(
                #[test]
                fn $name(
                    bytes in $crate::__private::proptest::collection::vec(
                        $crate::__private::proptest::prelude::any::<u8>(),
                        0..1024,
                    ),
                ) {
                    let mut data = $crate::__private::arbitrary::Unstructured::new(&bytes);
                    // Too few bytes for a value is not a failure: other cases have enough.
                    if let ::core::result::Result::Ok(value) =
                        <$ty as $crate::__private::arbitrary::Arbitrary>::arbitrary(&mut data)
                    {
                        $crate::test_utils::assert_consensus_roundtrip(&value);
                    }
                }
            )+
        }
    };
}
