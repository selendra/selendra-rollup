//! `TestChainInfo`: `Set` and `Clear` reach Kernel state, and the reads return `None` once
//! cleared.

mod common;

use common::*;
use selendra_evm::test_utils::TestChainInfoCall;
use selendra_modules_api::ChainInfo;

fn read(runner: &mut Runner) -> (Option<selendra_modules_api::GasPrice<2>>, Option<u64>) {
    runner.query(|rt, state| {
        (
            rt.test_chain_info.base_fee_per_gas(state),
            rt.test_chain_info.block_timestamp(state),
        )
    })
}

#[test]
fn genesis_sets_both() {
    let mut runner = runner();
    assert_eq!(read(&mut runner), (Some(price(3, 5)), Some(1000)));
}

#[test]
fn set_changes_only_what_is_given() {
    let mut runner = runner();
    chain(
        &mut runner,
        TestChainInfoCall::Set {
            base_fee: Some(price(7, 9)),
            timestamp: None,
        },
    );
    assert_eq!(read(&mut runner), (Some(price(7, 9)), Some(1000)));
    chain(
        &mut runner,
        TestChainInfoCall::Set {
            base_fee: None,
            timestamp: Some(77),
        },
    );
    assert_eq!(read(&mut runner), (Some(price(7, 9)), Some(77)));
}

#[test]
fn clear_makes_both_unavailable() {
    let mut runner = runner();
    chain(&mut runner, TestChainInfoCall::Clear);
    assert_eq!(read(&mut runner), (None, None));
    // Clearing again is fine, and a `Set` brings them back.
    chain(&mut runner, TestChainInfoCall::Clear);
    chain(
        &mut runner,
        TestChainInfoCall::Set {
            base_fee: Some(price(1, 1)),
            timestamp: Some(5),
        },
    );
    assert_eq!(read(&mut runner), (Some(price(1, 1)), Some(5)));
}

/// The values are Kernel state: a User-state accessor would not see them, and the module's prefix
/// is `(230, item)`.
#[test]
fn the_values_are_kernel_state_under_the_modules_prefixes() {
    use selendra_state::{BorshCodec, KernelStateValue, Prefix};
    let mut runner = runner();
    let timestamp = KernelStateValue::<u64>::with_codec(Prefix::new(230, 1), BorshCodec);
    let value = runner.query(|_, state| timestamp.get(state).unwrap());
    assert_eq!(value, Some(1000));
}

/// The JSON of a call: both fields are required (`null` for none).
#[test]
fn the_calls_json() {
    let json = r#"{"set":{"base_fee":null,"timestamp":5}}"#;
    let call: TestChainInfoCall<S> = serde_json::from_str(json).unwrap();
    assert_eq!(
        call,
        TestChainInfoCall::Set {
            base_fee: None,
            timestamp: Some(5)
        }
    );
    assert!(serde_json::from_str::<TestChainInfoCall<S>>(r#"{"set":{"timestamp":5}}"#).is_err());
    assert_eq!(
        serde_json::from_str::<TestChainInfoCall<S>>(r#""clear""#).unwrap(),
        TestChainInfoCall::Clear
    );
}
