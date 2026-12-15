//! The code size limit and the coinbase (upstream `test_update_chain_spec`): their bounds, and
//! that a change reaches the block environment at the next block, not the current one.
//!
//! Dropped from upstream, with the admin item (D9) and the empty-update switch (D6):
//! `test_update_admin`, `test_empty_config_update_is_noop` and `test_disable_max_fee_check`.

mod common;

use common::*;
use selendra_evm::{CallMessage, EvmError, MAX_CODE_SIZE_LIMIT, MIN_CODE_SIZE_LIMIT};

fn set_size(bytes: u32) -> CallMessage {
    CallMessage::SetMaxCodeSize { bytes }
}

#[test]
fn the_bounds_of_set_max_code_size() {
    assert_eq!(MIN_CODE_SIZE_LIMIT, 24_576);
    assert_eq!(MAX_CODE_SIZE_LIMIT, 131_072);
    let mut runner = runner();
    for bytes in [24_575, 131_073, 0, u32::MAX] {
        let result = call(&mut runner, A, set_size(bytes));
        assert_rejected(
            &result,
            EvmError::MaxCodeSizeOutOfRange {
                bytes,
                min: 24_576,
                max: 131_072,
            },
        );
    }
    for bytes in [24_576, 131_072, 50_000] {
        call(&mut runner, A, set_size(bytes)).expect_committed();
        assert_eq!(
            runner
                .query(|rt, state| rt.evm.config(state))
                .unwrap()
                .max_code_size,
            bytes
        );
    }
}

#[test]
fn only_the_admin_sets_the_limits() {
    let mut runner = runner();
    for message in [
        set_size(30_000),
        CallMessage::SetCoinbase { coinbase: eth(7) },
    ] {
        let result = call(&mut runner, U, message);
        assert_rejected(
            &result,
            EvmError::NotAdmin {
                sender: addr(U).to_string(),
            },
        );
    }
    let config = runner.query(|rt, state| rt.evm.config(state)).unwrap();
    assert_eq!(config.max_code_size, 24_576);
    assert_eq!(config.coinbase, eth(0));
}

/// A change shows in `block_env` at the next block, and not in the current one (a block never sees
/// two values).
#[test]
fn a_change_applies_from_the_next_block() {
    let mut runner = runner();
    assert_eq!(env(&mut runner).max_code_size, 24_576);
    call(&mut runner, A, set_size(40_000)).expect_committed();
    assert_eq!(env(&mut runner).max_code_size, 24_576);
    runner.next_block();
    assert_eq!(env(&mut runner).max_code_size, 40_000);
}

#[test]
fn a_new_coinbase_applies_from_the_next_block() {
    let mut runner = runner();
    assert_eq!(env(&mut runner).coinbase, eth(0));
    call(
        &mut runner,
        A,
        CallMessage::SetCoinbase { coinbase: eth(7) },
    )
    .expect_committed();
    assert_eq!(env(&mut runner).coinbase, eth(0));
    runner.next_block();
    assert_eq!(env(&mut runner).coinbase, eth(7));
    // The header of the block the coinbase applied to carries it, from the end hook on.
    runner.next_block();
    assert_eq!(head(&mut runner).coinbase, eth(7));
    assert_eq!(head(&mut runner).number, 2);
}

#[cfg(feature = "native")]
#[test]
fn the_calls_emit_events() {
    use selendra_evm::Event;
    let mut runner = runner();
    let result = call(&mut runner, A, set_size(40_000)).expect_committed();
    assert_eq!(
        result.events_of::<Event>(),
        vec![&Event::MaxCodeSizeSet { bytes: 40_000 }]
    );
    let result = call(
        &mut runner,
        A,
        CallMessage::SetCoinbase { coinbase: eth(7) },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event>(),
        vec![&Event::CoinbaseSet { coinbase: eth(7) }]
    );
}
