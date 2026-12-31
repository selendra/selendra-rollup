//! The block hooks: sealing, the 256-block hash window, the block environment, the time and fee
//! inputs, and the pure helpers.
//!
//! Upstream `state.rs` `test_block_updates` maps to the first two tests; the others cover what
//! upstream's hooks asserted or panicked on (U7, U8). Corrupt-state tests are in `src/tests.rs`.

mod common;

use alloy_primitives::keccak256;
use common::*;
use selendra_evm::{
    EMPTY_REQUESTS_HASH, EMPTY_TRIE_ROOT, EVM_GAS_RATIO, EvmFork, EvmHash, EvmHeader,
    LOGS_BLOOM_BYTES, evm_base_fee, evm_gas_limit,
};
use selendra_fee_params::CallMessage as FeeCall;
use selendra_modules_api::Amount;
use selendra_modules_api::test_utils::context;
use selendra_state::{ProvableNamespace, StateRoot};

fn user_root(runner: &Runner) -> EvmHash {
    EvmHash::from_bytes(runner.root().namespace_root(ProvableNamespace::User))
}

/// After `TestRunner::new`: block 1's environment exists, header 0 is sealed with the genesis
/// user root and `block_hashes[0]` is its hash.
#[test]
fn block_one_begins_and_seals_block_zero() {
    let mut runner = runner();
    assert_eq!(runner.height(), at(1));
    let root = user_root(&runner);
    let genesis = head(&mut runner);
    assert_eq!(genesis.number, 0);
    assert_eq!(genesis.state_root, root);
    let sealed_hash = block_hash(&mut runner, 0).unwrap();
    assert_eq!(sealed_hash, genesis.hash());
    // The sealed hash covers the state root: the unsealed header hashes differently.
    let unsealed = EvmHeader {
        state_root: EvmHash::default(),
        ..genesis
    };
    assert_ne!(unsealed.hash(), sealed_hash);

    let env = env(&mut runner);
    assert_eq!(env.number, 1);
    assert_eq!(env.parent_hash, sealed_hash);
    assert_eq!(env.prevrandao, root);
    assert_eq!(env.timestamp, 1000);
    assert_eq!(env.base_fee, 8);
    assert_eq!(env.gas_limit, 100_000_000_000);
    assert_eq!(env.fork, EvmFork::Prague);
    assert_eq!(env.max_code_size, 24_576);
    assert_eq!(env.coinbase, eth(0));
    // Nothing else is sealed yet.
    assert_eq!(block_hash(&mut runner, 1), None);
}

/// Over 300 blocks: `block_env.number` is the rollup height, `parent_hash` is `block_hashes[h-1]`,
/// the headers chain, and exactly the entries `h-256 … h-1` exist.
#[test]
fn the_window_of_256_hashes_over_300_blocks() {
    let mut runner = runner();
    for height in 1..=300u64 {
        assert_eq!(runner.height(), at(height));
        let env = env(&mut runner);
        assert_eq!(env.number, height);
        assert_eq!(Some(env.parent_hash), block_hash(&mut runner, height - 1));
        let present = runner.query(|rt, state| {
            (0..height + 3)
                .map(|n| rt.evm.block_hash(n, state).unwrap().is_some())
                .collect::<Vec<_>>()
        });
        for (n, present) in (0u64..).zip(present) {
            let expected = n < height && n >= height.saturating_sub(256);
            assert_eq!(present, expected, "height {height}, block {n}");
        }
        // The head is the previous block's header, sealed by this begin hook: its hash is the
        // entry written, and this block's header chains to it.
        let parent = head(&mut runner);
        assert_eq!(parent.number, height - 1);
        assert_eq!(Some(parent.hash()), block_hash(&mut runner, height - 1));
        runner.next_block();
        let written = head(&mut runner);
        assert_eq!(written.number, height);
        assert_eq!(written.parent_hash, parent.hash());
        // The next begin hook sealed it (the state root is the root before that block).
        assert_eq!(block_hash(&mut runner, height), Some(written.hash()));
    }
}

/// A hand-built RLP (an independent encoder, not `alloy-consensus`): the header's hash is the
/// keccak-256 of the Prague header's RLP, field by field.
fn rlp_string(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [single] if *single < 0x80 => vec![*single],
        _ => {
            let mut out = rlp_length(0x80, bytes.len());
            out.extend(bytes);
            out
        }
    }
}

fn rlp_length(base: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![base + len as u8]
    } else {
        let be: Vec<u8> = (len as u64)
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        let mut out = vec![base + 55 + be.len() as u8];
        out.extend(be);
        out
    }
}

fn rlp_uint(n: u64) -> Vec<u8> {
    let be: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    rlp_string(&be)
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = rlp_length(0xc0, payload.len());
    out.extend(payload);
    out
}

fn expected_header_hash(header: &EvmHeader) -> EvmHash {
    // keccak-256 of the RLP of the empty list: Ethereum's "empty ommers" hash.
    let empty_list_hash = keccak256([0xc0]);
    let items = [
        rlp_string(&header.parent_hash.to_bytes()),
        rlp_string(empty_list_hash.as_slice()),
        rlp_string(header.coinbase.as_ref()),
        rlp_string(&header.state_root.to_bytes()),
        rlp_string(&header.transactions_root.to_bytes()),
        rlp_string(&header.receipts_root.to_bytes()),
        rlp_string(&header.logs_bloom),
        rlp_uint(0), // difficulty
        rlp_uint(header.number),
        rlp_uint(header.gas_limit),
        rlp_uint(header.gas_used),
        rlp_uint(header.timestamp),
        rlp_string(&[]), // extra data
        rlp_string(&header.prevrandao.to_bytes()),
        rlp_string(&[0u8; 8]), // nonce
        rlp_uint(header.base_fee),
        // withdrawals root: the empty trie, keccak-256 of the RLP of the empty string
        rlp_string(keccak256([0x80]).as_slice()),
        rlp_uint(0),            // blob gas used
        rlp_uint(0),            // excess blob gas
        rlp_string(&[0u8; 32]), // parent beacon block root
        rlp_string(&EMPTY_REQUESTS_HASH.to_bytes()),
    ];
    EvmHash::keccak256(&rlp_list(&items))
}

/// The header hash known answer: hand-assembled RLP equals `EvmHeader::hash`, for headers that
/// exercise short and long integers, and a non-zero bloom.
#[test]
fn the_header_hash_is_the_keccak_of_the_ethereum_rlp() {
    let mut bloom = [0u8; LOGS_BLOOM_BYTES];
    bloom[0] = 0x80;
    bloom[255] = 0x01;
    let headers = [
        EvmHeader {
            parent_hash: EvmHash::from_bytes([0x11; 32]),
            coinbase: eth(0x22),
            state_root: EvmHash::from_bytes([0x33; 32]),
            transactions_root: EMPTY_TRIE_ROOT,
            receipts_root: EMPTY_TRIE_ROOT,
            logs_bloom: bloom,
            number: 1_000_000,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000,
            prevrandao: EvmHash::from_bytes([0x44; 32]),
            base_fee: 7,
        },
        EvmHeader {
            parent_hash: EvmHash::default(),
            coinbase: eth(0),
            state_root: EvmHash::default(),
            transactions_root: EMPTY_TRIE_ROOT,
            receipts_root: EMPTY_TRIE_ROOT,
            logs_bloom: [0; LOGS_BLOOM_BYTES],
            number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            prevrandao: EvmHash::default(),
            base_fee: 0,
        },
        EvmHeader {
            parent_hash: EvmHash::from_bytes([0xff; 32]),
            coinbase: eth(0xff),
            state_root: EvmHash::from_bytes([0xff; 32]),
            transactions_root: EvmHash::from_bytes([0x01; 32]),
            receipts_root: EvmHash::from_bytes([0x02; 32]),
            logs_bloom: [0xff; LOGS_BLOOM_BYTES],
            number: u64::MAX,
            gas_limit: u64::MAX,
            gas_used: u64::MAX,
            timestamp: u64::MAX,
            prevrandao: EvmHash::from_bytes([0xee; 32]),
            base_fee: u64::MAX,
        },
    ];
    for header in headers {
        assert_eq!(header.hash(), expected_header_hash(&header), "{header:?}");
    }
    // Every stored field is covered by the hash.
    let base = headers[0];
    let others = [
        EvmHeader { number: 1, ..base },
        EvmHeader {
            gas_used: 1,
            ..base
        },
        EvmHeader {
            base_fee: 8,
            ..base
        },
        EvmHeader {
            timestamp: 1,
            ..base
        },
        EvmHeader {
            coinbase: eth(1),
            ..base
        },
    ];
    for other in others {
        assert_ne!(other.hash(), base.hash());
    }
}

/// The time never goes backwards: a chain info time before the parent's keeps the parent's; a
/// later one is taken; `Clear` keeps the parent's time and base fee.
#[test]
fn the_time_is_monotone_and_clear_keeps_the_parents_values() {
    let mut runner = runner();
    assert_eq!(env(&mut runner).timestamp, 1000);
    set_chain(&mut runner, None, Some(500));
    runner.next_block();
    assert_eq!(env(&mut runner).timestamp, 1000);
    set_chain(&mut runner, None, Some(1000));
    runner.next_block();
    assert_eq!(env(&mut runner).timestamp, 1000);
    set_chain(&mut runner, None, Some(2000));
    runner.next_block();
    assert_eq!(env(&mut runner).timestamp, 2000);
    set_chain(&mut runner, Some(price(10, 20)), None);
    runner.next_block();
    assert_eq!(env(&mut runner).base_fee, 30);
    assert_eq!(env(&mut runner).timestamp, 2000);

    chain(
        &mut runner,
        selendra_evm::test_utils::TestChainInfoCall::Clear,
    );
    runner.next_block();
    assert_eq!(env(&mut runner).timestamp, 2000);
    assert_eq!(env(&mut runner).base_fee, 30);
    // And it stays so while the info is unavailable.
    runner.next_block();
    assert_eq!(env(&mut runner).timestamp, 2000);
    assert_eq!(env(&mut runner).base_fee, 30);
    // The headers carry the same values.
    assert_eq!(head(&mut runner).timestamp, 2000);
    assert_eq!(head(&mut runner).base_fee, 30);
}

/// The base fee and the gas limit come from the chain info and `fee_params`, through
/// `EVM_GAS_RATIO`.
#[test]
fn the_base_fee_and_gas_limit_come_from_the_chain_info_and_fee_params() {
    assert_eq!(EVM_GAS_RATIO, [1, 1]);
    let mut runner = runner();
    assert_eq!(env(&mut runner).base_fee, 8);
    set_chain(&mut runner, Some(price(10, 20)), None);
    // The block being built keeps its value; the next block takes the new one.
    assert_eq!(env(&mut runner).base_fee, 8);
    runner.next_block();
    assert_eq!(env(&mut runner).base_fee, 30);
    assert_eq!(env(&mut runner).gas_limit, 100_000_000_000);

    // New fee parameters at height 5: the gas limit follows, as the minimum of the dimensions.
    let params = selendra_fee_params::FeeParams::new(
        selendra_modules_api::GasUnit::from([200_000_000_000, 150_000_000_000]),
        selendra_modules_api::GasUnit::from([1_000_000_000; 2]),
        selendra_modules_api::GasUnit::from([500_000; 2]),
        price(100_000_000, 100_000_000),
        48,
        2,
        selendra_modules_api::Percent::new(10).unwrap(),
    )
    .unwrap();
    let activate_at = runner
        .height()
        .saturating_add(selendra_fee_params::MIN_ACTIVATION_LEAD);
    runner
        .call_module::<selendra_fee_params::FeeParamsModule<S>>(
            FeeCall::SetFeeParams {
                params,
                activate_at,
            },
            &context(addr(A)),
        )
        .expect_committed();
    while runner.height().saturating_add(1) < activate_at {
        runner.next_block();
        assert_eq!(env(&mut runner).gas_limit, 100_000_000_000);
    }
    runner.next_block();
    assert_eq!(runner.height(), activate_at);
    assert_eq!(env(&mut runner).gas_limit, 150_000_000_000);
    runner.next_block();
    assert_eq!(head(&mut runner).gas_limit, 150_000_000_000);
}

#[test]
fn evm_base_fee_known_answers() {
    let p = |a: u128, b: u128| [Amount::new(a), Amount::new(b)];
    assert_eq!(evm_base_fee(p(0, 0), [1, 1]), Some(0));
    assert_eq!(evm_base_fee(p(3, 5), [1, 1]), Some(8));
    // 10 × 3 + 20 × 5.
    assert_eq!(evm_base_fee(p(10, 20), [3, 5]), Some(130));
    // Only the second dimension counts.
    assert_eq!(evm_base_fee(p(u128::MAX, 4), [0, 7]), Some(28));
    // Regression (P7-26): the edge. Exactly `u64::MAX` is `Some`, one more is `None`.
    let max = u128::from(u64::MAX);
    assert_eq!(evm_base_fee(p(max, 0), [1, 1]), Some(u64::MAX));
    assert_eq!(evm_base_fee(p(max - 1, 1), [1, 1]), Some(u64::MAX));
    assert_eq!(evm_base_fee(p(max, 1), [1, 1]), None);
    assert_eq!(evm_base_fee(p(max + 1, 0), [1, 1]), None);
    assert_eq!(evm_base_fee(p(max - 1, 0), [1, 1]), Some(u64::MAX - 1));
    // A product or a sum over `u128` is `None` too, not wrapped.
    assert_eq!(evm_base_fee(p(u128::MAX, 0), [2, 0]), None);
    assert_eq!(evm_base_fee(p(u128::MAX, u128::MAX), [1, 1]), None);
    assert_eq!(evm_base_fee(p(1, 0), [u64::MAX, 0]), Some(u64::MAX));
    assert_eq!(evm_base_fee(p(2, 0), [u64::MAX, 0]), None);
}

/// Regression (P7-26): with the chain info cleared, the block environment keeps the parent's
/// time and base fee, and its gas limit is 0: it does not look like a real one.
#[test]
fn a_cleared_chain_info_gives_a_zero_gas_limit_and_the_parents_values() {
    let mut runner = runner();
    assert_eq!(env(&mut runner).gas_limit, 100_000_000_000);
    chain(
        &mut runner,
        selendra_evm::test_utils::TestChainInfoCall::Clear,
    );
    runner.next_block();
    let cleared = env(&mut runner);
    assert_eq!(cleared.gas_limit, 0);
    assert_eq!(cleared.timestamp, 1000);
    assert_eq!(cleared.base_fee, 8);
    // Only the time cleared, or only the base fee: still 0.
    set_chain(&mut runner, Some(price(3, 5)), None);
    runner.next_block();
    assert_eq!(env(&mut runner).gas_limit, 0);
    chain(
        &mut runner,
        selendra_evm::test_utils::TestChainInfoCall::Clear,
    );
    set_chain(&mut runner, None, Some(2000));
    runner.next_block();
    assert_eq!(env(&mut runner).gas_limit, 0);
    // Available again: a real environment.
    set_chain(&mut runner, Some(price(3, 5)), Some(2000));
    runner.next_block();
    assert_eq!(env(&mut runner).gas_limit, 100_000_000_000);
}

/// Regression (P7-26): a chain info base fee whose EVM sum exceeds `u64::MAX` gives gas limit 0
/// and the parent's base fee (not a saturated one).
#[test]
fn a_base_fee_that_does_not_fit_gives_a_zero_gas_limit() {
    let mut runner = runner();
    let max = u128::from(u64::MAX);
    set_chain(&mut runner, Some(price(max, 0)), None);
    runner.next_block();
    let fits = env(&mut runner);
    assert_eq!((fits.base_fee, fits.gas_limit), (u64::MAX, 100_000_000_000));
    set_chain(&mut runner, Some(price(max, 1)), None);
    runner.next_block();
    let overflow = env(&mut runner);
    assert_eq!(overflow.gas_limit, 0);
    assert_eq!(overflow.base_fee, u64::MAX);
    set_chain(&mut runner, Some(price(3, 5)), None);
    runner.next_block();
    set_chain(&mut runner, Some(price(u128::MAX, 0)), None);
    runner.next_block();
    let overflow = env(&mut runner);
    assert_eq!((overflow.base_fee, overflow.gas_limit), (8, 0));
}

#[test]
fn evm_gas_limit_known_answers() {
    // min(100 / 3, 100 / 5).
    assert_eq!(evm_gas_limit([100, 100], [3, 5]), 20);
    assert_eq!(evm_gas_limit([100, 100], [1, 1]), 100);
    assert_eq!(evm_gas_limit([100, 50], [1, 1]), 50);
    // A zero ratio leaves its dimension out.
    assert_eq!(evm_gas_limit([10, 70], [0, 7]), 10);
    assert_eq!(evm_gas_limit([10, 70], [7, 0]), 1);
    // No dimension counts: nothing fits.
    assert_eq!(evm_gas_limit([10, 70], [0, 0]), 0);
    assert_eq!(evm_gas_limit([u64::MAX, u64::MAX], [1, 1]), u64::MAX);
    assert_eq!(evm_gas_limit([0, 5], [1, 1]), 0);
}

/// `tx_gas_cap` of a normal block is `min(MAX_EVM_TX_GAS, max_tx_gas through the ratio)`; of a
/// fallback environment it is 0.
#[test]
fn the_per_transaction_gas_cap_is_the_smaller_of_the_eip_and_the_fee_parameters() {
    // The genesis `max_tx_gas` (1e9) is above the EIP's cap.
    let mut runner = runner();
    assert_eq!(env(&mut runner).tx_gas_cap, selendra_evm::MAX_EVM_TX_GAS);
    // From its activation on, a `max_tx_gas` of [10,000,000, 12,000,000] (the smaller dimension, through
    // the ratio, is below 2^24).
    let params = selendra_fee_params::FeeParams::new(
        selendra_modules_api::GasUnit::from([100_000_000_000; 2]),
        selendra_modules_api::GasUnit::from([10_000_000, 12_000_000]),
        selendra_modules_api::GasUnit::from([500_000; 2]),
        price(100_000_000, 100_000_000),
        48,
        2,
        selendra_modules_api::Percent::new(10).unwrap(),
    )
    .unwrap();
    let activate_at = runner
        .height()
        .saturating_add(selendra_fee_params::MIN_ACTIVATION_LEAD);
    runner
        .call_module::<selendra_fee_params::FeeParamsModule<S>>(
            FeeCall::SetFeeParams {
                params,
                activate_at,
            },
            &context(addr(A)),
        )
        .expect_committed();
    while runner.height().saturating_add(2) < activate_at {
        runner.next_block();
    }
    runner.next_block();
    assert_eq!(env(&mut runner).tx_gas_cap, selendra_evm::MAX_EVM_TX_GAS);
    runner.next_block();
    let capped = env(&mut runner);
    assert_eq!(capped.number, activate_at.get());
    assert_eq!(
        capped.tx_gas_cap,
        evm_gas_limit([10_000_000, 12_000_000], EVM_GAS_RATIO)
    );
    assert_eq!(capped.tx_gas_cap, 10_000_000);
    // A fallback environment (the chain info cleared) has no cap: nothing runs.
    chain(
        &mut runner,
        selendra_evm::test_utils::TestChainInfoCall::Clear,
    );
    runner.next_block();
    let fallback = env(&mut runner);
    assert_eq!((fallback.gas_limit, fallback.tx_gas_cap), (0, 0));
}
