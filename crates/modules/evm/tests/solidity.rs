//! The Solidity fixtures (Phase 7 S10b, M3 and M4): each contract is deployed and called through
//! the module (`Execute` calls on the test runner), and every transaction is also run by plain
//! revm (`common/duo.rs`), which must agree on the outcome, the logs, the EVM gas and the state.
//! So the gas and the outputs here are plain revm's, or derived by hand in the test, never a
//! number only Selendra produced.
//!
//! What a test checks itself: the decoded outputs (plain revm's: `Execute` exposes no output), the
//! logs decoded as the contract's events, the revert data (the `Error(string)` selector
//! `0x08c379a0` and its string, a custom error's selector and arguments, `Panic` and its code),
//! the `CREATE2` address (`keccak256(0xff ‖ factory ‖ salt ‖ keccak256(init code))[12..]`, by
//! hand), and what the block shows a contract against the module's own environment.
//!
//! The contracts are `tests/contracts/*.sol`, compiled by `scripts/build-evm-contracts.sh` with
//! solc 0.8.39 (their artifacts are checked in).

mod common;
#[path = "common/duo.rs"]
mod duo;
#[path = "common/eth.rs"]
mod eth;
#[path = "common/plain.rs"]
mod plain;
#[path = "common/sol.rs"]
mod sol;

use alloy_primitives::{Address, B256, Bytes, Log, U256, hex, keccak256};
use alloy_sol_types::{Panic, Revert, SolCall, SolError, SolEvent};
use common::bytecode::{self, STORAGE};
use common::{
    EvmModule, account, env, eth as eth_address, exec_context_with, key_address, set_chain,
    stored_code,
};
use duo::{Duo, UNIT, World, decode, eoa3, sol_address, world};
use eth::{CHAIN_ID, Kind, P, TestCall, build, secret, state_with};
use plain::{PlainOutcome, PlainStatus};
use selendra_evm::{CallMessage, evm_base_fee};
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{Credential, GasPrice};
use selendra_primitives::EthereumAddress;
use sol::{BlockValues, Create2Factory, Events, Pair, Reverts, Router, Token};

fn a(address: EthereumAddress) -> Address {
    sol_address(address)
}

fn logs(outcome: &PlainOutcome) -> &[Log] {
    match outcome {
        PlainOutcome::Ran { logs, .. } => logs,
        other => panic!("not a run: {other:?}"),
    }
}

fn gas_of(outcome: &PlainOutcome) -> u64 {
    match outcome {
        PlainOutcome::Ran { gas_used, .. } => *gas_used,
        other => panic!("not a run: {other:?}"),
    }
}

fn status_of(outcome: &PlainOutcome) -> &PlainStatus {
    match outcome {
        PlainOutcome::Ran { status, .. } => status,
        other => panic!("not a run: {other:?}"),
    }
}

/// The reason of an `Error(string)` revert.
#[track_caller]
fn reason(data: &[u8]) -> String {
    assert_eq!(data[..4], hex!("08c379a0"), "the Error(string) selector");
    Revert::abi_decode(data).expect("an Error(string)").reason
}

/// The code of a `Panic(uint256)` revert.
#[track_caller]
fn panic_code(data: &[u8]) -> U256 {
    assert_eq!(data[..4], hex!("4e487b71"), "the Panic(uint256) selector");
    Panic::abi_decode(data).expect("a Panic").code
}

fn balance_of(duo: &mut Duo, token: EthereumAddress, who: EthereumAddress) -> U256 {
    duo.call(
        key_address(1),
        token,
        0,
        &Token::balanceOfCall { account: a(who) },
    )
    .0
}

fn units(n: u128) -> U256 {
    U256::from(n * UNIT)
}

// -------------------------------------------------------------------------------------------
// Token

#[test]
fn the_token_is_an_erc20() {
    let (mut duo, w) = world();
    let (k1, k2, k3) = (key_address(1), key_address(2), eoa3());
    let t = w.token_a;
    assert_eq!(duo.call(k1, t, 0, &Token::nameCall {}).0, "Alpha");
    assert_eq!(duo.call(k1, t, 0, &Token::symbolCall {}).0, "ALP");
    assert_eq!(duo.call(k1, t, 0, &Token::decimalsCall {}).0, 18);
    assert_eq!(duo.call(k1, t, 0, &Token::ownerCall {}).0, a(k1));
    assert_eq!(
        duo.call(k1, t, 0, &Token::totalSupplyCall {}).0,
        units(1_000_000)
    );
    // The deployer holds the supply less 10^4 each to two users and 10^5 in the pair.
    assert_eq!(balance_of(&mut duo, t, k1), units(880_000));
    assert_eq!(balance_of(&mut duo, t, k2), units(10_000));

    // transfer: a `Transfer` log, the balances move.
    let (returned, outcome) = duo.call(
        k1,
        t,
        0,
        &Token::transferCall {
            to: a(k2),
            amount: units(5),
        },
    );
    assert!(returned);
    let [log] = logs(&outcome) else {
        panic!("one log")
    };
    assert_eq!(log.address, a(t));
    assert_eq!(log.topics()[0], Token::Transfer::SIGNATURE_HASH);
    let event = decode::<Token::Transfer>(log);
    assert_eq!(
        (event.from, event.to, event.value),
        (a(k1), a(k2), units(5))
    );
    assert_eq!(balance_of(&mut duo, t, k1), units(880_000 - 5));
    assert_eq!(balance_of(&mut duo, t, k2), units(10_005));

    // approve and transferFrom: the allowance is spent.
    let (_, outcome) = duo.call(
        k1,
        t,
        0,
        &Token::approveCall {
            spender: a(k2),
            amount: units(100),
        },
    );
    let event = decode::<Token::Approval>(&logs(&outcome)[0]);
    assert_eq!(
        (event.owner, event.spender, event.value),
        (a(k1), a(k2), units(100))
    );
    duo.call(
        k2,
        t,
        0,
        &Token::transferFromCall {
            from: a(k1),
            to: a(k3),
            amount: units(40),
        },
    );
    assert_eq!(
        duo.call(
            k1,
            t,
            0,
            &Token::allowanceCall {
                owner: a(k1),
                spender: a(k2)
            }
        )
        .0,
        units(60)
    );
    assert_eq!(balance_of(&mut duo, t, k3), units(10_040));
    // The reasons.
    let spend = Token::transferFromCall {
        from: a(k1),
        to: a(k3),
        amount: units(61),
    };
    assert_eq!(
        reason(&duo.reverting(k2, t, &spend)),
        "Token: allowance too low"
    );
    let too_much = Token::transferCall {
        to: a(k1),
        amount: units(10_006),
    };
    assert_eq!(
        reason(&duo.reverting(k2, t, &too_much)),
        "Token: balance too low"
    );
    let to_zero = Token::transferCall {
        to: Address::ZERO,
        amount: U256::ZERO,
    };
    assert_eq!(
        reason(&duo.reverting(k2, t, &to_zero)),
        "Token: transfer to the zero address"
    );
}

#[test]
fn only_the_deployer_mints() {
    let (mut duo, w) = world();
    let (k1, k2) = (key_address(1), key_address(2));
    let mint = Token::mintCall {
        to: a(k2),
        amount: units(7),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.token_a, &mint)),
        "Token: not the owner"
    );
    let (_, outcome) = duo.call(k1, w.token_a, 0, &mint);
    let event = decode::<Token::Transfer>(&logs(&outcome)[0]);
    assert_eq!((event.from, event.to), (Address::ZERO, a(k2)));
    assert_eq!(
        duo.call(k1, w.token_a, 0, &Token::totalSupplyCall {}).0,
        units(1_000_007)
    );
    // The supply is checked: a mint past 2^256 is a `Panic(0x11)`.
    let overflow = Token::mintCall {
        to: a(k2),
        amount: U256::MAX,
    };
    assert_eq!(
        panic_code(&duo.reverting(k1, w.token_a, &overflow)),
        U256::from(0x11)
    );
}

// -------------------------------------------------------------------------------------------
// Pair and Router

/// The Uniswap V2 output, by hand: `in × 997 × out_reserve / (in_reserve × 1000 + in × 997)`.
fn amount_out(amount_in: U256, reserve_in: U256, reserve_out: U256) -> U256 {
    let with_fee = amount_in * U256::from(997);
    with_fee * reserve_out / (reserve_in * U256::from(1000) + with_fee)
}

/// The reserves of the pair, as `(of token a, of token b)`.
fn reserves(duo: &mut Duo, w: &World) -> (U256, U256) {
    let (r0, r1) = duo
        .call(key_address(1), w.pair, 0, &Pair::getReservesCall {})
        .0
        .into();
    let token0 = duo.call(key_address(1), w.pair, 0, &Pair::token0Call {}).0;
    let (r0, r1) = (U256::from(r0), U256::from(r1));
    if token0 == a(w.token_a) {
        (r0, r1)
    } else {
        (r1, r0)
    }
}

#[test]
fn the_pair_holds_the_liquidity_the_world_added() {
    let (mut duo, w) = world();
    assert_eq!(reserves(&mut duo, &w), (units(100_000), units(200_000)));
    // The first liquidity is `⌊√(x·y)⌋`: the supply `s` has `s² ≤ x·y < (s + 1)²`.
    let product = units(100_000) * units(200_000);
    let supply = duo
        .call(key_address(1), w.pair, 0, &Pair::totalSupplyCall {})
        .0;
    assert!(supply * supply <= product);
    assert!((supply + U256::from(1)) * (supply + U256::from(1)) > product);
    // The minimum liquidity is locked, the rest is the depositor's.
    let held = duo
        .call(
            key_address(1),
            w.pair,
            0,
            &Pair::balanceOfCall {
                account: key_address(1).into(),
            },
        )
        .0;
    assert_eq!(held, supply - U256::from(1000));
}

#[test]
fn a_swap_through_the_router() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    let (reserve_a, reserve_b) = reserves(&mut duo, &w);
    let amount_in = units(100);
    let quote = duo
        .call(
            k2,
            w.router,
            0,
            &Router::getAmountOutCall {
                amountIn: amount_in,
                reserveIn: reserve_a,
                reserveOut: reserve_b,
            },
        )
        .0;
    let expected = amount_out(amount_in, reserve_a, reserve_b);
    assert_eq!(quote, expected);

    let (a_before, b_before) = (
        balance_of(&mut duo, w.token_a, k2),
        balance_of(&mut duo, w.token_b, k2),
    );
    let (amounts, outcome) = duo.call(
        k2,
        w.router,
        0,
        &Router::swapExactTokensForTokensCall {
            amountIn: amount_in,
            amountOutMin: expected,
            path: vec![a(w.token_a), a(w.token_b)],
            to: a(k2),
        },
    );
    assert_eq!(amounts, vec![amount_in, expected]);
    // The logs, in order: the input pulled into the pair, the output sent, `Sync`, `Swap`.
    let logs = logs(&outcome);
    assert_eq!(logs.len(), 4);
    let pulled = decode::<Token::Transfer>(&logs[0]);
    assert_eq!(logs[0].address, a(w.token_a));
    assert_eq!(
        (pulled.from, pulled.to, pulled.value),
        (a(k2), a(w.pair), amount_in)
    );
    let sent = decode::<Token::Transfer>(&logs[1]);
    assert_eq!(logs[1].address, a(w.token_b));
    assert_eq!(
        (sent.from, sent.to, sent.value),
        (a(w.pair), a(k2), expected)
    );
    let sync = decode::<Pair::Sync>(&logs[2]);
    let (new_a, new_b) = (reserve_a + amount_in, reserve_b - expected);
    let (sync_a, sync_b) = if a(w.token_a) < a(w.token_b) {
        (U256::from(sync.reserve0), U256::from(sync.reserve1))
    } else {
        (U256::from(sync.reserve1), U256::from(sync.reserve0))
    };
    assert_eq!((sync_a, sync_b), (new_a, new_b));
    assert_eq!(logs[3].topics()[0], Pair::Swap::SIGNATURE_HASH);
    assert_eq!(reserves(&mut duo, &w), (new_a, new_b));
    assert_eq!(balance_of(&mut duo, w.token_a, k2), a_before - amount_in);
    assert_eq!(balance_of(&mut duo, w.token_b, k2), b_before + expected);
    // The constant product never falls (the fee stays in the pair).
    assert!(new_a * new_b >= reserve_a * reserve_b);

    // The reverse direction swaps the other way.
    let back = amount_out(expected, new_b, new_a);
    let (amounts, _) = duo.call(
        k2,
        w.router,
        0,
        &Router::swapExactTokensForTokensCall {
            amountIn: expected,
            amountOutMin: U256::ZERO,
            path: vec![a(w.token_b), a(w.token_a)],
            to: a(eoa3()),
        },
    );
    assert_eq!(amounts, vec![expected, back]);
    assert_eq!(reserves(&mut duo, &w), (new_a - back, new_b + expected));
}

#[test]
fn the_router_and_the_pair_revert_with_reasons() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    let path = vec![a(w.token_a), a(w.token_b)];
    let (ra, rb) = reserves(&mut duo, &w);
    let out = amount_out(units(100), ra, rb);
    let asks_for_more = Router::swapExactTokensForTokensCall {
        amountIn: units(100),
        amountOutMin: out + U256::from(1),
        path: path.clone(),
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.router, &asks_for_more)),
        "Router: insufficient output"
    );
    let same_token = Router::swapExactTokensForTokensCall {
        amountIn: units(1),
        amountOutMin: U256::ZERO,
        path: vec![a(w.token_a), a(w.token_a)],
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.router, &same_token)),
        "Router: invalid path"
    );
    let long_path = Router::swapExactTokensForTokensCall {
        amountIn: units(1),
        amountOutMin: U256::ZERO,
        path: vec![a(w.token_a), a(w.token_b), a(w.token_a)],
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.router, &long_path)),
        "Router: invalid path"
    );
    let zero_in = Router::getAmountOutCall {
        amountIn: U256::ZERO,
        reserveIn: ra,
        reserveOut: rb,
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.router, &zero_in)),
        "Router: insufficient input"
    );
    // The pair itself: no input was sent, and an output beyond the reserve.
    let free = Pair::swapCall {
        amount0Out: U256::from(1),
        amount1Out: U256::ZERO,
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.pair, &free)),
        "Pair: insufficient input"
    );
    let nothing = Pair::swapCall {
        amount0Out: U256::ZERO,
        amount1Out: U256::ZERO,
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.pair, &nothing)),
        "Pair: insufficient output"
    );
    let drain = Pair::swapCall {
        amount0Out: U256::MAX,
        amount1Out: U256::ZERO,
        to: a(k2),
    };
    assert_eq!(
        reason(&duo.reverting(k2, w.pair, &drain)),
        "Pair: insufficient liquidity"
    );
}

/// The reserves are `uint112` with a checked bound: a balance that does not fit reverts, where a
/// truncating cast would wrap.
#[test]
fn a_reserve_beyond_uint112_reverts() {
    let (mut duo, w) = world();
    let k1 = key_address(1);
    // 6 × 10^33 is above 2^112 - 1 (about 5.19 × 10^33).
    let big = U256::from(6u8) * U256::from(10u8).pow(U256::from(33));
    duo.call(
        k1,
        w.token_a,
        0,
        &Token::mintCall {
            to: a(k1),
            amount: big,
        },
    );
    let add = Router::addLiquidityCall {
        tokenA: a(w.token_a),
        tokenB: a(w.token_b),
        amountA: big,
        amountB: units(10),
        to: a(k1),
    };
    assert_eq!(reason(&duo.reverting(k1, w.router, &add)), "Pair: overflow");
}

// -------------------------------------------------------------------------------------------
// Create2Factory

#[test]
fn create2_makes_the_address_the_formula_gives() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    let init = bytecode::deploy(&STORAGE);
    let salt = B256::repeat_byte(7);
    let deploy = Create2Factory::deployCall {
        salt,
        initCode: Bytes::from(init.clone()),
    };
    let (deployed, outcome) = duo.call(k2, w.factory, 0, &deploy);

    // `keccak256(0xff ‖ factory ‖ salt ‖ keccak256(init code))[12..]`, by hand.
    let mut preimage = vec![0xff];
    preimage.extend(w.factory.as_bytes());
    preimage.extend(salt);
    preimage.extend(keccak256(&init));
    let expected = Address::from_slice(&keccak256(&preimage)[12..]);
    assert_eq!(deployed, expected);
    let [log] = logs(&outcome) else {
        panic!("one log")
    };
    let event = decode::<Create2Factory::Deployed>(log);
    assert_eq!((event.deployed, event.salt), (expected, salt));
    // The view gives the same.
    assert_eq!(
        duo.call(
            k2,
            w.factory,
            0,
            &Create2Factory::addressOfCall {
                salt,
                initCodeHash: keccak256(&init)
            }
        )
        .0,
        expected
    );
    // The code is stored there, and the new contract's nonce is 1 (EIP-161).
    let at = EthereumAddress::from(expected);
    let record = account(&mut duo.runner, at).expect("the contract has a record");
    assert_eq!(record.nonce, 1);
    let code = stored_code(&mut duo.runner, record.code_hash).expect("the code is stored");
    assert_eq!(code.as_bytes(), STORAGE);

    // The same salt and code again: the creation fails, the factory gets the zero address, and
    // nothing is logged. The factory's nonce still rose (it was 1, two creations were tried).
    let (again, outcome) = duo.call(k2, w.factory, 0, &deploy);
    assert_eq!(again, Address::ZERO);
    assert!(logs(&outcome).is_empty());
    assert_eq!(account(&mut duo.runner, w.factory).unwrap().nonce, 3);

    // Another salt makes another address, and an init code that reverts makes none.
    let other = Create2Factory::deployCall {
        salt: B256::repeat_byte(8),
        initCode: Bytes::from(init),
    };
    assert_ne!(duo.call(k2, w.factory, 0, &other).0, expected);
    let reverts = Create2Factory::deployCall {
        salt,
        initCode: Bytes::from(hex!("60006000fd")),
    };
    assert_eq!(duo.call(k2, w.factory, 0, &reverts).0, Address::ZERO);
}

// -------------------------------------------------------------------------------------------
// Reverts

#[test]
fn each_failure_has_its_revert_data() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    let r = w.reverts;

    // `Error(string)`.
    let data = duo.reverting(k2, r, &Reverts::reasonCall {});
    assert_eq!(reason(&data), "Reverts: a reason");

    // A custom error: its selector and its arguments.
    let data = duo.reverting(
        k2,
        r,
        &Reverts::customCall {
            code: U256::from(7),
        },
    );
    assert_eq!(data[..4], Reverts::Custom::SELECTOR);
    let custom = Reverts::Custom::abi_decode(&data).unwrap();
    assert_eq!((custom.code, custom.caller), (U256::from(7), a(k2)));

    // `Panic(0x12)` (division by zero) and `Panic(0x01)` (`assert`).
    let divide = Reverts::divideCall {
        a: U256::from(1),
        b: U256::ZERO,
    };
    assert_eq!(panic_code(&duo.reverting(k2, r, &divide)), U256::from(0x12));
    let check = Reverts::checkCall { ok: false };
    assert_eq!(panic_code(&duo.reverting(k2, r, &check)), U256::from(0x01));
    // The same functions succeed on good input.
    let good = Reverts::divideCall {
        a: U256::from(10),
        b: U256::from(2),
    };
    assert_eq!(duo.call(k2, r, 0, &good).0, U256::from(5));
    duo.call(k2, r, 0, &Reverts::checkCall { ok: true });

    // A storage write followed by a revert: the write is undone.
    let data = duo.reverting(
        k2,
        r,
        &Reverts::writeThenRevertCall {
            value: U256::from(9),
        },
    );
    assert_eq!(reason(&data), "Reverts: undone");
    assert_eq!(duo.call(k2, r, 0, &Reverts::storedCall {}).0, U256::ZERO);
    assert_eq!(
        common::slot(&mut duo.runner, r, 0),
        selendra_evm::Word::from_be_bytes([0; 32])
    );
}

#[test]
fn a_call_that_runs_out_of_gas() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    // The whole transaction halts and uses all its gas.
    let outcome = duo.send(
        k2,
        Some(w.reverts),
        0,
        Reverts::burnCall {}.abi_encode(),
        100_000,
    );
    assert!(
        matches!(status_of(&outcome), PlainStatus::Halt(reason) if reason.contains("OutOfGas")),
        "{outcome:?}"
    );
    assert_eq!(gas_of(&outcome), 100_000);

    // A nested call halts, and the caller goes on and records it.
    let (_, outcome) = duo.call(
        k2,
        w.reverts,
        0,
        &Reverts::tryBurnCall {
            gasLimit: U256::from(50_000),
        },
    );
    assert!(gas_of(&outcome) > 50_000);
    assert_eq!(
        duo.call(k2, w.reverts, 0, &Reverts::storedCall {}).0,
        U256::from(2)
    );
}

// -------------------------------------------------------------------------------------------
// Events

#[test]
fn logs_have_zero_to_four_topics() {
    let (mut duo, w) = world();
    let k2 = key_address(2);
    let e = w.events;
    let one = |duo: &mut Duo, data: Vec<u8>| -> Log {
        let outcome = duo.send(k2, Some(e), 0, data, 1_000_000);
        let [log] = logs(&outcome) else {
            panic!("one log: {outcome:?}")
        };
        assert_eq!(log.address, a(e));
        log.clone()
    };
    let word = |n: u64| U256::from(n);

    let log = one(&mut duo, Events::anonymous0Call {}.abi_encode());
    assert!(log.topics().is_empty());
    assert!(log.data.data.is_empty());

    let log = one(&mut duo, Events::oneCall { value: word(11) }.abi_encode());
    assert_eq!(log.topics(), [Events::One::SIGNATURE_HASH]);
    assert_eq!(log.data.data.as_ref(), word(11).to_be_bytes::<32>());

    let log = one(
        &mut duo,
        Events::twoCall {
            a: word(1),
            value: word(2),
        }
        .abi_encode(),
    );
    assert_eq!(log.topics().len(), 2);
    assert_eq!(log.topics()[1], B256::from(word(1)));
    assert_eq!(log.data.data.as_ref(), word(2).to_be_bytes::<32>());

    let log = one(
        &mut duo,
        Events::threeCall {
            a: word(1),
            b: word(2),
            value: word(3),
        }
        .abi_encode(),
    );
    assert_eq!(log.topics().len(), 3);
    assert_eq!(log.topics()[0], Events::Three::SIGNATURE_HASH);

    let log = one(
        &mut duo,
        Events::fourCall {
            a: word(1),
            b: word(2),
            c: word(3),
            value: word(4),
        }
        .abi_encode(),
    );
    assert_eq!(log.topics().len(), 4);
    assert_eq!(log.topics()[3], B256::from(word(3)));
    assert_eq!(log.data.data.as_ref(), word(4).to_be_bytes::<32>());

    // An anonymous event has no selector topic: four indexed fields are four topics.
    let log = one(
        &mut duo,
        Events::anonymous4Call {
            a: word(1),
            b: word(2),
            c: word(3),
            d: word(4),
        }
        .abi_encode(),
    );
    assert_eq!(
        log.topics(),
        [1, 2, 3, 4].map(|n| B256::from(word(n))).as_slice()
    );
    assert!(log.data.data.is_empty());

    // Data only: the selector, and the ABI encoding of the three fields as the data.
    let data_only = Events::dataOnlyCall {
        a: word(5),
        b: Bytes::from(vec![1, 2, 3]),
        c: "hello".to_string(),
    };
    let log = one(&mut duo, data_only.abi_encode());
    assert_eq!(log.topics(), [Events::DataOnly::SIGNATURE_HASH]);
    let event = decode::<Events::DataOnly>(&log);
    assert_eq!(
        (event.a, event.b.to_vec(), event.c),
        (word(5), vec![1, 2, 3], "hello".to_string())
    );

    // Indexed only: three topics, no data.
    let log = one(
        &mut duo,
        Events::indexedOnlyCall {
            a: word(6),
            b: a(k2),
        }
        .abi_encode(),
    );
    assert_eq!(log.topics().len(), 3);
    assert_eq!(log.topics()[2], B256::left_padding_from(a(k2).as_slice()));
    assert!(log.data.data.is_empty());
}

// -------------------------------------------------------------------------------------------
// BlockValues

/// What `BlockValues.record()` stores and returns, in slot order.
type Recorded = (B256, U256, U256, U256, U256, U256, Address, U256, U256);

fn record(duo: &mut Duo, w: &World) -> Recorded {
    let r = duo
        .call(key_address(2), w.values, 0, &BlockValues::recordCall {})
        .0;
    (r._0, r._1, r._2, r._3, r._4, r._5, r._6, r._7, r._8)
}

/// The environment: `BLOCKHASH` of the previous block is the module's (the S9 record's, natively),
/// `BASEFEE` is the EVM base fee of the chain info's price, `CHAINID` 1961, `TIMESTAMP` the chain
/// info's time, `COINBASE` the configured one, `GASPRICE` the base fee for an `Execute`,
/// `NUMBER` the height, `GASLIMIT` and `PREVRANDAO` the block's. `PREVRANDAO` is checked only as
/// the value the module's environment holds (it differs between blocks), not how the module
/// derives it (D13: the visible user root, predictable).
#[test]
fn a_contract_sees_the_environment_of_the_module() {
    let (mut duo, w) = world();
    // Block 1: its previous block is the genesis block, whose hash the module holds.
    let genesis_hash = duo.module_block_hash(0).expect("block 0's hash");
    let block = env(&mut duo.runner);
    let first = record(&mut duo, &w);
    assert_eq!(first.0, B256::from(genesis_hash));
    assert_eq!(first.5, U256::from(1));

    // The chain info moves on: time 2,000 and the price [5, 7] (an EVM base fee of 12), from the
    // next block. The runner's gas price follows the base fee, as the fee enforcer's does.
    set_chain(
        &mut duo.runner,
        Some(GasPrice::from(
            [5u128, 7].map(selendra_modules_api::Amount::new),
        )),
        Some(2_000),
    );
    duo.end_block().unwrap();
    duo.runner.set_gas(
        selendra_modules_api::GasUnit::from([1u64 << 50; 2]),
        common::price(5, 7),
    );
    let block_two = env(&mut duo.runner);
    assert_eq!(block_two.number, 2);

    let hash_of_one = duo.module_block_hash(1).expect("block 1's hash");
    let (
        previous,
        base_fee,
        chain_id,
        timestamp,
        gas_price,
        number,
        coinbase,
        gas_limit,
        prevrandao,
    ) = record(&mut duo, &w);
    assert_eq!(previous, B256::from(hash_of_one));
    #[cfg(feature = "native")]
    {
        // The S9 record of block 1: the hash `BLOCKHASH(1)` returned is its header's hash.
        let record = duo
            .runner
            .query_accessory(|rt, state| rt.evm.block_by_number(1, state))
            .expect("block 1's record");
        assert_eq!(previous, B256::from(record.header.hash()));
    }
    assert_eq!(
        U256::from(
            evm_base_fee(
                [5, 7].map(selendra_modules_api::Amount::new),
                selendra_evm::EVM_GAS_RATIO
            )
            .unwrap()
        ),
        U256::from(12)
    );
    assert_eq!(base_fee, U256::from(12));
    assert_eq!(chain_id, U256::from(1961));
    assert_eq!(timestamp, U256::from(2_000));
    assert_eq!(gas_price, U256::from(12));
    assert_eq!(number, U256::from(2));
    assert_eq!(coinbase, a(eth_address(duo::COINBASE)));
    assert_eq!(gas_limit, U256::from(block_two.gas_limit));
    assert_eq!(gas_limit, U256::from(block.gas_limit));
    assert_eq!(
        prevrandao,
        U256::from_be_bytes(block_two.prevrandao.to_bytes())
    );
    assert_ne!(prevrandao, U256::from_be_bytes(block.prevrandao.to_bytes()));
}

fn authenticated(raw: &[u8]) -> (CallMessage, Credential) {
    let mut state = state_with([u64::MAX; 2]);
    let output = Auth::authenticate(&eth::baked(raw), CHAIN_ID, &mut state).unwrap();
    let TestCall::Evm(call) = output.call else {
        panic!("not an EVM call");
    };
    (call, output.auth_data.credential().clone())
}

use eth::Auth;

/// `GASPRICE` in an `Rlp` call is Ethereum's effective price, `base + min(priority, max − base)`:
/// base fee 8 (the price `[3, 5]`), max 30 and priority 2 make 10.
#[test]
fn gas_price_of_an_rlp_call_is_the_effective_price() {
    let (mut duo, w) = world();
    let sender = key_address(1);
    let p = P {
        nonce: duo.next_nonce(sender),
        to: Some(*w.values.as_bytes()),
        value: 0,
        gas_limit: 300_000,
        price: 30,
        priority: 2,
        data: BlockValues::recordCall {}.abi_encode(),
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (call, credential) = authenticated(&built.raw);
    let context = exec_context_with(sender, credential, UniquenessData::Nonce(p.nonce));
    let result = duo.runner.call_module::<EvmModule>(call, &context);
    assert!(result.is_committed(), "{:?}", result.outcome);
    let mut slot = |n: u8| common::slot(&mut duo.runner, w.values, n);
    assert_eq!(slot(4), common::word(10));
    // The base fee (slot 1) is the module's 8, and the key's balance is untouched by fees here.
    assert_eq!(slot(1), common::word(8));
}

// -------------------------------------------------------------------------------------------
// The artifacts

/// A contract with no immutables is stored as its `.bin-runtime` artifact says.
#[test]
fn deployed_code_is_the_runtime_artifact() {
    let (mut duo, w) = world();
    for (at, artifact) in [
        (w.factory, sol::CREATE2_FACTORY_RUNTIME),
        (w.reverts, sol::REVERTS_RUNTIME),
        (w.events, sol::EVENTS_RUNTIME),
        (w.values, sol::BLOCK_VALUES_RUNTIME),
    ] {
        let record = account(&mut duo.runner, at).unwrap();
        let code = stored_code(&mut duo.runner, record.code_hash).unwrap();
        assert_eq!(code.as_bytes(), sol::creation(artifact), "{at}");
    }
}
