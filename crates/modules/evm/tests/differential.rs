//! The differential test (Phase 7 S10b, M5 and M6): the module (the test runner, `Execute` calls)
//! against plain revm (mainnet handler, revm's precompiles, `CacheDB<EmptyDB>`) with the same
//! pre-state, block environment, chain ID and limits. It validates D1-B and the layers the state
//! tests (S10a) do not reach: the database (`db.rs`), the commit (`commit.rs`) and the call
//! (`execute.rs`).
//!
//! `common/duo.rs` is the harness and says what it compares, and what each configuration
//! (native, the guest `--no-default-features`, 32-bit) compares: per transaction, refused by both
//! or run by both with the same EVM gas; once the block ends, in every configuration, the same
//! status, logs and cumulative gas of each transaction, through the EVM header's receipts root,
//! logs bloom and gas used (with `native` also the `Executed` event and the stored receipts one
//! by one); after each transaction, every account either side touched (SEL balance, code, the
//! nonce of a contract, every storage slot plain revm holds) and the SEL supply. Externally owned
//! accounts' nonces are the one excluded field (D4). The only correction to the plain side is the
//! fee revm deducts (`common/plain.rs`).
//!
//! - `a_fixed_sequence_covers_every_kind_of_transaction`: one transaction of every kind of the
//!   menu below, and the collisions, self-destructs (in a constructor and at runtime, a payment
//!   to an account destroyed in the same transaction and to it again later), creations at an
//!   address that holds SEL, funded `CREATE2`s, slots written and cleared, access lists and
//!   refusals.
//! - `random_sequences_agree`: 64 sequences of at most six transactions drawn from the menu over
//!   a fixed world (three funded accounts, the Solidity contracts of `tests/contracts/`, and the
//!   hand-assembled `STORAGE`, `REVERTER`, `LOOP`, `FACTORY`, the contract that self-destructs
//!   at runtime and the one that creates, destroys and pays a child), with random values, gas
//!   limits and (one operation in four) an access list, below the intrinsic gas and too low to
//!   finish included. A failing case prints the sequence and the first difference.
//! - The differences between Selendra and Ethereum (M6), pinned with exact values:
//!   `an_eoa_with_a_nonce_and_no_sel_does_not_exist` (D4, a value `CALL` and a `SELFDESTRUCT`)
//!   and the gas limits above the per-transaction cap (an `Rlp` call is refused, an `Execute`
//!   is clamped).
//!
//! Signed (`Rlp`) transactions, through the fee enforcer, are `tests/rlp_differential.rs`'s.
//!
//! Not compared: what an `Execute` does not expose (a call's output), and accounts or slots only
//! Selendra could have touched.

mod common;
#[path = "common/duo.rs"]
mod duo;
#[path = "common/eth.rs"]
mod eth;
#[path = "common/plain.rs"]
mod plain;
#[path = "common/sol.rs"]
mod sol;

use alloy_primitives::{Address, B256, Bytes, U256, hex, keccak256};
use alloy_sol_types::SolCall;
use common::bytecode::{self, SELFDESTRUCT_TO_SELF_INIT, STORAGE, init_returning_zeros};
use common::{
    EvmModule, Runner, charged, created_by, eth as eth_address, evm_gas_in, exec,
    exec_context_with, exec_runner, execute_message, key_address, low_eth, slot,
};
use duo::{
    Duo, FACTORY_AT, KILLER_AT, LOOP_AT, PAYER_AT, REVERTER_AT, STORAGE_AT, UNIT, World, eoa3,
    sol_address, world,
};
use eth::{Auth, CHAIN_ID, Kind, P, TestCall, build, secret, state_with};
use plain::{Plain, PlainOutcome, PlainStatus};
use proptest::prelude::*;
use selendra_evm::test_utils::TestChainInfoCall;
use selendra_evm::{
    CallMessage, EvmError, EvmGenesisConfig, ExecutionStatus, MAX_EVM_TX_GAS,
    VALIDATION_FAILURE_GAS, Word,
};
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{Credential, GasArray, GasUnit};
use selendra_primitives::EthereumAddress;
use sol::{Create2Factory, Events, Reverts, Router, Token};

// -------------------------------------------------------------------------------------------
// The menu

/// A sender: the two keys (which may create) and a third account (which may only call).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    K1,
    K2,
    E3,
}

impl Who {
    fn address(self) -> EthereumAddress {
        match self {
            Self::K1 => key_address(1),
            Self::K2 => key_address(2),
            Self::E3 => eoa3(),
        }
    }
}

/// Where a transfer or a call goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Account(Who),
    /// An address nothing has touched.
    New(u8),
    /// Payable: stores or stops.
    Storage,
    /// Reverts, and so undoes the value.
    Reverter,
    /// Never stops: runs out of gas.
    Loop,
    /// A Solidity token: not payable.
    Token,
    /// A precompile (`0x01`, `0x02`, `0x04` or `0x05`).
    Precompile(u8),
    /// Payable: self-destructs when called (a pre-existing contract: EIP-6780 only moves its
    /// balance).
    Killer,
    /// Payable: creates a child that self-destructs in its constructor, then pays it the value of
    /// the call in the same transaction.
    Payer,
    /// One of the first three children the payer creates (it exists only after the payer ran).
    Child(u8),
}

impl Target {
    fn address(self, w: &World) -> EthereumAddress {
        match self {
            Self::Account(who) => who.address(),
            Self::New(n) => eth_address(0x90 + n),
            Self::Storage => eth_address(STORAGE_AT),
            Self::Reverter => eth_address(REVERTER_AT),
            Self::Loop => eth_address(LOOP_AT),
            Self::Token => w.token_a,
            Self::Precompile(n) => low_eth(u16::from(n)),
            Self::Killer => eth_address(KILLER_AT),
            Self::Payer => eth_address(PAYER_AT),
            Self::Child(n) => created_by(eth_address(PAYER_AT), 1 + u64::from(n % 3)),
        }
    }
}

/// How much SEL a transaction sends.
#[derive(Debug, Clone, Copy)]
enum Value {
    Zero,
    One,
    Small(u32),
    Quarter,
    /// More than the sender has.
    Over,
}

impl Value {
    fn amount(self) -> u128 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Small(n) => u128::from(n),
            Self::Quarter => duo::RICH / 4,
            Self::Over => duo::RICH + 1,
        }
    }
}

/// How many token units an operation moves.
#[derive(Debug, Clone, Copy)]
enum Amount {
    Zero,
    One,
    Units(u16),
    /// More than anyone holds.
    Over,
    Max,
}

impl Amount {
    fn amount(self) -> U256 {
        match self {
            Self::Zero => U256::ZERO,
            Self::One => U256::from(1),
            Self::Units(n) => U256::from(u128::from(n) * UNIT),
            Self::Over => U256::from(1u8) << 120,
            Self::Max => U256::MAX,
        }
    }
}

/// An init code, or the data of a creation.
#[derive(Debug, Clone, Copy)]
enum Init {
    /// Deploys the `STORAGE` contract.
    Storage,
    /// Returns this many zero bytes as the code (24,577 is one over the code size limit).
    Zeros(u16),
    /// `ADDRESS SELFDESTRUCT`: burns what it was created with.
    SelfDestructToSelf,
    /// `PUSH20 beneficiary SELFDESTRUCT`: hands over what it was created with.
    SelfDestructTo(Target),
    /// Reverts.
    Reverts,
    /// Returns code that starts with `0xEF` (EIP-3541).
    InvalidCode,
    /// Nothing: an empty account.
    Empty,
    /// The `Reverts` contract of `contracts/`.
    Artifact,
    /// One byte over the init code limit (EIP-3860): the transaction is refused.
    TooBig,
}

impl Init {
    fn code(self, w: &World) -> Vec<u8> {
        match self {
            Self::Storage => bytecode::deploy(&STORAGE),
            Self::Zeros(n) => init_returning_zeros(n),
            Self::SelfDestructToSelf => SELFDESTRUCT_TO_SELF_INIT.to_vec(),
            Self::SelfDestructTo(target) => {
                bytecode::selfdestruct_to_init(*target.address(w).as_bytes())
            }
            Self::Reverts => hex!("60006000fd").to_vec(),
            Self::InvalidCode => hex!("60ef60005360016000f3").to_vec(),
            Self::Empty => Vec::new(),
            Self::Artifact => sol::creation(sol::REVERTS),
            Self::TooBig => vec![0; 49_153],
        }
    }
}

/// Which `Reverts` function.
#[derive(Debug, Clone, Copy)]
enum Fail {
    Reason,
    Custom(u8),
    DivideByZero,
    Divide(u8),
    Check(bool),
    WriteThenRevert(u8),
    Burn,
    TryBurn(u32),
}

/// The `Events` contract: a log with this many topics, or data only.
#[derive(Debug, Clone, Copy)]
enum Emit {
    Anonymous0,
    One(u8),
    Four(u8),
    Anonymous4(u8),
    DataOnly(u8),
}

#[derive(Debug, Clone)]
enum Op {
    /// SEL to a target, with random gas.
    Send {
        from: Who,
        to: Target,
        value: Value,
        gas: u64,
    },
    /// Data to the `STORAGE` contract: a 32-byte word is stored (zero deletes: the refund), one
    /// byte copies slot 0 to slot 1, and anything else stops.
    Store {
        from: Who,
        word: [u8; 32],
        len: u8,
        value: Value,
        gas: u64,
    },
    /// A `CREATE` of this init code, by a key.
    Create {
        from: bool,
        init: Init,
        value: Value,
        gas: u64,
    },
    /// A `CREATE2` through the factory, with one of three salts (so the same one comes twice).
    Create2 {
        from: Who,
        salt: u8,
        init: Init,
        value: Value,
        gas: u64,
    },
    /// A call of the hand-assembled factory: it `CREATE`s an empty contract.
    Factory {
        from: Who,
        gas: u64,
    },
    Transfer {
        from: Who,
        second: bool,
        to: Who,
        amount: Amount,
        gas: u64,
    },
    Approve {
        from: Who,
        second: bool,
        spender: Who,
        amount: Amount,
        gas: u64,
    },
    TransferFrom {
        from: Who,
        second: bool,
        owner: Who,
        to: Who,
        amount: Amount,
        gas: u64,
    },
    Fail {
        from: Who,
        what: Fail,
        gas: u64,
    },
    Swap {
        from: Who,
        forward: bool,
        units: u16,
        demand_more: bool,
        gas: u64,
    },
    Emit {
        from: Who,
        what: Emit,
        gas: u64,
    },
    Record {
        from: Who,
        gas: u64,
    },
    /// A call of a precompile with random input.
    Precompile {
        from: Who,
        which: u8,
        data: Vec<u8>,
        value: Value,
        gas: u64,
    },
    /// A well-formed MODEXP input of these lengths.
    Modexp {
        from: Who,
        lengths: [u8; 3],
        bytes: Vec<u8>,
        gas: u64,
    },
    /// A call of the contract that self-destructs at runtime: to itself (`None`: it keeps its
    /// balance) or to another address.
    Kill {
        from: Who,
        to: Option<Target>,
        gas: u64,
    },
    /// Sends a little SEL to the address the next `CREATE` of the key makes, then creates there:
    /// an address that already holds SEL.
    CreateFunded {
        from: bool,
        init: Init,
        prefund: u32,
        value: Value,
        gas: u64,
    },
    /// Writes a non-zero word to the `STORAGE` contract's slot 0, then writes zero to it (the
    /// slot is deleted, and its refund).
    StoreThenClear {
        from: Who,
        word: [u8; 32],
        gas: u64,
    },
    /// The operation with an EIP-2930 access list: entries of an address and some storage slots,
    /// duplicates allowed, listed addresses called or not.
    Listed {
        list: Vec<(Target, Vec<u8>)>,
        op: Box<Op>,
    },
}

impl Op {
    /// The transaction: `(sender, to, value, data, gas limit)`.
    fn transaction(
        &self,
        w: &World,
    ) -> (EthereumAddress, Option<EthereumAddress>, u128, Vec<u8>, u64) {
        let token = |second: bool| if second { w.token_b } else { w.token_a };
        let call = |from: Who, to: EthereumAddress, data: Vec<u8>, gas| {
            (from.address(), Some(to), 0, data, gas)
        };
        match self {
            Self::Send {
                from,
                to,
                value,
                gas,
            } => (
                from.address(),
                Some(to.address(w)),
                value.amount(),
                Vec::new(),
                *gas,
            ),
            Self::Store {
                from,
                word,
                len,
                value,
                gas,
            } => (
                from.address(),
                Some(eth_address(STORAGE_AT)),
                value.amount(),
                word[..usize::from(*len % 34).min(32)].to_vec(),
                *gas,
            ),
            Self::Create {
                from,
                init,
                value,
                gas,
            }
            | Self::CreateFunded {
                from,
                init,
                value,
                gas,
                ..
            } => (
                if *from {
                    key_address(1)
                } else {
                    key_address(2)
                },
                None,
                value.amount(),
                init.code(w),
                *gas,
            ),
            Self::Create2 {
                from,
                salt,
                init,
                value,
                gas,
            } => (
                from.address(),
                Some(w.factory),
                value.amount(),
                Create2Factory::deployCall {
                    salt: B256::repeat_byte(*salt % 3),
                    initCode: Bytes::from(init.code(w)),
                }
                .abi_encode(),
                *gas,
            ),
            Self::Factory { from, gas } => call(*from, eth_address(FACTORY_AT), Vec::new(), *gas),
            Self::Transfer {
                from,
                second,
                to,
                amount,
                gas,
            } => call(
                *from,
                token(*second),
                Token::transferCall {
                    to: sol_address(to.address()),
                    amount: amount.amount(),
                }
                .abi_encode(),
                *gas,
            ),
            Self::Approve {
                from,
                second,
                spender,
                amount,
                gas,
            } => call(
                *from,
                token(*second),
                Token::approveCall {
                    spender: sol_address(spender.address()),
                    amount: amount.amount(),
                }
                .abi_encode(),
                *gas,
            ),
            Self::TransferFrom {
                from,
                second,
                owner,
                to,
                amount,
                gas,
            } => call(
                *from,
                token(*second),
                Token::transferFromCall {
                    from: sol_address(owner.address()),
                    to: sol_address(to.address()),
                    amount: amount.amount(),
                }
                .abi_encode(),
                *gas,
            ),
            Self::Fail { from, what, gas } => {
                let data = match *what {
                    Fail::Reason => Reverts::reasonCall {}.abi_encode(),
                    Fail::Custom(code) => Reverts::customCall {
                        code: U256::from(code),
                    }
                    .abi_encode(),
                    Fail::DivideByZero => Reverts::divideCall {
                        a: U256::from(1),
                        b: U256::ZERO,
                    }
                    .abi_encode(),
                    Fail::Divide(b) => Reverts::divideCall {
                        a: U256::from(100),
                        b: U256::from(b),
                    }
                    .abi_encode(),
                    Fail::Check(ok) => Reverts::checkCall { ok }.abi_encode(),
                    Fail::WriteThenRevert(v) => Reverts::writeThenRevertCall {
                        value: U256::from(v),
                    }
                    .abi_encode(),
                    Fail::Burn => Reverts::burnCall {}.abi_encode(),
                    Fail::TryBurn(g) => Reverts::tryBurnCall {
                        gasLimit: U256::from(g),
                    }
                    .abi_encode(),
                };
                call(*from, w.reverts, data, *gas)
            }
            Self::Swap {
                from,
                forward,
                units,
                demand_more,
                gas,
            } => {
                let path = if *forward {
                    vec![sol_address(w.token_a), sol_address(w.token_b)]
                } else {
                    vec![sol_address(w.token_b), sol_address(w.token_a)]
                };
                call(
                    *from,
                    w.router,
                    Router::swapExactTokensForTokensCall {
                        amountIn: Amount::Units(*units).amount(),
                        amountOutMin: if *demand_more { U256::MAX } else { U256::ZERO },
                        path,
                        to: sol_address(from.address()),
                    }
                    .abi_encode(),
                    *gas,
                )
            }
            Self::Emit { from, what, gas } => {
                let n = |v: u8| U256::from(v);
                let data = match *what {
                    Emit::Anonymous0 => Events::anonymous0Call {}.abi_encode(),
                    Emit::One(v) => Events::oneCall { value: n(v) }.abi_encode(),
                    Emit::Four(v) => Events::fourCall {
                        a: n(v),
                        b: n(1),
                        c: n(2),
                        value: n(3),
                    }
                    .abi_encode(),
                    Emit::Anonymous4(v) => Events::anonymous4Call {
                        a: n(v),
                        b: n(1),
                        c: n(2),
                        d: n(3),
                    }
                    .abi_encode(),
                    Emit::DataOnly(v) => Events::dataOnlyCall {
                        a: n(v),
                        b: Bytes::from(vec![v; usize::from(v % 70)]),
                        c: "selendra".repeat(usize::from(v % 5)),
                    }
                    .abi_encode(),
                };
                call(*from, w.events, data, *gas)
            }
            Self::Record { from, gas } => call(
                *from,
                w.values,
                sol::BlockValues::recordCall {}.abi_encode(),
                *gas,
            ),
            Self::Precompile {
                from,
                which,
                data,
                value,
                gas,
            } => (
                from.address(),
                Some(low_eth([1u16, 2, 4, 5][usize::from(*which % 4)])),
                value.amount(),
                data.clone(),
                *gas,
            ),
            Self::Modexp {
                from,
                lengths,
                bytes,
                gas,
            } => {
                let [base, exponent, modulus] = lengths.map(|n| usize::from(n % 40));
                let mut data = Vec::new();
                for length in [base, exponent, modulus] {
                    data.extend(U256::from(length).to_be_bytes::<32>());
                }
                let body = base + exponent + modulus;
                data.extend(bytes.iter().cycle().take(body));
                call(*from, low_eth(5), data, *gas)
            }
            Self::Kill { from, to, gas } => {
                let data = to.map_or_else(Vec::new, |to| {
                    let mut data = vec![0; 12];
                    data.extend(to.address(w).as_bytes());
                    data
                });
                call(*from, eth_address(KILLER_AT), data, *gas)
            }
            Self::StoreThenClear { from, gas, .. } => {
                call(*from, eth_address(STORAGE_AT), vec![0; 32], *gas)
            }
            Self::Listed { op, .. } => op.transaction(w),
        }
    }

    /// Sends the operation to both sides (the transactions of an operation that makes two, the
    /// last one's outcome comes back).
    fn apply(&self, duo: &mut Duo, w: &World) -> Result<PlainOutcome, String> {
        match self {
            Self::CreateFunded {
                from, prefund, gas, ..
            } => {
                let creator = if *from {
                    key_address(1)
                } else {
                    key_address(2)
                };
                let at = duo.next_created(creator);
                duo.step(eoa3(), Some(at), u128::from(*prefund), Vec::new(), *gas)?;
            }
            Self::StoreThenClear { from, word, gas } => {
                let mut word = *word;
                word[31] |= 1;
                duo.step(
                    from.address(),
                    Some(eth_address(STORAGE_AT)),
                    0,
                    word.to_vec(),
                    *gas,
                )?;
            }
            _ => {}
        }
        let (sender, to, value, data, gas) = self.transaction(w);
        match self {
            Self::Listed { list, .. } => {
                let list: Vec<(EthereumAddress, Vec<u8>)> = list
                    .iter()
                    .map(|(target, slots)| (target.address(w), slots.clone()))
                    .collect();
                duo.step_listed(sender, to, value, data, gas, &list)
            }
            _ => duo.step(sender, to, value, data, gas),
        }
    }
}

fn who() -> impl Strategy<Value = Who> {
    prop_oneof![Just(Who::K1), Just(Who::K2), Just(Who::E3)]
}

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![
        who().prop_map(Target::Account),
        (0u8..4).prop_map(Target::New),
        Just(Target::Storage),
        Just(Target::Reverter),
        Just(Target::Loop),
        Just(Target::Token),
        prop_oneof![Just(1u8), Just(2), Just(4), Just(5)].prop_map(Target::Precompile),
        Just(Target::Killer),
        Just(Target::Payer),
        (0u8..3).prop_map(Target::Child),
    ]
}

/// A gas limit: usually enough, sometimes below the intrinsic gas (both refuse), sometimes too
/// low to finish (both run out of gas), sometimes the transaction cap.
fn gas() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => Just(5_000_000u64),
        2 => 21_000u64..=60_000,
        2 => 60_000u64..=400_000,
        1 => 0u64..21_000,
        1 => Just(21_000u64),
        1 => Just(MAX_EVM_TX_GAS),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => Just(Value::Zero),
        2 => Just(Value::One),
        2 => (1u32..100_000).prop_map(Value::Small),
        1 => Just(Value::Quarter),
        1 => Just(Value::Over),
    ]
}

/// A value a creation or a payable call can take: none, one or a few units.
fn small_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        2 => Just(Value::Zero),
        1 => Just(Value::One),
        1 => (1u32..100_000).prop_map(Value::Small),
    ]
}

fn amount() -> impl Strategy<Value = Amount> {
    prop_oneof![
        1 => Just(Amount::Zero),
        1 => Just(Amount::One),
        4 => (0u16..30_000).prop_map(Amount::Units),
        1 => Just(Amount::Over),
        1 => Just(Amount::Max),
    ]
}

fn init() -> impl Strategy<Value = Init> {
    prop_oneof![
        Just(Init::Storage),
        prop_oneof![Just(0u16), Just(1), Just(100), Just(24_576), Just(24_577)]
            .prop_map(Init::Zeros),
        Just(Init::SelfDestructToSelf),
        target().prop_map(Init::SelfDestructTo),
        Just(Init::Reverts),
        Just(Init::InvalidCode),
        Just(Init::Empty),
        Just(Init::Artifact),
        Just(Init::TooBig),
    ]
}

/// What the factory can create: the cheap ones, so that a salt comes twice.
fn small_init() -> impl Strategy<Value = Init> {
    prop_oneof![
        Just(Init::Storage),
        Just(Init::Zeros(10)),
        Just(Init::SelfDestructToSelf),
        Just(Init::Reverts),
        Just(Init::Empty),
    ]
}

fn fail() -> impl Strategy<Value = Fail> {
    prop_oneof![
        Just(Fail::Reason),
        any::<u8>().prop_map(Fail::Custom),
        Just(Fail::DivideByZero),
        any::<u8>().prop_map(Fail::Divide),
        any::<bool>().prop_map(Fail::Check),
        any::<u8>().prop_map(Fail::WriteThenRevert),
        Just(Fail::Burn),
        (1_000u32..200_000).prop_map(Fail::TryBurn),
    ]
}

fn emit() -> impl Strategy<Value = Emit> {
    prop_oneof![
        Just(Emit::Anonymous0),
        any::<u8>().prop_map(Emit::One),
        any::<u8>().prop_map(Emit::Four),
        any::<u8>().prop_map(Emit::Anonymous4),
        any::<u8>().prop_map(Emit::DataOnly),
    ]
}

/// An access list: up to four entries, an address (called or not, repeated or not) and some
/// slots, repeated ones included.
fn access_list() -> impl Strategy<Value = Vec<(Target, Vec<u8>)>> {
    prop::collection::vec((target(), prop::collection::vec(0u8..4, 0..4)), 1..=4)
}

/// An operation, one in four with an access list.
fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => base_op(),
        1 => (access_list(), base_op()).prop_map(|(list, op)| Op::Listed {
            list,
            op: Box::new(op)
        }),
    ]
}

fn base_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (who(), target(), value(), gas()).prop_map(|(from, to, value, gas)| Op::Send {
            from,
            to,
            value,
            gas
        }),
        (
            who(),
            any::<[u8; 32]>(),
            any::<u8>(),
            prop_oneof![Just(Value::Zero), Just(Value::One)],
            gas()
        )
            .prop_map(|(from, mut word, len, value, gas)| {
                // A zero word half of the time: the slot is cleared (the refund).
                if word[0] % 2 == 0 {
                    word = [0; 32];
                }
                Op::Store {
                    from,
                    word,
                    len: if len % 3 == 0 { 32 } else { len },
                    value,
                    gas,
                }
            }),
        (any::<bool>(), init(), value(), gas()).prop_map(|(from, init, value, gas)| Op::Create {
            from,
            init,
            value,
            gas
        }),
        (who(), any::<u8>(), small_init(), small_value(), gas()).prop_map(
            |(from, salt, init, value, gas)| Op::Create2 {
                from,
                salt,
                init,
                value,
                gas
            }
        ),
        (who(), gas()).prop_map(|(from, gas)| Op::Factory { from, gas }),
        (who(), any::<bool>(), who(), amount(), gas()).prop_map(
            |(from, second, to, amount, gas)| Op::Transfer {
                from,
                second,
                to,
                amount,
                gas
            }
        ),
        (who(), any::<bool>(), who(), amount(), gas()).prop_map(
            |(from, second, spender, amount, gas)| Op::Approve {
                from,
                second,
                spender,
                amount,
                gas
            }
        ),
        (who(), any::<bool>(), who(), who(), amount(), gas()).prop_map(
            |(from, second, owner, to, amount, gas)| Op::TransferFrom {
                from,
                second,
                owner,
                to,
                amount,
                gas
            }
        ),
        (who(), fail(), gas()).prop_map(|(from, what, gas)| Op::Fail { from, what, gas }),
        (who(), any::<bool>(), 0u16..1_500, any::<bool>(), gas()).prop_map(
            |(from, forward, units, demand_more, gas)| Op::Swap {
                from,
                forward,
                units,
                demand_more,
                gas
            }
        ),
        (who(), emit(), gas()).prop_map(|(from, what, gas)| Op::Emit { from, what, gas }),
        (who(), gas()).prop_map(|(from, gas)| Op::Record { from, gas }),
        (
            who(),
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..200),
            value(),
            gas()
        )
            .prop_map(|(from, which, data, value, gas)| Op::Precompile {
                from,
                which,
                data,
                value,
                gas
            }),
        (
            who(),
            any::<[u8; 3]>(),
            prop::collection::vec(any::<u8>(), 1..40),
            gas()
        )
            .prop_map(|(from, lengths, bytes, gas)| Op::Modexp {
                from,
                lengths,
                bytes,
                gas
            }),
        (who(), prop::option::of(target()), gas()).prop_map(|(from, to, gas)| Op::Kill {
            from,
            to,
            gas
        }),
        (any::<bool>(), init(), 1u32..1_000, small_value(), gas()).prop_map(
            |(from, init, prefund, value, gas)| Op::CreateFunded {
                from,
                init,
                prefund,
                value,
                gas
            }
        ),
        (who(), any::<[u8; 32]>(), gas()).prop_map(|(from, word, gas)| Op::StoreThenClear {
            from,
            word,
            gas
        }),
    ]
}

// -------------------------------------------------------------------------------------------
// The tests

/// What the transactions of a sequence ended in.
#[derive(Default, Debug)]
struct Tally {
    refused: u32,
    success: u32,
    reverted: u32,
    halted: u32,
    created: u32,
}

impl Tally {
    fn add(&mut self, outcome: &PlainOutcome) {
        match outcome {
            PlainOutcome::Refused(_) => self.refused += 1,
            PlainOutcome::Ran {
                status, created, ..
            } => {
                match status {
                    PlainStatus::Success => self.success += 1,
                    PlainStatus::Revert => self.reverted += 1,
                    PlainStatus::Halt(_) => self.halted += 1,
                }
                self.created += u32::from(created.is_some());
            }
        }
    }
}

/// One transaction of every kind of the menu, then the cases a random sequence meets only by
/// luck: two creations at one `CREATE2` address (a collision), a storage slot written and
/// cleared (the refund), contracts that destroy themselves in their constructors and at runtime,
/// and the precompiles the menu calls (`0x01` ecrecover, `0x02` SHA-256, `0x04` identity and
/// `0x05` MODEXP; not the others). The block ends with the logs and receipts compared.
#[test]
fn a_fixed_sequence_covers_every_kind_of_transaction() {
    let (mut duo, w) = world();
    let (k1, k2, k3) = (Who::K1, Who::K2, Who::E3);
    let big = 5_000_000;
    let word = |n: u8| {
        let mut word = [0; 32];
        word[31] = n;
        word
    };
    let ops = vec![
        // SEL to an account, to a new address, to contracts that take it and ones that do not.
        Op::Send {
            from: k1,
            to: Target::Account(k2),
            value: Value::Small(123),
            gas: 21_000,
        },
        Op::Send {
            from: k2,
            to: Target::New(0),
            value: Value::One,
            gas: 21_000,
        },
        Op::Send {
            from: k3,
            to: Target::Storage,
            value: Value::Small(5),
            gas: big,
        },
        Op::Send {
            from: k3,
            to: Target::Reverter,
            value: Value::Small(5),
            gas: big,
        },
        Op::Send {
            from: k3,
            to: Target::Token,
            value: Value::One,
            gas: big,
        },
        Op::Send {
            from: k3,
            to: Target::Loop,
            value: Value::One,
            gas: 100_000,
        },
        Op::Send {
            from: k1,
            to: Target::Precompile(4),
            value: Value::One,
            gas: 30_000,
        },
        // Value above the balance, and gas below the intrinsic gas: both refuse.
        Op::Send {
            from: k1,
            to: Target::Account(k2),
            value: Value::Over,
            gas: big,
        },
        Op::Send {
            from: k1,
            to: Target::Account(k2),
            value: Value::One,
            gas: 20_999,
        },
        // Storage: write, rewrite, copy, clear (the refund), stop.
        Op::Store {
            from: k1,
            word: word(7),
            len: 32,
            value: Value::Zero,
            gas: big,
        },
        Op::Store {
            from: k1,
            word: word(9),
            len: 32,
            value: Value::Zero,
            gas: big,
        },
        Op::Store {
            from: k2,
            word: word(0),
            len: 1,
            value: Value::Zero,
            gas: big,
        },
        Op::Store {
            from: k1,
            word: word(0),
            len: 32,
            value: Value::Zero,
            gas: big,
        },
        Op::Store {
            from: k1,
            word: word(0),
            len: 0,
            value: Value::One,
            gas: big,
        },
        // CREATE: a contract, empty code, too much code, invalid code, a revert, a refusal.
        Op::Create {
            from: true,
            init: Init::Storage,
            value: Value::One,
            gas: big,
        },
        Op::Create {
            from: false,
            init: Init::Empty,
            value: Value::Zero,
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::Zeros(24_576),
            value: Value::Zero,
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::Zeros(24_577),
            value: Value::Zero,
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::InvalidCode,
            value: Value::Zero,
            gas: big,
        },
        Op::Create {
            from: false,
            init: Init::Reverts,
            value: Value::One,
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::TooBig,
            value: Value::Zero,
            gas: MAX_EVM_TX_GAS,
        },
        Op::Create {
            from: true,
            init: Init::Artifact,
            value: Value::Zero,
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::Storage,
            value: Value::Zero,
            gas: 30_000,
        },
        // Self-destructs in constructors: to self (the value burns), to others.
        Op::Create {
            from: true,
            init: Init::SelfDestructToSelf,
            value: Value::Small(77),
            gas: big,
        },
        Op::Create {
            from: false,
            init: Init::SelfDestructTo(Target::Account(k3)),
            value: Value::Small(78),
            gas: big,
        },
        Op::Create {
            from: true,
            init: Init::SelfDestructTo(Target::New(1)),
            value: Value::Small(79),
            gas: big,
        },
        // CREATE2: a contract, the same salt again (a collision), another salt, one that burns.
        Op::Create2 {
            from: k2,
            salt: 0,
            init: Init::Storage,
            value: Value::Zero,
            gas: big,
        },
        Op::Create2 {
            from: k3,
            salt: 0,
            init: Init::Storage,
            value: Value::Zero,
            gas: big,
        },
        Op::Create2 {
            from: k2,
            salt: 1,
            init: Init::Storage,
            value: Value::Zero,
            gas: big,
        },
        Op::Create2 {
            from: k2,
            salt: 2,
            init: Init::SelfDestructToSelf,
            value: Value::Zero,
            gas: big,
        },
        Op::Create2 {
            from: k2,
            salt: 2,
            init: Init::Reverts,
            value: Value::Zero,
            gas: big,
        },
        Op::Create2 {
            from: k2,
            salt: 1,
            init: Init::Empty,
            value: Value::One,
            gas: big,
        },
        // The hand-assembled factory twice: two children.
        Op::Factory { from: k1, gas: big },
        Op::Factory { from: k3, gas: big },
        // Tokens, including over the balance and an allowance too small.
        Op::Transfer {
            from: k1,
            second: false,
            to: k2,
            amount: Amount::Units(3),
            gas: big,
        },
        Op::Transfer {
            from: k3,
            second: true,
            to: k1,
            amount: Amount::Over,
            gas: big,
        },
        Op::Approve {
            from: k2,
            second: false,
            spender: k3,
            amount: Amount::Units(50),
            gas: big,
        },
        Op::TransferFrom {
            from: k3,
            second: false,
            owner: k2,
            to: k1,
            amount: Amount::Units(20),
            gas: big,
        },
        Op::TransferFrom {
            from: k3,
            second: false,
            owner: k2,
            to: k1,
            amount: Amount::Units(31),
            gas: big,
        },
        Op::Transfer {
            from: k1,
            second: false,
            to: k2,
            amount: Amount::Units(3),
            gas: 30_000,
        },
        // Swaps, both ways, one that asks too much.
        Op::Swap {
            from: k2,
            forward: true,
            units: 100,
            demand_more: false,
            gas: big,
        },
        Op::Swap {
            from: k3,
            forward: false,
            units: 1_000,
            demand_more: false,
            gas: big,
        },
        Op::Swap {
            from: k2,
            forward: true,
            units: 10,
            demand_more: true,
            gas: big,
        },
        // Every way to fail.
        Op::Fail {
            from: k1,
            what: Fail::Reason,
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::Custom(3),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::DivideByZero,
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::Divide(4),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::Check(false),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::Check(true),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::WriteThenRevert(5),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::Burn,
            gas: 200_000,
        },
        Op::Fail {
            from: k1,
            what: Fail::TryBurn(60_000),
            gas: big,
        },
        Op::Fail {
            from: k1,
            what: Fail::TryBurn(60_000),
            gas: 40_000,
        },
        // Logs, and the block's values.
        Op::Emit {
            from: k2,
            what: Emit::Anonymous0,
            gas: big,
        },
        Op::Emit {
            from: k2,
            what: Emit::One(1),
            gas: big,
        },
        Op::Emit {
            from: k2,
            what: Emit::Four(2),
            gas: big,
        },
        Op::Emit {
            from: k2,
            what: Emit::Anonymous4(3),
            gas: big,
        },
        Op::Emit {
            from: k2,
            what: Emit::DataOnly(41),
            gas: big,
        },
        Op::Record { from: k2, gas: big },
        // The precompiles with arbitrary input, and a well-formed MODEXP.
        Op::Precompile {
            from: k1,
            which: 0,
            data: vec![1; 128],
            value: Value::Zero,
            gas: big,
        },
        Op::Precompile {
            from: k1,
            which: 1,
            data: b"selendra".to_vec(),
            value: Value::One,
            gas: big,
        },
        Op::Precompile {
            from: k1,
            which: 2,
            data: vec![9; 33],
            value: Value::Zero,
            gas: big,
        },
        Op::Precompile {
            from: k1,
            which: 3,
            data: vec![0xff; 100],
            value: Value::Zero,
            gas: big,
        },
        Op::Precompile {
            from: k1,
            which: 3,
            data: vec![0xff; 100],
            value: Value::Zero,
            gas: 21_500,
        },
        Op::Modexp {
            from: k1,
            lengths: [3, 2, 5],
            bytes: vec![3, 7, 11],
            gas: big,
        },
        // A contract that self-destructs at runtime (it is not created in the transaction, so
        // EIP-6780 only moves its balance): to another address, to itself (it keeps the balance),
        // by its own address, and it still has its code.
        Op::Send {
            from: k1,
            to: Target::Killer,
            value: Value::Small(500),
            gas: big,
        },
        Op::Kill {
            from: k2,
            to: Some(Target::New(2)),
            gas: big,
        },
        Op::Send {
            from: k3,
            to: Target::Killer,
            value: Value::Small(7),
            gas: big,
        },
        Op::Kill {
            from: k2,
            to: None,
            gas: big,
        },
        Op::Kill {
            from: k3,
            to: Some(Target::Killer),
            gas: big,
        },
        Op::Kill {
            from: k1,
            to: Some(Target::Account(k3)),
            gas: big,
        },
        Op::Kill {
            from: k1,
            to: Some(Target::Precompile(1)),
            gas: big,
        },
        // Create, self-destruct and pay the dead account in the same transaction (the value is
        // burned), then pay it again in a later transaction (a new account).
        Op::Send {
            from: k1,
            to: Target::Payer,
            value: Value::Small(40),
            gas: big,
        },
        Op::Send {
            from: k2,
            to: Target::Child(0),
            value: Value::Small(9),
            gas: big,
        },
        Op::Send {
            from: k1,
            to: Target::Payer,
            value: Value::Zero,
            gas: big,
        },
        Op::Send {
            from: k3,
            to: Target::Payer,
            value: Value::One,
            gas: big,
        },
        Op::Send {
            from: k2,
            to: Target::Child(1),
            value: Value::One,
            gas: big,
        },
        // A creation at an address that already holds SEL.
        Op::CreateFunded {
            from: true,
            init: Init::Storage,
            prefund: 5,
            value: Value::One,
            gas: big,
        },
        Op::CreateFunded {
            from: false,
            init: Init::SelfDestructToSelf,
            prefund: 3,
            value: Value::Small(2),
            gas: big,
        },
        Op::CreateFunded {
            from: true,
            init: Init::Empty,
            prefund: 4,
            value: Value::Zero,
            gas: big,
        },
        // A funded CREATE2: the factory forwards the value.
        Op::Create2 {
            from: k1,
            salt: 0,
            init: Init::Zeros(10),
            value: Value::Small(11),
            gas: big,
        },
        Op::Create2 {
            from: k2,
            salt: 1,
            init: Init::SelfDestructToSelf,
            value: Value::Small(12),
            gas: big,
        },
        // A slot written and then cleared in the next transaction.
        Op::StoreThenClear {
            from: k1,
            word: word(9),
            gas: big,
        },
        // Access lists: duplicated addresses and slots, an address that is then called and ones
        // that are not, a precompile; gas that covers the list and gas that does not.
        Op::Listed {
            list: vec![
                (Target::Storage, vec![0, 1, 1]),
                (Target::Storage, vec![0]),
                (Target::New(0), vec![]),
                (Target::Account(k2), vec![]),
            ],
            op: Box::new(Op::Store {
                from: k1,
                word: word(3),
                len: 32,
                value: Value::Zero,
                gas: big,
            }),
        },
        Op::Listed {
            list: vec![(Target::Token, vec![0, 2]), (Target::Loop, vec![5])],
            op: Box::new(Op::Transfer {
                from: k1,
                second: false,
                to: k2,
                amount: Amount::Units(2),
                gas: big,
            }),
        },
        Op::Listed {
            list: vec![(Target::Precompile(2), vec![]), (Target::Child(0), vec![1])],
            op: Box::new(Op::Create {
                from: true,
                init: Init::Storage,
                value: Value::Zero,
                gas: big,
            }),
        },
        Op::Listed {
            list: vec![(Target::Account(k2), vec![])],
            op: Box::new(Op::Send {
                from: k1,
                to: Target::Account(k2),
                value: Value::One,
                gas: 21_000,
            }),
        },
        Op::Listed {
            list: vec![(Target::Account(k2), vec![])],
            op: Box::new(Op::Send {
                from: k1,
                to: Target::Account(k2),
                value: Value::One,
                gas: 23_400,
            }),
        },
    ];
    let mut tally = Tally::default();
    for (index, op) in ops.iter().enumerate() {
        let outcome = op
            .apply(&mut duo, &w)
            .unwrap_or_else(|difference| panic!("operation {index} ({op:?}): {difference}"));
        tally.add(&outcome);
    }
    duo.end_block().unwrap();
    eprintln!("fixed sequence: {tally:?}");
    // The sequence meets every ending.
    assert!(tally.refused >= 3 && tally.success >= 20, "{tally:?}");
    assert!(tally.reverted >= 5 && tally.halted >= 3, "{tally:?}");
    assert!(tally.created >= 6, "{tally:?}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Random sequences of at most six transactions over the fixed world: both sides end every
    /// one the same way, and the state is the same after each.
    #[test]
    fn random_sequences_agree(ops in prop::collection::vec(op(), 1..=6)) {
        let (mut duo, w) = world();
        for (index, op) in ops.iter().enumerate() {
            op.apply(&mut duo, &w)
                .map_err(|difference| TestCaseError::fail(format!("operation {index}: {op:?}\n{difference}")))?;
        }
        duo.end_block().map_err(TestCaseError::fail)?;
    }
}

// -------------------------------------------------------------------------------------------
// D4: externally owned accounts' nonces

/// A contract that `CALL`s `x` with value 1 and stops.
///
/// ```text
/// PUSH1 0 PUSH1 0 PUSH1 0 PUSH1 0 PUSH1 1 PUSH20 x GAS CALL POP STOP
/// ```
fn pays(x: EthereumAddress) -> Vec<u8> {
    let mut code = hex!("60006000600060006001").to_vec();
    code.push(0x73);
    code.extend(x.as_bytes());
    code.extend(hex!("5af15000"));
    code
}

/// A contract that `SELFDESTRUCT`s to `x`: its whole balance moves to `x` (a pre-existing
/// contract, EIP-6780).
///
/// ```text
/// PUSH20 x SELFDESTRUCT
/// ```
fn destroys(x: EthereumAddress) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend(x.as_bytes());
    code.push(0xff);
    code
}

/// How the contract that reaches `X` does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// A value `CALL` of 1.
    Call,
    /// `SELFDESTRUCT` with its balance of 10: revm's selfdestruct charges `G_newaccount` on the
    /// same emptiness check.
    SelfDestruct,
}

/// A contract that stores `EXTCODEHASH(x)` in slot 0. (Its gas is not compared: storing `0` or
/// the hash of the empty code costs differently.)
///
/// ```text
/// PUSH20 x EXTCODEHASH PUSH1 0 SSTORE STOP
/// ```
fn hashes(x: EthereumAddress) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend(x.as_bytes());
    code.extend(hex!("3f60005500"));
    code
}

/// The EVM gas an `Execute` charged, the first of its block: the meter's gas less the `Executed`
/// event's, undone through the pending entries (`common::evm_gas_in`).
fn evm_gas(
    result: &selendra_modules_api::test_utils::CallResult<common::S>,
    sender: EthereumAddress,
    to: Option<EthereumAddress>,
    status: ExecutionStatus,
) -> u64 {
    // The event's size does not depend on the gas it reports.
    let event = common::executed(sender, to, None, status, 0);
    evm_gas_in(
        result
            .gas_used
            .checked_sub(common::event_cost(&event))
            .unwrap(),
    )
}

/// What the D4 scenario made on each side.
struct Scenario {
    /// The EVM gas of the contract that pays `X`.
    selendra_gas: u64,
    plain_gas: u64,
    /// What the contract that reads `X`'s `EXTCODEHASH` stored.
    selendra_hash: Word,
    plain_hash: U256,
}

/// `X` sends one transaction with uniqueness nonce 5 (Ethereum's nonce of `X` is then 6), holding
/// `x_funds` SEL. A contract reads `X`'s `EXTCODEHASH`; in the next block another `CALL`s `X`
/// with value 1 (its gas is the first of the block, so it is read from the charge). Plain revm
/// keeps `X`'s nonce, as Ethereum does.
fn d4_scenario(x_funds: u128, reach: Reach) -> Scenario {
    let x = eth_address(0x77);
    let (payer, reader) = (eth_address(0xc4), eth_address(0xc5));
    let pays_code = match reach {
        Reach::Call => pays(x),
        Reach::SelfDestruct => destroys(x),
    };
    let hashes_code = hashes(x);
    let sender = key_address(1);
    let mut funds = vec![(sender, duo::RICH), (payer, 10)];
    if x_funds > 0 {
        funds.push((x, x_funds));
    }
    let mut config: EvmGenesisConfig = common::evm_config();
    config.accounts = [(payer, &pays_code), (reader, &hashes_code)]
        .map(|(at, code)| common::predeploy(at, selendra_evm::Code::new(code.clone()).unwrap()))
        .to_vec();
    let mut runner = exec_runner(config, &funds);
    runner.set_gas(GasUnit::from([1u64 << 50; 2]), common::price(3, 5));
    let block = common::env(&mut runner);
    let mut plain = Plain::new(&block, 1961, u128::from(block.base_fee));
    for (address, amount) in &funds {
        let code: &[u8] = if *address == payer { &pays_code } else { &[] };
        plain.insert(
            Address::from(*address),
            *amount,
            u64::from(*address == payer),
            code,
            &[],
        );
    }
    plain.insert(Address::from(reader), 0, 1, &hashes_code, &[]);

    // `X` sends a transaction. Selendra does not keep its nonce; plain revm does.
    let target = eth_address(0x44);
    let result = exec(
        &mut runner,
        x,
        5,
        execute_message(Some(target), 0, Vec::new(), 21_000),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    let ran = plain.run(
        Address::from(x),
        5,
        Some(Address::from(target)),
        0,
        &[],
        21_000,
        true,
    );
    assert!(
        matches!(
            ran,
            PlainOutcome::Ran {
                status: PlainStatus::Success,
                ..
            }
        ),
        "{ran:?}"
    );
    assert_eq!(plain.accounts()[&Address::from(x)].nonce, 6);

    let call = |runner: &mut Runner, plain: &mut Plain, nonce: u64, to: EthereumAddress| {
        let result = exec(
            runner,
            sender,
            nonce,
            execute_message(Some(to), 0, Vec::new(), 200_000),
        );
        assert!(result.is_committed(), "{:?}", result.outcome);
        let ran = plain.run(
            Address::from(sender),
            nonce,
            Some(Address::from(to)),
            0,
            &[],
            200_000,
            true,
        );
        let PlainOutcome::Ran {
            status: PlainStatus::Success,
            gas_used,
            ..
        } = ran
        else {
            panic!("{ran:?}")
        };
        (result, gas_used)
    };
    // The reader goes first: the payment would make `X` exist.
    call(&mut runner, &mut plain, 0, reader);
    runner.next_block();
    let (result, plain_gas) = call(&mut runner, &mut plain, 1, payer);
    let selendra_gas = evm_gas(&result, sender, Some(payer), ExecutionStatus::Success);
    // The SEL moved is the same: `X` now exists on both sides, with what it was paid.
    let paid = match reach {
        Reach::Call => 1,
        Reach::SelfDestruct => 10,
    };
    assert_eq!(common::balance(&mut runner, x), x_funds + paid);
    assert_eq!(
        plain.accounts()[&Address::from(x)].balance,
        U256::from(x_funds + paid)
    );
    Scenario {
        selendra_gas,
        plain_gas,
        selendra_hash: slot(&mut runner, reader, 0),
        plain_hash: plain.accounts()[&Address::from(reader)].storage[&U256::ZERO],
    }
}

/// D4: `EvmDb::basic` reports nonce 0 for an externally owned account other than the caller (its
/// nonce is the uniqueness module's), so an account that has sent transactions and holds no SEL
/// does not exist for revm. A value `CALL` to it costs `G_newaccount` (25,000) in Selendra and
/// nothing in Ethereum, and `EXTCODEHASH` gives `0` instead of `keccak256("")`. A `SELFDESTRUCT`
/// that sends it value costs the same 25,000 more (revm's selfdestruct charges `G_newaccount` on
/// the same emptiness check). With SEL the account exists for both and nothing differs. Accepted
/// for Phase 7 (user, 2026-12-23); revisit before launch (`TODO.md` Phase 0).
#[test]
fn an_eoa_with_a_nonce_and_no_sel_does_not_exist() {
    let empty_hash = U256::from_be_bytes(keccak256([]).0);
    assert_eq!(
        empty_hash,
        U256::from_be_bytes(hex!(
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        ))
    );

    for reach in [Reach::Call, Reach::SelfDestruct] {
        let broke = d4_scenario(0, reach);
        assert_eq!(broke.selendra_gas, broke.plain_gas + 25_000, "{reach:?}");
        assert_eq!(broke.plain_hash, empty_hash);
        assert_eq!(broke.selendra_hash, Word::from_be_bytes([0; 32]));

        // The control: the same account with 5 SEL is the same for both.
        let funded = d4_scenario(5, reach);
        assert_eq!(funded.selendra_gas, funded.plain_gas, "{reach:?}");
        assert_eq!(funded.plain_hash, empty_hash);
        assert_eq!(funded.selendra_hash, Word::from(empty_hash));
        // And the 25,000 is exactly what the account's existence costs.
        assert_eq!(broke.plain_gas, funded.plain_gas, "{reach:?}");
    }
}

// -------------------------------------------------------------------------------------------
// Gas limits above the per-transaction cap

fn authenticated(raw: &[u8]) -> (CallMessage, Credential) {
    let mut state = state_with([u64::MAX; 2]);
    let output = Auth::authenticate(&eth::baked(raw), CHAIN_ID, &mut state).unwrap();
    let TestCall::Evm(call) = output.call else {
        panic!("not an EVM call");
    };
    (call, output.auth_data.credential().clone())
}

/// The gas the `Executed` event reports (natively), if there is one.
fn event_gas(result: &selendra_modules_api::test_utils::CallResult<common::S>) -> Option<u64> {
    #[cfg(feature = "native")]
    {
        result
            .events_of::<selendra_evm::Event>()
            .into_iter()
            .find_map(|event| match event {
                selendra_evm::Event::Executed { gas_used, .. } => Some(*gas_used),
                _ => None,
            })
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = result;
        None
    }
}

/// An `Rlp` call whose signed gas limit is above the block's gas limit is refused, as Ethereum
/// refuses it (P7-86).
///
/// **The binding limit is the per-transaction cap, not the block's:** the fee parameters require
/// `max_tx_gas ≤ block_gas_limit`, and `tx_gas_cap = min(max_tx_gas / ratio, 2^24)`, so with
/// valid parameters the cap is at most the block limit and the refusal is
/// [`EvmError::GasLimitAboveTxCap`]. Here both are the minimum, 10,000,000 (`MIN_MAX_TX_GAS`),
/// with the ratio `[1, 1]`, so the two coincide and plain revm refuses the transaction as above
/// the block's limit; an `Rlp` call signs 12,000,000 gas (the authenticator accepts up to 2^24,
/// R3). The cap is checked before the block's remaining gas, so the refusal is the same once
/// 4,000,000 of the block is used. The realistic case, a block limit far above the cap, where
/// Ethereum runs the transaction to success, is `tests/rlp_differential.rs`
/// (`an_rlp_call_above_the_per_transaction_cap_is_refused`). (The devnet's values, 10^11 and
/// 10^9, put both limits above 2^24: there the cap is 2^24, which the authenticator enforces.)
/// In a fallback environment the cap is 0: every `Rlp` call is refused and charged nothing.
#[test]
fn an_rlp_call_above_the_block_gas_limit_is_refused() {
    use selendra_fee_params::FeeParams;
    use selendra_modules_api::Percent;

    let sender = key_address(1);
    let looper = eth_address(LOOP_AT);
    let mut config: EvmGenesisConfig = common::evm_config();
    config.accounts = vec![common::predeploy(
        looper,
        selendra_evm::Code::new(bytecode::LOOP.to_vec()).unwrap(),
    )];
    let mut genesis = common::config_funded(config, &[(sender, duo::RICH)]);
    genesis.fee_params.params = FeeParams::new(
        GasUnit::from([10_000_000; 2]),
        GasUnit::from([10_000_000; 2]),
        GasUnit::from([500_000; 2]),
        common::price(100_000_000, 100_000_000),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    let mut runner: Runner =
        selendra_modules_api::test_utils::TestRunner::new(common::Rt::default(), &genesis).unwrap();
    runner.set_gas(
        GasUnit::from([Runner::DEFAULT_GAS_LIMIT; 2]),
        common::price(3, 5),
    );
    let block = common::env(&mut runner);
    assert_eq!(
        (block.gas_limit, block.tx_gas_cap),
        (10_000_000, 10_000_000)
    );

    let signed = 12_000_000;
    assert!(
        signed <= MAX_EVM_TX_GAS,
        "the authenticator accepts it (R3)"
    );
    let p = P {
        gas_limit: signed,
        price: 30,
        priority: 2,
        to: Some(*looper.as_bytes()),
        value: 0,
        ..P::new(Kind::Eip1559)
    };
    let built = build(&p, CHAIN_ID, secret(1));
    let (call, credential) = authenticated(&built.raw);
    let context = exec_context_with(sender, credential, UniquenessData::Nonce(0));
    let refusal = EvmError::GasLimitAboveTxCap {
        gas_limit: signed,
        cap: 10_000_000,
    };
    let result = runner.call_module::<EvmModule>(call.clone(), &context);
    common::assert_rejected(&result, refusal.clone());
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!(event_gas(&result), None);

    // With less of the block left than the cap, still the cap's refusal, not the block's.
    let used = exec(
        &mut runner,
        sender,
        0,
        execute_message(Some(looper), 0, Vec::new(), 4_000_000),
    );
    assert!(used.is_committed(), "{:?}", used.outcome);
    let result = runner.call_module::<EvmModule>(call.clone(), &context);
    common::assert_rejected(&result, refusal);

    // Plain revm, in the same block, refuses the same transaction.
    let mut plain = Plain::new(&block, 1961, u128::from(block.base_fee));
    plain.insert(Address::from(sender), duo::RICH, 0, &[], &[]);
    plain.insert(Address::from(looper), 0, 1, &bytecode::LOOP, &[]);
    let refused = plain.run(
        Address::from(sender),
        0,
        Some(Address::from(looper)),
        0,
        &[],
        signed,
        false,
    );
    assert!(matches!(refused, PlainOutcome::Refused(_)), "{refused:?}");

    common::chain(&mut runner, TestChainInfoCall::Clear);
    runner.next_block();
    let fallback = common::env(&mut runner);
    assert_eq!((fallback.gas_limit, fallback.tx_gas_cap), (0, 0));
    let result = runner.call_module::<EvmModule>(call, &context);
    common::assert_rejected(
        &result,
        EvmError::GasLimitAboveTxCap {
            gas_limit: signed,
            cap: 0,
        },
    );
    assert_eq!(result.gas_used, GasUnit::from([0, 0]));
}

/// An `Execute` above the cap is clamped, not refused: it may ask for more than 2^24 (it is
/// Selendra's own transaction). It runs with the transaction cap, and plain revm refuses the limit (EIP-7825).
#[test]
fn an_execute_above_the_transaction_cap_is_clamped() {
    let sender = key_address(1);
    let looper = eth_address(LOOP_AT);
    let mut config: EvmGenesisConfig = common::evm_config();
    config.accounts = vec![common::predeploy(
        looper,
        selendra_evm::Code::new(bytecode::LOOP.to_vec()).unwrap(),
    )];
    let mut runner = exec_runner(config, &[(sender, duo::RICH)]);
    let block = common::env(&mut runner);
    let asked = MAX_EVM_TX_GAS + 3_000_000;
    let result = exec(
        &mut runner,
        sender,
        0,
        execute_message(Some(looper), 0, Vec::new(), asked),
    );
    assert!(result.is_committed(), "{:?}", result.outcome);
    // The charge is that of a transaction that ran out of gas at the cap: its EVM gas, the
    // pending entries of its leaves (read with the cap as the effective limit) and the event.
    let event = common::executed(
        sender,
        Some(looper),
        None,
        ExecutionStatus::Halt,
        MAX_EVM_TX_GAS,
    );
    assert_eq!(
        result.gas_used,
        charged(MAX_EVM_TX_GAS)
            .checked_combine(common::last_exec_pending(MAX_EVM_TX_GAS))
            .and_then(|sum| sum.checked_combine(common::event_cost(&event)))
            .unwrap()
    );
    if let Some(gas) = event_gas(&result) {
        assert_eq!(gas, MAX_EVM_TX_GAS);
    }
    let mut plain = Plain::new(&block, 1961, u128::from(block.base_fee));
    plain.insert(Address::from(sender), duo::RICH, 0, &[], &[]);
    plain.insert(Address::from(looper), 0, 1, &bytecode::LOOP, &[]);
    let refused = plain.run(
        Address::from(sender),
        0,
        Some(Address::from(looper)),
        0,
        &[],
        asked,
        false,
    );
    assert!(matches!(refused, PlainOutcome::Refused(_)), "{refused:?}");
}
