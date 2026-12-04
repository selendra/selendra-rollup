//! Shared by `gas.rs` and `supply.rs`: the test runtime (governance and bank), its genesis
//! (governance admin `A`; SEL balances `A` 1000, `B` 500) and small helpers.
#![allow(dead_code)]

use selendra_bank::{
    Bank, BankConfig, BankError, CallMessage, Coins, TokenHolder, TokenName, TokenSymbol, token_id,
};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::SafeVec;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, context, standard_address,
};
use selendra_modules_api::{Amount, DispatchCall, Genesis, Hooks, MessageCodec, Spec, TokenId};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

pub const A: u8 = 1;
pub const B: u8 = 2;
pub const C: u8 = 3;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

pub fn coins(amount: u128, token_id: TokenId) -> Coins {
    Coins {
        amount: Amount::new(amount),
        token_id,
    }
}

pub fn runner() -> Runner {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(A), Amount::new(1000)), (addr(B), Amount::new(500))],
            tokens: Vec::new(),
        },
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

pub fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<Bank<S>>(message, &context(addr(sender)))
}

/// `creator` creates the token `name` (symbol `TT`) with `decimals` and `initial` coins for
/// themselves, admins `admins`, no cap; returns its id.
pub fn create(
    runner: &mut Runner,
    creator: u8,
    name: &str,
    decimals: u8,
    initial: u128,
    admins: &[u8],
) -> TokenId {
    let name = TokenName::try_from(name).unwrap();
    let symbol = TokenSymbol::try_from("TT").unwrap();
    call(
        runner,
        creator,
        CallMessage::CreateToken {
            name: name.clone(),
            symbol: symbol.clone(),
            decimals,
            initial_balance: Amount::new(initial),
            mint_to_address: addr(creator),
            admins: SafeVec::try_from(admins.iter().map(|b| addr(*b)).collect::<Vec<_>>()).unwrap(),
            supply_cap: None,
        },
    )
    .expect_committed();
    token_id(&user(creator), &name, &symbol, decimals)
}

/// The error's `error_code` (its JSON tag).
pub fn code(error: &BankError) -> String {
    serde_json::to_value(error).unwrap()["error_code"]
        .as_str()
        .unwrap()
        .to_owned()
}
