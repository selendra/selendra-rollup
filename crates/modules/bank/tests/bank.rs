//! The bank through a runtime (with governance, which mints SEL): its identity and encodings,
//! SEL, genesis, and every call, including what a failed call leaves (nothing).
//!
//! Covers upstream `sov-bank`'s integration tests (`create_token_test.rs`, `transfer_test.rs`,
//! `burn_test.rs`, `mint_test.rs`, `freeze_test.rs`, `update_admin.rs`, `init.rs`), rewritten
//! for the runner; the gas capability tests (`capability_test.rs`) are S13's (`tests/gas.rs` says why),
//! the archival query and wallet tests Phase 13's.

use selendra_bank::{
    BalanceKey, Bank, BankConfig, CallMessage, Coins, DerivedHolder, GAS_TOKEN_DECIMALS,
    GAS_TOKEN_ID, GAS_TOKEN_ID_DOMAIN, MAX_ADMINS, MAX_TOKEN_DECIMALS, TokenConfig, TokenHolder,
    TokenName, TokenSymbol, token_decimals, token_id,
};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::SafeVec;
use selendra_interface::reexports::digest::Digest;
use selendra_modules_api::test_utils::{
    CallResult, TestRunner, TestSpec, assert_call_tags, assert_module_layout, context, evm_address,
    standard_address,
};
use selendra_modules_api::{
    Amount, DispatchCall, Genesis, Hooks, MessageCodec, ModuleId, Spec, StateItem, TokenId,
};
use selendra_state::StateHasher;
use selendra_state::metered::{PhaseOutcome, RevertReason};

type S = TestSpec;
type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
}

type Runner = TestRunner<S, Rt<S>>;

const A: u8 = 1;
const B: u8 = 2;
const C: u8 = 3;

fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

fn user(byte: u8) -> TokenHolder<S> {
    TokenHolder::User(addr(byte))
}

fn coins(amount: u128, token_id: TokenId) -> Coins {
    Coins {
        amount: Amount::new(amount),
        token_id,
    }
}

fn sel(amount: u128) -> Coins {
    coins(amount, GAS_TOKEN_ID)
}

fn name(text: &str) -> TokenName {
    TokenName::try_from(text).unwrap()
}

fn symbol(text: &str) -> TokenSymbol {
    TokenSymbol::try_from(text).unwrap()
}

/// Governance admin `A`; SEL balances: `A` 1000, `B` 500.
fn genesis_config() -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(A), Amount::new(1000)), (addr(B), Amount::new(500))],
            tokens: Vec::new(),
        },
    }
}

fn runner() -> Runner {
    TestRunner::new(Rt::default(), &genesis_config()).unwrap()
}

fn call(runner: &mut Runner, sender: u8, message: CallMessage<S>) -> CallResult<S> {
    runner.call_module::<Bank<S>>(message, &context(addr(sender)))
}

/// The module error that reverted `result`, as its error detail's `error_code`.
fn error_code(result: &CallResult<S>) -> String {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    error.error_detail().unwrap()["error_code"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn balance(runner: &mut Runner, holder: TokenHolder<S>, token_id: TokenId) -> u128 {
    runner
        .query(|rt, state| rt.bank.balance_of(holder, &token_id, state))
        .unwrap()
        .get()
}

fn supply(runner: &mut Runner, token_id: TokenId) -> Option<u128> {
    runner
        .query(|rt, state| rt.bank.total_supply(&token_id, state))
        .unwrap()
        .map(Amount::get)
}

fn create_message(
    name_: &str,
    decimals: u8,
    initial: u128,
    mint_to: u8,
    admins: &[u8],
    cap: Option<u128>,
) -> CallMessage<S> {
    CallMessage::CreateToken {
        name: name(name_),
        symbol: symbol("TT"),
        decimals,
        initial_balance: Amount::new(initial),
        mint_to_address: addr(mint_to),
        admins: SafeVec::try_from(admins.iter().map(|b| addr(*b)).collect::<Vec<_>>()).unwrap(),
        supply_cap: cap.map(Amount::new),
    }
}

/// `creator` creates the token `name_` (symbol `TT`); returns its id.
fn create(
    runner: &mut Runner,
    creator: u8,
    name_: &str,
    decimals: u8,
    initial: u128,
    admins: &[u8],
    cap: Option<u128>,
) -> TokenId {
    call(
        runner,
        creator,
        create_message(name_, decimals, initial, creator, admins, cap),
    )
    .expect_committed();
    token_id(&user(creator), &name(name_), &symbol("TT"), decimals)
}

// -------------------------------------------------------------------------------------------
// Identity and encodings

/// Discriminant 2 and name `bank`, the state items, and the held governance module.
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<Bank<S>>(
        2,
        "bank",
        &[StateItem::new(0, "tokens"), StateItem::new(1, "balances")],
        &[(1, "governance")],
    );
}

/// The tags, in upstream's order.
#[test]
fn call_tags_known_answer() {
    let id = GAS_TOKEN_ID;
    assert_call_tags(&[
        (0, create_message("T", 6, 1, A, &[], None)),
        (
            1,
            CallMessage::Transfer {
                to: addr(B),
                coins: sel(1),
            },
        ),
        (2, CallMessage::Burn { coins: sel(1) }),
        (
            3,
            CallMessage::Mint {
                coins: sel(1),
                mint_to_address: addr(B),
            },
        ),
        (4, CallMessage::Freeze { token_id: id }),
        (
            5,
            CallMessage::UpdateAdmin {
                new_admin: None,
                token_id: id,
            },
        ),
        (
            6,
            CallMessage::TransferWithMemo {
                to: addr(B),
                coins: sel(1),
                memo: "hi".parse().unwrap(),
            },
        ),
    ]);
}

/// SEL's id: `SHA-256("SELENDRA/gas-token/v1")` with the last byte 18, and its string (both
/// computed independently: Python's hashlib and the BIP-350 reference bech32m encoder).
#[test]
fn gas_token_id_known_answer() {
    let mut expected: [u8; 32] = StateHasher::digest(GAS_TOKEN_ID_DOMAIN).into();
    expected[31] = 18;
    assert_eq!(GAS_TOKEN_ID.as_bytes(), &expected);
    assert_eq!(
        GAS_TOKEN_ID.to_string(),
        "token_1e60n8tjy4suum47z4rd6qf2tv355x02lv2lh8f0np6uadyx4yufqjwgh0q"
    );
}

/// SEL's id ends in its decimals, like every token id (upstream's gas token id did not).
#[test]
fn gas_token_id_encodes_its_decimals() {
    assert_eq!(token_decimals(&GAS_TOKEN_ID), 18);
    assert_eq!(GAS_TOKEN_DECIMALS, 18);
    assert_eq!(MAX_TOKEN_DECIMALS, 18);
}

/// A created token's id (computed independently in Python from the documented preimage:
/// `"SELENDRA/token-id/v1"`, the creator's borsh, the name's and symbol's borsh; the last byte
/// is the decimals). Each input changes it.
#[test]
fn token_id_known_answer() {
    let (n, s) = (name("Test Token"), symbol("TT"));
    assert_eq!(
        token_id(&user(7), &n, &s, 8).to_string(),
        "token_1emphqxsaep8v5r7wxqzf78m8dd7nt79xk2dvj04udsj3rkv4fqyqurtnr6"
    );
    assert_eq!(
        token_id(&TokenHolder::<S>::User(evm_address::<S>(7)), &n, &s, 8).to_string(),
        "token_15nlaykn894kfusf2dzlqqzmmwy3psl78e3d9wqm435ju70ra5yyqmtmtl3"
    );
    let id = token_id(&user(7), &n, &s, 8);
    assert_eq!(token_decimals(&id), 8);
    for other in [
        token_id(&user(8), &n, &s, 8),
        token_id(&user(7), &name("Test Tokem"), &s, 8),
        token_id(&user(7), &n, &symbol("TU"), 8),
        token_id(&user(7), &n, &s, 9),
        token_id(&TokenHolder::<S>::Module(ModuleId::new([7; 32])), &n, &s, 8),
    ] {
        assert_ne!(other, id);
    }
}

/// A holder's string form tells the kinds apart (`sel1…`, `0x…`, `module_1…`, `derived_1…`),
/// in `Display`/`FromStr` and JSON; borsh tags them 0, 1, 2.
#[test]
fn token_holder_encodings() {
    let holders = [
        user(1),
        TokenHolder::User(evm_address::<S>(1)),
        TokenHolder::Module(ModuleId::from_name("bank")),
        TokenHolder::Derived(DerivedHolder::new([5; 32])),
    ];
    for holder in holders {
        let text = holder.to_string();
        assert_eq!(text.parse::<TokenHolder<S>>().unwrap(), holder);
        let json = serde_json::to_string(&holder).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(
            serde_json::from_str::<TokenHolder<S>>(&json).unwrap(),
            holder
        );
    }
    assert!(holders[2].to_string().starts_with("module_1"));
    assert!(holders[3].to_string().starts_with("derived_1"));
    assert!(holders[1].to_string().starts_with("0x"));
    assert_eq!(borsh::to_vec(&holders[0]).unwrap()[0], 0);
    assert_eq!(borsh::to_vec(&holders[2]).unwrap()[0], 1);
    assert_eq!(borsh::to_vec(&holders[3]).unwrap()[0], 2);
    assert!(borsh::from_slice::<TokenHolder<S>>(&[3; 33]).is_err());
    for bad in ["", "module_1x", "derived_1x", "nope", &"s".repeat(200)] {
        assert!(bad.parse::<TokenHolder<S>>().is_err(), "{bad}");
    }

    let key = BalanceKey::new(user(1), GAS_TOKEN_ID);
    let text = key.to_string();
    assert_eq!(text, format!("{}:{}", user(1), GAS_TOKEN_ID));
    assert_eq!(text.parse::<BalanceKey<S>>().unwrap(), key);
}

/// Calls in JSON: externally tagged in `snake_case`; an `Option` field must be present (`null`
/// for none: one JSON form per value); unknown fields are rejected.
#[test]
fn call_json() {
    for message in [
        create_message("Token", 6, 100, A, &[A, B], Some(1000)),
        create_message("Token", 6, 100, A, &[], None),
        CallMessage::UpdateAdmin {
            new_admin: Some(addr(B)),
            token_id: GAS_TOKEN_ID,
        },
    ] {
        let json = serde_json::to_value(&message).unwrap();
        assert_eq!(
            serde_json::from_value::<CallMessage<S>>(json.clone()).unwrap(),
            message
        );
        let mut missing = json.clone();
        let fields = missing
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap()
            .as_object_mut()
            .unwrap();
        fields.remove("supply_cap");
        fields.remove("new_admin");
        assert!(serde_json::from_value::<CallMessage<S>>(missing).is_err());
    }
    let json = serde_json::to_value(CallMessage::<S>::Transfer {
        to: addr(B),
        coins: sel(5),
    })
    .unwrap();
    assert_eq!(json["transfer"]["to"], addr(B).to_string());
    assert_eq!(
        json["transfer"]["coins"]["token_id"],
        GAS_TOKEN_ID.to_string()
    );
}

/// Names (64 bytes), symbols (16) and memos (512) are bounded printable ASCII: longer or other
/// input does not decode (borsh or JSON).
#[test]
fn token_name_and_symbol_are_bounded() {
    assert!(TokenName::try_from("n".repeat(64)).is_ok());
    assert!(TokenName::try_from("n".repeat(65)).is_err());
    assert!(TokenSymbol::try_from("S".repeat(16)).is_ok());
    assert!(TokenSymbol::try_from("S".repeat(17)).is_err());
    assert!(TokenName::try_from("caf\u{e9}").is_err());
    assert!(TokenName::try_from("a\nb").is_err());

    let mut json = serde_json::to_value(create_message("Token", 6, 1, A, &[], None)).unwrap();
    json["create_token"]["name"] = serde_json::Value::String("n".repeat(65));
    assert!(serde_json::from_value::<CallMessage<S>>(json).is_err());
}

/// At most `MAX_ADMINS` (20) admins: a longer list cannot be built, nor decoded from JSON.
#[test]
fn token_admins_are_capped() {
    assert_eq!(MAX_ADMINS, 20);
    let admins: Vec<Address> = (0..21).map(addr).collect();
    assert!(SafeVec::<Address, MAX_ADMINS>::try_from(admins[..20].to_vec()).is_ok());
    assert!(SafeVec::<Address, MAX_ADMINS>::try_from(admins.clone()).is_err());

    let mut json = serde_json::to_value(create_message("Token", 6, 1, A, &[], None)).unwrap();
    json["create_token"]["admins"] =
        serde_json::Value::Array(admins.iter().map(|a| a.to_string().into()).collect());
    assert!(serde_json::from_value::<CallMessage<S>>(json).is_err());
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: selendra_bank::Event<S>,
    token_round_trips: selendra_bank::Token<S>,
    token_holder_round_trips: TokenHolder<S>,
    balance_key_round_trips: BalanceKey<S>,
    coins_round_trip: Coins,
}

// -------------------------------------------------------------------------------------------
// Genesis

/// SEL exists from genesis: its metadata, its balances, a supply that is their sum, no cap and
/// no admins. Balances of the team's size (1.5 × 10²⁶ base units each) fit.
#[test]
fn genesis_creates_sel() {
    let team = 150_000_000 * 10u128.pow(18);
    let mut config = genesis_config();
    config.bank.gas_token_balances =
        vec![(addr(A), Amount::new(team)), (addr(B), Amount::new(team))];
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    let token = runner
        .query(|rt, state| rt.bank.token(&GAS_TOKEN_ID, state))
        .unwrap()
        .unwrap();
    assert_eq!(token.name().as_str(), "Selendra");
    assert_eq!(token.symbol().as_str(), "SEL");
    assert_eq!(token.total_supply(), Amount::new(3 * 10u128.pow(26)));
    assert_eq!(token.supply_cap(), Amount::MAX);
    assert!(token.admins().is_empty());
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), team);
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 0);
}

fn genesis_token(id_byte: u8, decimals: u8) -> TokenConfig<S> {
    let mut id = [id_byte; 32];
    id[31] = decimals;
    TokenConfig {
        token_id: TokenId::new(id),
        name: name("Bridged"),
        symbol: symbol("BRG"),
        balances: vec![(addr(A), Amount::new(10)), (addr(C), Amount::new(5))],
        admins: vec![addr(B)],
        supply_cap: Some(Amount::new(100)),
    }
}

/// Other tokens at genesis, with their chosen ids.
#[test]
fn genesis_creates_tokens() {
    let mut config = genesis_config();
    config.bank.tokens = vec![genesis_token(9, 6)];
    let id = config.bank.tokens[0].token_id;
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    assert_eq!(supply(&mut runner, id), Some(15));
    assert_eq!(balance(&mut runner, user(C), id), 5);
    let token = runner
        .query(|rt, state| rt.bank.token(&id, state))
        .unwrap()
        .unwrap();
    assert_eq!(token.admins(), [user(B)]);
    assert_eq!(token.supply_cap(), Amount::new(100));
}

/// Genesis rejects what would make an inconsistent bank. The first case is upstream's bug: a
/// repeated address counted twice in the supply but kept one balance.
#[test]
fn genesis_rejects_invalid_tokens() {
    let mut cases: Vec<(RtGenesisConfig<S>, &str)> = Vec::new();

    let mut config = genesis_config();
    config
        .bank
        .gas_token_balances
        .push((addr(A), Amount::new(1)));
    cases.push((config, "has two balances"));

    let mut config = genesis_config();
    config.bank.tokens = vec![genesis_token(9, 6)];
    config.bank.tokens[0]
        .balances
        .push((addr(A), Amount::new(1)));
    cases.push((config, "has two balances"));

    let mut config = genesis_config();
    let mut token = genesis_token(9, 6);
    token.token_id = GAS_TOKEN_ID;
    config.bank.tokens = vec![token];
    cases.push((config, "reserved"));

    let mut config = genesis_config();
    config.bank.tokens = vec![genesis_token(9, 6), genesis_token(9, 6)];
    cases.push((config, "listed twice"));

    let mut config = genesis_config();
    config.bank.tokens = vec![genesis_token(9, 19)];
    cases.push((config, "19 decimals"));

    let mut config = genesis_config();
    let mut token = genesis_token(9, 6);
    token.supply_cap = Some(Amount::new(14));
    config.bank.tokens = vec![token];
    cases.push((config, "exceeds the supply cap"));

    let mut config = genesis_config();
    let mut token = genesis_token(9, 6);
    token.admins = vec![addr(B), addr(B)];
    config.bank.tokens = vec![token];
    cases.push((config, "listed twice as an admin"));

    let mut config = genesis_config();
    let mut token = genesis_token(9, 6);
    token.admins = (0..21).map(addr).collect();
    config.bank.tokens = vec![token];
    cases.push((config, "21 admins"));

    let mut config = genesis_config();
    let mut token = genesis_token(9, 6);
    token.balances = vec![(addr(A), Amount::MAX), (addr(B), Amount::new(1))];
    token.supply_cap = None;
    config.bank.tokens = vec![token];
    cases.push((config, "overflows"));

    for (config, expected) in cases {
        let error = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap_err();
        assert!(
            error.to_string().contains(expected),
            "{error} (expected {expected:?})"
        );
    }
}

/// The genesis configuration is strict JSON.
#[test]
fn genesis_config_json() {
    let json = serde_json::to_value(&genesis_config().bank).unwrap();
    assert_eq!(
        serde_json::from_value::<BankConfig<S>>(json.clone()).unwrap(),
        genesis_config().bank
    );
    let mut unknown = json.clone();
    unknown["extra"] = 1.into();
    assert!(serde_json::from_value::<BankConfig<S>>(unknown).is_err());
}

// -------------------------------------------------------------------------------------------
// Creating tokens

/// A created token: its id, its supply and balance, its record and the event.
#[test]
fn create_token() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        A,
        create_message("Token", 6, 100, B, &[A, C], Some(1000)),
    )
    .expect_committed();
    let id = token_id(&user(A), &name("Token"), &symbol("TT"), 6);
    assert_eq!(token_decimals(&id), 6);
    assert_eq!(supply(&mut runner, id), Some(100));
    assert_eq!(balance(&mut runner, user(B), id), 100);
    let token = runner
        .query(|rt, state| rt.bank.token(&id, state))
        .unwrap()
        .unwrap();
    assert_eq!(token.admins(), [user(A), user(C)]);
    assert_eq!(token.supply_cap(), Amount::new(1000));
    #[cfg(feature = "native")]
    {
        let events = result.events_of::<selendra_bank::Event<S>>();
        let [
            selendra_bank::Event::TokenCreated {
                token_id,
                creator,
                mint_to,
                initial_balance,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("{events:?}")
        };
        assert_eq!(
            (*token_id, *creator, *mint_to, *initial_balance),
            (id, user(A), user(B), Amount::new(100))
        );
    }
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// Invalid tokens are rejected, and nothing is written.
#[test]
fn create_token_rejects_invalid_tokens() {
    let mut runner = runner();
    let root = runner.root();
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            create_message("T", 19, 1, A, &[], None)
        )),
        "too_many_decimals"
    );
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            create_message("T", 6, 11, A, &[], Some(10))
        )),
        "initial_balance_exceeds_supply_cap"
    );
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            create_message("T", 6, 1, A, &[B, B], None)
        )),
        "duplicate_admin"
    );
    let mut empty = create_message("T", 6, 1, A, &[], None);
    if let CallMessage::CreateToken { name, .. } = &mut empty {
        *name = TokenName::new();
    }
    assert_eq!(
        error_code(&call(&mut runner, A, empty)),
        "empty_name_or_symbol"
    );
    // 18 decimals is the most.
    let id = create(&mut runner, A, "T", 18, 1, &[], None);
    assert_eq!(token_decimals(&id), 18);
    // The same token twice; another creator gets another id.
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            create_message("T", 18, 1, A, &[], None)
        )),
        "token_already_exists"
    );
    let other = create(&mut runner, B, "T", 18, 1, &[], None);
    assert_ne!(other, id);
    assert_eq!(runner.root(), root);
}

/// A token with no initial balance has no supply and writes no balance.
#[test]
fn create_token_with_no_initial_balance() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Empty", 6, 0, &[A], None);
    assert_eq!(supply(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, user(A), id), 0);
}

// -------------------------------------------------------------------------------------------
// Transfers

#[test]
fn transfer_moves_coins() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        A,
        CallMessage::Transfer {
            to: addr(C),
            coins: sel(300),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 700);
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 300);
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1500));
    // The whole balance: it goes to zero.
    call(
        &mut runner,
        B,
        CallMessage::Transfer {
            to: addr(C),
            coins: sel(500),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(B), GAS_TOKEN_ID), 0);
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 800);
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenTransferred {
            from: user(A),
            to: user(C),
            coins: sel(300),
            memo: None,
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

#[test]
fn transfer_with_memo() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        A,
        CallMessage::TransferWithMemo {
            to: addr(C),
            coins: sel(1),
            memo: "invoice 42".parse().unwrap(),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 1);
    #[cfg(feature = "native")]
    {
        let events = result.events_of::<selendra_bank::Event<S>>();
        let [
            selendra_bank::Event::TokenTransferred {
                memo: Some(memo), ..
            },
        ] = events.as_slice()
        else {
            panic!("{events:?}")
        };
        assert_eq!(memo.as_str(), "invoice 42");
    }
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// Too little balance (or none, or a token nobody holds) fails and changes nothing.
#[test]
fn transfer_needs_the_balance() {
    let mut runner = runner();
    for (sender, coins) in [
        (A, sel(1001)),
        (C, sel(1)),
        (A, coins(1, TokenId::new([3; 32]))),
    ] {
        let result = call(
            &mut runner,
            sender,
            CallMessage::Transfer { to: addr(B), coins },
        );
        assert_eq!(error_code(&result), "insufficient_balance");
        assert!(result.events.is_empty());
    }
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 1000);
    assert_eq!(balance(&mut runner, user(B), GAS_TOKEN_ID), 500);
}

/// To oneself: the balance is checked, nothing changes. Zero coins: nothing changes.
#[test]
fn transfer_to_self_and_of_zero() {
    let mut runner = runner();
    call(
        &mut runner,
        A,
        CallMessage::Transfer {
            to: addr(A),
            coins: sel(1000),
        },
    )
    .expect_committed();
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            CallMessage::Transfer {
                to: addr(A),
                coins: sel(1001),
            }
        )),
        "insufficient_balance"
    );
    call(
        &mut runner,
        C,
        CallMessage::Transfer {
            to: addr(A),
            coins: sel(0),
        },
    )
    .expect_committed();
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 1000);
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 0);
}

/// A holder with no balance cannot send itself coins either (upstream `transfer_test.rs`:319).
#[test]
fn transfer_to_self_with_no_balance_fails() {
    let mut runner = runner();
    let result = call(
        &mut runner,
        C,
        CallMessage::Transfer {
            to: addr(C),
            coins: sel(1),
        },
    );
    assert_eq!(error_code(&result), "insufficient_balance");
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 0);
}

/// Other modules move coins between any holders (a module's account, a derived one).
#[test]
fn transfer_from_between_holders() {
    let mut runner = runner();
    let escrow = TokenHolder::Derived(DerivedHolder::new([9; 32]));
    let module = TokenHolder::Module(ModuleId::from_name("bank"));
    runner.query(|rt, state| {
        rt.bank
            .transfer_from(user(A), escrow, sel(400), state)
            .unwrap();
        rt.bank
            .transfer_from(escrow, module, sel(150), state)
            .unwrap();
        assert_eq!(
            rt.bank.balance_of(escrow, &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(250)
        );
        assert_eq!(
            rt.bank.balance_of(module, &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(150)
        );
        assert!(
            rt.bank
                .transfer_from(escrow, module, sel(251), state)
                .is_err()
        );
    });
}

// -------------------------------------------------------------------------------------------
// Burning

/// Burning lowers the balance and the supply, for SEL too.
#[test]
fn burn_lowers_balance_and_supply() {
    let mut runner = runner();
    let result = call(&mut runner, A, CallMessage::Burn { coins: sel(400) }).expect_committed();
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 600);
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1100));

    let id = create(&mut runner, B, "Token", 6, 50, &[], None);
    call(
        &mut runner,
        B,
        CallMessage::Burn {
            coins: coins(50, id),
        },
    )
    .expect_committed();
    assert_eq!(supply(&mut runner, id), Some(0));
    assert_eq!(balance(&mut runner, user(B), id), 0);
    // Zero coins, with or without a balance.
    call(&mut runner, C, CallMessage::Burn { coins: sel(0) }).expect_committed();
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenBurned {
            owner: user(A),
            coins: sel(400),
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// More than the balance, or an unknown token, fails and changes nothing.
#[test]
fn burn_needs_the_balance() {
    let mut runner = runner();
    assert_eq!(
        error_code(&call(&mut runner, B, CallMessage::Burn { coins: sel(501) })),
        "insufficient_balance"
    );
    assert_eq!(
        error_code(&call(
            &mut runner,
            B,
            CallMessage::Burn {
                coins: coins(1, TokenId::new([3; 32]))
            }
        )),
        "token_not_found"
    );
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1500));
    assert_eq!(balance(&mut runner, user(B), GAS_TOKEN_ID), 500);
}

/// A holder with no balance cannot burn, and neither can one asking for more than the whole
/// supply: both fail `insufficient_balance` (upstream `burn_test.rs`:66, :129; upstream's second
/// failed on the supply, ours checks the balance first), and nothing changes.
#[test]
fn burn_without_balance_or_above_the_supply_fails() {
    let mut runner = runner();
    for (sender, amount) in [(C, 1), (A, 1501), (A, u128::MAX)] {
        let result = call(
            &mut runner,
            sender,
            CallMessage::Burn { coins: sel(amount) },
        );
        assert_eq!(error_code(&result), "insufficient_balance");
    }
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1500));
    assert_eq!(balance(&mut runner, user(A), GAS_TOKEN_ID), 1000);
}

/// A module that calls `burn` and handles its error keeps a consistent state: the failed burn
/// wrote nothing. (Upstream lowered the supply before checking the balance: the supply would be
/// 1499 here while the balances still sum to 1500.)
#[test]
fn a_failed_burn_writes_nothing() {
    let mut runner = runner();
    runner.query(|rt, state| {
        assert!(rt.bank.burn(user(B), sel(501), state).is_err());
        assert_eq!(
            rt.bank.total_supply(&GAS_TOKEN_ID, state).unwrap(),
            Some(Amount::new(1500))
        );
        assert_eq!(
            rt.bank.balance_of(user(B), &GAS_TOKEN_ID, state).unwrap(),
            Amount::new(500)
        );
    });
}

// -------------------------------------------------------------------------------------------
// Minting

#[test]
fn admins_mint() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A, B], Some(100));
    let result = call(
        &mut runner,
        B,
        CallMessage::Mint {
            coins: coins(40, id),
            mint_to_address: addr(C),
        },
    )
    .expect_committed();
    assert_eq!(supply(&mut runner, id), Some(50));
    assert_eq!(balance(&mut runner, user(C), id), 40);
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenMinted {
            authorizer: user(B),
            mint_to: user(C),
            coins: coins(40, id),
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// Minting fails for a non-admin, an unknown token, above the cap, above `Amount::MAX`; and a
/// failed mint (also through the function other modules call) writes nothing.
#[test]
fn mint_rejections() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A], Some(100));
    let mint = |amount, token_id| CallMessage::Mint {
        coins: coins(amount, token_id),
        mint_to_address: addr(C),
    };
    assert_eq!(
        error_code(&call(&mut runner, B, mint(1, id))),
        "not_token_admin"
    );
    assert_eq!(
        error_code(&call(&mut runner, A, mint(1, TokenId::new([3; 32])))),
        "token_not_found"
    );
    assert_eq!(
        error_code(&call(&mut runner, A, mint(91, id))),
        "supply_cap_exceeded"
    );
    call(&mut runner, A, mint(90, id)).expect_committed();
    assert_eq!(supply(&mut runner, id), Some(100));

    let uncapped = create(&mut runner, A, "Big", 18, u128::MAX - 5, &[A], None);
    assert_eq!(
        error_code(&call(&mut runner, A, mint(6, uncapped))),
        "supply_overflow"
    );
    call(&mut runner, A, mint(5, uncapped)).expect_committed();
    assert_eq!(supply(&mut runner, uncapped), Some(u128::MAX));
    assert_eq!(balance(&mut runner, user(C), uncapped), 5);

    runner.query(|rt, state| {
        assert!(rt.bank.mint(user(A), coins(1, id), user(C), state).is_err());
        assert_eq!(
            rt.bank.total_supply(&id, state).unwrap(),
            Some(Amount::new(100))
        );
    });
}

/// The creator who is not among the admins cannot mint (upstream `mint_test.rs`:99).
#[test]
fn creator_who_is_not_an_admin_cannot_mint() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[B], None);
    let mint = |amount| CallMessage::Mint {
        coins: coins(amount, id),
        mint_to_address: addr(A),
    };
    assert_eq!(
        error_code(&call(&mut runner, A, mint(1))),
        "not_token_admin"
    );
    assert_eq!(supply(&mut runner, id), Some(10));
    call(&mut runner, B, mint(1)).expect_committed();
}

/// Only the governance admin mints SEL (it has no token admins); not a module either.
#[test]
fn sel_mint_requires_governance_admin() {
    let mut runner = runner();
    let mint = CallMessage::Mint {
        coins: sel(250),
        mint_to_address: addr(C),
    };
    assert_eq!(
        error_code(&call(&mut runner, B, mint.clone())),
        "not_token_admin"
    );
    call(&mut runner, A, mint).expect_committed();
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1750));
    assert_eq!(balance(&mut runner, user(C), GAS_TOKEN_ID), 250);
    runner.query(|rt, state| {
        let module = TokenHolder::Module(ModuleId::from_name("bank"));
        assert!(rt.bank.mint(module, sel(1), user(C), state).is_err());
    });
}

/// Handing over the governance admin hands over SEL's mint, with no bank call.
#[test]
fn sel_mint_follows_admin_handover() {
    let mut runner = runner();
    runner
        .call_module::<Governance<S>>(
            selendra_governance::CallMessage::ProposeAdmin { new_admin: addr(B) },
            &context(addr(A)),
        )
        .expect_committed();
    runner
        .call_module::<Governance<S>>(
            selendra_governance::CallMessage::AcceptAdmin,
            &context(addr(B)),
        )
        .expect_committed();
    let mint = CallMessage::Mint {
        coins: sel(1),
        mint_to_address: addr(C),
    };
    assert_eq!(
        error_code(&call(&mut runner, A, mint.clone())),
        "not_token_admin"
    );
    call(&mut runner, B, mint).expect_committed();
    assert_eq!(supply(&mut runner, GAS_TOKEN_ID), Some(1501));
}

// -------------------------------------------------------------------------------------------
// Freezing and admins

#[test]
fn freeze_stops_minting() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A, B], None);
    assert_eq!(
        error_code(&call(&mut runner, C, CallMessage::Freeze { token_id: id })),
        "not_token_admin"
    );
    let result = call(&mut runner, B, CallMessage::Freeze { token_id: id }).expect_committed();
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            CallMessage::Mint {
                coins: coins(1, id),
                mint_to_address: addr(A),
            }
        )),
        "token_frozen"
    );
    assert_eq!(
        error_code(&call(&mut runner, A, CallMessage::Freeze { token_id: id })),
        "token_frozen"
    );
    // Holders still transfer and burn.
    call(
        &mut runner,
        A,
        CallMessage::Transfer {
            to: addr(C),
            coins: coins(4, id),
        },
    )
    .expect_committed();
    call(
        &mut runner,
        C,
        CallMessage::Burn {
            coins: coins(4, id),
        },
    )
    .expect_committed();
    assert_eq!(supply(&mut runner, id), Some(6));
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenFrozen {
            freezer: user(B),
            token_id: id,
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// SEL cannot be frozen, and its admins cannot be updated (it has none): its admin is
/// governance's. An unknown token cannot be frozen.
#[test]
fn sel_has_no_token_admins() {
    let mut runner = runner();
    for message in [
        CallMessage::Freeze {
            token_id: GAS_TOKEN_ID,
        },
        CallMessage::UpdateAdmin {
            new_admin: Some(addr(B)),
            token_id: GAS_TOKEN_ID,
        },
    ] {
        assert_eq!(
            error_code(&call(&mut runner, A, message)),
            "gas_token_has_no_admins"
        );
    }
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            CallMessage::Freeze {
                token_id: TokenId::new([3; 32])
            }
        )),
        "token_not_found"
    );
}

/// An admin replaces themselves or leaves; the last admin leaving freezes the token.
#[test]
fn update_admin() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A, B], None);
    let update = |new_admin: Option<u8>| CallMessage::UpdateAdmin {
        new_admin: new_admin.map(addr),
        token_id: id,
    };
    assert_eq!(
        error_code(&call(&mut runner, C, update(Some(C)))),
        "not_token_admin"
    );
    assert_eq!(
        error_code(&call(&mut runner, A, update(Some(B)))),
        "admin_already_exists"
    );
    let result = call(&mut runner, A, update(Some(C))).expect_committed();
    let admins = |runner: &mut Runner| {
        runner
            .query(|rt, state| rt.bank.token(&id, state))
            .unwrap()
            .unwrap()
            .admins()
            .to_vec()
    };
    assert_eq!(admins(&mut runner), [user(C), user(B)]);
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            CallMessage::Mint {
                coins: coins(1, id),
                mint_to_address: addr(A),
            }
        )),
        "not_token_admin"
    );
    call(&mut runner, B, update(None)).expect_committed();
    call(&mut runner, C, update(None)).expect_committed();
    assert!(admins(&mut runner).is_empty());
    assert_eq!(
        error_code(&call(
            &mut runner,
            C,
            CallMessage::Mint {
                coins: coins(1, id),
                mint_to_address: addr(C),
            }
        )),
        "token_frozen"
    );
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenAdminUpdated {
            token_id: id,
            removed: user(A),
            added: Some(user(C)),
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

/// Removing the last admin freezes the token, as `Freeze` does, but the event is
/// `TokenAdminUpdated { added: None }`, not `TokenFrozen` (WA finding C1-F5; upstream emitted no
/// event at all).
#[test]
fn removing_the_last_admin_freezes_the_token() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A], None);
    let result = call(
        &mut runner,
        A,
        CallMessage::UpdateAdmin {
            new_admin: None,
            token_id: id,
        },
    )
    .expect_committed();
    assert_eq!(
        error_code(&call(
            &mut runner,
            A,
            CallMessage::Mint {
                coins: coins(1, id),
                mint_to_address: addr(A),
            }
        )),
        "token_frozen"
    );
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<selendra_bank::Event<S>>(),
        [&selendra_bank::Event::TokenAdminUpdated {
            token_id: id,
            removed: user(A),
            added: None,
        }]
    );
    #[cfg(not(feature = "native"))]
    let _ = result;
}

// -------------------------------------------------------------------------------------------
// Across blocks

/// Balances and supplies persist across blocks.
#[test]
fn state_persists_across_blocks() {
    let mut runner = runner();
    let id = create(&mut runner, A, "Token", 6, 10, &[A], None);
    runner.next_block();
    call(
        &mut runner,
        A,
        CallMessage::Transfer {
            to: addr(B),
            coins: coins(3, id),
        },
    )
    .expect_committed();
    runner.advance_blocks(2);
    assert_eq!(balance(&mut runner, user(B), id), 3);
    assert_eq!(supply(&mut runner, id), Some(10));
}
