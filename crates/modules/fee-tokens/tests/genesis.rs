//! The module's genesis: the first listed tokens; each rule; the strict JSON.

mod common;

use common::*;
use selendra_bank::GAS_TOKEN_ID;
use selendra_fee_tokens::{
    FeeTokenConfig, FeeTokenGenesis, FeeTokensConfig, MAX_FEE_MARGIN_BPS, MAX_FEE_TOKENS,
};
use selendra_modules_api::TokenId;
use selendra_modules_api::test_utils::TestRunner;

fn entry(token_id: TokenId, feed_id: selendra_price_oracle::FeedId) -> FeeTokenGenesis {
    FeeTokenGenesis {
        token_id,
        feed_id,
        fee_margin_bps: 100,
        enabled: true,
    }
}

fn error_of(tokens: Vec<FeeTokenGenesis>) -> String {
    TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &genesis_with(
            feeds(),
            FeeTokensConfig {
                tokens,
                treasury: addr(TREASURY),
            },
        ),
    )
    .unwrap_err()
    .to_string()
}

/// The entries are stored as given (enabled or not), the count and the treasury are set.
#[test]
fn genesis_lists_tokens_and_sets_the_count() {
    let mut disabled = entry(tok(2), feed(2));
    disabled.enabled = false;
    disabled.fee_margin_bps = MAX_FEE_MARGIN_BPS;
    let config = genesis_with(
        feeds(),
        FeeTokensConfig {
            tokens: vec![entry(tok(1), feed(1)), disabled],
            treasury: addr(TREASURY),
        },
    );
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    assert_eq!(count(&mut runner), 2);
    assert_eq!(treasury(&mut runner), addr(TREASURY));
    assert_eq!(
        config_of(&mut runner, tok(1)),
        Some(FeeTokenConfig {
            feed_id: feed(1),
            enabled: true,
            fee_margin_bps: 100
        })
    );
    assert_eq!(
        config_of(&mut runner, tok(2)),
        Some(FeeTokenConfig {
            feed_id: feed(2),
            enabled: false,
            fee_margin_bps: MAX_FEE_MARGIN_BPS
        })
    );
    assert!(rate_at(&mut runner, Some(tok(1)), 1).is_ok());
    // The count carries into the calls: the cap counts the genesis tokens.
    for byte in 3..=32u8 {
        add(&mut runner, A, tok(byte), feed(1), 0).expect_committed();
    }
    assert_rejected(
        &add(&mut runner, A, tok(33), feed(1), 0),
        selendra_fee_tokens::FeeTokenError::TooManyFeeTokens,
    );
}

#[test]
fn empty_genesis_sets_a_zero_count() {
    let mut runner = runner();
    assert_eq!(count(&mut runner), 0);
}

/// Each rule of `AddFeeToken` applies, and a token listed twice is refused.
#[test]
fn genesis_refuses_bad_input() {
    let sel = error_of(vec![entry(GAS_TOKEN_ID, feed(1))]);
    assert!(sel.contains("SEL"), "{sel}");
    let unknown = error_of(vec![entry(token_with(200, 6), feed(1))]);
    assert!(unknown.contains("does not exist"), "{unknown}");
    let feed_unknown = error_of(vec![entry(tok(1), feed(77))]);
    assert!(feed_unknown.contains("unknown"), "{feed_unknown}");
    let mut bad = entry(tok(1), feed(1));
    bad.fee_margin_bps = MAX_FEE_MARGIN_BPS + 1;
    assert!(error_of(vec![bad]).contains("fee_margin_bps"));
    let duplicate = error_of(vec![entry(tok(1), feed(1)), entry(tok(1), feed(2))]);
    assert!(duplicate.contains("is listed"), "{duplicate}");
    // The cap: 32 are accepted, 33 are not.
    let many = |n: u8| {
        (1..=n)
            .map(|byte| entry(tok(byte), feed(1)))
            .collect::<Vec<_>>()
    };
    let mut runner = TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &genesis_with(
            feeds(),
            FeeTokensConfig {
                tokens: many(32),
                treasury: addr(TREASURY),
            },
        ),
    )
    .unwrap();
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS);
    let over = error_of(many(33));
    assert!(over.contains("32 fee tokens"), "{over}");
}

/// Strict JSON: unknown fields are rejected, and every field is required.
#[test]
fn genesis_json_is_strict() {
    let ok = serde_json::json!({"tokens": [{
        "token_id": tok(1).to_string(),
        "feed_id": feed(1).to_string(),
        "fee_margin_bps": 100,
        "enabled": true
    }], "treasury": addr(TREASURY).to_string()});
    let parsed: FeeTokensConfig<S> = serde_json::from_value(ok.clone()).unwrap();
    assert_eq!(parsed.tokens, vec![entry(tok(1), feed(1))]);
    assert_eq!(parsed.treasury, addr(TREASURY));
    let mut missing = ok.clone();
    missing["tokens"][0]
        .as_object_mut()
        .unwrap()
        .remove("enabled");
    assert!(serde_json::from_value::<FeeTokensConfig<S>>(missing).is_err());
    let mut no_treasury = ok.clone();
    no_treasury.as_object_mut().unwrap().remove("treasury");
    assert!(serde_json::from_value::<FeeTokensConfig<S>>(no_treasury).is_err());
    let mut extra = ok;
    extra["x"] = 1.into();
    assert!(serde_json::from_value::<FeeTokensConfig<S>>(extra).is_err());
}
