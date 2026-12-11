//! The calls through a runtime: who may do what, the checks and their order, the cap, and the
//! events.

mod common;

use common::*;
use selendra_bank::GAS_TOKEN_ID;
use selendra_fee_tokens::{
    CallMessage, FeeTokenConfig, FeeTokenError, MAX_FEE_MARGIN_BPS, MAX_FEE_TOKENS,
};

fn listed(feed_id: selendra_price_oracle::FeedId, enabled: bool, margin: u16) -> FeeTokenConfig {
    FeeTokenConfig {
        feed_id,
        enabled,
        fee_margin_bps: margin,
    }
}

#[test]
fn sel_by_id_is_not_a_fee_token() {
    let mut runner = runner();
    assert_rejected(
        &add(&mut runner, A, GAS_TOKEN_ID, feed(1), 0),
        FeeTokenError::SelIsImplicit,
    );
    assert_eq!(count(&mut runner), 0);
    assert_eq!(
        rate_at(&mut runner, Some(GAS_TOKEN_ID), 1),
        Err(FeeTokenError::NotAFeeToken {
            token_id: GAS_TOKEN_ID
        })
    );
}

#[test]
fn add_requires_a_bank_token_and_a_registered_feed() {
    let mut runner = runner();
    let unknown_token = token_with(200, 6);
    assert_rejected(
        &add(&mut runner, A, unknown_token, feed(1), 0),
        FeeTokenError::UnknownToken {
            token_id: unknown_token,
        },
    );
    assert_rejected(
        &add(&mut runner, A, tok(1), feed(77), 0),
        FeeTokenError::UnknownFeed { feed_id: feed(77) },
    );
    // The margin: the maximum is accepted, one more is not.
    assert_rejected(
        &add(&mut runner, A, tok(1), feed(1), MAX_FEE_MARGIN_BPS + 1),
        FeeTokenError::MarginOutOfRange {
            fee_margin_bps: MAX_FEE_MARGIN_BPS + 1,
        },
    );
    assert_eq!(config_of(&mut runner, tok(1)), None);
    assert_eq!(count(&mut runner), 0);
    add(&mut runner, A, tok(1), feed(1), MAX_FEE_MARGIN_BPS).expect_committed();
    assert_eq!(
        config_of(&mut runner, tok(1)),
        Some(listed(feed(1), true, MAX_FEE_MARGIN_BPS))
    );
    assert_eq!(count(&mut runner), 1);
    // A feed without a price is registered: it may be listed (the rate is refused later).
    add(&mut runner, A, tok(2), feed(2), 0).expect_committed();
    // Already listed.
    assert_rejected(
        &add(&mut runner, A, tok(1), feed(2), 0),
        FeeTokenError::AlreadyListed { token_id: tok(1) },
    );
    assert_eq!(
        config_of(&mut runner, tok(1)),
        Some(listed(feed(1), true, MAX_FEE_MARGIN_BPS))
    );
    assert_eq!(count(&mut runner), 2);
}

#[test]
fn max_fee_tokens_cap() {
    let mut runner = runner();
    for byte in 1..=32u8 {
        add(&mut runner, A, tok(byte), feed(1), 0).expect_committed();
    }
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS);
    assert_rejected(
        &add(&mut runner, A, tok(33), feed(1), 0),
        FeeTokenError::TooManyFeeTokens,
    );
    assert_eq!(config_of(&mut runner, tok(33)), None);
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS);
    // A disabled token still counts.
    set_enabled(&mut runner, A, tok(1), false).expect_committed();
    assert_rejected(
        &add(&mut runner, A, tok(33), feed(1), 0),
        FeeTokenError::TooManyFeeTokens,
    );
    // A removal frees a place.
    call(
        &mut runner,
        A,
        CallMessage::RemoveFeeToken { token_id: tok(1) },
    )
    .expect_committed();
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS - 1);
    assert_eq!(config_of(&mut runner, tok(1)), None);
    add(&mut runner, A, tok(33), feed(1), 0).expect_committed();
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS);
    // Removing an unlisted token is refused.
    assert_rejected(
        &call(
            &mut runner,
            A,
            CallMessage::RemoveFeeToken { token_id: tok(1) },
        ),
        FeeTokenError::NotListed { token_id: tok(1) },
    );
    assert_eq!(count(&mut runner), MAX_FEE_TOKENS);
}

#[test]
fn only_the_admin_manages_tokens() {
    let mut runner = runner();
    list(&mut runner, tok(1));
    let before = config_of(&mut runner, tok(1));
    let calls = [
        CallMessage::AddFeeToken {
            token_id: tok(2),
            feed_id: feed(1),
            fee_margin_bps: 0,
        },
        CallMessage::UpdateFeeToken {
            token_id: tok(1),
            feed_id: feed(2),
            fee_margin_bps: 7,
        },
        CallMessage::EnableFeeToken { token_id: tok(1) },
        CallMessage::DisableFeeToken { token_id: tok(1) },
        CallMessage::RemoveFeeToken { token_id: tok(1) },
    ];
    for message in calls {
        assert_rejected(&call(&mut runner, X, message), not_admin(X));
    }
    assert_eq!(config_of(&mut runner, tok(1)), before);
    assert_eq!(config_of(&mut runner, tok(2)), None);
    assert_eq!(count(&mut runner), 1);
}

#[test]
fn update_keeps_enabled_and_checks_like_add() {
    let mut runner = runner();
    list(&mut runner, tok(1));
    set_enabled(&mut runner, A, tok(1), false).expect_committed();
    let update = |feed_id, fee_margin_bps| CallMessage::UpdateFeeToken {
        token_id: tok(1),
        feed_id,
        fee_margin_bps,
    };
    call(&mut runner, A, update(feed(2), 250)).expect_committed();
    assert_eq!(
        config_of(&mut runner, tok(1)),
        Some(listed(feed(2), false, 250))
    );
    assert_rejected(
        &call(&mut runner, A, update(feed(77), 250)),
        FeeTokenError::UnknownFeed { feed_id: feed(77) },
    );
    assert_rejected(
        &call(&mut runner, A, update(feed(1), 5001)),
        FeeTokenError::MarginOutOfRange {
            fee_margin_bps: 5001,
        },
    );
    assert_rejected(
        &call(
            &mut runner,
            A,
            CallMessage::UpdateFeeToken {
                token_id: tok(2),
                feed_id: feed(1),
                fee_margin_bps: 0,
            },
        ),
        FeeTokenError::NotListed { token_id: tok(2) },
    );
    assert_eq!(
        config_of(&mut runner, tok(1)),
        Some(listed(feed(2), false, 250))
    );
}

#[test]
fn enable_disable_and_noop_errors() {
    let mut runner = runner();
    // Not listed.
    for enabled in [true, false] {
        assert_rejected(
            &set_enabled(&mut runner, A, tok(1), enabled),
            FeeTokenError::NotListed { token_id: tok(1) },
        );
    }
    list(&mut runner, tok(1));
    // Added enabled: enabling again changes nothing.
    assert_rejected(
        &set_enabled(&mut runner, A, tok(1), true),
        FeeTokenError::AlreadyEnabled { token_id: tok(1) },
    );
    set_enabled(&mut runner, A, tok(1), false).expect_committed();
    assert!(!config_of(&mut runner, tok(1)).unwrap().enabled);
    assert_rejected(
        &set_enabled(&mut runner, A, tok(1), false),
        FeeTokenError::AlreadyDisabled { token_id: tok(1) },
    );
    set_enabled(&mut runner, A, tok(1), true).expect_committed();
    assert!(config_of(&mut runner, tok(1)).unwrap().enabled);
    // Disabled: the rate is refused, until it is enabled again.
    set_enabled(&mut runner, A, tok(1), false).expect_committed();
    assert_eq!(
        rate_at(&mut runner, Some(tok(1)), 1),
        Err(FeeTokenError::Disabled { token_id: tok(1) })
    );
    set_enabled(&mut runner, A, tok(1), true).expect_committed();
    assert!(rate_at(&mut runner, Some(tok(1)), 1).is_ok());
}

/// `SetTreasury` is the admin's: the treasury changes, and a stranger or a refused call changes
/// nothing. The same address is accepted (no check on the new one).
#[test]
fn set_treasury_is_the_admins() {
    let mut runner = runner();
    assert_eq!(treasury(&mut runner), addr(TREASURY));
    let set = |runner: &mut Runner, sender: u8, new: u8| {
        call(
            runner,
            sender,
            CallMessage::SetTreasury {
                treasury: addr(new),
            },
        )
    };
    assert_rejected(
        &set(&mut runner, X, 91),
        FeeTokenError::NotAdmin {
            sender: addr(X).to_string(),
        },
    );
    assert_eq!(treasury(&mut runner), addr(TREASURY));
    set(&mut runner, A, 91).expect_committed();
    assert_eq!(treasury(&mut runner), addr(91));
    set(&mut runner, A, 91).expect_committed();
    assert_eq!(treasury(&mut runner), addr(91));
}

#[cfg(feature = "native")]
#[test]
fn treasury_event() {
    use selendra_fee_tokens::Event;
    let mut runner = runner();
    let result = call(
        &mut runner,
        A,
        CallMessage::SetTreasury { treasury: addr(91) },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::TreasuryUpdated {
            previous: addr(TREASURY),
            new: addr(91)
        }]
    );
}

#[cfg(feature = "native")]
#[test]
fn events_of_each_call() {
    use selendra_fee_tokens::Event;
    let mut runner = runner();
    let result = add(&mut runner, A, tok(1), feed(1), 100).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeeTokenAdded {
            token_id: tok(1),
            config: listed(feed(1), true, 100)
        }]
    );
    let result = call(
        &mut runner,
        A,
        CallMessage::UpdateFeeToken {
            token_id: tok(1),
            feed_id: feed(2),
            fee_margin_bps: 5,
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeeTokenUpdated {
            token_id: tok(1),
            config: listed(feed(2), true, 5)
        }]
    );
    let result = set_enabled(&mut runner, A, tok(1), false).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeeTokenDisabled { token_id: tok(1) }]
    );
    let result = set_enabled(&mut runner, A, tok(1), true).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeeTokenEnabled { token_id: tok(1) }]
    );
    let result = call(
        &mut runner,
        A,
        CallMessage::RemoveFeeToken { token_id: tok(1) },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeeTokenRemoved { token_id: tok(1) }]
    );
    // A refused call emits nothing.
    let result = add(&mut runner, X, tok(1), feed(1), 100);
    assert!(result.events.is_empty());
}
