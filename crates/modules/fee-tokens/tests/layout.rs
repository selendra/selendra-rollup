//! The module's identity and layout, the call tags, and the encodings (known answers).

mod common;

use common::*;
use selendra_fee_tokens::{
    CallMessage, Event, FeeTokenConfig, FeeTokenError, FeeTokens, MAX_FEE_MARGIN_BPS,
    MAX_FEE_TOKENS,
};
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};

/// Discriminant 11, name `fee_tokens`, three state items, holding governance (1), the bank (2)
/// and the price oracle (10).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<FeeTokens<S>>(
        11,
        "fee_tokens",
        &[
            StateItem::new(0, "tokens"),
            StateItem::new(1, "count"),
            StateItem::new(2, "treasury"),
        ],
        &[(1, "governance"), (2, "bank"), (10, "price_oracle")],
    );
}

#[test]
fn bounds_are_the_documented_placeholders() {
    assert_eq!(MAX_FEE_TOKENS, 32);
    assert_eq!(MAX_FEE_MARGIN_BPS, 5_000);
}

/// 0 `AddFeeToken`, 1 `UpdateFeeToken`, 2 `EnableFeeToken`, 3 `DisableFeeToken`,
/// 4 `RemoveFeeToken`, 5 `SetTreasury`; 6 is no call.
#[test]
fn call_tags_known_answer() {
    let (token_id, feed_id) = (tok(7), feed(8));
    assert_call_tags(&[
        (
            0,
            CallMessage::<S>::AddFeeToken {
                token_id,
                feed_id,
                fee_margin_bps: 100,
            },
        ),
        (
            1,
            CallMessage::UpdateFeeToken {
                token_id,
                feed_id,
                fee_margin_bps: 100,
            },
        ),
        (2, CallMessage::EnableFeeToken { token_id }),
        (3, CallMessage::DisableFeeToken { token_id }),
        (4, CallMessage::RemoveFeeToken { token_id }),
        (5, CallMessage::SetTreasury { treasury: addr(7) }),
    ]);
    // Tag, token id, feed id, margin (u16 LE).
    let mut add = vec![0];
    add.extend(token_id.as_bytes());
    add.extend([8; 32]);
    add.extend(100u16.to_le_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::AddFeeToken {
            token_id,
            feed_id,
            fee_margin_bps: 100
        })
        .unwrap(),
        add
    );
    let mut remove = vec![4];
    remove.extend(token_id.as_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::RemoveFeeToken { token_id }).unwrap(),
        remove
    );
    // Tag, then the address: the variant byte and 28 bytes.
    let mut set_treasury = vec![5];
    set_treasury.extend(borsh::to_vec(&addr(7)).unwrap());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::SetTreasury { treasury: addr(7) }).unwrap(),
        set_treasury
    );
    assert!(borsh::from_slice::<CallMessage<S>>(&[6; 33]).is_err());
}

/// The stored value: feed id, `enabled` (one byte), margin (u16 LE); and the JSON forms.
#[test]
fn stored_and_json_encodings_known_answer() {
    let config = FeeTokenConfig {
        feed_id: feed(9),
        enabled: true,
        fee_margin_bps: 300,
    };
    let mut bytes = vec![9; 32];
    bytes.push(1);
    bytes.extend(300u16.to_le_bytes());
    assert_eq!(borsh::to_vec(&config).unwrap(), bytes);
    assert_consensus_roundtrip(&config);

    assert_eq!(
        serde_json::to_value(CallMessage::<S>::AddFeeToken {
            token_id: tok(1),
            feed_id: feed(2),
            fee_margin_bps: 5
        })
        .unwrap(),
        serde_json::json!({"add_fee_token": {
            "token_id": tok(1).to_string(),
            "feed_id": feed(2).to_string(),
            "fee_margin_bps": 5
        }})
    );
    assert!(
        serde_json::from_value::<CallMessage<S>>(serde_json::json!({
            "enable_fee_token": {"token_id": tok(1).to_string(), "x": 1}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<FeeTokenConfig>(serde_json::json!({
            "feed_id": feed(2).to_string(), "enabled": true, "fee_margin_bps": 1, "x": 1
        }))
        .is_err()
    );
}

#[test]
fn event_encodings_roundtrip() {
    let config = FeeTokenConfig {
        feed_id: feed(1),
        enabled: false,
        fee_margin_bps: 7,
    };
    for event in [
        Event::<S>::FeeTokenAdded {
            token_id: tok(1),
            config,
        },
        Event::FeeTokenUpdated {
            token_id: tok(1),
            config,
        },
        Event::FeeTokenEnabled { token_id: tok(1) },
        Event::FeeTokenDisabled { token_id: tok(1) },
        Event::FeeTokenRemoved { token_id: tok(1) },
        Event::TreasuryUpdated {
            previous: addr(7),
            new: addr(8),
        },
    ] {
        assert_consensus_roundtrip(&event);
    }
    let mut removed = vec![4];
    removed.extend(tok(1).as_bytes());
    assert_eq!(
        borsh::to_vec(&Event::<S>::FeeTokenRemoved { token_id: tok(1) }).unwrap(),
        removed
    );
    let mut updated = vec![5];
    updated.extend(borsh::to_vec(&addr(7)).unwrap());
    updated.extend(borsh::to_vec(&addr(8)).unwrap());
    assert_eq!(
        borsh::to_vec(&Event::<S>::TreasuryUpdated {
            previous: addr(7),
            new: addr(8)
        })
        .unwrap(),
        updated
    );
}

/// The error JSON: `error_code` in snake case, then the fields (a nested cause is an object).
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    use selendra_price_oracle::PriceOracleError;
    let detail = |error: &FeeTokenError| serde_json::Value::Object(error.error_detail().unwrap());
    assert_eq!(
        detail(&FeeTokenError::SelIsImplicit),
        serde_json::json!({"error_code": "sel_is_implicit"})
    );
    assert_eq!(
        detail(&FeeTokenError::NotAFeeToken { token_id: tok(1) }),
        serde_json::json!({"error_code": "not_a_fee_token", "token_id": tok(1).to_string()})
    );
    assert_eq!(
        detail(&FeeTokenError::TokenPrice {
            feed_id: feed(1),
            cause: PriceOracleError::NoPrice { feed_id: feed(1) }
        }),
        serde_json::json!({
            "error_code": "token_price",
            "feed_id": feed(1).to_string(),
            "cause": {"error_code": "no_price", "feed_id": feed(1).to_string()}
        })
    );
    assert_eq!(
        detail(&FeeTokenError::TreasuryUnset),
        serde_json::json!({"error_code": "treasury_unset"})
    );
    assert_eq!(
        detail(&FeeTokenError::RateOutOfRange),
        serde_json::json!({"error_code": "rate_out_of_range"})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    fee_token_config_round_trips: FeeTokenConfig,
}
