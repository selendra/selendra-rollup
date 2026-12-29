//! The module's identity and layout, the call tags, and the encodings (known answers computed
//! independently).

mod common;

use common::*;
use selendra_modules_api::StateItem;
use selendra_modules_api::test_utils::{
    assert_call_tags, assert_consensus_roundtrip, assert_module_layout,
};
use selendra_price_oracle::{
    CallMessage, Event, FeedConfig, FeedId, FeedSource, MAX_CHANGE_BPS, MAX_CONF_BPS,
    MAX_FEED_AGE_SECS, MAX_PRICE_EXPO, MIN_PRICE_EXPO, PriceBand, PriceOracle, PriceOracleError,
    PriceRecord, SEL_USD_FEED_DOMAIN, SEL_USD_FEED_ID,
};

/// Discriminant 10, name `price_oracle`, two state items, holding governance (1).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<PriceOracle<S>>(
        10,
        "price_oracle",
        &[StateItem::new(0, "configs"), StateItem::new(1, "prices")],
        &[(1, "governance")],
    );
}

/// `SHA-256("SELENDRA/price-feed/SEL-USD/v1")` and its bech32m string, computed independently
/// with Python's `hashlib` and the BIP-350 reference algorithm.
#[test]
fn sel_usd_feed_id_known_answer() {
    assert_eq!(SEL_USD_FEED_DOMAIN, "SELENDRA/price-feed/SEL-USD/v1");
    let hex = "50c2cb385c0c04863f4bc836dc50797cd9f881bfb5ce2a203e415feb0a333fad";
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(SEL_USD_FEED_ID.as_bytes().as_slice(), bytes.as_slice());
    assert_eq!(
        SEL_USD_FEED_ID.to_string(),
        "feed_12rpvkwzupszgv06teqmdc5re0nvl3qdlkh8z5gp7g907kz3n87kszjett7"
    );
    assert_eq!(
        "feed_12rpvkwzupszgv06teqmdc5re0nvl3qdlkh8z5gp7g907kz3n87kszjett7"
            .parse::<FeedId>()
            .unwrap(),
        SEL_USD_FEED_ID
    );
    // Another prefix does not parse.
    assert!(
        "token_1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnfxkwm"
            .parse::<FeedId>()
            .is_err()
    );
    assert_consensus_roundtrip(&SEL_USD_FEED_ID);
}

#[test]
fn bounds_are_the_documented_placeholders() {
    assert_eq!(MAX_FEED_AGE_SECS, 604_800);
    assert_eq!(MAX_CONF_BPS, 5_000);
    assert_eq!(MAX_CHANGE_BPS, 10_000);
    assert_eq!((MIN_PRICE_EXPO, MAX_PRICE_EXPO), (-18, 0));
}

/// 0 `RegisterFeed`, 1 `SetFeedConfig`, 2 `SetPrice`, 3 `ResetCircuitBreaker`; 4 is no call.
#[test]
fn call_tags_known_answer() {
    let id = feed(7);
    assert_call_tags(&[
        (
            0,
            CallMessage::RegisterFeed {
                feed_id: id,
                config: admin_config(),
            },
        ),
        (
            1,
            CallMessage::SetFeedConfig {
                feed_id: id,
                config: updater_config(),
            },
        ),
        (
            2,
            CallMessage::SetPrice {
                feed_id: id,
                price: px(1, 0, 0),
            },
        ),
        (
            3,
            CallMessage::ResetCircuitBreaker {
                feed_id: id,
                expected: px(1, 0, 0),
            },
        ),
    ]);
    // Tag, feed id, source tag (`Admin` is 0), band (min and max u64 LE, expo i32 LE), max age
    // (u64 LE), max conf and max change (u16 LE).
    let mut register = vec![0];
    register.extend([7; 32]);
    register.extend([0]);
    register.extend(1u64.to_le_bytes());
    register.extend(u64::MAX.to_le_bytes());
    register.extend((-18i32).to_le_bytes());
    register.extend(100u64.to_le_bytes());
    register.extend(500u16.to_le_bytes());
    register.extend(1000u16.to_le_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::RegisterFeed {
            feed_id: id,
            config: admin_config()
        })
        .unwrap(),
        register
    );
    // Tag, feed id, price (u64 LE), conf (u64 LE), expo (i32 LE).
    let mut set = vec![2];
    set.extend([7; 32]);
    set.extend(1_234_567u64.to_le_bytes());
    set.extend(1_000u64.to_le_bytes());
    set.extend((-8i32).to_le_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::SetPrice {
            feed_id: id,
            price: px(1_234_567, 1_000, -8)
        })
        .unwrap(),
        set
    );
    // Tag, feed id, the reviewed price (price and conf u64 LE, expo i32 LE).
    let mut reset = vec![3];
    reset.extend([7; 32]);
    reset.extend(1_234_567u64.to_le_bytes());
    reset.extend(1_000u64.to_le_bytes());
    reset.extend((-8i32).to_le_bytes());
    assert_eq!(
        borsh::to_vec(&CallMessage::<S>::ResetCircuitBreaker {
            feed_id: id,
            expected: px(1_234_567, 1_000, -8)
        })
        .unwrap(),
        reset
    );
    assert!(borsh::from_slice::<CallMessage<S>>(&[4; 33]).is_err());
}

/// The sources' tags (`0` admin, `1` updater), the stored record, and the JSON forms.
#[test]
fn stored_and_json_encodings_known_answer() {
    assert_eq!(borsh::to_vec(&FeedSource::<S>::Admin).unwrap(), [0]);
    let updater = FeedSource::<S>::Updater { address: addr(UPD) };
    assert_eq!(borsh::to_vec(&updater).unwrap()[0], 1);
    assert_consensus_roundtrip(&updater);
    assert_consensus_roundtrip(&FeedSource::<S>::Admin);

    let record = PriceRecord {
        price: px(5, 6, -7),
        updated_at: 300,
        tripped: true,
    };
    let mut bytes = Vec::new();
    bytes.extend(5u64.to_le_bytes());
    bytes.extend(6u64.to_le_bytes());
    bytes.extend((-7i32).to_le_bytes());
    bytes.extend(300u64.to_le_bytes());
    bytes.push(1);
    assert_eq!(borsh::to_vec(&record).unwrap(), bytes);
    assert_consensus_roundtrip(&record);
    assert_consensus_roundtrip(&px(u64::MAX, u64::MAX, i32::MIN));
    assert_consensus_roundtrip(&admin_config());
    assert_consensus_roundtrip(&wide_band());
    assert_consensus_roundtrip(&updater_config());

    assert_eq!(
        serde_json::to_value(&FeedSource::<S>::Admin).unwrap(),
        serde_json::json!("admin")
    );
    assert_eq!(
        serde_json::to_value(&updater).unwrap(),
        serde_json::json!({"updater": {"address": addr(UPD).to_string()}})
    );
    assert_eq!(
        serde_json::to_value(CallMessage::<S>::SetPrice {
            feed_id: SEL_USD_FEED_ID,
            price: px(1, 2, -3)
        })
        .unwrap(),
        serde_json::json!({"set_price": {
            "feed_id": SEL_USD_FEED_ID.to_string(),
            "price": {"price": 1, "conf": 2, "expo": -3}
        }})
    );
    // Strict JSON.
    assert!(
        serde_json::from_value::<FeedConfig<S>>(serde_json::json!({
            "source": "admin", "band": {"min": 1, "max": 2, "expo": -2},
            "max_age_secs": 1, "max_conf_bps": 0, "max_change_bps": 1, "extra": 1
        }))
        .is_err()
    );
    // The band is required, and strict.
    assert!(
        serde_json::from_value::<FeedConfig<S>>(serde_json::json!({
            "source": "admin", "max_age_secs": 1, "max_conf_bps": 0, "max_change_bps": 1
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<FeedConfig<S>>(serde_json::json!({
            "source": "admin", "band": {"min": 1, "max": 2, "expo": -2, "x": 1},
            "max_age_secs": 1, "max_conf_bps": 0, "max_change_bps": 1
        }))
        .is_err()
    );
    // The old name is an unknown field.
    assert!(
        serde_json::from_value::<FeedConfig<S>>(serde_json::json!({
            "source": "admin", "band": {"min": 1, "max": 2, "expo": -2},
            "max_age_heights": 1, "max_conf_bps": 0, "max_change_bps": 1
        }))
        .is_err()
    );
    assert_eq!(
        serde_json::to_value(admin_config()).unwrap(),
        serde_json::json!({
            "source": "admin",
            "band": {"min": 1, "max": u64::MAX, "expo": -18},
            "max_age_secs": 100, "max_conf_bps": 500, "max_change_bps": 1000
        })
    );
    assert_eq!(
        serde_json::to_value(CallMessage::<S>::ResetCircuitBreaker {
            feed_id: SEL_USD_FEED_ID,
            expected: px(1, 2, -3)
        })
        .unwrap(),
        serde_json::json!({"reset_circuit_breaker": {
            "feed_id": SEL_USD_FEED_ID.to_string(),
            "expected": {"price": 1, "conf": 2, "expo": -3}
        }})
    );
    assert!(
        serde_json::from_value::<CallMessage<S>>(serde_json::json!({
            "reset_circuit_breaker": {
                "feed_id": SEL_USD_FEED_ID.to_string(),
                "expected": {"price": 1, "conf": 2, "expo": -3}, "x": 1
            }
        }))
        .is_err()
    );
}

#[test]
fn event_encodings_roundtrip() {
    let id = feed(1);
    for event in [
        Event::<S>::FeedRegistered {
            feed_id: id,
            config: admin_config(),
        },
        Event::FeedConfigUpdated {
            feed_id: id,
            config: updater_config(),
        },
        Event::PriceUpdated {
            feed_id: id,
            price: px(1, 2, -3),
        },
        Event::CircuitBreakerTripped {
            feed_id: id,
            previous: px(1, 2, -3),
            new: px(4, 5, -6),
        },
        Event::CircuitBreakerReset {
            feed_id: id,
            price: px(4, 5, -6),
        },
    ] {
        assert_consensus_roundtrip(&event);
    }
    let mut reset = vec![4];
    reset.extend([1; 32]);
    reset.extend(4u64.to_le_bytes());
    reset.extend(5u64.to_le_bytes());
    reset.extend((-6i32).to_le_bytes());
    assert_eq!(
        borsh::to_vec(&Event::<S>::CircuitBreakerReset {
            feed_id: id,
            price: px(4, 5, -6)
        })
        .unwrap(),
        reset
    );
}

/// The error JSON: `error_code` in snake case, then the fields.
#[test]
fn error_details() {
    use selendra_modules_api::ErrorDetail;
    let detail =
        |error: &PriceOracleError| serde_json::Value::Object(error.error_detail().unwrap());
    let id = feed(1);
    assert_eq!(
        detail(&PriceOracleError::UnknownFeed { feed_id: id }),
        serde_json::json!({"error_code": "unknown_feed", "feed_id": id.to_string()})
    );
    assert_eq!(
        detail(&PriceOracleError::Stale {
            updated_at: 3,
            max_age_secs: 9
        }),
        serde_json::json!({"error_code": "stale", "updated_at": 3, "max_age_secs": 9})
    );
    assert_eq!(
        detail(&PriceOracleError::ExpoOutOfRange { expo: -19 }),
        serde_json::json!({"error_code": "expo_out_of_range", "expo": -19})
    );
    assert_eq!(
        detail(&PriceOracleError::BandInvalid { min: 0, max: 5 }),
        serde_json::json!({"error_code": "band_invalid", "min": 0, "max": 5})
    );
    assert_eq!(
        detail(&PriceOracleError::UnexpectedPrice {
            feed_id: id,
            stored: px(1, 2, -3)
        }),
        serde_json::json!({
            "error_code": "unexpected_price", "feed_id": id.to_string(),
            "stored": {"price": 1, "conf": 2, "expo": -3}
        })
    );
    assert_eq!(
        detail(&PriceOracleError::OutsideBand {
            price: px(1, 2, -3),
            band: PriceBand {
                min: 4,
                max: 5,
                expo: -6
            }
        }),
        serde_json::json!({
            "error_code": "outside_band",
            "price": {"price": 1, "conf": 2, "expo": -3},
            "band": {"min": 4, "max": 5, "expo": -6}
        })
    );
    assert_eq!(
        detail(&PriceOracleError::ZeroPrice),
        serde_json::json!({"error_code": "zero_price"})
    );
    assert_eq!(
        detail(&PriceOracleError::State {
            message: "m".to_owned()
        }),
        serde_json::json!({"error_code": "state", "message": "m"})
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    call_message_round_trips: CallMessage<S>,
    event_round_trips: Event<S>,
    feed_id_round_trips: FeedId,
    price_round_trips: selendra_price_oracle::Price,
    price_band_round_trips: PriceBand,
    price_record_round_trips: PriceRecord,
    feed_source_round_trips: FeedSource<S>,
    feed_config_round_trips: FeedConfig<S>,
}
