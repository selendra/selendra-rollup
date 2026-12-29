//! The module's genesis: the first feeds and prices; each rule; the strict JSON.

mod common;

use common::*;
use selendra_interface::da::Time;
use selendra_modules_api::test_utils::{MockBlockHeader, TestRunner};
use selendra_price_oracle::{
    FeedGenesis, PriceBand, PriceOracleConfig, PriceOracleError, SEL_USD_FEED_ID,
};

fn entry(
    id: selendra_price_oracle::FeedId,
    price: Option<selendra_price_oracle::Price>,
) -> FeedGenesis<S> {
    FeedGenesis {
        feed_id: id,
        config: admin_config(),
        price,
    }
}

fn error_of(feeds: Vec<FeedGenesis<S>>) -> String {
    TestRunner::<S, Rt<S>>::new(Rt::default(), &genesis_config(feeds))
        .unwrap_err()
        .to_string()
}

/// A genesis price is stored at the genesis header's time, untripped, and usable then.
#[test]
fn genesis_feeds_and_prices() {
    let config = genesis_config(vec![
        entry(SEL_USD_FEED_ID, Some(px(1_234_567, 1_000, -8))),
        entry(feed(2), None),
    ]);
    let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    assert_eq!(
        config_of(&mut runner, SEL_USD_FEED_ID),
        Some(admin_config())
    );
    assert_eq!(config_of(&mut runner, feed(2)), Some(admin_config()));
    let stored = record(&mut runner, SEL_USD_FEED_ID).unwrap();
    assert_eq!(stored.price, px(1_234_567, 1_000, -8));
    let genesis_time = runner.block_timestamp();
    assert_eq!(stored.updated_at, genesis_time);
    assert!(!stored.tripped);
    assert_eq!(
        usable_at(&mut runner, SEL_USD_FEED_ID, genesis_time),
        Ok(px(1_234_567, 1_000, -8))
    );
    assert_eq!(record(&mut runner, feed(2)), None);
    assert_eq!(
        usable_at(&mut runner, feed(2), genesis_time),
        Err(PriceOracleError::NoPrice { feed_id: feed(2) })
    );
}

/// The genesis header's time in whole seconds, rounded down; `0` for a time before the epoch.
#[test]
fn genesis_records_the_headers_seconds() {
    for (millis, secs) in [
        (1_700_000_000_999, 1_700_000_000),
        (999, 0),
        (-1, 0),
        (i64::MIN, 0),
    ] {
        let config = genesis_config(vec![entry(feed(1), Some(px(1, 0, 0)))]);
        let header = MockBlockHeader::new(0, Time::from_millis(millis));
        let mut runner =
            TestRunner::<S, Rt<S>>::with_genesis_header(Rt::default(), &header, &config).unwrap();
        assert_eq!(runner.block_timestamp(), secs, "{millis}");
        assert_eq!(record(&mut runner, feed(1)).unwrap().updated_at, secs);
    }
}

#[test]
fn empty_genesis_is_allowed() {
    let mut runner = runner();
    assert_eq!(config_of(&mut runner, SEL_USD_FEED_ID), None);
}

/// A duplicate id, an invalid configuration and an invalid price are refused.
#[test]
fn genesis_refuses_bad_input() {
    let duplicate = error_of(vec![entry(feed(1), None), entry(feed(1), None)]);
    assert!(duplicate.contains("exists"), "{duplicate}");

    let mut bad = entry(feed(1), None);
    bad.config.max_age_secs = 0;
    assert!(error_of(vec![bad]).contains("max_age_secs"));
    let mut bad = entry(feed(1), None);
    bad.config.max_conf_bps = 5001;
    assert!(error_of(vec![bad]).contains("max_conf_bps"));
    let mut bad = entry(feed(1), None);
    bad.config.max_change_bps = 10_001;
    assert!(error_of(vec![bad]).contains("max_change_bps"));

    assert!(error_of(vec![entry(feed(1), Some(px(0, 0, -8)))]).contains("zero"));
    assert!(error_of(vec![entry(feed(1), Some(px(1, 0, -19)))]).contains("exponent"));
    assert!(error_of(vec![entry(feed(1), Some(px(1, 0, 1)))]).contains("exponent"));

    let mut bad = entry(feed(1), None);
    bad.config.band.min = 0;
    assert!(error_of(vec![bad]).contains("band"));
}

/// Finding V1: a genesis price outside its feed's band is a typo and is refused; the band's
/// bounds themselves are accepted.
#[test]
fn genesis_refuses_a_price_outside_its_band() {
    let banded = |price| {
        let mut feed = entry(feed(1), Some(price));
        feed.config.band = PriceBand {
            min: 5,
            max: 10,
            expo: -1,
        };
        feed
    };
    for price in [px(4, 0, -1), px(11, 0, -1), px(2, 0, 0), px(499, 0, -3)] {
        let message = error_of(vec![banded(price)]);
        assert!(message.contains("outside"), "{price:?}: {message}");
    }
    for price in [px(5, 0, -1), px(10, 0, -1), px(1000, 0, -3)] {
        let config = genesis_config(vec![banded(price)]);
        TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
    }
}

/// Strict JSON: unknown fields are rejected, and `price` is required (`null` for none).
#[test]
fn genesis_json_is_strict() {
    let id = feed(1).to_string();
    let ok = serde_json::json!({"feeds": [{
        "feed_id": id,
        "config": {"source": "admin", "band": {"min": 1, "max": 9, "expo": 0}, "max_age_secs": 10, "max_conf_bps": 0, "max_change_bps": 5},
        "price": null
    }]});
    let parsed: PriceOracleConfig<S> = serde_json::from_value(ok.clone()).unwrap();
    assert_eq!(parsed.feeds.len(), 1);
    assert_eq!(parsed.feeds[0].price, None);

    let mut missing = ok.clone();
    missing["feeds"][0].as_object_mut().unwrap().remove("price");
    assert!(serde_json::from_value::<PriceOracleConfig<S>>(missing).is_err());
    let mut extra = ok;
    extra["x"] = 1.into();
    assert!(serde_json::from_value::<PriceOracleConfig<S>>(extra).is_err());
}
