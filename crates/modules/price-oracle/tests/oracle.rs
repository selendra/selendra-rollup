//! The calls and the reads through a runtime: who may do what, the bounds, the circuit breaker,
//! staleness and confidence, and the events.

mod common;

use common::*;
use selendra_modules_api::Module;
use selendra_modules_api::test_utils::{UNDISPATCHED_TIMESTAMP, context};
use selendra_price_oracle::{
    CallMessage, FeedConfig, MAX_CHANGE_BPS, MAX_CONF_BPS, MAX_FEED_AGE_SECS, PriceBand,
    PriceOracleError, PriceRecord,
};

/// A runner with feed 1 (`Admin` source) registered.
fn with_feed() -> Runner {
    let mut runner = runner();
    register(&mut runner, A, feed(1), admin_config()).expect_committed();
    runner
}

#[test]
fn only_the_admin_registers_configures_and_resets() {
    let mut runner = with_feed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    set_price(&mut runner, A, feed(1), px(5000, 0, -2)).expect_committed(); // trips
    for sender in [UPD, X] {
        let result = register(&mut runner, sender, feed(2), admin_config());
        assert_rejected(&result, not_admin(sender));
        let result = call(
            &mut runner,
            sender,
            CallMessage::SetFeedConfig {
                feed_id: feed(1),
                config: updater_config(),
            },
        );
        assert_rejected(&result, not_admin(sender));
        assert_rejected(
            &reset(&mut runner, sender, feed(1), px(5000, 0, -2)),
            not_admin(sender),
        );
    }
    assert_eq!(config_of(&mut runner, feed(2)), None);
    assert_eq!(config_of(&mut runner, feed(1)), Some(admin_config()));
    assert!(record(&mut runner, feed(1)).unwrap().tripped);
    reset(&mut runner, A, feed(1), px(5000, 0, -2)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
}

/// Each bound at its edge (accepted) and one past it (refused), and duplicates.
#[test]
fn register_refuses_duplicates_and_bad_configs() {
    let mut runner = with_feed();
    assert_rejected(
        &register(&mut runner, A, feed(1), updater_config()),
        PriceOracleError::FeedExists { feed_id: feed(1) },
    );
    assert_eq!(config_of(&mut runner, feed(1)), Some(admin_config()));

    let edit = |f: &dyn Fn(&mut FeedConfig<S>)| {
        let mut config = admin_config();
        f(&mut config);
        config
    };
    let good = [
        edit(&|c| c.max_age_secs = 1),
        edit(&|c| c.max_age_secs = MAX_FEED_AGE_SECS),
        edit(&|c| c.max_conf_bps = 0),
        edit(&|c| c.max_conf_bps = MAX_CONF_BPS),
        edit(&|c| c.max_change_bps = 1),
        edit(&|c| c.max_change_bps = MAX_CHANGE_BPS),
    ];
    for (index, config) in (10u8..).zip(good) {
        register(&mut runner, A, feed(index), config.clone()).expect_committed();
        assert_eq!(config_of(&mut runner, feed(index)), Some(config));
    }
    let bad = [
        (
            edit(&|c| c.max_age_secs = 0),
            PriceOracleError::MaxAgeOutOfRange { max_age_secs: 0 },
        ),
        (
            edit(&|c| c.max_age_secs = MAX_FEED_AGE_SECS + 1),
            PriceOracleError::MaxAgeOutOfRange {
                max_age_secs: MAX_FEED_AGE_SECS + 1,
            },
        ),
        (
            edit(&|c| c.max_conf_bps = MAX_CONF_BPS + 1),
            PriceOracleError::MaxConfOutOfRange {
                max_conf_bps: MAX_CONF_BPS + 1,
            },
        ),
        (
            edit(&|c| c.max_change_bps = 0),
            PriceOracleError::MaxChangeOutOfRange { max_change_bps: 0 },
        ),
        (
            edit(&|c| c.max_change_bps = MAX_CHANGE_BPS + 1),
            PriceOracleError::MaxChangeOutOfRange {
                max_change_bps: MAX_CHANGE_BPS + 1,
            },
        ),
    ];
    for (config, error) in bad {
        assert_rejected(
            &register(&mut runner, A, feed(99), config.clone()),
            error.clone(),
        );
        assert_eq!(config_of(&mut runner, feed(99)), None);
        // SetFeedConfig applies the same rules and keeps the old configuration.
        let result = call(
            &mut runner,
            A,
            CallMessage::SetFeedConfig {
                feed_id: feed(1),
                config,
            },
        );
        assert_rejected(&result, error);
        assert_eq!(config_of(&mut runner, feed(1)), Some(admin_config()));
    }
    assert_rejected(
        &call(
            &mut runner,
            A,
            CallMessage::SetFeedConfig {
                feed_id: feed(77),
                config: admin_config(),
            },
        ),
        PriceOracleError::UnknownFeed { feed_id: feed(77) },
    );
}

#[test]
fn set_price_only_from_the_source() {
    let mut runner = with_feed();
    register(&mut runner, A, feed(2), updater_config()).expect_committed();
    // The admin feed: the admin only.
    for sender in [UPD, X] {
        assert_rejected(
            &set_price(&mut runner, sender, feed(1), px(1000, 0, -2)),
            not_source(sender),
        );
    }
    assert_eq!(record(&mut runner, feed(1)), None);
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    // The updater feed: the updater only, not the admin.
    for sender in [A, X] {
        assert_rejected(
            &set_price(&mut runner, sender, feed(2), px(1000, 0, -2)),
            not_source(sender),
        );
    }
    assert_eq!(record(&mut runner, feed(2)), None);
    set_price(&mut runner, UPD, feed(2), px(1000, 0, -2)).expect_committed();
    // The updater cannot configure or reset.
    assert_rejected(
        &reset(&mut runner, UPD, feed(2), px(1000, 0, -2)),
        not_admin(UPD),
    );
    // An unknown feed.
    assert_rejected(
        &set_price(&mut runner, A, feed(9), px(1, 0, 0)),
        PriceOracleError::UnknownFeed { feed_id: feed(9) },
    );
    // The admin overrides by changing the source.
    call(
        &mut runner,
        A,
        CallMessage::SetFeedConfig {
            feed_id: feed(2),
            config: admin_config(),
        },
    )
    .expect_committed();
    set_price(&mut runner, A, feed(2), px(1001, 0, -2)).expect_committed();
    assert_rejected(
        &set_price(&mut runner, UPD, feed(2), px(1002, 0, -2)),
        not_source(UPD),
    );
}

#[test]
fn zero_price_and_bad_expo_are_refused_without_writes() {
    let mut runner = with_feed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    let before = record(&mut runner, feed(1));
    let result = set_price(&mut runner, A, feed(1), px(0, 0, -2));
    assert_rejected(&result, PriceOracleError::ZeroPrice);
    assert!(result.events.is_empty());
    for expo in [-19, 1, i32::MIN, i32::MAX] {
        let result = set_price(&mut runner, A, feed(1), px(1000, 0, expo));
        assert_rejected(&result, PriceOracleError::ExpoOutOfRange { expo });
        assert!(result.events.is_empty());
    }
    assert_eq!(record(&mut runner, feed(1)), before);
    // The edges of the range are accepted.
    set_price(&mut runner, A, feed(1), px(1000, 0, 0)).expect_committed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -18)).expect_committed();
}

/// The price is usable up to `max_age_secs` after it was set, not one second more. The update
/// time is the context's: the block clock's.
#[test]
fn staleness_at_the_boundary() {
    let mut runner = with_feed();
    let set_at = 1_700_000_000;
    runner.set_block_timestamp(set_at);
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    assert_eq!(record(&mut runner, feed(1)).unwrap().updated_at, set_at);
    assert_eq!(usable_at(&mut runner, feed(1), set_at), Ok(px(1000, 0, -2)));
    assert_eq!(
        usable_at(&mut runner, feed(1), set_at + 100),
        Ok(px(1000, 0, -2))
    );
    let stale = PriceOracleError::Stale {
        updated_at: set_at,
        max_age_secs: 100,
    };
    assert_eq!(
        usable_at(&mut runner, feed(1), set_at + 101),
        Err(stale.clone())
    );
    // A `now` before the update is stale (finding P8-46); the same second is usable, above.
    for now in [0, set_at - 1] {
        assert_eq!(usable_at(&mut runner, feed(1), now), Err(stale.clone()));
    }
    assert_eq!(usable_at(&mut runner, feed(1), u64::MAX), Err(stale));
    // Each block's update carries its time.
    runner.next_block();
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    assert_eq!(record(&mut runner, feed(1)).unwrap().updated_at, set_at + 1);
}

/// Finding P8-46: a price stamped after `now` is refused as stale. A `SetPrice` dispatched with a
/// helper context records [`UNDISPATCHED_TIMESTAMP`], and must not give a price that stays fresh.
#[test]
fn price_stamped_in_the_future_is_stale() {
    let mut runner = with_feed();
    let now = runner.block_timestamp();
    let usable = runner.query(|rt, state| {
        let message = CallMessage::SetPrice {
            feed_id: feed(1),
            price: px(1000, 0, -2),
        };
        rt.price_oracle
            .call(message, &context(addr(A)), state)
            .unwrap();
        rt.price_oracle.usable_price(feed(1), now, state)
    });
    assert_eq!(
        usable,
        Err(PriceOracleError::Stale {
            updated_at: UNDISPATCHED_TIMESTAMP,
            max_age_secs: 100,
        })
    );
}

/// `conf × 10 000 = max_conf_bps × price` is usable; one more is not.
#[test]
fn confidence_threshold_at_the_boundary() {
    let mut runner = with_feed();
    // max_conf_bps 500: a conf of 5% of 10 000.
    set_price(&mut runner, A, feed(1), px(10_000, 500, -8)).expect_committed();
    let now = runner.block_timestamp();
    assert_eq!(
        usable_at(&mut runner, feed(1), now),
        Ok(px(10_000, 500, -8))
    );
    set_price(&mut runner, A, feed(1), px(10_000, 501, -8)).expect_committed();
    assert_eq!(
        usable_at(&mut runner, feed(1), now),
        Err(PriceOracleError::ConfidenceTooWide {
            price: 10_000,
            conf: 501,
            max_conf_bps: 500
        })
    );
    // The extremes do not overflow: a fresh feed (its first price never trips) whose band
    // contains the price, so the confidence is the only refusal.
    let mut config = admin_config();
    config.band = PriceBand {
        min: 1,
        max: u64::MAX,
        expo: 0,
    };
    register(&mut runner, A, feed(2), config).expect_committed();
    set_price(&mut runner, A, feed(2), px(u64::MAX, u64::MAX, 0)).expect_committed();
    assert_eq!(
        usable_at(&mut runner, feed(2), now),
        Err(PriceOracleError::ConfidenceTooWide {
            price: u64::MAX,
            conf: u64::MAX,
            max_conf_bps: 500
        })
    );
}

#[test]
fn usable_price_checks_in_order() {
    let mut runner = runner();
    let now = runner.block_timestamp();
    assert_eq!(
        usable_at(&mut runner, feed(1), now),
        Err(PriceOracleError::UnknownFeed { feed_id: feed(1) })
    );
    register(&mut runner, A, feed(1), admin_config()).expect_committed();
    assert_eq!(
        usable_at(&mut runner, feed(1), now),
        Err(PriceOracleError::NoPrice { feed_id: feed(1) })
    );
    // Tripped, stale and wide at once: tripped is reported first.
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    set_price(&mut runner, A, feed(1), px(9000, 8000, -2)).expect_committed();
    assert_eq!(
        usable_at(&mut runner, feed(1), now + 1_000_000),
        Err(PriceOracleError::BreakerTripped { feed_id: feed(1) })
    );
    reset(&mut runner, A, feed(1), px(9000, 8000, -2)).expect_committed();
    // Stale and wide at once: stale is reported first.
    assert!(matches!(
        usable_at(&mut runner, feed(1), now + 1_000_000),
        Err(PriceOracleError::Stale { .. })
    ));
}

#[test]
fn max_change_trips_the_breaker_and_reset_clears_it() {
    let mut runner = with_feed(); // max_change_bps 1000 (10%)
    let id = feed(1);
    set_price(&mut runner, A, id, px(1000, 0, -2)).expect_committed();
    // Exactly the bound (up, then down by 10%): not tripped.
    set_price(&mut runner, A, id, px(1100, 0, -2)).expect_committed();
    assert!(!record(&mut runner, id).unwrap().tripped);
    set_price(&mut runner, A, id, px(990, 0, -2)).expect_committed(); // 1100 -> 990 is exactly 10%
    assert!(!record(&mut runner, id).unwrap().tripped);
    // One unit more: tripped, and the price is stored.
    let now = runner.block_timestamp();
    let result = set_price(&mut runner, A, id, px(1090, 0, -2)).expect_committed(); // +100 of 990 (10.1%)
    assert!(record(&mut runner, id).unwrap().tripped);
    assert_eq!(record(&mut runner, id).unwrap().price, px(1090, 0, -2));
    assert_eq!(
        usable_at(&mut runner, id, now),
        Err(PriceOracleError::BreakerTripped { feed_id: id })
    );
    #[cfg(feature = "native")]
    {
        use selendra_price_oracle::Event;
        assert_eq!(
            result.events_of::<Event<S>>(),
            [
                &Event::PriceUpdated {
                    feed_id: id,
                    price: px(1090, 0, -2)
                },
                &Event::CircuitBreakerTripped {
                    feed_id: id,
                    previous: px(990, 0, -2),
                    new: px(1090, 0, -2)
                }
            ]
        );
    }
    let _ = result;
    // A later in-bound SetPrice keeps it tripped.
    set_price(&mut runner, A, id, px(1091, 0, -2)).expect_committed();
    assert!(record(&mut runner, id).unwrap().tripped);
    // Reset is admin only; an untripped breaker cannot be reset; no price, no reset.
    assert_rejected(&reset(&mut runner, X, id, px(1091, 0, -2)), not_admin(X));
    assert_rejected(
        &reset(&mut runner, UPD, id, px(1091, 0, -2)),
        not_admin(UPD),
    );
    reset(&mut runner, A, id, px(1091, 0, -2)).expect_committed();
    assert_rejected(
        &reset(&mut runner, A, id, px(1091, 0, -2)),
        PriceOracleError::BreakerNotTripped { feed_id: id },
    );
    assert_rejected(
        &reset(&mut runner, A, feed(5), px(1091, 0, -2)),
        PriceOracleError::NoPrice { feed_id: feed(5) },
    );
    // After a reset the feed is usable (the stored price is the one that tripped it).
    let now = runner.block_timestamp();
    assert_eq!(usable_at(&mut runner, id, now), Ok(px(1091, 0, -2)));
}

/// `(100, -2)` then `(1000, -3)` is no change, whatever the bound; one unit apart is a change.
#[test]
fn max_change_compares_across_exponents() {
    let mut runner = runner();
    let mut config = admin_config();
    config.max_change_bps = 1;
    register(&mut runner, A, feed(1), config.clone()).expect_committed();
    register(&mut runner, A, feed(2), config).expect_committed();
    set_price(&mut runner, A, feed(1), px(100, 0, -2)).expect_committed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -3)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
    // Back, and across eighteen decimals.
    set_price(&mut runner, A, feed(1), px(100, 0, -2)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
    set_price(&mut runner, A, feed(2), px(1, 0, 0)).expect_committed();
    set_price(
        &mut runner,
        A,
        feed(2),
        px(1_000_000_000_000_000_000, 0, -18),
    )
    .expect_committed();
    assert!(!record(&mut runner, feed(2)).unwrap().tripped);
    // 1.001 against 1 is 10 bps: more than 1 bps.
    set_price(
        &mut runner,
        A,
        feed(2),
        px(1_001_000_000_000_000_000, 0, -18),
    )
    .expect_committed();
    assert!(record(&mut runner, feed(2)).unwrap().tripped);
}

/// The widest bound (100%) trips only on more than a doubling or a fall to below zero (never).
#[test]
fn the_widest_bound_and_extreme_prices() {
    let mut runner = runner();
    let mut config = admin_config();
    config.max_change_bps = MAX_CHANGE_BPS;
    register(&mut runner, A, feed(1), config).expect_committed();
    set_price(&mut runner, A, feed(1), px(u64::MAX, 0, -18)).expect_committed();
    set_price(&mut runner, A, feed(1), px(1, 0, -18)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
    set_price(&mut runner, A, feed(1), px(2, 0, -18)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
    set_price(&mut runner, A, feed(1), px(5, 0, -18)).expect_committed();
    assert!(record(&mut runner, feed(1)).unwrap().tripped);
    // Across the full exponent range.
    set_price(&mut runner, A, feed(1), px(u64::MAX, 0, 0)).expect_committed();
    assert!(record(&mut runner, feed(1)).unwrap().tripped);
}

#[test]
fn first_price_never_trips() {
    let mut runner = runner();
    let mut config = admin_config();
    config.max_change_bps = 1;
    register(&mut runner, A, feed(1), config).expect_committed();
    let result = set_price(&mut runner, A, feed(1), px(u64::MAX, 0, 0)).expect_committed();
    assert!(!record(&mut runner, feed(1)).unwrap().tripped);
    #[cfg(feature = "native")]
    assert_eq!(result.events.len(), 1);
    let _ = result;
}

/// A `SetPrice` repeating the value refreshes `updated_at`.
#[test]
fn heartbeat_refreshes_updated_at() {
    let mut runner = with_feed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    let first = runner.block_timestamp();
    runner.advance_blocks(60);
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    let second = runner.block_timestamp();
    assert_eq!(second, first + 60);
    assert_eq!(
        record(&mut runner, feed(1)),
        Some(PriceRecord {
            price: px(1000, 0, -2),
            updated_at: second,
            tripped: false
        })
    );
    // Usable 100 seconds after the refresh, though 160 after the first set.
    assert_eq!(
        usable_at(&mut runner, feed(1), second + 100),
        Ok(px(1000, 0, -2))
    );
}

/// A new configuration keeps the price and the breaker.
#[test]
fn set_feed_config_keeps_the_breaker() {
    let mut runner = with_feed();
    set_price(&mut runner, A, feed(1), px(1000, 0, -2)).expect_committed();
    set_price(&mut runner, A, feed(1), px(5000, 0, -2)).expect_committed();
    let before = record(&mut runner, feed(1)).unwrap();
    assert!(before.tripped);
    let mut config = updater_config();
    config.max_change_bps = 5000;
    call(
        &mut runner,
        A,
        CallMessage::SetFeedConfig {
            feed_id: feed(1),
            config: config.clone(),
        },
    )
    .expect_committed();
    assert_eq!(config_of(&mut runner, feed(1)), Some(config));
    assert_eq!(record(&mut runner, feed(1)), Some(before));
}

/// The events of each call (kept with `native` only).
#[cfg(feature = "native")]
#[test]
fn events_of_each_call() {
    use selendra_price_oracle::Event;
    let mut runner = runner();
    let id = feed(1);
    let result = register(&mut runner, A, id, admin_config()).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeedRegistered {
            feed_id: id,
            config: admin_config()
        }]
    );
    assert_eq!(result.events.len(), 1);
    let result = call(
        &mut runner,
        A,
        CallMessage::SetFeedConfig {
            feed_id: id,
            config: updater_config(),
        },
    )
    .expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::FeedConfigUpdated {
            feed_id: id,
            config: updater_config()
        }]
    );
    let result = set_price(&mut runner, UPD, id, px(1000, 0, -2)).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::PriceUpdated {
            feed_id: id,
            price: px(1000, 0, -2)
        }]
    );
    assert_eq!(result.events.len(), 1);
    // Tripping when already tripped still emits the trip.
    set_price(&mut runner, UPD, id, px(5000, 0, -2)).expect_committed();
    let result = set_price(&mut runner, UPD, id, px(1000, 0, -2)).expect_committed();
    assert_eq!(result.events.len(), 2);
    assert!(record(&mut runner, id).unwrap().tripped);
    let result = reset(&mut runner, A, id, px(1000, 0, -2)).expect_committed();
    assert_eq!(
        result.events_of::<Event<S>>(),
        [&Event::CircuitBreakerReset {
            feed_id: id,
            price: px(1000, 0, -2)
        }]
    );
    // A refused call emits nothing and reverts.
    let result = reset(&mut runner, A, id, px(1000, 0, -2));
    assert!(result.events.is_empty());
}

/// A feed with `band`, and a first price (which never trips) of `price`.
fn feed_with_price(
    runner: &mut Runner,
    id: u8,
    band: PriceBand,
    price: selendra_price_oracle::Price,
) {
    let mut config = admin_config();
    config.band = band;
    register(runner, A, feed(id), config).expect_committed();
    set_price(runner, A, feed(id), price).expect_committed();
}

/// Finding V1: a price exactly at `min` and at `max` is usable, one unit outside either is not,
/// whether the price's exponent is the band's or not. `SetPrice` stores an out-of-band price
/// without tripping the breaker.
#[test]
fn price_outside_the_band_is_unusable() {
    let mut runner = runner();
    // 0.5 to 1.0 USD.
    let band = PriceBand {
        min: 5,
        max: 10,
        expo: -1,
    };
    let cases = [
        (px(5, 0, -1), true),
        (px(10, 0, -1), true),
        (px(4, 0, -1), false),
        (px(11, 0, -1), false),
        // A finer exponent: 0.500, 0.499, 1.000, 1.001.
        (px(500, 0, -3), true),
        (px(499, 0, -3), false),
        (px(1000, 0, -3), true),
        (px(1001, 0, -3), false),
        // A coarser one: 1 USD is inside, 2 USD is not.
        (px(1, 0, 0), true),
        (px(2, 0, 0), false),
        (px(u64::MAX, 0, 0), false),
        (px(1, 0, -18), false),
    ];
    for (index, (price, usable)) in (20u8..).zip(cases) {
        feed_with_price(&mut runner, index, band, price);
        let stored = record(&mut runner, feed(index)).unwrap();
        assert!(!stored.tripped);
        assert_eq!(stored.price, price);
        let now = runner.block_timestamp();
        let expected = if usable {
            Ok(price)
        } else {
            Err(PriceOracleError::OutsideBand { price, band })
        };
        assert_eq!(
            usable_at(&mut runner, feed(index), now),
            expected,
            "{price:?}"
        );
    }
    // An in-band price after an out-of-band one makes the feed usable again (no trip).
    set_price(&mut runner, A, feed(23), px(10, 0, -1)).expect_committed();
    let now = runner.block_timestamp();
    assert_eq!(usable_at(&mut runner, feed(23), now), Ok(px(10, 0, -1)));
}

/// Finding V1: `0 < min ≤ max` and an exponent in range, on both write paths; `min = max` is
/// accepted.
#[test]
fn band_validation() {
    let mut runner = with_feed();
    let with = |min, max, expo| {
        let mut config = admin_config();
        config.band = PriceBand { min, max, expo };
        config
    };
    let bad = [
        (
            with(0, 5, -2),
            PriceOracleError::BandInvalid { min: 0, max: 5 },
        ),
        (
            with(6, 5, -2),
            PriceOracleError::BandInvalid { min: 6, max: 5 },
        ),
        (
            with(0, 0, 0),
            PriceOracleError::BandInvalid { min: 0, max: 0 },
        ),
        (
            with(1, 5, -19),
            PriceOracleError::ExpoOutOfRange { expo: -19 },
        ),
        (with(1, 5, 1), PriceOracleError::ExpoOutOfRange { expo: 1 }),
        (
            with(1, 5, i32::MIN),
            PriceOracleError::ExpoOutOfRange { expo: i32::MIN },
        ),
    ];
    for (config, error) in bad {
        assert_rejected(
            &register(&mut runner, A, feed(99), config.clone()),
            error.clone(),
        );
        assert_eq!(config_of(&mut runner, feed(99)), None);
        let result = call(
            &mut runner,
            A,
            CallMessage::SetFeedConfig {
                feed_id: feed(1),
                config,
            },
        );
        assert_rejected(&result, error);
        assert_eq!(config_of(&mut runner, feed(1)), Some(admin_config()));
    }
    for (index, config) in (50u8..).zip([with(5, 5, -2), with(1, u64::MAX, 0), with(1, 2, -18)]) {
        register(&mut runner, A, feed(index), config.clone()).expect_committed();
        assert_eq!(config_of(&mut runner, feed(index)), Some(config));
    }
}

/// Finding V1: an updater walks the price up by the largest move each time, many times; no
/// price above `max` is ever usable, and the breaker never trips on the way.
#[test]
fn walk_stays_inside_the_band() {
    let mut runner = runner();
    let band = PriceBand {
        min: 1,
        max: 2_000,
        expo: -2,
    };
    let mut config = updater_config();
    config.band = band;
    register(&mut runner, A, feed(1), config).expect_committed();
    let mut price = 1_000u64;
    let mut past_max = 0;
    for _ in 0..40 {
        // At most the 10% the feed allows.
        let value = px(price, 0, -2);
        set_price(&mut runner, UPD, feed(1), value).expect_committed();
        assert!(!record(&mut runner, feed(1)).unwrap().tripped);
        let now = runner.block_timestamp();
        let usable = usable_at(&mut runner, feed(1), now);
        if price > band.max {
            past_max += 1;
            assert_eq!(
                usable,
                Err(PriceOracleError::OutsideBand { price: value, band })
            );
        } else {
            assert_eq!(usable, Ok(value));
        }
        price += price / 10;
    }
    assert!(past_max > 0, "the walk never left the band");
}

/// Finding V2: a reset names the price the admin reviewed. The feed trips with P1, the updater
/// posts P2, a reset naming P1 fails and leaves the feed tripped, a reset naming P2 succeeds.
#[test]
fn reset_needs_the_reviewed_price() {
    let mut runner = runner();
    register(&mut runner, A, feed(1), updater_config()).expect_committed();
    let (p0, p1, p2) = (px(1000, 0, -2), px(5000, 0, -2), px(5001, 0, -2));
    set_price(&mut runner, UPD, feed(1), p0).expect_committed();
    set_price(&mut runner, UPD, feed(1), p1).expect_committed(); // trips
    set_price(&mut runner, UPD, feed(1), p2).expect_committed(); // still tripped
    let before = record(&mut runner, feed(1));
    let result = reset(&mut runner, A, feed(1), p1);
    assert_rejected(
        &result,
        PriceOracleError::UnexpectedPrice {
            feed_id: feed(1),
            stored: p2,
        },
    );
    assert!(result.events.is_empty());
    assert_eq!(record(&mut runner, feed(1)), before);
    assert!(record(&mut runner, feed(1)).unwrap().tripped);
    reset(&mut runner, A, feed(1), p2).expect_committed();
    let stored = record(&mut runner, feed(1)).unwrap();
    assert!(!stored.tripped);
    assert_eq!(stored.price, p2);
}
