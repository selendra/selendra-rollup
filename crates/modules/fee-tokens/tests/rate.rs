//! `rate_for` and `fee_rate`: the rate's known answers, its direction (never in the payer's
//! favour), its extremes against a `BigUint` reference of the same formula, and its use in a reservation.

mod common;

use common::*;
use num_bigint::BigUint;
use proptest::prelude::*;
use selendra_fee_tokens::{FeeTokenError, fee_rate};
use selendra_modules_api::capabilities::{FeePayer, GasReservation};
use selendra_modules_api::transaction::TransactionConsumption;
use selendra_modules_api::{
    Amount, AuthenticatedTransactionData, ConversionRate, GasPrice, GasUnit, PriorityFeeBips,
    TxDetails,
};
use selendra_price_oracle::{
    CallMessage as OracleCall, FeedConfig, Price, PriceBand, PriceOracleError, SEL_USD_FEED_ID,
};

#[test]
fn sel_rate_is_one() {
    // No feeds at all, no listed token: SEL needs no oracle.
    let config = genesis_with(Vec::new(), no_tokens());
    let mut runner = Runner::new(Rt::default(), &config).unwrap();
    assert_eq!(rate_now(&mut runner, None), Ok(ConversionRate::ONE));
    assert_eq!(
        rate_at(&mut runner, None, u64::MAX),
        Ok(ConversionRate::ONE)
    );
    // A token that is not listed is not a fee token.
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(FeeTokenError::NotAFeeToken { token_id: tok(1) })
    );
}

/// Exact `num` and `den` computed independently with Python's `fractions` (and the formula in
/// integers, which equals the fraction).
///
/// - 6 decimals, expo -8, price 99 990 000, conf 50 000 against SEL (expo -8, price 1 234 567,
///   conf 1 000), margin 100 bps: `k = -12`, `12479226700 / 999400000000000000000000` (reduced
///   `124792267 / 9994000000000000000000`).
/// - 18 decimals against SEL (price 3, conf 1, expo 0) and a token (price 50 000 000, conf
///   1 000 000, expo -8), margin 250 bps: `k = 8`, `4100000000000 / 490000000000` (reduced
///   `410 / 49`).
#[test]
fn rate_known_answer() {
    let rate = fee_rate(&SEL_PRICE, &USDC_PRICE, 6, 100).unwrap();
    assert_eq!(
        (rate.num(), rate.den()),
        (12_479_226_700, 999_400_000_000_000_000_000_000)
    );

    let rate = fee_rate(&px(3, 1, 0), &px(50_000_000, 1_000_000, -8), 18, 250).unwrap();
    assert_eq!(
        (rate.num(), rate.den()),
        (4_100_000_000_000, 490_000_000_000)
    );

    // Through the module: the listed token at the genesis prices.
    let mut runner = runner();
    list(&mut runner, tok(1));
    let rate = rate_now(&mut runner, Some(tok(1))).unwrap();
    assert_eq!(
        (rate.num(), rate.den()),
        (12_479_226_700, 999_400_000_000_000_000_000_000)
    );
    // The 18-decimal token, margin 250, on the same feeds: only the decimals change `k` (6).
    add(&mut runner, A, tok18(), feed(1), 250).expect_committed();
    let rate = rate_now(&mut runner, Some(tok18())).unwrap();
    let reference = fee_rate(&SEL_PRICE, &USDC_PRICE, 18, 250).unwrap();
    assert_eq!(rate, reference);
    assert_eq!(rate.den(), 99_940_000 * 10_000);
    assert_eq!(rate.num(), 1_235_567 * 10_250);
}

#[test]
fn fee_rate_refuses_what_it_cannot_price() {
    // The token's confidence reaches its price, or exceeds it.
    assert_eq!(fee_rate(&SEL_PRICE, &px(5, 5, -8), 6, 0), None);
    assert_eq!(fee_rate(&SEL_PRICE, &px(5, 6, -8), 6, 0), None);
    // An exponent outside [-18, 0].
    assert_eq!(fee_rate(&px(1, 0, -19), &USDC_PRICE, 6, 0), None);
    assert_eq!(fee_rate(&px(1, 0, 1), &USDC_PRICE, 6, 0), None);
    assert_eq!(fee_rate(&SEL_PRICE, &px(1, 0, -19), 6, 0), None);
    assert_eq!(fee_rate(&SEL_PRICE, &px(1, 0, 1), 6, 0), None);
    // A 0-decimal token against an expo -18 SEL price does not fit.
    assert_eq!(fee_rate(&px(u64::MAX, 0, -18), &px(1, 0, 0), 0, 0), None);
    // No margin is a plain rate; decimals that overflow 256 bits are refused.
    assert!(fee_rate(&SEL_PRICE, &USDC_PRICE, 6, 0).is_some());
    assert_eq!(fee_rate(&SEL_PRICE, &USDC_PRICE, 255, 0), None);
}

/// Each way a price can be unusable disables the token, on the token's feed and on SEL's; the
/// cause is reported, and a fresh price brings the token back.
#[test]
fn unusable_feed_disables_the_token() {
    let token_feed = |cause| FeeTokenError::TokenPrice {
        feed_id: feed(1),
        cause,
    };
    let sel_feed = |cause| FeeTokenError::SelPrice { cause };

    // No price.
    let mut runner = runner();
    add(&mut runner, A, tok(1), feed(2), 0).expect_committed();
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(FeeTokenError::TokenPrice {
            feed_id: feed(2),
            cause: PriceOracleError::NoPrice { feed_id: feed(2) }
        })
    );
    let config = genesis_with(
        vec![
            feed_genesis(SEL_USD_FEED_ID, None),
            feed_genesis(feed(1), Some(USDC_PRICE)),
        ],
        no_tokens(),
    );
    let mut no_sel_price = Runner::new(Rt::default(), &config).unwrap();
    list(&mut no_sel_price, tok(1));
    assert_eq!(
        rate_now(&mut no_sel_price, Some(tok(1))),
        Err(sel_feed(PriceOracleError::NoPrice {
            feed_id: SEL_USD_FEED_ID
        }))
    );
    // Unknown (SEL's feed was never registered).
    let config = genesis_with(vec![feed_genesis(feed(1), Some(USDC_PRICE))], no_tokens());
    let mut no_sel_feed = Runner::new(Rt::default(), &config).unwrap();
    list(&mut no_sel_feed, tok(1));
    assert_eq!(
        rate_now(&mut no_sel_feed, Some(tok(1))),
        Err(sel_feed(PriceOracleError::UnknownFeed {
            feed_id: SEL_USD_FEED_ID
        }))
    );

    // Stale: prices were set at genesis and last 100 seconds.
    let mut runner = runner_with_listed();
    let priced_at = runner.block_timestamp();
    assert!(rate_at(&mut runner, Some(tok(1)), priced_at + 100).is_ok());
    let stale = PriceOracleError::Stale {
        updated_at: priced_at,
        max_age_secs: 100,
    };
    assert_eq!(
        rate_at(&mut runner, Some(tok(1)), priced_at + 101),
        Err(token_feed(stale.clone()))
    );
    // Refresh the token's feed only: SEL's is then the stale one.
    runner.set_block_timestamp(priced_at + 50);
    set_price(&mut runner, feed(1), USDC_PRICE);
    assert!(rate_at(&mut runner, Some(tok(1)), priced_at + 100).is_ok());
    assert_eq!(
        rate_at(&mut runner, Some(tok(1)), priced_at + 150),
        Err(sel_feed(stale))
    );

    // Tripped breaker, on each feed (a move of 50% against a 10% bound).
    let mut runner = runner_with_listed();
    set_price(&mut runner, feed(1), px(150_000_000, 50_000, -8));
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(token_feed(PriceOracleError::BreakerTripped {
            feed_id: feed(1)
        }))
    );
    oracle_call(
        &mut runner,
        OracleCall::ResetCircuitBreaker {
            feed_id: feed(1),
            expected: px(150_000_000, 50_000, -8),
        },
    )
    .expect_committed();
    assert!(rate_now(&mut runner, Some(tok(1))).is_ok());
    set_price(&mut runner, SEL_USD_FEED_ID, px(2_000_000, 1_000, -8));
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(sel_feed(PriceOracleError::BreakerTripped {
            feed_id: SEL_USD_FEED_ID
        }))
    );

    // Confidence too wide (the feeds accept 5%).
    let mut runner = runner_with_listed();
    set_price(&mut runner, feed(1), px(99_990_000, 5_000_000, -8));
    let wide_token = PriceOracleError::ConfidenceTooWide {
        price: 99_990_000,
        conf: 5_000_000,
        max_conf_bps: 500,
    };
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(token_feed(wide_token))
    );
    set_price(&mut runner, feed(1), USDC_PRICE);
    set_price(&mut runner, SEL_USD_FEED_ID, px(1_234_567, 100_000, -8));
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(sel_feed(PriceOracleError::ConfidenceTooWide {
            price: 1_234_567,
            conf: 100_000,
            max_conf_bps: 500
        }))
    );

    // A price outside its feed's band (finding V1), on each feed: the band is narrowed around
    // a price the feed does not hold.
    let mut runner = runner_with_listed();
    let narrow = PriceBand {
        min: 1,
        max: 1_000,
        expo: -8,
    };
    let narrow_config = FeedConfig {
        band: narrow,
        ..feed_config()
    };
    oracle_call(
        &mut runner,
        OracleCall::SetFeedConfig {
            feed_id: feed(1),
            config: narrow_config.clone(),
        },
    )
    .expect_committed();
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(token_feed(PriceOracleError::OutsideBand {
            price: USDC_PRICE,
            band: narrow
        }))
    );
    oracle_call(
        &mut runner,
        OracleCall::SetFeedConfig {
            feed_id: feed(1),
            config: feed_config(),
        },
    )
    .expect_committed();
    assert!(rate_now(&mut runner, Some(tok(1))).is_ok());
    oracle_call(
        &mut runner,
        OracleCall::SetFeedConfig {
            feed_id: SEL_USD_FEED_ID,
            config: narrow_config,
        },
    )
    .expect_committed();
    assert_eq!(
        rate_now(&mut runner, Some(tok(1))),
        Err(sel_feed(PriceOracleError::OutsideBand {
            price: SEL_PRICE,
            band: narrow
        }))
    );

    // SEL itself is unaffected by any of it.
    assert_eq!(rate_now(&mut runner, None), Ok(ConversionRate::ONE));
}

fn runner_with_listed() -> Runner {
    let mut runner = runner();
    list(&mut runner, tok(1));
    runner
}

/// A price pair too extreme for a `u128` is refused as out of range, not mispriced: a token at
/// 1 USD (expo 0) against SEL at expo -18, with no decimals, needs a denominator of `10^40`.
#[test]
fn rate_for_out_of_range() {
    let config = genesis_with(
        vec![
            feed_genesis(SEL_USD_FEED_ID, Some(px(1_000, 0, -18))),
            feed_genesis(feed(1), Some(px(1, 0, 0))),
        ],
        no_tokens(),
    );
    let mut runner = Runner::new(Rt::default(), &config).unwrap();
    list(&mut runner, tok0());
    list(&mut runner, tok(1));
    assert_eq!(
        rate_now(&mut runner, Some(tok0())),
        Err(FeeTokenError::RateOutOfRange)
    );
    // The same prices with 6 decimals fit (`10^34`).
    let rate = rate_now(&mut runner, Some(tok(1))).unwrap();
    assert_eq!(rate.den(), 10u128.pow(34));
}

// The reference of the rate in big integers: the same formula in `BigUint`, not an independent
// derivation. It guards the `U256` and fit handling of `fee_rate`; the direction (never in the
// payer's favour) is pinned by the hand-checked known answers above.
fn pow10(exp: u32) -> BigUint {
    BigUint::from(10u8).pow(exp)
}

fn reference(sel: &Price, token: &Price, decimals: u8, margin: u16) -> Option<(BigUint, BigUint)> {
    let p_s = BigUint::from(sel.price) + BigUint::from(sel.conf);
    let p_t = BigUint::from(token.price.checked_sub(token.conf)?);
    let k = i64::from(sel.expo) - i64::from(token.expo) + i64::from(decimals) - 18;
    let up = pow10(u32::try_from(k.max(0)).ok()?);
    let down = pow10(u32::try_from((-k).max(0)).ok()?);
    let num = p_s * BigUint::from(10_000u32 + u32::from(margin)) * up;
    let den = p_t * BigUint::from(10_000u32) * down;
    let limit = BigUint::from(u128::MAX);
    (num <= limit && den <= limit && num != BigUint::from(0u8) && den != BigUint::from(0u8))
        .then_some((num, den))
}

fn parts(rate: &ConversionRate) -> (BigUint, BigUint) {
    (BigUint::from(rate.num()), BigUint::from(rate.den()))
}

/// Decimals `{0, 18}`, both exponents `{-18, 0}` and prices `{1, u64::MAX}` with no confidence:
/// the rate equals the reference, and is `None` exactly when the reference does not fit.
#[test]
fn extremes_of_decimals_and_exponents() {
    let mut fits = 0;
    let mut refused = 0;
    for decimals in [0u8, 18] {
        for sel_expo in [-18, 0] {
            for token_expo in [-18, 0] {
                for sel_price in [1, u64::MAX] {
                    for token_price in [1, u64::MAX] {
                        for margin in [0, 5_000] {
                            let sel = px(sel_price, 0, sel_expo);
                            let token = px(token_price, 0, token_expo);
                            let got = fee_rate(&sel, &token, decimals, margin);
                            let expected = reference(&sel, &token, decimals, margin);
                            assert_eq!(
                                got.as_ref().map(parts),
                                expected,
                                "{sel:?} {token:?} {decimals} {margin}"
                            );
                            if got.is_some() {
                                fits += 1;
                            } else {
                                refused += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    // Both outcomes are exercised.
    assert!(fits > 0 && refused > 0, "{fits} {refused}");
}

fn price_strategy() -> impl Strategy<Value = Price> {
    (1u64.., any::<u64>(), -18i32..=0).prop_map(|(price, conf, expo)| Price {
        price,
        conf: conf % price,
        expo,
    })
}

fn cross_ge(a: (&BigUint, &BigUint), b: (&BigUint, &BigUint)) -> bool {
    // a.num / a.den >= b.num / b.den
    a.0 * b.1 >= b.0 * a.1
}

proptest! {
    /// The rate is at least the fair rate (mid prices, no margin, no confidence), whatever the
    /// inputs: a payer never pays less than the market.
    #[test]
    fn rate_never_favours_the_payer(
        sel in price_strategy(),
        token in price_strategy(),
        decimals in 0u8..=18,
        margin in 0u16..=5_000,
    ) {
        if let Some(rate) = fee_rate(&sel, &token, decimals, margin) {
            let k = i64::from(sel.expo) - i64::from(token.expo) + i64::from(decimals) - 18;
            let fair_num = BigUint::from(sel.price) * pow10(u32::try_from(k.max(0)).unwrap());
            let fair_den = BigUint::from(token.price) * pow10(u32::try_from((-k).max(0)).unwrap());
            let (num, den) = parts(&rate);
            prop_assert!(cross_ge((&num, &den), (&fair_num, &fair_den)));
        }
    }

    /// Raising the margin or either confidence never lowers the rate.
    #[test]
    fn margin_and_confidence_against_the_payer(
        sel in price_strategy(),
        token in price_strategy(),
        decimals in 0u8..=18,
        margin in 0u16..=5_000,
        more_margin in 0u16..=5_000,
        more_sel_conf in any::<u32>(),
        more_token_conf in any::<u32>(),
    ) {
        let base = fee_rate(&sel, &token, decimals, margin);
        let raised = [
            fee_rate(&sel, &token, decimals, margin.saturating_add(more_margin).min(5_000)),
            fee_rate(
                &Price { conf: sel.conf.saturating_add(u64::from(more_sel_conf)), ..sel },
                &token,
                decimals,
                margin,
            ),
            fee_rate(
                &sel,
                &Price { conf: token.conf.saturating_add(u64::from(more_token_conf)), ..token },
                decimals,
                margin,
            ),
        ];
        if let Some(base) = base {
            for rate in raised.into_iter().flatten() {
                let (base_num, base_den) = parts(&base);
                let (num, den) = parts(&rate);
                prop_assert!(cross_ge((&num, &den), (&base_num, &base_den)));
            }
        }
    }

    /// At any rate the module can produce, a reservation settles within what it reserved, for
    /// both destinations of the tip (S10's invariants).
    #[test]
    fn reservation_at_any_rate_keeps_charge_within_reserved(
        sel in price_strategy(),
        token in price_strategy(),
        decimals in 0u8..=18,
        margin in 0u16..=5_000,
        reserved in any::<u128>(),
        gas in any::<[u32; 2]>(),
        bips in any::<u16>(),
        to_sequencer in any::<bool>(),
    ) {
        if let Some(rate) = fee_rate(&sel, &token, decimals, margin) {
            let mut reserved = reserved;
            let reservation = loop {
                let built = GasReservation::<S>::new(
                    FeePayer::Account(addr(A)),
                    Some(tok(1)),
                    Amount::new(reserved),
                    rate,
                    GasPrice::from([Amount::new(1); 2]),
                );
                if let Some(built) = built {
                    break built;
                }
                reserved /= 2;
            };
            let details = TxDetails::<S> {
                max_priority_fee_bips: PriorityFeeBips::ZERO,
                max_fee: reservation.reserved(),
                gas_limit: None,
                fee_token: Some(tok(1)),
                fee_sponsorship: None,
                runtime_version: 0,
            };
            let mut meter = AuthenticatedTransactionData::from(details)
                .gas_meter(&reservation, GasUnit::from([u64::MAX; 2]));
            let _ = meter.charge_gas(GasUnit::from(gas.map(u64::from)));
            let consumption = TransactionConsumption::from_meter(&meter, PriorityFeeBips(u64::from(bips)));
            let settlement = reservation.settlement(&consumption, to_sequencer).unwrap();
            prop_assert!(settlement.charge() <= reservation.reserved());
            prop_assert_eq!(
                settlement.base().checked_add(settlement.tip()),
                Some(settlement.charge())
            );
            prop_assert_eq!(
                settlement.charge().checked_add(settlement.refund()),
                Some(reservation.reserved())
            );
            if !to_sequencer {
                prop_assert_eq!(settlement.tip(), Amount::ZERO);
            }
        }
    }
}
