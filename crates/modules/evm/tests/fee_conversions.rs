//! The D6 conversions (Phase 7 S6): `priority_fee_bips`, `tip_per_gas` and `effective_gas_price`
//! (Ethereum's). Known answers computed by hand, the edges, and the properties the doc comments
//! state: the tip never exceeds Ethereum's, it is within `base_fee / 10,000 + 1` of it, and the
//! settlement's tip over `gas_used` gas is below `gas_used × min(prio, max − base)` by less than
//! `gas_used × base / 10,000 + 1` (P7-54).

use proptest::prelude::*;
use selendra_evm::{effective_gas_price, priority_fee_bips, tip_per_gas};
use selendra_modules_api::PriorityFeeBips;

fn bips(base: u64, max: u128, prio: u128) -> u64 {
    priority_fee_bips(base, max, prio).0
}

/// base 7, priority 3, max 100: `t = min(3, 93) = 3`, `⌊3 × 10,000 / 7⌋ = ⌊30,000 / 7⌋ = 4,285`
/// (4,285 × 7 = 29,995); the per-gas floor of that tip is `⌊7 × 4,285 / 10,000⌋ = ⌊29,995 / 10,000⌋
/// = 2` (Ethereum's is 3: one lost to rounding, within `7 / 10,000 + 1 = 1`), and Ethereum's
/// effective price is `7 + min(3, 93) = 10` (P7-54: it is no longer `7 + 2`).
#[test]
fn known_answer() {
    assert_eq!(bips(7, 100, 3), 4_285);
    assert_eq!(tip_per_gas(7, PriorityFeeBips(4_285)), 2);
    assert_eq!(effective_gas_price(7, 100, 3), Some(10));
}

/// More known answers: an exact division, a tip capped by the room under `max_fee_per_gas`, a
/// legacy-style transaction (both fields are the price), a large price.
#[test]
fn more_known_answers() {
    // base 10,000: `t = 5`, `⌊50,000 / 10,000⌋ = 5` bips; the tip per gas is `⌊10,000 × 5 / 10,000⌋ = 5`.
    assert_eq!(bips(10_000, 20_000, 5), 5);
    assert_eq!(tip_per_gas(10_000, PriorityFeeBips(5)), 5);
    assert_eq!(effective_gas_price(10_000, 20_000, 5), Some(10_005));
    // The room under the max fee caps the tip: `min(50, 100 − 90) = 10`, `⌊10 × 10,000 / 90⌋ = 1,111`.
    assert_eq!(bips(90, 100, 50), 1_111);
    // A legacy transaction at gas price 100 with base 8: `t = min(100, 92) = 92`, `⌊920,000 / 8⌋ = 115,000`
    // bips (1,150%: the whole price above the base fee), tip per gas `⌊8 × 115,000 / 10,000⌋ = 92`.
    assert_eq!(bips(8, 100, 100), 115_000);
    assert_eq!(tip_per_gas(8, PriorityFeeBips(115_000)), 92);
    assert_eq!(effective_gas_price(8, 100, 100), Some(100));
    // A priority fee above the room under the max fee is capped by it: `8 + min(50, 12) = 20`.
    assert_eq!(effective_gas_price(8, 20, 50), Some(20));
    // 1 gwei over a base of 8: `⌊10^9 × 10^4 / 8⌋ = 1.25 × 10^12`.
    assert_eq!(bips(8, 1_000_000_008, 1_000_000_000), 1_250_000_000_000);
}

#[test]
fn a_zero_base_fee_has_no_tip() {
    assert_eq!(bips(0, 100, 50), 0);
    assert_eq!(bips(0, 0, 0), 0);
    assert_eq!(bips(0, u128::MAX, u128::MAX), 0);
    assert_eq!(tip_per_gas(0, PriorityFeeBips(u64::MAX)), 0);
    // A zero base fee still has Ethereum's price (the tip alone): `0 + min(50, 100) = 50`.
    assert_eq!(effective_gas_price(0, 100, 50), Some(50));
}

#[test]
fn a_max_fee_below_the_base_fee_has_no_tip() {
    assert_eq!(bips(7, 6, 3), 0);
    assert_eq!(bips(7, 0, 3), 0);
    assert_eq!(bips(u64::MAX, u128::from(u64::MAX) - 1, u128::MAX), 0);
}

/// `max_fee_per_gas == base_fee`: no room for a tip.
#[test]
fn a_max_fee_at_the_base_fee_has_no_tip() {
    assert_eq!(bips(7, 7, 3), 0);
    assert_eq!(bips(7, 7, u128::MAX), 0);
    assert_eq!(bips(1, 1, 1), 0);
}

/// The cap at `u64::MAX`: with `base_fee = 1` the tip is `t × 10,000` bips, which fits a `u64` up to
/// `t = ⌊u64::MAX / 10,000⌋ = 1,844,674,407,370,955` and is capped above it.
#[test]
fn the_cap_at_u64_max() {
    let fits = 1_844_674_407_370_955u128;
    assert_eq!(bips(1, 1 + fits, fits), 18_446_744_073_709_550_000);
    assert_eq!(bips(1, 2 + fits, fits + 1), u64::MAX);
    assert_eq!(bips(1, u128::MAX, 2_000_000_000_000_000), u64::MAX);
}

/// `t × 10,000` overflows a `u128`: the result is `u64::MAX` (the comment's proof).
#[test]
fn the_overflow_branch() {
    // t = u128::MAX / 10,000 + 1 overflows when scaled.
    let t = u128::MAX / 10_000 + 1;
    assert!(t.checked_mul(10_000).is_none());
    assert_eq!(bips(1, t + 1, t), u64::MAX);
    assert_eq!(bips(u64::MAX, u128::MAX, u128::MAX), u64::MAX);
    // The largest `t` that does not overflow, with the largest base fee: no cap is reached.
    let t = u128::MAX / 10_000;
    assert_eq!(
        bips(u64::MAX, u128::from(u64::MAX) + t, t),
        u64::try_from(t * 10_000 / u128::from(u64::MAX)).unwrap_or(u64::MAX)
    );
}

/// `max_fee_per_gas < base_fee` has no effective price; at the base fee it is the base fee.
#[test]
fn the_effective_price_needs_a_max_fee_at_the_base_fee() {
    assert_eq!(effective_gas_price(7, 6, 3), None);
    assert_eq!(effective_gas_price(7, 0, 0), None);
    assert_eq!(
        effective_gas_price(u64::MAX, u128::from(u64::MAX) - 1, 0),
        None
    );
    assert_eq!(effective_gas_price(7, 7, 3), Some(7));
    assert_eq!(effective_gas_price(7, 7, u128::MAX), Some(7));
}

#[test]
fn the_other_two_functions_never_overflow() {
    let all = PriorityFeeBips(u64::MAX);
    // (2^64 − 1)² / 10,000.
    let tip = (u128::from(u64::MAX) * u128::from(u64::MAX)) / 10_000;
    assert_eq!(tip_per_gas(u64::MAX, all), tip);
    // The effective price is at most `max_fee_per_gas`: nothing overflows at the largest inputs.
    assert_eq!(
        effective_gas_price(u64::MAX, u128::MAX, u128::MAX),
        Some(u128::MAX)
    );
    assert_eq!(
        effective_gas_price(1, u128::MAX, u128::MAX),
        Some(u128::MAX)
    );
    assert_eq!(
        effective_gas_price(0, u128::MAX, u128::MAX),
        Some(u128::MAX)
    );
}

/// A fee field and a base fee: mostly small, sometimes huge.
fn amount() -> impl Strategy<Value = u128> {
    prop_oneof![0u128..2_000, 0u128..(1 << 40), any::<u128>()]
}

fn base() -> impl Strategy<Value = u64> {
    prop_oneof![0u64..64, 0u64..1_000_000, any::<u64>()]
}

proptest! {
    /// For every `max_fee_per_gas ≥ base_fee`, the tip the bips stand for is at most Ethereum's
    /// `min(p, m − b)`, and within `b / 10,000 + 1` of it (unless the cap at `u64::MAX` applies).
    #[test]
    fn the_tip_is_close_to_ethereums_and_never_above(b in base(), m in amount(), p in amount()) {
        prop_assume!(b > 0 && m >= u128::from(b));
        let ethereum = p.min(m - u128::from(b));
        let converted = priority_fee_bips(b, m, p);
        let tip = tip_per_gas(b, converted);
        prop_assert!(tip <= ethereum);
        if converted.0 != u64::MAX {
            prop_assert!(ethereum - tip <= u128::from(b / 10_000) + 1);
        }
        // Ethereum's effective price: `b + min(p, m − b)`, at most `m`, never below `b`.
        let effective = effective_gas_price(b, m, p);
        prop_assert_eq!(effective, Some(u128::from(b) + ethereum));
        prop_assert!(effective.is_some_and(|price| price <= m && price >= u128::from(b)));
        // What the tip stands for never exceeds what Ethereum's price pays above the base fee.
        prop_assert!(u128::from(b) + tip <= effective.unwrap_or(0));
    }

    /// The settlement's tip over `gas` gas, `⌊gas × b × bips / 10,000⌋` (the value of `gas` at the
    /// base fee is `gas × b`), is at most `gas × min(p, m − b)` and below it by less than
    /// `gas × b / 10,000 + 1` (the rounding is in the payer's favour), unless the cap at `u64::MAX`
    /// applies. So the payer pays at most `gas × effective_gas_price`.
    #[test]
    fn the_settlements_tip_is_close_to_ethereums_and_never_above(
        b in 1u64..(1 << 40),
        m in prop_oneof![0u128..2_000, 0u128..(1 << 41)],
        p in prop_oneof![0u128..2_000, 0u128..(1 << 41)],
        gas in 0u64..=(1 << 24),
    ) {
        prop_assume!(m >= u128::from(b));
        let bips = priority_fee_bips(b, m, p);
        prop_assume!(bips.0 != u64::MAX);
        let ethereum_tip = p.min(m - u128::from(b));
        let value = u128::from(gas) * u128::from(b);
        // `value < 2^64` and `bips < 2^64`: no overflow in a `u128`.
        let tip = value * u128::from(bips.0) / 10_000;
        let allowed = u128::from(gas) * ethereum_tip;
        prop_assert!(tip <= allowed);
        prop_assert!(allowed - tip < u128::from(gas) * u128::from(b) / 10_000 + 1);
        // The payer pays at most `gas × effective_gas_price`.
        let effective = effective_gas_price(b, m, p).unwrap_or(0);
        prop_assert!(value + tip <= u128::from(gas) * effective);
    }

    /// Below the base fee, or at a zero base fee, there is no tip, whatever the other fields.
    #[test]
    fn no_tip_without_room(b in base(), m in amount(), p in amount()) {
        if b == 0 || m < u128::from(b) {
            prop_assert_eq!(priority_fee_bips(b, m, p), PriorityFeeBips::ZERO);
        }
    }

    /// The tip is monotone in what the sender allows.
    #[test]
    fn more_allowed_never_means_less_tip(b in base(), m in amount(), p in amount(), extra in amount()) {
        let low = priority_fee_bips(b, m, p).0;
        prop_assert!(priority_fee_bips(b, m, p.saturating_add(extra)).0 >= low);
        prop_assert!(priority_fee_bips(b, m.saturating_add(extra), p).0 >= low);
    }
}
