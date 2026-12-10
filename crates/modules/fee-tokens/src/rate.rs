//! [`fee_rate`]: the rate of a fee token in SEL, from two prices, every choice against the payer.

use alloy_primitives::U256;
use selendra_bank::GAS_TOKEN_DECIMALS;
use selendra_modules_api::ConversionRate;
use selendra_price_oracle::{MAX_PRICE_EXPO, MIN_PRICE_EXPO, Price};

/// Ten thousand: one in basis points.
const BPS: u32 = 10_000;

/// The rate of a token in SEL: `num / den` token base units per SEL base unit, from SEL's and
/// the token's prices (USD per whole token), the token's decimals and its margin. Every choice
/// goes against the payer (plan D11), so a wrong or uncertain price never undercharges:
///
/// - SEL is priced high, `P_S = sel.price + sel.conf`, and the token low,
///   `P_T = token.price − token.conf`; a token whose price does not exceed its confidence has no
///   rate.
/// - The margin raises the rate: `(10 000 + margin_bps) / 10 000`.
/// - With `k = sel.expo − token.expo + token_decimals − 18` (SEL's decimals),
///   `num = P_S × (10 000 + margin_bps) × 10^max(k, 0)` and
///   `den = P_T × 10 000 × 10^max(−k, 0)`. Their ratio is the rate in base units:
///   `(P_S / P_T) × (1 + margin) × 10^(token_decimals − 18 + sel.expo − token.expo)`.
/// - The arithmetic is exact, in 256 bits, with no reduction by a gcd (the rate is the same
///   rational number reduced or not, and conversions depend only on that number) and no
///   rounding: the numerator and denominator are integers. Whatever the conversions round
///   afterwards is the reservation's (charge up, tip and credit down).
///
/// `None` if a price's exponent is outside `[MIN_PRICE_EXPO, MAX_PRICE_EXPO]`, the token's
/// effective price is zero, the numerator or the denominator does not fit a `u128` (or a
/// 256-bit intermediate overflows: a token with 78 or more decimals), or either is zero. The
/// work is a fixed number of 256-bit operations (O(1)).
#[must_use]
pub fn fee_rate(
    sel: &Price,
    token: &Price,
    token_decimals: u8,
    margin_bps: u16,
) -> Option<ConversionRate> {
    let exponents = MIN_PRICE_EXPO..=MAX_PRICE_EXPO;
    if !exponents.contains(&sel.expo) || !exponents.contains(&token.expo) {
        return None;
    }
    let sel_high = U256::from(sel.price).checked_add(U256::from(sel.conf))?;
    let token_low = U256::from(token.price.checked_sub(token.conf)?);
    let k = sel
        .expo
        .checked_sub(token.expo)?
        .checked_add(i32::from(token_decimals))?
        .checked_sub(i32::from(GAS_TOKEN_DECIMALS))?;
    let ten = U256::from(10u8);
    let up = ten.checked_pow(U256::from(k.max(0).unsigned_abs()))?;
    let down = ten.checked_pow(U256::from(k.min(0).unsigned_abs()))?;
    let num = sel_high
        .checked_mul(U256::from(BPS.checked_add(u32::from(margin_bps))?))?
        .checked_mul(up)?;
    let den = token_low.checked_mul(U256::from(BPS))?.checked_mul(down)?;
    ConversionRate::new(u128::try_from(num).ok()?, u128::try_from(den).ok()?)
}
