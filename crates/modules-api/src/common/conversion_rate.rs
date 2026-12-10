//! [`ConversionRate`]: a fee token's price in SEL.

use crate::common::mul_div::{mul_div_ceil, mul_div_floor};

/// A fee token's rate: `num / den` token base units per SEL base unit. Both are non-zero.
///
/// A rate is computed by `selendra-fee-tokens` (`rate_for`) from the price oracle's feeds and used
/// when a transaction's fees are reserved and settled: nothing stores one, so it has no serde or
/// borsh form. It bounds nothing itself: any non-zero pair is a rate, and `selendra-fee-tokens`'
/// `fee_rate` refuses prices whose rate would not fit a `u128`. The decimals' limit is the bank's
/// `MAX_TOKEN_DECIMALS`.
/// Every conversion returns `None` where the result does not fit in a `u128`.
///
/// ```compile_fail,E0451
/// use selendra_modules_api::common::ConversionRate;
///
/// let _rate = ConversionRate { num: 0, den: 0 };
/// ```
///
/// ```compile_fail,E0277
/// use selendra_modules_api::common::ConversionRate;
///
/// let _rate: ConversionRate = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversionRate {
    num: u128,
    den: u128,
}

impl ConversionRate {
    /// SEL itself: one token base unit per SEL base unit.
    pub const ONE: Self = Self { num: 1, den: 1 };

    /// The rate `num / den` token base units per SEL base unit, or `None` if either is zero.
    #[must_use]
    pub const fn new(num: u128, den: u128) -> Option<Self> {
        if num == 0 || den == 0 {
            None
        } else {
            Some(Self { num, den })
        }
    }

    /// The numerator: token base units.
    #[must_use]
    pub const fn num(&self) -> u128 {
        self.num
    }

    /// The denominator: SEL base units.
    #[must_use]
    pub const fn den(&self) -> u128 {
        self.den
    }

    /// `⌊tokens × den / num⌋` SEL base units: the SEL credit of a reservation of `tokens`.
    #[must_use]
    pub fn token_to_sel_floor(&self, tokens: u128) -> Option<u128> {
        mul_div_floor(tokens, self.den, self.num)
    }

    /// `⌈sel × num / den⌉` token base units: the charge for `sel` SEL base units.
    #[must_use]
    pub fn sel_to_token_ceil(&self, sel: u128) -> Option<u128> {
        mul_div_ceil(sel, self.num, self.den)
    }

    /// `⌊sel × num / den⌋` token base units: the tip worth `sel` SEL base units.
    #[must_use]
    pub fn sel_to_token_floor(&self, sel: u128) -> Option<u128> {
        mul_div_floor(sel, self.num, self.den)
    }
}

#[cfg(test)]
mod tests {
    use test_strategy::proptest;

    use super::*;

    #[test]
    fn zero_parts_are_refused() {
        assert_eq!(ConversionRate::new(0, 1), None);
        assert_eq!(ConversionRate::new(1, 0), None);
        assert_eq!(ConversionRate::new(0, 0), None);
        let rate = ConversionRate::new(3, 7).unwrap();
        assert_eq!((rate.num(), rate.den()), (3, 7));
    }

    /// `ONE` changes nothing.
    #[proptest]
    fn one_is_the_identity(value: u128) {
        assert_eq!(ConversionRate::ONE.token_to_sel_floor(value), Some(value));
        assert_eq!(ConversionRate::ONE.sel_to_token_ceil(value), Some(value));
        assert_eq!(ConversionRate::ONE.sel_to_token_floor(value), Some(value));
    }

    #[test]
    fn conversions_round_as_documented() {
        // 2 tokens per 3 SEL units.
        let rate = ConversionRate::new(2, 3).unwrap();
        assert_eq!(rate.token_to_sel_floor(5), Some(7));
        assert_eq!(rate.sel_to_token_ceil(4), Some(3));
        assert_eq!(rate.sel_to_token_floor(4), Some(2));
        // Overflow is `None`.
        assert_eq!(rate.token_to_sel_floor(u128::MAX), None);
        assert_eq!(
            ConversionRate::new(u128::MAX, 1)
                .unwrap()
                .sel_to_token_ceil(2),
            None
        );
    }
}
