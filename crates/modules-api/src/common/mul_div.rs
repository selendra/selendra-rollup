//! [`mul_div_floor`] and [`mul_div_ceil`]: `a × b / c` with a 256-bit intermediate.

use alloy_primitives::U256;

/// `⌊a × b / c⌋`, or `None` if `c` is zero or the result does not fit in a `u128`.
///
/// The product is computed in 256 bits, so it never overflows.
#[must_use]
pub fn mul_div_floor(a: u128, b: u128, c: u128) -> Option<u128> {
    mul_div(a, b, c, false)
}

/// `⌈a × b / c⌉`, or `None` if `c` is zero or the result does not fit in a `u128`.
///
/// The product is computed in 256 bits, so it never overflows.
#[must_use]
pub fn mul_div_ceil(a: u128, b: u128, c: u128) -> Option<u128> {
    mul_div(a, b, c, true)
}

fn mul_div(a: u128, b: u128, c: u128, round_up: bool) -> Option<u128> {
    let divisor = U256::from(c);
    // Two 128-bit factors always fit in 256 bits.
    let product = U256::from(a).checked_mul(U256::from(b))?;
    let quotient = product.checked_div(divisor)?;
    let remainder = product.checked_rem(divisor)?;
    let rounded = if round_up && !remainder.is_zero() {
        quotient.checked_add(U256::ONE)?
    } else {
        quotient
    };
    u128::try_from(rounded).ok()
}

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;
    use test_strategy::proptest;

    use super::*;

    fn reference(a: u128, b: u128, c: u128) -> Option<(Option<u128>, Option<u128>)> {
        if c == 0 {
            return None;
        }
        let product = BigUint::from(a) * BigUint::from(b);
        let divisor = BigUint::from(c);
        let floor = &product / &divisor;
        let ceil = (&product + &divisor - 1u32) / &divisor;
        let fit = |value: BigUint| u128::try_from(value).ok();
        Some((fit(floor), fit(ceil)))
    }

    fn check(a: u128, b: u128, c: u128) {
        match reference(a, b, c) {
            None => {
                assert_eq!(mul_div_floor(a, b, c), None);
                assert_eq!(mul_div_ceil(a, b, c), None);
            }
            Some((floor, ceil)) => {
                assert_eq!(mul_div_floor(a, b, c), floor, "floor {a} {b} {c}");
                assert_eq!(mul_div_ceil(a, b, c), ceil, "ceil {a} {b} {c}");
            }
        }
    }

    /// Against `num_bigint` on arbitrary 128-bit operands.
    #[proptest]
    fn mul_div_matches_big_integers(a: u128, b: u128, c: u128) {
        check(a, b, c);
    }

    /// Against `num_bigint` where results usually fit (small divisors of large products, and
    /// factors near the divisor).
    #[proptest]
    fn mul_div_matches_big_integers_near_the_limit(a: u128, b: u64, c: u64) {
        check(a, u128::from(b), u128::from(c));
        check(a, u128::from(c), u128::from(c));
        check(u128::MAX, a, a);
    }

    #[test]
    fn mul_div_edge_cases() {
        // A zero divisor.
        assert_eq!(mul_div_floor(1, 1, 0), None);
        assert_eq!(mul_div_ceil(0, 0, 0), None);
        // A zero factor.
        assert_eq!(mul_div_floor(0, u128::MAX, 7), Some(0));
        assert_eq!(mul_div_ceil(u128::MAX, 0, 7), Some(0));
        // The largest result, and one above it.
        assert_eq!(
            mul_div_floor(u128::MAX, u128::MAX, u128::MAX),
            Some(u128::MAX)
        );
        assert_eq!(
            mul_div_ceil(u128::MAX, u128::MAX, u128::MAX),
            Some(u128::MAX)
        );
        assert_eq!(mul_div_floor(u128::MAX, 2, 2), Some(u128::MAX));
        assert_eq!(mul_div_floor(u128::MAX, 2, 1), None);
        assert_eq!(mul_div_ceil(u128::MAX, 2, 1), None);
        // Rounding: 7 / 2.
        assert_eq!(mul_div_floor(7, 1, 2), Some(3));
        assert_eq!(mul_div_ceil(7, 1, 2), Some(4));
        assert_eq!(mul_div_ceil(8, 1, 2), Some(4));
        // (2^128 - 1)^2 / (2^128 - 2) is a little above `u128::MAX`.
        assert_eq!(mul_div_floor(u128::MAX, u128::MAX, u128::MAX - 1), None);
        assert_eq!(mul_div_ceil(u128::MAX, 3, 2), None);
        assert_eq!(mul_div_ceil(u128::MAX - 1, 1, 1), Some(u128::MAX - 1));
        assert_eq!(mul_div_floor(u128::MAX, 1, 2), Some(u128::MAX / 2));
        assert_eq!(mul_div_ceil(u128::MAX, 1, 2), Some(u128::MAX / 2 + 1));
    }
}
