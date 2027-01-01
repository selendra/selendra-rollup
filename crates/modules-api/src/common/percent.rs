//! [`Percent`]: a whole percentage, 0 to 100.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{Amount, ConsensusType};

/// A whole percentage, `0 ..= 100` (a fee's burned share, for instance).
///
/// - borsh: one byte; a byte above 100 is rejected (`InvalidData`).
/// - JSON (and every human-readable serde format): a number `0 ..= 100`; anything else is
///   rejected. Binary serde formats: the `u8`.
///
/// Upstream's `BurnRate` panicked when built out of range; here the range is the type's
/// invariant, and [`apply`](Self::apply) cannot fail.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    BorshSerialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[serde(try_from = "u8", into = "u8")]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct Percent(u8);

/// A number that is not a percentage (above 100).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} is not a percentage (0 to 100)")]
pub struct PercentOutOfRange(pub u8);

impl Percent {
    /// 0%.
    pub const ZERO: Percent = Percent(0);
    /// 100%.
    pub const HUNDRED: Percent = Percent(100);

    /// `value` as a percentage, or `None` above 100 (usable in consts).
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 100 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The percentage as a number, `0 ..= 100`.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// `⌊amount · p / 100⌋`, exact for every `u128` and infallible (the result is at most
    /// `amount`). Rounds down.
    ///
    /// Computed as `(a / 100) · p + ((a % 100) · p) / 100`, which cannot overflow: the first
    /// term is at most `a`, and `(a % 100) · p` is below 10 000.
    #[must_use]
    pub const fn apply(self, amount: Amount) -> Amount {
        let a = amount.0;
        let p = self.0 as u128;
        Amount((a / 100) * p + ((a % 100) * p) / 100)
    }

    /// `100 − p`.
    ///
    /// Upstream's `BurnRate::apply` returned the reward, `⌊(100 − rate)% · amount⌋`, so the
    /// rounding unit went to the burn: `reward = burn.complement().apply(fee)`, `burned = fee −
    /// reward`.
    #[must_use]
    pub const fn complement(self) -> Percent {
        Percent(100 - self.0)
    }
}

impl TryFrom<u8> for Percent {
    type Error = PercentOutOfRange;

    fn try_from(value: u8) -> Result<Self, PercentOutOfRange> {
        Self::new(value).ok_or(PercentOutOfRange(value))
    }
}

impl From<Percent> for u8 {
    fn from(percent: Percent) -> u8 {
        percent.0
    }
}

impl BorshDeserialize for Percent {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let value = u8::deserialize_reader(reader)?;
        Self::try_from(value)
            .map_err(|error| borsh::io::Error::new(borsh::io::ErrorKind::InvalidData, error))
    }
}

impl schemars::JsonSchema for Percent {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Percent".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "integer",
            "minimum": 0,
            "maximum": 100,
            "description": "A whole percentage, 0 to 100",
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Percent {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(u.int_in_range(0..=100)?))
    }
}

#[cfg(feature = "arbitrary")]
impl proptest::arbitrary::Arbitrary for Percent {
    type Parameters = ();
    type Strategy = proptest::strategy::Map<std::ops::RangeInclusive<u8>, fn(u8) -> Percent>;

    fn arbitrary_with((): ()) -> Self::Strategy {
        use proptest::strategy::Strategy;
        (0..=100u8).prop_map(Percent as fn(u8) -> Percent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(value: u8) -> Percent {
        Percent::try_from(value).unwrap()
    }

    #[test]
    fn percent_try_from_bounds() {
        assert_eq!(Percent::try_from(0).unwrap().get(), 0);
        assert_eq!(Percent::try_from(100).unwrap(), Percent::HUNDRED);
        assert_eq!(Percent::try_from(101), Err(PercentOutOfRange(101)));
        assert_eq!(Percent::try_from(255), Err(PercentOutOfRange(255)));
        assert_eq!(
            PercentOutOfRange(101).to_string(),
            "101 is not a percentage (0 to 100)"
        );
        for value in 0..=u8::MAX {
            assert_eq!(Percent::new(value), Percent::try_from(value).ok());
        }
    }

    // Python: [f * 90 // 100 for f in (0,1,9,10,11,99,101,10**18+7,2**128-1)]
    #[test]
    fn percent_complement_reproduces_upstream_burn_rate() {
        let cases: [(u128, u128); 9] = [
            (0, 0),
            (1, 0),
            (9, 8),
            (10, 9),
            (11, 9),
            (99, 89),
            (101, 90),
            (1_000_000_000_000_000_007, 900_000_000_000_000_006),
            (
                340_282_366_920_938_463_463_374_607_431_768_211_455,
                306_254_130_228_844_617_117_037_146_688_591_390_309,
            ),
        ];
        // Python: [f - f*90//100 for f in (0,1,9,10,11,99,101,10**18+7,2**128-1)]
        let burned: [u128; 9] = [
            0,
            1,
            1,
            1,
            2,
            10,
            11,
            100_000_000_000_000_001,
            34_028_236_692_093_846_346_337_460_743_176_821_146,
        ];
        let burn_rate = p(10);
        for ((fee, expected_reward), expected_burned) in cases.into_iter().zip(burned) {
            let reward = burn_rate.complement().apply(Amount(fee));
            assert_eq!(reward, Amount(expected_reward), "fee {fee}");
            assert_eq!(fee - reward.0, expected_burned, "burned of fee {fee}");
        }
        for value in 0..=100 {
            assert_eq!(p(value).complement().complement(), p(value));
        }
    }

    // Python: for each p, a: a * p // 100, written as (p, [results for a in AMOUNTS]).
    #[test]
    fn percent_apply_known_answers() {
        const AMOUNTS: [u128; 8] = [
            0,
            1,
            99,
            100,
            101,
            1_000_000_000_000_000_000,
            u128::MAX - 1,
            u128::MAX,
        ];
        let table: [(u8, [u128; 8]); 7] = [
            (0, [0, 0, 0, 0, 0, 0, 0, 0]),
            (
                1,
                [
                    0,
                    0,
                    0,
                    1,
                    1,
                    10_000_000_000_000_000,
                    3_402_823_669_209_384_634_633_746_074_317_682_114,
                    3_402_823_669_209_384_634_633_746_074_317_682_114,
                ],
            ),
            (
                10,
                [
                    0,
                    0,
                    9,
                    10,
                    10,
                    100_000_000_000_000_000,
                    34_028_236_692_093_846_346_337_460_743_176_821_145,
                    34_028_236_692_093_846_346_337_460_743_176_821_145,
                ],
            ),
            (
                33,
                [
                    0,
                    0,
                    32,
                    33,
                    33,
                    330_000_000_000_000_000,
                    112_293_181_083_909_692_942_913_620_452_483_509_779,
                    112_293_181_083_909_692_942_913_620_452_483_509_780,
                ],
            ),
            (
                50,
                [
                    0,
                    0,
                    49,
                    50,
                    50,
                    500_000_000_000_000_000,
                    170_141_183_460_469_231_731_687_303_715_884_105_727,
                    170_141_183_460_469_231_731_687_303_715_884_105_727,
                ],
            ),
            (
                99,
                [
                    0,
                    0,
                    98,
                    99,
                    99,
                    990_000_000_000_000_000,
                    336_879_543_251_729_078_828_740_861_357_450_529_339,
                    336_879_543_251_729_078_828_740_861_357_450_529_340,
                ],
            ),
            (
                100,
                [
                    0,
                    1,
                    99,
                    100,
                    101,
                    1_000_000_000_000_000_000,
                    340_282_366_920_938_463_463_374_607_431_768_211_454,
                    340_282_366_920_938_463_463_374_607_431_768_211_455,
                ],
            ),
        ];
        for (percent, expected) in table {
            for (amount, expected) in AMOUNTS.into_iter().zip(expected) {
                assert_eq!(
                    p(percent).apply(Amount(amount)),
                    Amount(expected),
                    "{percent}% of {amount}"
                );
            }
        }
    }

    /// `a · p` as two `u128` limbs (high, low); `p ≤ 100`.
    fn wide_mul(a: u128, p: u128) -> (u128, u128) {
        let (low_a, high_a) = (a & u128::from(u64::MAX), a >> 64);
        let low = low_a * p;
        let high = high_a * p + (low >> 64);
        ((high >> 64), (high << 64) | (low & u128::from(u64::MAX)))
    }

    /// `x · 100` as limbs.
    fn wide_mul100(x: u128) -> (u128, u128) {
        wide_mul(x, 100)
    }

    #[test_strategy::proptest]
    fn percent_apply_proptest(
        a: u128,
        #[strategy(0u8..=100)] value: u8,
        #[strategy(0u8..=100)] other: u8,
    ) {
        let q = p(value).apply(Amount(a)).0;
        proptest::prop_assert!(q <= a);
        // 100·q ≤ a·p < 100·(q + 1), in two limbs (no overflow: 100·(q+1) ≤ 2^128·100 fits, as
        // q + 1 ≤ 2^128 is handled by comparing with q + 1 only when it does not wrap).
        let product = wide_mul(a, u128::from(value));
        proptest::prop_assert!(wide_mul100(q) <= product);
        if let Some(next) = q.checked_add(1) {
            proptest::prop_assert!(product < wide_mul100(next));
        }
        let (low, high) = (value.min(other), value.max(other));
        proptest::prop_assert!(p(low).apply(Amount(a)) <= p(high).apply(Amount(a)));
    }

    #[test]
    fn percent_encodings() {
        assert_eq!(borsh::to_vec(&p(10)).unwrap(), [10]);
        assert_eq!(borsh::from_slice::<Percent>(&[10]).unwrap(), p(10));
        assert!(borsh::from_slice::<Percent>(&[101]).is_err());
        assert!(borsh::from_slice::<Percent>(&[10, 0]).is_err());
        assert_eq!(serde_json::to_string(&p(10)).unwrap(), "10");
        assert_eq!(serde_json::from_str::<Percent>("10").unwrap(), p(10));
        for bad in ["101", "-1", "\"10\"", "10.5"] {
            assert!(serde_json::from_str::<Percent>(bad).is_err(), "{bad}");
        }
        assert_eq!(postcard::to_allocvec(&p(10)).unwrap(), [10]);
    }
}
