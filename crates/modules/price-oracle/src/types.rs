//! The oracle's types: feed ids, prices, and a feed's configuration.

use alloy_primitives::U256;
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{ConsensusType, Spec};
use serde::{Deserialize, Serialize};

use crate::PriceOracleError;

/// The domain `SEL_USD_FEED_ID` hashes: SEL's price in USD, version 1.
pub const SEL_USD_FEED_DOMAIN: &str = "SELENDRA/price-feed/SEL-USD/v1";

/// The id of the SEL/USD feed: `SHA-256(SEL_USD_FEED_DOMAIN)`, shown as `feed_1…`. An ordinary
/// feed: the admin (or genesis) registers it, and `selendra-fee-tokens` reads it to price SEL.
/// Pinned by a known-answer test computed independently.
pub const SEL_USD_FEED_ID: FeedId = FeedId::new([
    0x50, 0xc2, 0xcb, 0x38, 0x5c, 0x0c, 0x04, 0x86, 0x3f, 0x4b, 0xc8, 0x36, 0xdc, 0x50, 0x79, 0x7c,
    0xd9, 0xf8, 0x81, 0xbf, 0xb5, 0xce, 0x2a, 0x20, 0x3e, 0x41, 0x5f, 0xeb, 0x0a, 0x33, 0x3f, 0xad,
]);

/// The longest age, in seconds, a feed may allow its price: a week. A placeholder, like the fee
/// parameters' bounds.
pub const MAX_FEED_AGE_SECS: u64 = 604_800;

/// The widest confidence a feed may allow, in basis points of the price: at 5 000 the price
/// minus its confidence stays at least half the price. A placeholder.
pub const MAX_CONF_BPS: u16 = 5_000;

/// The largest move between two prices a feed may allow, in basis points of the old price
/// (10 000 is 100%).
pub const MAX_CHANGE_BPS: u16 = 10_000;

/// The smallest exponent of a price: 18 decimals (plan O5). A placeholder.
pub const MIN_PRICE_EXPO: i32 = -18;

/// The largest exponent of a price: whole USD. A placeholder.
pub const MAX_PRICE_EXPO: i32 = 0;

selendra_modules_api::hash32_id! {
    /// A price feed's identity: 32 bytes, shown as bech32m with the `feed_` prefix (`feed_1…`).
    ///
    /// The admin picks it (the Pyth feed id of the pair, so a later Pyth source keeps the id).
    pub struct FeedId, prefix = "feed_"
}

/// A price: `price × 10^expo` USD per whole token, with an uncertainty `conf` of the same scale.
///
/// borsh: `price` (`u64` LE), `conf` (`u64` LE), `expo` (`i32` LE).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct Price {
    /// The price, in units of `10^expo` USD per whole token.
    pub price: u64,
    /// The confidence interval around it, in the same units.
    pub conf: u64,
    /// The exponent: in `[MIN_PRICE_EXPO, MAX_PRICE_EXPO]` when a call or genesis sets it.
    pub expo: i32,
}

impl Price {
    /// Checks what `SetPrice` and genesis require of a price.
    ///
    /// # Errors
    /// The price is zero ([`PriceOracleError::ZeroPrice`]), or the exponent is outside
    /// `[MIN_PRICE_EXPO, MAX_PRICE_EXPO]` ([`PriceOracleError::ExpoOutOfRange`]).
    pub fn validate(&self) -> Result<(), PriceOracleError> {
        if self.price == 0 {
            return Err(PriceOracleError::ZeroPrice);
        }
        if !(MIN_PRICE_EXPO..=MAX_PRICE_EXPO).contains(&self.expo) {
            return Err(PriceOracleError::ExpoOutOfRange { expo: self.expo });
        }
        Ok(())
    }
}

/// The prices a feed may use: `min × 10^expo` to `max × 10^expo` USD per whole token, both
/// inclusive. The chain's bound on a compromised source: a price outside it is stored but
/// unusable.
///
/// borsh: `min` (`u64` LE), `max` (`u64` LE), `expo` (`i32` LE).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct PriceBand {
    /// The lowest usable price, in units of `10^expo` USD: above zero, at most `max`.
    pub min: u64,
    /// The highest usable price, in units of `10^expo` USD.
    pub max: u64,
    /// The exponent: in `[MIN_PRICE_EXPO, MAX_PRICE_EXPO]`.
    pub expo: i32,
}

impl PriceBand {
    /// Checks what `RegisterFeed`, `SetFeedConfig` and genesis require of a band.
    ///
    /// # Errors
    /// `0 < min ≤ max` fails ([`PriceOracleError::BandInvalid`]), or the exponent is outside
    /// `[MIN_PRICE_EXPO, MAX_PRICE_EXPO]` ([`PriceOracleError::ExpoOutOfRange`]).
    pub fn validate(&self) -> Result<(), PriceOracleError> {
        if self.min == 0 || self.min > self.max {
            return Err(PriceOracleError::BandInvalid {
                min: self.min,
                max: self.max,
            });
        }
        if !(MIN_PRICE_EXPO..=MAX_PRICE_EXPO).contains(&self.expo) {
            return Err(PriceOracleError::ExpoOutOfRange { expo: self.expo });
        }
        Ok(())
    }

    /// Whether `price` is inside the band, bounds included. Everything is brought to the
    /// smaller exponent in 256 bits; an overflow (corrupt state only) counts as outside.
    #[must_use]
    pub fn contains(&self, price: &Price) -> bool {
        let floor = self.expo.min(price.expo);
        match (
            scale_to(price.price, price.expo, floor),
            scale_to(self.min, self.expo, floor),
            scale_to(self.max, self.expo, floor),
        ) {
            (Some(value), Some(min), Some(max)) => min <= value && value <= max,
            _ => false,
        }
    }
}

/// `value × 10^(expo − floor)` in 256 bits, or `None` on overflow. Callers pass the smaller of
/// the two exponents as `floor`, so `expo ≥ floor`.
pub(crate) fn scale_to(value: u64, expo: i32, floor: i32) -> Option<U256> {
    let factor = U256::from(10u8).checked_pow(U256::from(expo.abs_diff(floor)))?;
    U256::from(value).checked_mul(factor)
}

/// A feed's last price, when it was set, and whether the circuit breaker is tripped.
///
/// borsh: the [`Price`], `updated_at` (`u64` LE), `tripped` (one byte).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(deny_unknown_fields)]
pub struct PriceRecord {
    /// The price.
    pub price: Price,
    /// The time of the block (or the genesis header) that set it, in seconds since the Unix
    /// epoch.
    pub updated_at: u64,
    /// Whether a move beyond the feed's `max_change_bps` tripped the breaker: the price is
    /// unusable until the governance admin resets it.
    pub tripped: bool,
}

/// Who may set a feed's price.
///
/// borsh: a tag (`0` `Admin`, `1` `Updater`), then the address. JSON: `"admin"` and
/// `{"updater": {"address": "sel1…"}}`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleFeedSource")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum FeedSource<S: Spec> {
    /// The governance admin sets the price.
    Admin = 0,
    /// Only `address` sets the price (not the admin, who changes the source to override it).
    Updater {
        /// The one address that may set the price.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        address: <S as Spec>::Address,
    } = 1,
}

/// A feed's configuration.
///
/// Every write path ([`validate`](Self::validate)) keeps the bounds; readers never rely on them
/// for safety.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "PriceOracleFeedConfig")]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct FeedConfig<S: Spec> {
    /// Who sets the price.
    #[cfg_attr(
        feature = "borsh-schema",
        borsh(schema(params = "S => <S as Spec>::Address"))
    )]
    pub source: FeedSource<S>,
    /// The prices that are usable: a price outside the band is stored but unusable.
    pub band: PriceBand,
    /// How many seconds old a price may be and still be usable: `1..=MAX_FEED_AGE_SECS`.
    pub max_age_secs: u64,
    /// The widest usable confidence, in basis points of the price: `0..=MAX_CONF_BPS`.
    pub max_conf_bps: u16,
    /// The largest move from the stored price a `SetPrice` may make without tripping the breaker,
    /// in basis points of the old price: `1..=MAX_CHANGE_BPS`.
    pub max_change_bps: u16,
}

impl<S: Spec> FeedConfig<S> {
    /// Checks the bounds every write path requires.
    ///
    /// # Errors
    /// One of the three numbers is out of its range, or the band is invalid.
    pub fn validate(&self) -> Result<(), PriceOracleError> {
        if self.max_age_secs == 0 || self.max_age_secs > MAX_FEED_AGE_SECS {
            return Err(PriceOracleError::MaxAgeOutOfRange {
                max_age_secs: self.max_age_secs,
            });
        }
        if self.max_conf_bps > MAX_CONF_BPS {
            return Err(PriceOracleError::MaxConfOutOfRange {
                max_conf_bps: self.max_conf_bps,
            });
        }
        if self.max_change_bps == 0 || self.max_change_bps > MAX_CHANGE_BPS {
            return Err(PriceOracleError::MaxChangeOutOfRange {
                max_change_bps: self.max_change_bps,
            });
        }
        self.band.validate()
    }
}

/// The borsh encoding is the 32 bytes.
#[cfg(feature = "borsh-schema")]
impl borsh::BorshSchema for FeedId {
    fn declaration() -> borsh::schema::Declaration {
        "FeedId".into()
    }

    fn add_definitions_recursively(
        definitions: &mut std::collections::BTreeMap<
            borsh::schema::Declaration,
            borsh::schema::Definition,
        >,
    ) {
        <[u8; 32]>::add_definitions_recursively(definitions);
        borsh::schema::add_definition(
            Self::declaration(),
            borsh::schema::Definition::Struct {
                fields: borsh::schema::Fields::UnnamedFields(vec![<[u8; 32]>::declaration()]),
            },
            definitions,
        );
    }
}
