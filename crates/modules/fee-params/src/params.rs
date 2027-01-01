//! [`FeeParams`]: the EIP-1559 fee parameters, validated at every way of building one.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::deserialize_object_only;
use selendra_modules_api::{Amount, ConsensusType, GAS_DIMENSIONS, Gas, Percent};
use serde::{Deserialize, Serialize};

/// The least `max_tx_gas` per dimension: 10 000 000, 1 % of the devnet value (a placeholder
/// until the Phase 12 benchmark). Every transaction, the admin's fix included, is capped at
/// `max_tx_gas`, so a mistaken value near zero would leave no transaction able to change it back.
pub const MIN_MAX_TX_GAS: [u64; GAS_DIMENSIONS] = [10_000_000, 10_000_000];

/// The least `max_forced_tx_gas` per dimension: 100 000 (upstream's
/// `GAS_FORCED_SEQUENCER_REGISTRATION_COST`, defined there but read nowhere; a placeholder until
/// the Phase 12 benchmark). The forced path is how a new sequencer registers (its `Register` call
/// must be the blob's sender's own, `selendra-sequencer-registry`), so a smaller limit would
/// disable it: the admin could close the way into the sequencer set by mistake.
pub const MIN_MAX_FORCED_TX_GAS: [u64; GAS_DIMENSIONS] = [100_000, 100_000];

/// The most `min_base_fee_per_gas` per dimension: 10^15 base units, 0.001 SEL per gas, 10^7
/// times the devnet floor (a placeholder, recalibrated with [`MIN_MAX_TX_GAS`] in Phase 12). A
/// floor with no upper bound lets one mistaken call (a units typo, `u128::MAX`) price every
/// transaction above the total supply from the next block on, the admin's fix included: the same
/// "no transaction can fix it" class as [`MIN_MAX_TX_GAS`].
pub const MAX_MIN_BASE_FEE_PER_GAS: [Amount; GAS_DIMENSIONS] =
    [Amount::new(10u128.pow(15)), Amount::new(10u128.pow(15))];

/// Why a set of fee parameters is not valid ([`FeeParams::new`]). `dimension` is the gas
/// dimension (0 or 1) of the first value that breaks the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidFeeParams {
    /// The base fee's maximum change denominator is zero.
    #[error("the base fee's maximum change denominator must be at least 1")]
    ZeroDenominator,
    /// The elasticity multiplier is zero.
    #[error("the elasticity multiplier must be at least 1")]
    ZeroElasticity,
    /// The block gas limit is below the elasticity multiplier, so the gas target
    /// (`limit / elasticity`) would be zero.
    ///
    /// Rules 4 and 5 imply it while [`MIN_MAX_TX_GAS`] is at least 255 (the largest
    /// elasticity); it is kept so the target stays at least 1 if that floor is ever lowered.
    #[error(
        "dimension {dimension}: the block gas limit {block_gas_limit} is below the elasticity \
         multiplier {elasticity_multiplier} (the gas target would be zero)"
    )]
    BlockGasLimitBelowElasticity {
        /// The gas dimension.
        dimension: u8,
        /// The block gas limit.
        block_gas_limit: u64,
        /// The elasticity multiplier.
        elasticity_multiplier: u8,
    },
    /// A transaction's gas cap is above the block's gas limit.
    #[error(
        "dimension {dimension}: max_tx_gas {max_tx_gas} is above the block gas limit {block_gas_limit}"
    )]
    MaxTxGasAboveBlockLimit {
        /// The gas dimension.
        dimension: u8,
        /// The transaction gas cap.
        max_tx_gas: u64,
        /// The block gas limit.
        block_gas_limit: u64,
    },
    /// A forced transaction's gas cap is above a transaction's.
    #[error(
        "dimension {dimension}: max_forced_tx_gas {max_forced_tx_gas} is above max_tx_gas {max_tx_gas}"
    )]
    MaxForcedTxGasAboveMaxTxGas {
        /// The gas dimension.
        dimension: u8,
        /// The forced transaction gas cap.
        max_forced_tx_gas: u64,
        /// The transaction gas cap.
        max_tx_gas: u64,
    },
    /// A transaction's gas cap is below [`MIN_MAX_TX_GAS`].
    #[error("dimension {dimension}: max_tx_gas {max_tx_gas} is below the minimum {minimum}")]
    MaxTxGasBelowMinimum {
        /// The gas dimension.
        dimension: u8,
        /// The transaction gas cap.
        max_tx_gas: u64,
        /// [`MIN_MAX_TX_GAS`] of the dimension.
        minimum: u64,
    },
    /// A forced transaction's gas cap is below [`MIN_MAX_FORCED_TX_GAS`].
    #[error(
        "dimension {dimension}: max_forced_tx_gas {max_forced_tx_gas} is below the minimum {minimum}"
    )]
    MaxForcedTxGasBelowMinimum {
        /// The gas dimension.
        dimension: u8,
        /// The forced transaction gas cap.
        max_forced_tx_gas: u64,
        /// [`MIN_MAX_FORCED_TX_GAS`] of the dimension.
        minimum: u64,
    },
    /// The base-fee floor is zero (a zero gas price would make transactions free).
    #[error("dimension {dimension}: the minimum base fee per gas must be at least 1")]
    ZeroMinBaseFee {
        /// The gas dimension.
        dimension: u8,
    },
    /// The base-fee floor is above [`MAX_MIN_BASE_FEE_PER_GAS`].
    #[error(
        "dimension {dimension}: the minimum base fee per gas {min_base_fee_per_gas} is above the \
         maximum {maximum}"
    )]
    MinBaseFeeAboveMaximum {
        /// The gas dimension.
        dimension: u8,
        /// The base-fee floor.
        min_base_fee_per_gas: Amount,
        /// [`MAX_MIN_BASE_FEE_PER_GAS`] of the dimension.
        maximum: Amount,
    },
}

/// The fee parameters: what chain-state's base-fee update and the transaction meters read.
///
/// Fields are private: every value is valid ([`new`](Self::new)). Validation is correctness,
/// not policy (a limit that is too high or low is the admin's call), per dimension unless said:
///
/// 1. the denominator `D` is at least 1;
/// 2. the elasticity multiplier `E` is at least 1;
/// 3. `block_gas_limit ≥ E` (so the gas target `limit / E` is at least 1: upstream divided by
///    zero when the target was 0 and the block used gas);
/// 4. `max_forced_tx_gas ≤ max_tx_gas ≤ block_gas_limit`;
/// 5. `max_tx_gas ≥` [`MIN_MAX_TX_GAS`];
/// 6. `1 ≤ min_base_fee_per_gas ≤` [`MAX_MIN_BASE_FEE_PER_GAS`] (an unbounded floor could price
///    every transaction, the admin's fix included, above the total supply);
/// 7. `max_forced_tx_gas ≥` [`MIN_MAX_FORCED_TX_GAS`] (the forced path is how a new sequencer
///    registers: a smaller limit would disable it).
///
/// A later runtime that tightens a rule (a higher [`MIN_MAX_TX_GAS`] or
/// [`MIN_MAX_FORCED_TX_GAS`], a lower [`MAX_MIN_BASE_FEE_PER_GAS`]) needs a state migration, or a
/// release that rewrites the stored value, in the same upgrade: the stored `Scheduled<FeeParams>` is decoded through the
/// validating borsh decoder, so a stored value that breaks the new rule would make every read
/// fail, and `SetFeeParams` (which reads it first) could not repair it. The same holds for every
/// validated type stored in state.
///
/// Not a rule: upstream's `(limit / E) × D ≤ u64::MAX` (P6-01): the base-fee update
/// ([`crate::next_base_fee_per_dimension`]) is exact for every input, so nothing needs it. Not a
/// rule either: "`min_base_fee ≤ current base fee`": a raised floor applies from its activation
/// height.
///
/// - borsh: `block_gas_limit`, `max_tx_gas`, `max_forced_tx_gas` (each `N` `u64`s),
///   `min_base_fee_per_gas` (`N` `u128`s), `D` (`u8`), `E` (`u8`), the burn percentage (`u8`),
///   little-endian, no length prefixes (83 bytes for two dimensions); a value that breaks a
///   rule is rejected (`InvalidData`);
/// - JSON: an object with exactly these fields, in this order when written (no unknown fields,
///   no array form); a value that breaks a rule is rejected.
#[derive(
    Debug, Clone, PartialEq, Eq, BorshSerialize, Serialize, schemars::JsonSchema, ConsensusType,
)]
#[serde(bound = "")]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct FeeParams<G: Gas> {
    /// The gas limit of every block.
    block_gas_limit: G,
    /// The most gas a transaction may use.
    max_tx_gas: G,
    /// The most gas a forced (unregistered sequencer) transaction may use (at least
    /// [`MIN_MAX_FORCED_TX_GAS`]).
    max_forced_tx_gas: G,
    /// The floor of the base fee per unit of gas.
    #[cfg_attr(
        feature = "borsh-schema",
        borsh(schema(params = "G => <G as Gas>::Price"))
    )]
    min_base_fee_per_gas: G::Price,
    /// The base fee changes by at most `1 / D` of itself per block (upstream's
    /// `BASE_FEE_MAX_CHANGE_DENOMINATOR`).
    base_fee_max_change_denominator: u8,
    /// The gas limit is `E` times the gas target (upstream's `ELASTICITY_MULTIPLIER`).
    elasticity_multiplier: u8,
    /// The share of the base fee that is burned (upstream's `PERCENT_BASE_FEE_TO_BURN`).
    percent_base_fee_to_burn: Percent,
}

/// The fields of [`FeeParams`], unvalidated, for its strict JSON decoding.
#[derive(Deserialize)]
#[serde(bound = "", deny_unknown_fields, rename = "FeeParams")]
struct FeeParamsFields<G: Gas> {
    block_gas_limit: G,
    max_tx_gas: G,
    max_forced_tx_gas: G,
    min_base_fee_per_gas: G::Price,
    base_fee_max_change_denominator: u8,
    elasticity_multiplier: u8,
    percent_base_fee_to_burn: Percent,
}

/// JSON: an object only (the derive also accepts an array of the fields), then validated.
impl<'de, G: Gas> Deserialize<'de> for FeeParams<G> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields: FeeParamsFields<G> = deserialize_object_only(deserializer)?;
        Self::new(
            fields.block_gas_limit,
            fields.max_tx_gas,
            fields.max_forced_tx_gas,
            fields.min_base_fee_per_gas,
            fields.base_fee_max_change_denominator,
            fields.elasticity_multiplier,
            fields.percent_base_fee_to_burn,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl<G: Gas> BorshDeserialize for FeeParams<G> {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let block_gas_limit = G::deserialize_reader(reader)?;
        let max_tx_gas = G::deserialize_reader(reader)?;
        let max_forced_tx_gas = G::deserialize_reader(reader)?;
        let min_base_fee_per_gas = <G::Price>::deserialize_reader(reader)?;
        let base_fee_max_change_denominator = u8::deserialize_reader(reader)?;
        let elasticity_multiplier = u8::deserialize_reader(reader)?;
        let percent_base_fee_to_burn = Percent::deserialize_reader(reader)?;
        Self::new(
            block_gas_limit,
            max_tx_gas,
            max_forced_tx_gas,
            min_base_fee_per_gas,
            base_fee_max_change_denominator,
            elasticity_multiplier,
            percent_base_fee_to_burn,
        )
        .map_err(|error| borsh::io::Error::new(borsh::io::ErrorKind::InvalidData, error))
    }
}

/// A dimension's index as the `u8` the errors carry (there are two).
fn dimension(index: usize) -> u8 {
    u8::try_from(index).unwrap_or(u8::MAX)
}

impl<G: Gas> FeeParams<G> {
    /// Fee parameters, if they follow the rules listed on [`FeeParams`] (the first broken one
    /// is reported: rules 1 and 2, then per dimension 3 to 7 in order).
    ///
    /// # Errors
    /// A rule is broken.
    pub fn new(
        block_gas_limit: G,
        max_tx_gas: G,
        max_forced_tx_gas: G,
        min_base_fee_per_gas: G::Price,
        base_fee_max_change_denominator: u8,
        elasticity_multiplier: u8,
        percent_base_fee_to_burn: Percent,
    ) -> Result<Self, InvalidFeeParams> {
        if base_fee_max_change_denominator == 0 {
            return Err(InvalidFeeParams::ZeroDenominator);
        }
        if elasticity_multiplier == 0 {
            return Err(InvalidFeeParams::ZeroElasticity);
        }
        let limit: [u64; GAS_DIMENSIONS] = block_gas_limit.into();
        let max_tx: [u64; GAS_DIMENSIONS] = max_tx_gas.into();
        let forced: [u64; GAS_DIMENSIONS] = max_forced_tx_gas.into();
        let floor: [Amount; GAS_DIMENSIONS] = min_base_fee_per_gas.into();
        for (index, (((limit, max_tx), forced), floor)) in limit
            .into_iter()
            .zip(max_tx)
            .zip(forced)
            .zip(floor)
            .enumerate()
        {
            let dimension = dimension(index);
            if limit < u64::from(elasticity_multiplier) {
                return Err(InvalidFeeParams::BlockGasLimitBelowElasticity {
                    dimension,
                    block_gas_limit: limit,
                    elasticity_multiplier,
                });
            }
            if max_tx > limit {
                return Err(InvalidFeeParams::MaxTxGasAboveBlockLimit {
                    dimension,
                    max_tx_gas: max_tx,
                    block_gas_limit: limit,
                });
            }
            if forced > max_tx {
                return Err(InvalidFeeParams::MaxForcedTxGasAboveMaxTxGas {
                    dimension,
                    max_forced_tx_gas: forced,
                    max_tx_gas: max_tx,
                });
            }
            let minimum = MIN_MAX_TX_GAS.get(index).copied().unwrap_or(u64::MAX);
            if max_tx < minimum {
                return Err(InvalidFeeParams::MaxTxGasBelowMinimum {
                    dimension,
                    max_tx_gas: max_tx,
                    minimum,
                });
            }
            if floor == Amount::ZERO {
                return Err(InvalidFeeParams::ZeroMinBaseFee { dimension });
            }
            let maximum = MAX_MIN_BASE_FEE_PER_GAS
                .get(index)
                .copied()
                .unwrap_or(Amount::ZERO);
            if floor > maximum {
                return Err(InvalidFeeParams::MinBaseFeeAboveMaximum {
                    dimension,
                    min_base_fee_per_gas: floor,
                    maximum,
                });
            }
            let forced_minimum = MIN_MAX_FORCED_TX_GAS
                .get(index)
                .copied()
                .unwrap_or(u64::MAX);
            if forced < forced_minimum {
                return Err(InvalidFeeParams::MaxForcedTxGasBelowMinimum {
                    dimension,
                    max_forced_tx_gas: forced,
                    minimum: forced_minimum,
                });
            }
        }
        Ok(Self {
            block_gas_limit,
            max_tx_gas,
            max_forced_tx_gas,
            min_base_fee_per_gas,
            base_fee_max_change_denominator,
            elasticity_multiplier,
            percent_base_fee_to_burn,
        })
    }

    /// The gas limit of every block.
    pub const fn block_gas_limit(&self) -> G {
        self.block_gas_limit
    }

    /// The most gas a transaction may use.
    pub const fn max_tx_gas(&self) -> G {
        self.max_tx_gas
    }

    /// The most gas a forced (unregistered sequencer) transaction may use.
    pub const fn max_forced_tx_gas(&self) -> G {
        self.max_forced_tx_gas
    }

    /// The floor of the base fee per unit of gas (from 1 to [`MAX_MIN_BASE_FEE_PER_GAS`] in every
    /// dimension).
    pub const fn min_base_fee_per_gas(&self) -> G::Price {
        self.min_base_fee_per_gas
    }

    /// `D`: the base fee changes by at most `1 / D` of itself per block (at least 1).
    pub const fn base_fee_max_change_denominator(&self) -> u8 {
        self.base_fee_max_change_denominator
    }

    /// `E`: the gas limit is `E` times the gas target (at least 1).
    pub const fn elasticity_multiplier(&self) -> u8 {
        self.elasticity_multiplier
    }

    /// The share of the base fee that is burned.
    pub const fn percent_base_fee_to_burn(&self) -> Percent {
        self.percent_base_fee_to_burn
    }
}

/// The valid parameters, from random bytes: the limits, per dimension, in the ranges the rules
/// leave (any floor from 1 to the cap, any denominator and elasticity from 1).
#[cfg(feature = "arbitrary")]
impl<'a, G: Gas> arbitrary::Arbitrary<'a> for FeeParams<G> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        struct Dimension {
            limit: u64,
            max_tx: u64,
            forced: u64,
            floor: u128,
        }
        fn dimension(
            u: &mut arbitrary::Unstructured<'_>,
            index: usize,
        ) -> arbitrary::Result<Dimension> {
            let minimum = MIN_MAX_TX_GAS.get(index).copied().unwrap_or(u64::MAX);
            let limit = u.int_in_range(minimum..=u64::MAX)?;
            let max_tx = u.int_in_range(minimum..=limit)?;
            let forced_minimum = MIN_MAX_FORCED_TX_GAS
                .get(index)
                .copied()
                .unwrap_or(u64::MAX);
            let forced = u.int_in_range(forced_minimum..=max_tx)?;
            let cap = MAX_MIN_BASE_FEE_PER_GAS
                .get(index)
                .map_or(1, |amount| amount.0);
            let floor = u.int_in_range(1..=cap)?;
            Ok(Dimension {
                limit,
                max_tx,
                forced,
                floor,
            })
        }
        let dimensions: [Dimension; GAS_DIMENSIONS] = [dimension(u, 0)?, dimension(u, 1)?];
        Self::new(
            G::from(dimensions.each_ref().map(|d| d.limit)),
            G::from(dimensions.each_ref().map(|d| d.max_tx)),
            G::from(dimensions.each_ref().map(|d| d.forced)),
            <G::Price>::from(dimensions.each_ref().map(|d| Amount::new(d.floor))),
            u.int_in_range(1..=u8::MAX)?,
            u.int_in_range(1..=u8::MAX)?,
            u.arbitrary()?,
        )
        .map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

/// The valid parameters, as a proptest strategy (see the `arbitrary::Arbitrary` impl).
#[cfg(feature = "arbitrary")]
impl<G: Gas> proptest::arbitrary::Arbitrary for FeeParams<G> {
    type Parameters = ();
    type Strategy = proptest::strategy::BoxedStrategy<Self>;

    fn arbitrary_with((): ()) -> Self::Strategy {
        use proptest::prelude::*;

        fn dimension(index: usize) -> BoxedStrategy<(u64, u64, u64, u128)> {
            let minimum = MIN_MAX_TX_GAS.get(index).copied().unwrap_or(u64::MAX);
            let forced_minimum = MIN_MAX_FORCED_TX_GAS
                .get(index)
                .copied()
                .unwrap_or(u64::MAX);
            let cap = MAX_MIN_BASE_FEE_PER_GAS
                .get(index)
                .map_or(1, |amount| amount.0);
            (minimum..=u64::MAX)
                .prop_flat_map(move |limit| {
                    (Just(limit), minimum..=limit).prop_flat_map(move |(limit, max_tx)| {
                        (Just(limit), Just(max_tx), forced_minimum..=max_tx, 1..=cap)
                    })
                })
                .boxed()
        }
        (
            [dimension(0), dimension(1)],
            1..=u8::MAX,
            1..=u8::MAX,
            0..=100u8,
        )
            .prop_filter_map("valid fee parameters", |(dimensions, d, e, burn)| {
                Self::new(
                    G::from(dimensions.map(|d| d.0)),
                    G::from(dimensions.map(|d| d.1)),
                    G::from(dimensions.map(|d| d.2)),
                    <G::Price>::from(dimensions.map(|d| Amount::new(d.3))),
                    d,
                    e,
                    Percent::new(burn)?,
                )
                .ok()
            })
            .boxed()
    }
}
