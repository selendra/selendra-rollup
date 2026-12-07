//! The module's genesis: the first parameters and the initial base fee.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_governance::Scheduled;
use selendra_modules_api::{Amount, ConsensusType, GAS_DIMENSIONS, Gas, GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::{FeeParams, FeeParamsError, FeeParamsModule};

/// The module's genesis configuration (strict JSON: unknown fields are rejected, the
/// parameters are validated as they are decoded).
///
/// Besides the first parameters, the initial base fee: Phase 8's first `BlockGasInfo` has it.
/// Per dimension it is at least the parameters' `min_base_fee_per_gas` (genesis rule 7).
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
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "FeeParamsConfig")]
pub struct FeeParamsConfig<S: Spec> {
    /// The parameters in effect from the first block.
    pub params: FeeParams<S::Gas>,
    /// The base fee per unit of gas of the first block.
    pub initial_base_fee_per_gas: <S::Gas as Gas>::Price,
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Spec> arbitrary::Arbitrary<'a> for FeeParamsConfig<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let params: FeeParams<S::Gas> = u.arbitrary()?;
        let floor: [Amount; GAS_DIMENSIONS] = params.min_base_fee_per_gas().into();
        let fees = [
            Amount::new(u.int_in_range(floor[0].0..=u128::MAX)?),
            Amount::new(u.int_in_range(floor[1].0..=u128::MAX)?),
        ];
        Ok(Self {
            params,
            initial_base_fee_per_gas: <S::Gas as Gas>::Price::from(fees),
        })
    }
}

impl<S: Spec> FeeParamsModule<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &FeeParamsConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        let initial: [Amount; GAS_DIMENSIONS] = config.initial_base_fee_per_gas.into();
        let floor: [Amount; GAS_DIMENSIONS] = config.params.min_base_fee_per_gas().into();
        for (index, (initial, floor)) in initial.into_iter().zip(floor).enumerate() {
            if initial < floor {
                Err(FeeParamsError::InitialBaseFeeBelowFloor {
                    dimension: u8::try_from(index).unwrap_or(u8::MAX),
                    initial_base_fee_per_gas: initial,
                    min_base_fee_per_gas: floor,
                })?;
            }
        }
        self.params
            .set(&Scheduled::new(config.params.clone()), state)?;
        self.initial_base_fee_per_gas
            .set(&config.initial_base_fee_per_gas, state)?;
        Ok(())
    }
}
