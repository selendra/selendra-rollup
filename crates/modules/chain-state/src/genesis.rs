//! The module's genesis: the chain ID and the code commitments ([`ChainStateConfig`]), and the
//! block time and slot 0's DA time.

use selendra_interface::common::{RollupHeight, SlotNumber, deserialize_object_only};
use selendra_interface::da::{BlockHeaderTrait, DaSpec};
use selendra_interface::zk::{CodeCommitmentFor, CodeCommitmentTrait};
use selendra_modules_api::{GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::kernel::unix_seconds;
use crate::{ChainStateError, ChainStateModule};

/// The largest chain ID genesis accepts: the EVM's bound (`selendra_evm::MAX_CHAIN_ID`, the
/// largest EIP-155-safe ID). The runtime's genesis checks that the two IDs are equal.
pub const MAX_CHAIN_ID: u64 = 4_503_599_627_370_476;

/// The module's genesis configuration. JSON: an object with exactly these fields (no unknown
/// fields, no array form).
///
/// Not a consensus type: genesis writes the state it describes.
///
/// Each code commitment's JSON is the zkVM's own, which the schema gives as a string (the
/// mock's: `"0x…"`, 64 hex digits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(bound = "")]
#[schemars(bound = "S: Spec", rename = "ChainStateConfig", deny_unknown_fields)]
pub struct ChainStateConfig<S: Spec> {
    /// The chain ID, in `1..=`[`MAX_CHAIN_ID`].
    pub chain_id: u64,
    /// The commitment of the inner zkVM program.
    #[schemars(with = "String")]
    pub inner_code_commitment: CodeCommitmentFor<S::InnerZkvm>,
    /// The commitment of the outer zkVM program.
    #[schemars(with = "String")]
    pub outer_code_commitment: CodeCommitmentFor<S::OuterZkvm>,
}

/// The fields of [`ChainStateConfig`], for its strict JSON decoding.
#[derive(Deserialize)]
#[serde(bound = "", deny_unknown_fields, rename = "ChainStateConfig")]
struct ChainStateConfigFields<S: Spec> {
    chain_id: u64,
    inner_code_commitment: CodeCommitmentFor<S::InnerZkvm>,
    outer_code_commitment: CodeCommitmentFor<S::OuterZkvm>,
}

/// JSON: an object only (the derive also accepts an array of the fields).
impl<'de, S: Spec> Deserialize<'de> for ChainStateConfig<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ChainStateConfigFields::<S> {
            chain_id,
            inner_code_commitment,
            outer_code_commitment,
        } = deserialize_object_only(deserializer)?;
        Ok(Self {
            chain_id,
            inner_code_commitment,
            outer_code_commitment,
        })
    }
}

impl<S: Spec> ChainStateModule<S> {
    pub(crate) fn init_module(
        &mut self,
        header: &<S::Da as DaSpec>::BlockHeader,
        config: &ChainStateConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        if !(1..=MAX_CHAIN_ID).contains(&config.chain_id) {
            Err(ChainStateError::ChainIdOutOfRange {
                chain_id: config.chain_id,
                max: MAX_CHAIN_ID,
            })?;
        }
        // What the first block reads (`fee_params`' genesis has run: this module holds it).
        self.fee_params.params_at(RollupHeight::GENESIS, state)?;
        self.fee_params.initial_base_fee_per_gas(state)?;

        self.chain_id.set(&config.chain_id, state)?;
        self.inner_code_commitment
            .set(&config.inner_code_commitment.to_hash(), state)?;
        self.outer_code_commitment
            .set(&config.outer_code_commitment.to_hash(), state)?;
        let time = unix_seconds(header.time());
        // Visible slot 0's time floor.
        self.slot_da_times.set(&SlotNumber::GENESIS, &time, state)?;
        self.block_time.set(&time, state)?;
        Ok(())
    }
}
