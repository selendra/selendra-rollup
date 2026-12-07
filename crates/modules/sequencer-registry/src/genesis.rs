//! The registry's genesis: the first sequencer and the minimum bond ([`SequencerRegistryConfig`]).

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_bank::TokenHolder;
use selendra_modules_api::{Amount, ConsensusType, GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::{
    BalanceState, DaAddress, KnownSequencer, SequencerRegistry, SequencerRegistryError, sel,
};

/// The registry's genesis configuration (strict JSON: unknown fields are rejected).
///
/// The first sequencer registers at genesis, bonding `seq_bond` SEL of `seq_rollup_address`'s
/// (the bank's genesis must have given it that much: the bank comes first in the runtime). The
/// DA address needs no binding to a blob here: the operator chose it.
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
#[schemars(bound = "S: Spec", rename = "SequencerRegistryConfig")]
pub struct SequencerRegistryConfig<S: Spec> {
    /// The rollup address of the first sequencer.
    pub seq_rollup_address: S::Address,
    /// Its DA address.
    pub seq_da_address: DaAddress<S>,
    /// Its bond: at least `minimum_bond` (upstream wrote the minimum after registering, so the
    /// genesis sequencer skipped it).
    pub seq_bond: Amount,
    /// The least a sequencer bonds when it registers: at least 1 (`MinimumBondZero`).
    pub minimum_bond: Amount,
    /// Whether the first sequencer is the preferred one: its batches are processed first in a
    /// block, so it can guarantee soft-confirmation time.
    pub is_preferred_sequencer: bool,
}

impl<S: Spec> SequencerRegistry<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &SequencerRegistryConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        // A zero minimum would let `Register { amount: 0 }` make an active sequencer with no
        // stake.
        if config.minimum_bond == Amount::ZERO {
            Err(SequencerRegistryError::MinimumBondZero)?;
        }
        if config.seq_bond < config.minimum_bond {
            Err(SequencerRegistryError::BondTooSmall {
                amount: config.seq_bond,
                minimum_bond: config.minimum_bond,
            })?;
        }
        let registry = self.account();
        self.bank
            .transfer_from(
                TokenHolder::User(config.seq_rollup_address),
                registry,
                sel(config.seq_bond),
                state,
            )
            .map_err(SequencerRegistryError::from_bank)?;
        self.known_sequencers.set(
            &config.seq_da_address,
            &KnownSequencer {
                address: config.seq_rollup_address,
                balance: config.seq_bond,
                balance_state: BalanceState::Active,
            },
            state,
        )?;
        self.minimum_bond.set(&config.minimum_bond, state)?;
        if config.is_preferred_sequencer {
            self.preferred_sequencer
                .set(&config.seq_da_address, state)?;
        }
        Ok(())
    }
}
