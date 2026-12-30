//! The module's genesis: the minimum bond, the proving penalty and the first provers ([`ProverIncentivesConfig`]).

use std::collections::BTreeSet;

use selendra_bank::TokenHolder;
use selendra_modules_api::{Amount, GenesisState, Spec};
use serde::{Deserialize, Serialize};

use crate::{ProverIncentives, ProverIncentivesError, sel};

/// The module's genesis configuration (strict JSON: unknown fields are rejected). There is no
/// admin (upstream's admin upgrades are not ported).
///
/// Not a consensus type: genesis writes the state it describes, and the list is checked here
/// (like the bank's configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "ProverIncentivesConfig")]
pub struct ProverIncentivesConfig<S: Spec> {
    /// The least a prover bonds when it registers: at least 1 (`MinimumBondZero`).
    pub minimum_bond: Amount,
    /// The provers bonded from the start, each with its bond (at least the minimum, each address
    /// once). The bank's genesis must have given each that much: the bank comes first in the
    /// runtime. None is allowed: the chain starts in Operator mode (upstream required one).
    pub initial_provers: Vec<(S::Address, Amount)>,
    /// What is burned from the bond of a prover whose proof covers no unrewarded slot: at most
    /// the minimum bond (`ProvingPenaltyAboveMinimumBond`).
    pub proving_penalty: Amount,
}

impl<S: Spec> ProverIncentives<S> {
    pub(crate) fn init_module(
        &mut self,
        config: &ProverIncentivesConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        // Every rule first, before any write. A zero minimum would let `Register { amount: 0 }`
        // make a prover with no bond.
        if config.minimum_bond == Amount::ZERO {
            Err(ProverIncentivesError::MinimumBondZero)?;
        }
        if config.proving_penalty > config.minimum_bond {
            Err(ProverIncentivesError::ProvingPenaltyAboveMinimumBond {
                proving_penalty: config.proving_penalty,
                minimum_bond: config.minimum_bond,
            })?;
        }
        let mut seen = BTreeSet::new();
        for (prover, bond) in &config.initial_provers {
            if *bond < config.minimum_bond {
                Err(ProverIncentivesError::BondTooSmall {
                    amount: *bond,
                    minimum_bond: config.minimum_bond,
                })?;
            }
            if !seen.insert(*prover) {
                Err(ProverIncentivesError::DuplicateProver {
                    prover: prover.to_string(),
                })?;
            }
        }
        let count = u32::try_from(config.initial_provers.len())
            .map_err(|_| ProverIncentivesError::ProverCountOverflow)?;

        let account = self.account();
        for (prover, bond) in &config.initial_provers {
            self.bank
                .transfer_from(TokenHolder::User(*prover), account, sel(*bond), state)
                .map_err(ProverIncentivesError::from_bank)?;
            self.bonded_provers.set(prover, bond, state)?;
        }
        self.bonded_prover_count.set(&count, state)?;
        self.minimum_bond.set(&config.minimum_bond, state)?;
        self.proving_penalty.set(&config.proving_penalty, state)?;
        Ok(())
    }
}
