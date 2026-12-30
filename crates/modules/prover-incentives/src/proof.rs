//! Processing an aggregated proof ([`ProverIncentives::process_proof`]; upstream
//! `process_proof`, without its admin upgrades).

use selendra_bank::{BankError, TokenHolder};
use selendra_chain_state::ChainStateModule;
use selendra_interface::common::SlotNumber;
use selendra_interface::zk::aggregated_proof::{AggregateProofVerifier, SerializedAggregatedProof};
use selendra_interface::zk::{CodeCommitmentTrait, ZkVerifier, Zkvm};
use selendra_modules_api::capabilities::SpecAggregatedProofPublicData;
use selendra_modules_api::{Amount, EventEmitter, Gas, GasArray, OperatingMode, Spec, TxState};
use selendra_state::Storage;

use crate::{Event, ProverIncentives, ProverIncentivesError, sel};

/// The fixed gas a proof's verification is charged (upstream's value; Phase 12 calibrates it).
pub const FIXED_GAS_TO_CHARGE_PER_PROOF: [u64; 2] = [100; 2];

/// The gas a proof's verification is charged per byte of the proof (upstream's value; Phase 12
/// calibrates it).
pub const GAS_TO_CHARGE_PER_PROOF_BYTE: [u64; 2] = [1; 2];

/// The gas a proof's meter must hold beyond the verification charge for the proof to be
/// processed: it covers every state access of the processing, the reads of the checks and the
/// writes of the worst outcome (slash, penalty or reward), so that a prover cannot escape a slash
/// by sending too little gas. It is only required, not charged: the outcome is charged what it
/// uses. Phase 12 calibrates it.
pub const GAS_TO_COVER_PROOF_OUTCOME: [u64; 2] = [30_000; 2];

impl<S: Spec> ProverIncentives<S> {
    /// Processes `proof`, submitted by `prover`, and returns its public data. In order:
    /// 1. the mode must be Zk, the meter must cover the verification charge and
    ///    [`GAS_TO_COVER_PROOF_OUTCOME`], and `prover` be bonded at least the minimum;
    /// 2. `prover` must be one of the `rewarded_addresses` the public data claims (the prover
    ///    service lists its own address), so that a proof copied from DA is useless to the
    ///    copier and costs no verification. Then the verification is charged and done with
    ///    chain-state's outer commitment, which proves that list;
    /// 3. the public data must be of this chain: its origin is the genesis root, its inner
    ///    program chain-state's, its slots in order, and the roots and DA hashes of its slots
    ///    chain-state's;
    /// 4. the prover is paid what the reward pool took in during the slots of the proof that no
    ///    earlier proof was paid for. A proof may not skip slots: its initial slot is at most one
    ///    after the last rewarded slot.
    ///
    /// A proof whose public data does not decode, that fails the verification or (3), slashes:
    /// the bond is burned and the prover unregistered. One whose slots cannot be checked yet (the state after the final slot is
    /// past the visible slot, or the initial slot is 0) is only refused: an honest proof may
    /// reach the chain before its slots are visible. So is one that does not list `prover`, or
    /// that skips slots. One with no unpaid slot burns the proving penalty.
    ///
    /// # Errors
    /// The proof is not accepted. [`ProverIncentivesError::Slashed`] and
    /// [`ProverIncentivesError::Penalized`] have written state that the caller must keep; after
    /// any other the caller reverts.
    pub fn process_proof<ST: TxState<S>>(
        &mut self,
        chain_state: &ChainStateModule<S>,
        proof: &SerializedAggregatedProof,
        prover: &S::Address,
        operating_mode: OperatingMode,
        state: &mut ST,
    ) -> Result<SpecAggregatedProofPublicData<S>, ProverIncentivesError> {
        if operating_mode != OperatingMode::Zk {
            return Err(ProverIncentivesError::NotZkMode);
        }
        // A length above `u64::MAX` is refused here.
        let len = u64::try_from(proof.raw_aggregated_proof.len()).unwrap_or(u64::MAX);
        check_outcome_covered::<S, ST>(len, state)?;
        let bond =
            self.bond_of(prover, state)?
                .ok_or_else(|| ProverIncentivesError::NotRegistered {
                    prover: prover.to_string(),
                })?;
        let minimum_bond = self.minimum_bond(state)?;
        if bond < minimum_bond {
            return Err(ProverIncentivesError::BondTooSmall {
                amount: bond,
                minimum_bond,
            });
        }

        // The claimed public data, before the verification. Data that does not decode would
        // fail the verification too: it slashes the same way, without it.
        let claimed = <<S::OuterZkvm as Zkvm>::Verifier as ZkVerifier>::extract_public_data::<
            SpecAggregatedProofPublicData<S>,
        >(&proof.clone().to_serialized_zk_proof());
        let Ok(claimed) = claimed else {
            return Err(self.slash(prover, bond, "the proof does not verify", state)?);
        };
        // Refused, not slashed: a copy of an honest prover's proof. A forged list fails the
        // verification below.
        if !claimed.rewarded_addresses.contains(prover) {
            return Err(ProverIncentivesError::ProverNotRewarded {
                prover: prover.to_string(),
            });
        }

        state
            .metered()
            .charge_linear(
                S::Gas::from(FIXED_GAS_TO_CHARGE_PER_PROOF),
                S::Gas::from(GAS_TO_CHARGE_PER_PROOF_BYTE),
                len,
            )
            .map_err(ProverIncentivesError::state)?;

        let outer = chain_state
            .outer_code_commitment(state)
            .ok_or_else(|| unset("the outer code commitment"))?;
        let verified = AggregateProofVerifier::<<S::OuterZkvm as Zkvm>::Verifier>::new(outer)
            .verify::<S::Address, S::Da, <S::Storage as Storage>::Root>(proof);
        let Ok(public_data) = verified else {
            return Err(self.slash(prover, bond, "the proof does not verify", state)?);
        };
        if let Some(reason) = check_outputs(chain_state, &public_data, state)? {
            return Err(self.slash(prover, bond, reason, state)?);
        }

        let (initial, end) = (
            public_data.initial_slot_number,
            public_data.final_slot_number,
        );
        self.reward(prover, bond, initial, end, state)?;
        Ok(public_data)
    }

    /// Burns the whole bond of `prover` and unregisters it. Returns the error to report: the
    /// state changes are kept with it.
    ///
    /// # Errors
    /// The count is corrupt, or the burn or a state access failed.
    fn slash<ST: TxState<S>>(
        &mut self,
        prover: &S::Address,
        bond: Amount,
        reason: &str,
        state: &mut ST,
    ) -> Result<ProverIncentivesError, ProverIncentivesError> {
        let count = self
            .bonded_prover_count(state)?
            .checked_sub(1)
            .ok_or(ProverIncentivesError::ProverCountUnderflow)?;
        let account = self.account();
        self.bank
            .burn_from(account, sel(bond), state)
            .map_err(ProverIncentivesError::from_bank)?;
        self.bonded_provers
            .delete(prover, state)
            .map_err(ProverIncentivesError::state)?;
        self.bonded_prover_count
            .set(&count, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(
            state,
            Event::ProverSlashed {
                prover: *prover,
                amount: bond,
            },
        )
        .map_err(ProverIncentivesError::state)?;
        Ok(ProverIncentivesError::Slashed {
            reason: reason.to_owned(),
        })
    }

    /// Pays `prover` for the slots from `initial` to `end` that no earlier proof was paid for,
    /// or, with no such slot, burns the proving penalty from its bond. A proof that would skip
    /// unrewarded slots is refused: nobody could claim their income afterwards. `end` is below the
    /// visible slot, so its income is recorded.
    ///
    /// # Errors
    /// [`ProverIncentivesError::Penalized`] (the state changes are kept), or the reward cannot be
    /// computed or paid, or a state access failed.
    fn reward<ST: TxState<S>>(
        &mut self,
        prover: &S::Address,
        bond: Amount,
        initial: SlotNumber,
        end: SlotNumber,
        state: &mut ST,
    ) -> Result<(), ProverIncentivesError> {
        let next = self.last_claimed_reward(state)?.saturating_add(1);
        if initial > next {
            return Err(ProverIncentivesError::SlotsSkipped { initial, next });
        }
        let start = initial.max(next);
        if start > end {
            return Err(self.penalize(prover, bond, end, state)?);
        }
        let failed = |message: &str| ProverIncentivesError::Reward {
            message: message.to_owned(),
        };
        let through_end = self
            .income_through(end, state)?
            .ok_or_else(|| failed("the income of the final slot is not recorded"))?;
        // `start` is at least 1: `initial` is.
        let before = SlotNumber::new(start.get().saturating_sub(1));
        let before_start = self
            .income_through(before, state)?
            .ok_or_else(|| failed("the income before the first slot is not recorded"))?;
        let reward = through_end
            .checked_sub(before_start)
            .ok_or_else(|| failed("the recorded income decreases"))?;
        // No second burn: the base fee's was at settlement.
        let pool = self.reward_pool();
        self.bank
            .transfer_from(pool, TokenHolder::User(*prover), sel(reward), state)
            .map_err(|error| match error {
                BankError::State { message } => ProverIncentivesError::State { message },
                other => failed(&other.to_string()),
            })?;
        self.last_claimed_reward
            .set(&end, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(
            state,
            Event::ProverRewarded {
                prover: *prover,
                amount: reward,
                start,
                r#final: end,
            },
        )
        .map_err(ProverIncentivesError::state)
    }

    /// Burns the proving penalty from the bond of `prover`, which stays registered even below
    /// the minimum. Returns the error to report: the state changes are kept with it.
    ///
    /// # Errors
    /// The penalty is not set or above the bond (genesis keeps it at most the minimum bond), or
    /// the burn or a state access failed.
    fn penalize<ST: TxState<S>>(
        &mut self,
        prover: &S::Address,
        bond: Amount,
        end: SlotNumber,
        state: &mut ST,
    ) -> Result<ProverIncentivesError, ProverIncentivesError> {
        let penalty = self
            .proving_penalty
            .get(state)
            .map_err(ProverIncentivesError::state)?
            .ok_or_else(|| unset("the proving penalty"))?;
        let left = bond
            .checked_sub(penalty)
            .ok_or_else(|| ProverIncentivesError::Reward {
                message: "the bond is below the proving penalty".to_owned(),
            })?;
        let account = self.account();
        self.bank
            .burn_from(account, sel(penalty), state)
            .map_err(ProverIncentivesError::from_bank)?;
        self.bonded_provers
            .set(prover, &left, state)
            .map_err(ProverIncentivesError::state)?;
        self.emit_event(
            state,
            Event::ProverPenalized {
                prover: *prover,
                amount: penalty,
            },
        )
        .map_err(ProverIncentivesError::state)?;
        Ok(ProverIncentivesError::Penalized { end })
    }
}

/// Refuses a proof of `len` bytes unless the meter's gas and funds cover its verification charge
/// and [`GAS_TO_COVER_PROOF_OUTCOME`].
fn check_outcome_covered<S: Spec, ST: TxState<S>>(
    len: u64,
    state: &mut ST,
) -> Result<(), ProverIncentivesError> {
    let required = S::Gas::from(GAS_TO_CHARGE_PER_PROOF_BYTE)
        .checked_scalar_product(len)
        .and_then(|gas| gas.checked_combine(S::Gas::from(FIXED_GAS_TO_CHARGE_PER_PROOF)))
        .and_then(|gas| gas.checked_combine(S::Gas::from(GAS_TO_COVER_PROOF_OUTCOME)));
    let covered = required.is_some_and(|required| {
        let funds = state.remaining_funds().is_none_or(|funds| {
            required
                .checked_value(state.gas_price())
                .is_some_and(|value| value <= funds)
        });
        funds && state.remaining_gas().checked_sub(required).is_some()
    });
    if covered {
        Ok(())
    } else {
        Err(ProverIncentivesError::OutcomeNotCovered)
    }
}

/// Compares the public data with chain-state: `Some` says what is wrong, which slashes. Every
/// slot read is at or below the visible slot (D4).
///
/// # Errors
/// The slots cannot be checked yet ([`ProverIncentivesError::SlotsNotVisible`]), a value is
/// missing, or a state access failed. None of these slashes.
fn check_outputs<S: Spec, ST: TxState<S>>(
    chain_state: &ChainStateModule<S>,
    public_data: &SpecAggregatedProofPublicData<S>,
    state: &mut ST,
) -> Result<Option<&'static str>, ProverIncentivesError> {
    // Failed reads are `None` here too: the poisoned phase is reverted whatever is reported.
    let genesis_root = chain_state
        .genesis_root(state)
        .ok_or_else(|| unset("the genesis root"))?;
    if public_data.origin_state_root != genesis_root {
        return Ok(Some("the origin state root is not the genesis root"));
    }
    let inner = chain_state
        .inner_code_commitment(state)
        .ok_or_else(|| unset("the inner code commitment"))?;
    if public_data.inner_vkey_hash != inner.to_hash() {
        return Ok(Some("the inner program is not this chain's"));
    }
    let (initial, end) = (
        public_data.initial_slot_number,
        public_data.final_slot_number,
    );
    if initial > end {
        return Ok(Some("the initial slot is after the final slot"));
    }

    // Refused, not slashed: a manager's departure from upstream, which slashes here.
    let visible = state.current_visible_slot_number().as_true();
    let after_end = match end.get().checked_add(1).map(SlotNumber::new) {
        Some(after_end) if after_end <= visible && initial != SlotNumber::GENESIS => after_end,
        _ => {
            return Err(ProverIncentivesError::SlotsNotVisible {
                initial,
                end,
                visible,
            });
        }
    };

    let root = |slot, state: &mut ST| {
        chain_state
            .visible_slot_root(slot, state)
            .map_err(ProverIncentivesError::state)?
            .ok_or_else(|| unset("a slot's state root"))
    };
    let hash = |slot, state: &mut ST| {
        chain_state
            .visible_slot_hash(slot, state)
            .map_err(ProverIncentivesError::state)?
            .ok_or_else(|| unset("a slot's DA hash"))
    };
    if public_data.initial_state_root != root(initial, state)? {
        return Ok(Some("the initial state root is wrong"));
    }
    if public_data.initial_slot_hash != hash(initial, state)? {
        return Ok(Some("the initial slot hash is wrong"));
    }
    if public_data.final_slot_hash != hash(end, state)? {
        return Ok(Some("the final slot hash is wrong"));
    }
    if public_data.final_state_root != root(after_end, state)? {
        return Ok(Some("the final state root is wrong"));
    }
    Ok(None)
}

fn unset(item: &str) -> ProverIncentivesError {
    ProverIncentivesError::Unset {
        item: item.to_owned(),
    }
}
