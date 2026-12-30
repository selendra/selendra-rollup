//! [`ProofProcessor`]: processing the aggregated proofs submitted to the rollup.

use selendra_interface::common::SlotNumber;
use selendra_interface::stf::{ExecutionContext, InvalidProofError};
use selendra_interface::zk::aggregated_proof::{
    AggregatedProofPublicData, SerializedAggregatedProof,
};
use selendra_state::Storage;

use crate::{InfallibleStateAccessor, OperatingMode, Spec, TxState};

/// The public data of an aggregated proof of a spec's rollup.
pub type SpecAggregatedProofPublicData<S> = AggregatedProofPublicData<
    <S as Spec>::Address,
    <S as Spec>::Da,
    <<S as Spec>::Storage as Storage>::Root,
>;

/// Processes the proofs the state transition function receives, and pays the prover; and keeps
/// the per-slot record the rewards are computed from.
///
/// Coupled with the [`GasEnforcer`](super::GasEnforcer): it pays the prover out of the gas
/// fees. Only aggregated zk proofs: upstream's attestations and challenges (optimistic mode)
/// are not ported.
pub trait ProofProcessor<S: Spec> {
    /// Processes `proof`, submitted by `prover_address` while the rollup is in
    /// `operating_mode` (only Zk accepts proofs): verifies it, records it and rewards the
    /// prover. Returns its public data and the proof.
    ///
    /// # Errors
    /// The proof is invalid or a precondition does not hold ([`InvalidProofError`]; some
    /// errors slash or penalize the prover, whose state changes are then kept).
    fn process_aggregated_proof<ST: TxState<S>>(
        &mut self,
        proof: SerializedAggregatedProof,
        prover_address: &S::Address,
        operating_mode: OperatingMode,
        execution_context: ExecutionContext,
        state: &mut ST,
    ) -> Result<(SpecAggregatedProofPublicData<S>, SerializedAggregatedProof), InvalidProofError>;

    /// Records what the reward pool has taken in by the end of `slot`, the true slot. The state
    /// transition function calls it once per DA slot, after everything the slot runs.
    ///
    /// # Errors
    /// A state access failed; nothing is written then.
    fn record_slot_income<A: InfallibleStateAccessor>(
        &mut self,
        slot: SlotNumber,
        state: &mut A,
    ) -> anyhow::Result<()>;
}

impl<S: Spec, T: ProofProcessor<S> + ?Sized> ProofProcessor<S> for &mut T {
    fn process_aggregated_proof<ST: TxState<S>>(
        &mut self,
        proof: SerializedAggregatedProof,
        prover_address: &S::Address,
        operating_mode: OperatingMode,
        execution_context: ExecutionContext,
        state: &mut ST,
    ) -> Result<(SpecAggregatedProofPublicData<S>, SerializedAggregatedProof), InvalidProofError>
    {
        (**self).process_aggregated_proof(
            proof,
            prover_address,
            operating_mode,
            execution_context,
            state,
        )
    }

    fn record_slot_income<A: InfallibleStateAccessor>(
        &mut self,
        slot: SlotNumber,
        state: &mut A,
    ) -> anyhow::Result<()> {
        (**self).record_slot_income(slot, state)
    }
}
