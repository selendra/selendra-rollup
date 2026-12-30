//! A proof blob of a registered sequencer (Phase 8 S11b): its proof is processed on a scratchpad
//! of its own, paid for by the sequencer from its own SEL balance.
//!
//! # A proof
//! In this order, at one gas price (the block's base fee):
//! 1. the slot's remaining gas must cover [`MAX_SEQUENCER_EXEC_GAS_PER_TX`], else the proof is
//!    ignored ([`ProofOutcome::Ignored`]) and its escrow returned whole;
//! 2. the fixed settlement charge and the decoding of the [`ProofBlob`], on a pre-execution meter
//!    funded by the escrow, and the fee reservation of `max_fee` from the sequencer's rollup
//!    address. A failure reverts them and **penalizes** the sequencer: it pays the
//!    pre-execution gas from the escrow;
//! 3. the processing ([`ProofProcessor`]), on a meter built on the reservation which is charged
//!    the pre-execution gas first (if refused, the proof is not processed and the sequencer is
//!    penalized what the meter cannot take);
//! 4. the settlement, which refunds the tip to the payer, then the commit.
//!
//! The pre-execution gas of a processed proof is paid by the reservation, so the escrow is
//! returned whole, less any penalty.
//!
//! The processing's writes are kept when it succeeds, and when it slashes or penalizes the
//! prover; any other error reverts them. The gas used is settled in every case. An invalid
//! proof's receipt keeps its bytes, unless a precondition failed before it was verified.
//!
//! An error of the settlement or of the penalty's payment (D8) drops the writes: the outcome is
//! [`InvalidProofError::StateAccess`] and the sequencer is not penalized.
//!
//! Every proof blob has one [`ProofReceipt`], in blob order.
//!
//! [`ProofProcessor`]: selendra_modules_api::capabilities::ProofProcessor

use selendra_interface::da::DaSpec;
use selendra_interface::stf::{
    InvalidProofError, ProofOutcome, ProofReceipt, ProofReceiptContents,
};
use selendra_interface::zk::aggregated_proof::SerializedAggregatedProof;
use selendra_modules_api::capabilities::{
    GasEnforcer, GasReservation, ProofProcessor, Rewards, TipTo,
};
use selendra_modules_api::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use selendra_modules_api::{
    Amount, BasicGasMeter, BlockState, Gas, GasArray, GasMeter, MAX_SEQUENCER_EXEC_GAS_PER_TX,
    MeteredBorshDeserialize, PreExecWorkingSet, ProofBlob, ProofType, Runtime, SlotGasMeter, Spec,
    WorkingSet,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};
use selendra_state::{StateCheckpoint, Storage, TxScratchpad};

use crate::batch::{BlockEnv, settle};

/// A proof blob's receipt.
pub(crate) type Receipt<S> = ProofReceipt<
    <S as Spec>::Address,
    <S as Spec>::Da,
    <<S as Spec>::Storage as Storage>::Root,
    <S as Spec>::Gas,
    <<S as Spec>::Gas as Gas>::Price,
>;

type Outcome<S> =
    ProofOutcome<<S as Spec>::Address, <S as Spec>::Da, <<S as Spec>::Storage as Storage>::Root>;

/// A selected proof blob.
pub(crate) struct Proof<'a, S: Spec> {
    /// The blob's bytes: the borsh of a [`ProofBlob`].
    pub bytes: &'a [u8],
    /// The hash of the DA blob.
    pub id: [u8; 32],
    /// The sequencer's DA address.
    pub da_address: <S::Da as DaSpec>::Address,
    /// Its rollup address, taken at blob selection (D6): the prover, and the fees' payer.
    pub rollup_address: S::Address,
    /// What blob selection escrowed from its stake.
    pub escrow: Amount,
}

/// What processing a proof did.
struct Processed<S: Spec> {
    outcome: Outcome<S>,
    /// What the slot is charged.
    gas_used: S::Gas,
    /// What the sequencer paid from the escrow.
    penalty: Amount,
}

/// Runs a proof blob (the [module docs](self)) and returns its escrow.
pub(crate) fn apply_proof<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    proof: Proof<'_, S>,
    slot_gas: &mut SlotGasMeter<S>,
    mut checkpoint: StateCheckpoint<S::Storage>,
) -> (Receipt<S>, StateCheckpoint<S::Storage>) {
    let remaining = slot_gas.remaining_slot_gas(&proof.da_address);
    let mut processed = Processed {
        outcome: ProofOutcome::Ignored,
        gas_used: S::Gas::ZEROED,
        penalty: Amount::ZERO,
    };
    if remaining
        .checked_sub(S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX))
        .is_some()
    {
        (processed, checkpoint) = process(runtime, env, &proof, remaining, checkpoint);
    }

    // A proof's meters are bounded by the slot's remaining gas, so this cannot be refused.
    if let Err(_error) = slot_gas.charge_gas(processed.gas_used, &proof.da_address) {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "the slot's gas meter refused a charge");
    }
    // A failure keeps the escrow in the bank's account (D8).
    let returned = runtime.gas_enforcer().return_escrowed_funds_to_sequencer(
        proof.escrow,
        Rewards::new(Amount::ZERO, processed.penalty),
        &proof.da_address,
        &mut BlockState::<S>::new(&mut checkpoint),
    );
    if let Err(_error) = returned {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "the escrow of a proof was not returned");
    }

    let receipt = Receipt::<S> {
        blob_hash: proof.id,
        outcome: processed.outcome,
        gas_used: processed.gas_used,
        gas_price: env.price,
    };
    (receipt, checkpoint)
}

/// An invalid proof whose bytes the receipt does not keep.
fn refused<S: Spec>(reason: String) -> Outcome<S> {
    ProofOutcome::Invalid(InvalidProofError::PreconditionNotMet(reason), None)
}

/// Pays for and processes a proof whose slot takes it; `remaining` is the slot's gas left for
/// the sequencer.
fn process<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    proof: &Proof<'_, S>,
    remaining: S::Gas,
    checkpoint: StateCheckpoint<S::Storage>,
) -> (Processed<S>, StateCheckpoint<S::Storage>) {
    let meter = BasicGasMeter::<S>::new_with_funds_and_gas(
        proof.escrow,
        S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX),
        env.price,
    );
    let mut pre_exec = PreExecWorkingSet::new(TxScratchpad::new(checkpoint), meter);
    let checked = check(runtime, env, proof, &mut pre_exec);
    let finalized = pre_exec.finalize(checked.as_ref().map(|_| ()).map_err(|_| ()));
    let pre_exec_gas = finalized.meter.gas_used();
    // At most the funds: the meter refuses a charge it cannot pay.
    let pre_exec_value = pre_exec_gas
        .checked_value(env.price)
        .map_or(proof.escrow, |value| value.min(proof.escrow));
    let checked = match (checked, finalized.outcome) {
        (Ok(checked), PhaseOutcome::Committed) => Ok(checked),
        // A failed access the checks did not report: their writes, the reservation's too, are
        // dropped.
        (Ok(_), PhaseOutcome::Reverted(reason)) => Err(match reason {
            RevertReason::Poisoned(error) => error.to_string(),
            RevertReason::Module(()) => "a pre-execution check failed".to_owned(),
        }),
        (Err(reason), _) => Err(reason),
    };
    let mut scratchpad = finalized.scratchpad;
    let (aggregated_proof, tx, reservation) = match checked {
        Ok(checked) => checked,
        Err(reason) => {
            let paid = runtime.gas_enforcer().reward_prover_from_sequencer_balance(
                pre_exec_value,
                &proof.rollup_address,
                env.mode,
                &mut scratchpad,
            );
            let (outcome, penalty, checkpoint) = match paid {
                Ok(()) => (refused::<S>(reason), pre_exec_value, scratchpad.commit()),
                Err(error) => (
                    ProofOutcome::Invalid(InvalidProofError::StateAccess(error.to_string()), None),
                    Amount::ZERO,
                    scratchpad.revert(),
                ),
            };
            let processed = Processed {
                outcome,
                gas_used: pre_exec_gas,
                penalty,
            };
            return (processed, checkpoint);
        }
    };

    let mut meter = tx.gas_meter(&reservation, remaining);
    let charged = meter.charge_gas(pre_exec_gas);
    let charge_refused = charged.as_ref().err().map(ToString::to_string);
    // What the sequencer pays from the escrow: what the refused meter cannot take.
    let penalty = if charge_refused.is_some() {
        // Within `pre_exec_gas`, whose value is computable.
        let taken = meter.charge_up_to(pre_exec_gas).checked_value(env.price);
        pre_exec_value.saturating_sub(taken.unwrap_or(Amount::ZERO))
    } else {
        Amount::ZERO
    };
    let mut state = WorkingSet::new(scratchpad, meter);
    let result = match charge_refused.clone() {
        None => runtime.proof_processor().process_aggregated_proof(
            aggregated_proof.clone(),
            &proof.rollup_address,
            env.mode,
            env.execution_context,
            &mut state,
        ),
        Some(refused) => Err(InvalidProofError::PreconditionNotMet(format!(
            "the pre-execution gas: {refused}"
        ))),
    };
    // A slash or a penalty is an error whose writes are kept.
    let keep = match &result {
        Err(error) if !error.is_not_revertable() => Err(()),
        _ => Ok(()),
    };
    let finalized = state.finalize(keep);
    let consumption =
        TransactionConsumption::from_meter(&finalized.meter, tx.0.max_priority_fee_bips);
    // After a refused charge the proof's meter holds only part of the checks' gas.
    let gas_used = if charge_refused.is_some() {
        pre_exec_gas
    } else {
        finalized.meter.gas_used()
    };
    let mut scratchpad = finalized.scratchpad;
    // A failed access the processing did not report: nothing it says was done.
    let result = match finalized.outcome {
        PhaseOutcome::Reverted(RevertReason::Poisoned(error)) => {
            Err(InvalidProofError::StateAccess(error.to_string()))
        }
        _ => result,
    };

    let settled = settle::<S, R>(
        runtime,
        env,
        reservation,
        &consumption,
        TipTo::Payer,
        (penalty != Amount::ZERO).then_some((penalty, &proof.rollup_address)),
        &mut scratchpad,
    );
    if let Err(error) = settled {
        #[cfg(feature = "native")]
        tracing::warn!(%error, "a proof was not settled");
        let error = InvalidProofError::StateAccess(format!("settlement failed: {error}"));
        let processed = Processed {
            outcome: ProofOutcome::Invalid(error, Some(aggregated_proof)),
            gas_used,
            penalty: Amount::ZERO,
        };
        return (processed, scratchpad.revert());
    }

    let outcome = match result {
        Ok((public_data, verified)) => {
            ProofOutcome::Valid(ProofReceiptContents::AggregateProof(public_data, verified))
        }
        Err(InvalidProofError::PreconditionNotMet(reason)) => refused::<S>(reason),
        Err(error) => ProofOutcome::Invalid(error, Some(aggregated_proof)),
    };
    let processed = Processed {
        outcome,
        gas_used,
        penalty,
    };
    (processed, scratchpad.commit())
}

/// A proof that passed every check before its processing.
type Checked<S> = (
    SerializedAggregatedProof,
    AuthenticatedTransactionData<S>,
    GasReservation<S>,
);

/// The settlement charge, the decoding of the blob and the fee reservation, on the
/// pre-execution state. The caller reverts their writes if one fails.
fn check<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    proof: &Proof<'_, S>,
    pre_exec: &mut PreExecWorkingSet<S>,
) -> Result<Checked<S>, String> {
    // D7: the settlement is unmetered.
    pre_exec
        .charge_gas(S::GAS_SCHEDULE.settlement)
        .map_err(|error| error.to_string())?;
    let ProofBlob {
        proof: ProofType::ZkAggregatedProof(aggregated_proof),
        details,
    } = ProofBlob::<S>::metered_from_slice::<S, _>(proof.bytes, pre_exec)
        .map_err(|error| error.to_string())?;
    let tx = AuthenticatedTransactionData(details);
    let reservation = runtime
        .gas_enforcer()
        .try_reserve_gas_for_proof(&tx, env.price, &proof.rollup_address, pre_exec)
        .map_err(|error| error.to_string())?;
    Ok((aggregated_proof, tx, reservation))
}
