//! A forced registration (Phase 8 S11a): the one transaction of a blob whose sender is not a
//! registered sequencer, which is how a new sequencer joins without one including it. It runs
//! where blob selection put it (DA order), at the block's price, on the block's slot gas meter.
//!
//! # The transaction
//! In this order:
//! 1. the slot's remaining gas must cover `max_forced_tx_gas`, else the blob is ignored;
//! 2. authentication, on a pre-execution meter limited to that gas at a price of **zero**:
//!    nobody pays for one that fails (blob selection bounds how many there are);
//! 3. the call must be a sequencer registration
//!    ([`DispatchCall::forced_registration_da_address`]) of the blob's sender; any other is
//!    skipped, with nothing marked, reserved or paid. The sender is checked here, not only in
//!    the call, so that a copy of a signed registration posted from another DA address costs
//!    its signer nothing and does not stop the signer's own blob (P8-71);
//! 4. the context (the blob's sender is the sequencer, the transaction's sender its own payer),
//!    the uniqueness check, the mark and the fee reservation. A failure here reverts all of it;
//! 5. the call, on a meter built on the reservation, bounded by `max_forced_tx_gas`, which is
//!    charged the pre-execution gas and the settlement charge first (P8-67: both are unmetered
//!    here, and the authenticator's static gas limit bound covers both). If that charge is
//!    refused the call does not run: the meter takes what it can, the payer pays that, and nobody
//!    pays the rest;
//! 6. the settlement, which refunds the tip to the payer, then the commit.
//!
//! An error of the settlement (D8) drops the transaction's writes: `SettlementFailed`.
//!
//! Every blob has a batch receipt, with the blob's hash, its sender and no rewards. An ignored one
//! has an ignored transaction receipt, at index 0.

use selendra_interface::da::DaSpec;
use selendra_interface::stf::{FullyBakedTx, IgnoredTransactionReceipt, TransactionReceipt};
use selendra_modules_api::capabilities::{
    BatchFromUnregisteredSequencer, Rewards, TipTo, TransactionAuthenticator,
    TransactionAuthorizer, UnregisteredAuthenticationError,
};
use selendra_modules_api::transaction::TransactionConsumption;
use selendra_modules_api::{
    Amount, BasicGasMeter, BatchReceipt, BatchSequencerOutcome, BatchSequencerReceipt, ChainState,
    DispatchCall, Gas, GasArray, IgnoredTxContents, KernelStateAccessor, ModuleError,
    PreExecWorkingSet, Runtime, SlotGasMeter, Spec, TxProcessingError, TxReceiptContents,
    WorkingSet,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};
use selendra_state::{StateCheckpoint, TxScratchpad};

use crate::batch::{
    BlockEnv, ChainFacts, Checked, Failure, effect, receipt, reserve, run_call, settle, skipped,
    stored_events,
};

/// A forced registration blob.
pub(crate) struct ForcedTx<S: Spec> {
    pub tx: FullyBakedTx,
    /// The hash of the DA blob.
    pub id: [u8; 32],
    /// The DA address that posted it.
    pub sender: <S::Da as DaSpec>::Address,
}

/// What the transaction did.
enum Outcome<S: Spec> {
    /// Nothing but use `gas_used`.
    Ignored { gas_used: S::Gas },
    Done {
        receipt: TransactionReceipt<TxReceiptContents<S>>,
        /// What the slot is charged.
        gas_used: S::Gas,
    },
}

/// Why a transaction did not pass the checks before its call.
enum Refusal {
    Ignored,
    Skipped(Failure),
}

/// Runs a forced registration (the [module docs](self)).
pub(crate) fn apply_forced_registration<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    forced: ForcedTx<S>,
    slot_gas: &mut SlotGasMeter<S>,
    mut checkpoint: StateCheckpoint<S::Storage>,
) -> (BatchReceipt<S>, StateCheckpoint<S::Storage>) {
    let ForcedTx { tx, id, sender } = forced;
    let max_gas = runtime
        .kernel()
        .max_forced_tx_gas(&mut KernelStateAccessor::<S>::new(&mut checkpoint));
    let remaining = slot_gas.remaining_slot_gas(&sender);
    // P8-47: neither the chain's facts nor the parameters are ever defaulted.
    let facts = env.chain.zip(max_gas);
    #[cfg(feature = "native")]
    if facts.is_none() {
        tracing::warn!("no chain ID, block time or fee parameters: a registration does not run");
    }
    let outcome = match facts {
        Some((chain, max_gas)) if remaining.checked_sub(max_gas).is_some() => {
            let blob = BatchFromUnregisteredSequencer { tx, id };
            let limits = Limits {
                pre_exec: max_gas,
                call: S::Gas::calculate_min(remaining, max_gas),
            };
            let (outcome, next) = process(runtime, env, chain, &sender, &blob, limits, checkpoint);
            checkpoint = next;
            outcome
        }
        _ => Outcome::Ignored {
            gas_used: S::Gas::ZEROED,
        },
    };

    let (tx_receipts, ignored_tx_receipts, gas_used) = match outcome {
        Outcome::Ignored { gas_used } => {
            let ignored = IgnoredTransactionReceipt {
                ignored: IgnoredTxContents { gas_used, index: 0 },
            };
            (Vec::new(), vec![ignored], gas_used)
        }
        Outcome::Done { receipt, gas_used } => (vec![receipt], Vec::new(), gas_used),
    };
    // The settlement charge is added to gas the limits bound, so it may pass what is left.
    let gas_used = S::Gas::calculate_min(gas_used, remaining);
    if let Err(_error) = slot_gas.charge_gas(gas_used, &sender) {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "the slot's gas meter refused a charge");
    }
    let receipt = BatchReceipt::<S> {
        batch_hash: id,
        tx_receipts,
        ignored_tx_receipts,
        inner: BatchSequencerReceipt {
            da_address: sender,
            gas_price: env.price,
            gas_used,
            outcome: BatchSequencerOutcome {
                rewards: Rewards::ZERO,
            },
        },
    };
    (receipt, checkpoint)
}

/// The gas limits of a transaction's meters.
struct Limits<S: Spec> {
    pre_exec: S::Gas,
    call: S::Gas,
}

/// Runs the transaction, whose slot takes it.
fn process<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    chain: ChainFacts,
    sender: &<S::Da as DaSpec>::Address,
    blob: &BatchFromUnregisteredSequencer,
    limits: Limits<S>,
    checkpoint: StateCheckpoint<S::Storage>,
) -> (Outcome<S>, StateCheckpoint<S::Storage>) {
    let meter = BasicGasMeter::<S>::new_with_funds_and_gas(
        Amount::ZERO,
        limits.pre_exec,
        <S::Gas as Gas>::Price::ZEROED,
    );
    let mut pre_exec = PreExecWorkingSet::new(TxScratchpad::new(checkpoint), meter);
    let checked = check(runtime, env, chain, sender, blob, &mut pre_exec);
    let finalized = pre_exec.finalize(checked.as_ref().map(|_| ()).map_err(|_| ()));
    let pre_exec_gas = finalized.meter.gas_used();
    let checked = match (checked, finalized.outcome) {
        (Ok(checked), PhaseOutcome::Committed) => Ok(checked),
        // A failed access the checks did not report: their writes, the reservation's too, are
        // dropped.
        (Ok(checked), PhaseOutcome::Reverted(reason)) => Err(Refusal::Skipped(Failure {
            tx_hash: *checked.auth_data.tx_hash(),
            error: TxProcessingError::OutOfGas(match reason {
                RevertReason::Poisoned(error) => error.to_string(),
                RevertReason::Module(()) => "a pre-execution check failed".to_owned(),
            }),
        })),
        (Err(refusal), _) => Err(refusal),
    };
    let scratchpad = finalized.scratchpad;
    let Checked {
        tx,
        auth_data,
        call,
        context,
        reservation,
    } = match checked {
        Ok(checked) => checked,
        Err(refusal) => {
            let outcome = match refusal {
                Refusal::Ignored => Outcome::Ignored {
                    gas_used: pre_exec_gas,
                },
                Refusal::Skipped(failure) => Outcome::Done {
                    receipt: skipped(failure.tx_hash, pre_exec_gas, failure.error),
                    gas_used: pre_exec_gas,
                },
            };
            return (outcome, scratchpad.revert());
        }
    };

    let tx_hash = *auth_data.tx_hash();
    let context = context.with_priority_fee_bips(tx.0.max_priority_fee_bips);
    let mut meter = tx.gas_meter(&reservation, limits.call);
    // P8-67: the settlement is unmetered here too, so the payer pays for it. The sum cannot
    // overflow: both are far below the limits of a `u64`.
    let checks_gas = pre_exec_gas
        .checked_combine(S::GAS_SCHEDULE.settlement)
        .unwrap_or(pre_exec_gas);
    let charged = meter.charge_gas(checks_gas);
    let refused = charged.as_ref().err().map(ToString::to_string);
    if refused.is_some() {
        // What the meter can take, the payer pays.
        meter.charge_up_to(checks_gas);
    }
    let mut state = WorkingSet::new(scratchpad, meter);
    let result = match charged {
        Ok(()) => run_call(runtime, &tx, call, &context, &mut state),
        Err(error) => Err(ModuleError::from(anyhow::anyhow!(
            "the pre-execution gas: {error}"
        ))),
    };
    let finalized = state.finalize(result);
    let consumption =
        TransactionConsumption::from_meter(&finalized.meter, tx.0.max_priority_fee_bips);
    // After a refused charge the call's meter holds only part of the checks' gas.
    let gas_used = if refused.is_some() {
        checks_gas
    } else {
        finalized.meter.gas_used()
    };
    let mut scratchpad = finalized.scratchpad;

    let settled = settle::<S, R>(
        runtime,
        env,
        reservation,
        &consumption,
        TipTo::Payer,
        None,
        &mut scratchpad,
    );
    if let Err(error) = settled {
        let error = TxProcessingError::SettlementFailed(error);
        let outcome = Outcome::Done {
            receipt: skipped(tx_hash, checks_gas, error),
            gas_used,
        };
        return (outcome, scratchpad.revert());
    }

    let receipt = match refused {
        Some(refused) => skipped(tx_hash, checks_gas, TxProcessingError::OutOfGas(refused)),
        None => {
            let effect = effect(finalized.outcome, gas_used);
            let events = stored_events::<S, R>(finalized.events, tx_hash);
            receipt(tx_hash, events, effect)
        }
    };
    (Outcome::Done { receipt, gas_used }, scratchpad.commit())
}

/// Authentication, the registration check, the context, the uniqueness check and mark, and the
/// fee reservation, on the pre-execution state. The caller reverts their writes if one fails.
fn check<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    chain: ChainFacts,
    sender: &<S::Da as DaSpec>::Address,
    blob: &BatchFromUnregisteredSequencer,
    pre_exec: &mut PreExecWorkingSet<S>,
) -> Result<Checked<S, <R as DispatchCall>::Decodable>, Refusal> {
    let authenticated = R::Auth::authenticate_unregistered(blob, chain.chain_id, pre_exec)
        .map_err(|error| match error {
            UnregisteredAuthenticationError::FatalError(error, tx_hash) => {
                Refusal::Skipped(Failure {
                    tx_hash,
                    error: TxProcessingError::AuthenticationFailed(error.to_string()),
                })
            }
            UnregisteredAuthenticationError::OutOfGas(_)
            | UnregisteredAuthenticationError::InvalidAuthenticationDiscriminant => {
                Refusal::Ignored
            }
        })?;
    let failed = |error: TxProcessingError| {
        Refusal::Skipped(Failure {
            tx_hash: *authenticated.auth_data.tx_hash(),
            error,
        })
    };
    match R::forced_registration_da_address(&authenticated.call) {
        None => {
            return Err(failed(TxProcessingError::NotForcedRegistration(
                "the call is not a sequencer registration".to_owned(),
            )));
        }
        Some(da_address) if da_address != *sender => {
            return Err(failed(TxProcessingError::ForcedRegistrationNotFromSender(
                format!("the call registers {da_address}, the blob is from {sender}"),
            )));
        }
        Some(_) => {}
    }
    let context = runtime
        .transaction_authorizer()
        .resolve_unregistered_context(
            &authenticated.auth_data,
            sender,
            pre_exec,
            env.execution_context,
            chain.block_timestamp,
        )
        .map_err(|error| failed(TxProcessingError::CannotResolveContext(error.to_string())))?;
    reserve(runtime, env, sender, authenticated, context, pre_exec).map_err(Refusal::Skipped)
}
