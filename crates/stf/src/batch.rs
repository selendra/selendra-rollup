//! A registered sequencer's batch: each transaction is authenticated, authorized, charged, run
//! and settled on a scratchpad of its own (Phase 8 D7), and what is left of the batch's escrow
//! goes back to the sequencer.
//!
//! # A transaction
//! In this order, at one gas price (the block's base fee):
//! 1. the fixed settlement charge and authentication, on a pre-execution meter funded by what is
//!    left of the escrow;
//! 2. the context, the uniqueness check, the mark and the fee reservation, on the same meter. A
//!    failure here reverts all of it and **penalizes** the sequencer: it pays the
//!    pre-execution gas from the escrow. So does a sequencer registration
//!    ([`DispatchCall::forced_registration_da_address`]), refused right after authentication: it
//!    cannot succeed in a batch, and a copy of one must not mark or charge its signer (P8-71);
//! 3. the call, on a meter built on the reservation which is charged the pre-execution gas
//!    first. If that charge is refused the call does not run: the meter takes as much of it as
//!    it can, which the user pays, and the sequencer is penalized the rest;
//! 4. the settlement, then the commit.
//!
//! The authenticator's static gas limit bound guarantees that the user pays for authentication
//! and settlement. The authorizer's metered checks may exceed a limit set at that bound, and
//! then the sequencer pays only that shortfall.
//!
//! An error of the settlement or of the penalty's payment (a bug or corrupt state, D8) drops the
//! transaction's writes: it is skipped with `SettlementFailed`, and the sequencer is not
//! penalized. The slot is still charged the gas the transaction's meter used (P8-63): the
//! receipt then reports only the pre-execution gas, so the receipts of a batch need not sum to
//! its `gas_used`.
//!
//! # Ignored transactions
//! A transaction starts only if the sequencer's remaining slot gas is at least
//! [`MAX_SEQUENCER_EXEC_GAS_PER_TX`] in every dimension (upstream's rule) and the escrow left
//! can pay for that much. Otherwise it and the rest of the batch are ignored: no gas, no penalty.
//!
//! # The transaction's hash
//! The one authentication computed: a successful authentication's, or the fatal error's. Without
//! one (authentication ran out of gas, or did not run), the SHA-256 of the transaction's bytes,
//! which is the same value.
//!
//! The sequencer's own checks (pre-flight, post-transaction hooks, sequencing data) are Phase
//! 11's.

use selendra_interface::TxHash;
use selendra_interface::da::DaSpec;
use selendra_interface::stf::StoredEvent;
use selendra_interface::stf::{ExecutionContext, FullyBakedTx, IgnoredTransactionReceipt};
use selendra_modules_api::capabilities::{
    AuthenticationError, AuthenticationOutput, GasEnforcer, GasReservation, Rewards, SettleOutcome,
    TipTo, TransactionAuthenticator, TransactionAuthorizer, calculate_hash,
};
use selendra_modules_api::transaction::{
    AuthenticatedTransactionData, AuthorizationData, TransactionConsumption,
};
use selendra_modules_api::{
    Amount, BasicGasMeter, BatchReceipt, BatchSequencerOutcome, BatchSequencerReceipt, BatchWithId,
    BlockState, Context, DispatchCall, Gas, GasArray, GasMeter, IgnoredTxContents,
    MAX_SEQUENCER_EXEC_GAS_PER_TX, ModuleError, OperatingMode, PreExecWorkingSet,
    RevertedTxContents, Runtime, RuntimeEventProcessor, SequencerType, SkippedTxContents,
    SlotGasMeter, Spec, SuccessfulTxContents, TransactionReceipt, TxEffect, TxOutcome,
    TxProcessingError, TypeErasedEvent, WorkingSet,
};
use selendra_state::metered::{PhaseOutcome, RevertReason};
use selendra_state::{StateCheckpoint, TxScratchpad};

/// What every transaction of a rollup block runs with, besides its sequencer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockEnv<S: Spec> {
    /// The chain's ID and the block's time; `None` (corrupt state) stops the block's batches
    /// (P8-47: neither is ever defaulted).
    pub chain: Option<ChainFacts>,
    /// The block's one gas price: of the pre-execution meters, the reservations, the call
    /// meters, the penalties and the receipts (P7-55).
    pub price: <S::Gas as Gas>::Price,
    pub mode: OperatingMode,
    pub execution_context: ExecutionContext,
}

/// What authentication and the context take from the kernel.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChainFacts {
    pub chain_id: u64,
    pub block_timestamp: u64,
}

/// A batch's sequencer.
pub(crate) struct Sequencer<S: Spec> {
    pub da_address: <S::Da as DaSpec>::Address,
    /// Its rollup address, taken at blob selection (D6).
    pub rollup_address: S::Address,
    pub sequencer_type: SequencerType,
}

/// What a transaction did.
enum TxResult<S: Spec> {
    /// Nothing: the slot or the escrow cannot take it, nor any transaction after it.
    Ignored,
    Done {
        receipt: TransactionReceipt<S>,
        /// What the slot is charged.
        gas_used: S::Gas,
        /// The SEL tip for the batch's rewards.
        reward: Amount,
        /// What the sequencer paid from the escrow.
        penalty: Amount,
    },
}

/// Why a transaction was skipped before its call.
pub(crate) struct Failure {
    pub tx_hash: TxHash,
    pub error: TxProcessingError,
}

/// A transaction that passed every check before its call.
pub(crate) struct Checked<S: Spec, Call> {
    pub tx: AuthenticatedTransactionData<S>,
    pub auth_data: AuthorizationData<S>,
    pub call: Call,
    pub context: Context<S>,
    pub reservation: GasReservation<S>,
}

/// Runs `batch`, whose sequencer escrowed `escrow` at blob selection, and returns the escrow
/// with the batch's rewards and penalties.
pub(crate) fn apply_batch<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    sequencer: &Sequencer<S>,
    batch: BatchWithId<S>,
    escrow: Amount,
    slot_gas: &mut SlotGasMeter<S>,
    mut checkpoint: StateCheckpoint<S::Storage>,
) -> (BatchReceipt<S>, StateCheckpoint<S::Storage>) {
    let gas_before = slot_gas.total_gas_used();
    let mut tx_receipts = Vec::new();
    let mut ignored_tx_receipts = Vec::new();
    let mut rewards = Rewards::ZERO;
    let mut remaining_escrow = escrow;

    if env.chain.is_none() {
        #[cfg(feature = "native")]
        tracing::warn!("no chain ID or block time: the batch does not run");
    }
    if let Some(chain) = env.chain {
        // The escrow must cover a worst-case check of the next transaction.
        let worst_case = S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX).checked_value(env.price);
        let mut ignoring = false;
        for (index, tx) in batch.batch.iter().enumerate() {
            let remaining_gas = slot_gas.remaining_slot_gas(&sequencer.da_address);
            ignoring = ignoring
                || remaining_gas
                    .checked_sub(S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX))
                    .is_none()
                || worst_case.is_none_or(|value| value > remaining_escrow);
            let result = if ignoring {
                TxResult::Ignored
            } else {
                let (result, next) = process_tx(
                    runtime,
                    env,
                    chain,
                    sequencer,
                    tx,
                    PreExecBudget {
                        funds: remaining_escrow,
                        call_limit: remaining_gas,
                    },
                    checkpoint,
                );
                checkpoint = next;
                result
            };
            match result {
                TxResult::Ignored => {
                    ignoring = true;
                    ignored_tx_receipts.push(IgnoredTransactionReceipt {
                        ignored: IgnoredTxContents {
                            gas_used: S::Gas::ZEROED,
                            // A batch's transactions fit a `u32` (its blob is bounded).
                            index: u32::try_from(index).unwrap_or(u32::MAX),
                        },
                    });
                }
                TxResult::Done {
                    receipt,
                    gas_used,
                    reward,
                    penalty,
                } => {
                    // A transaction's meter is bounded by the slot's remaining gas, so this
                    // cannot be refused.
                    if let Err(_error) = slot_gas.charge_gas(gas_used, &sequencer.da_address) {
                        #[cfg(feature = "native")]
                        tracing::warn!(%_error, "the slot's gas meter refused a charge");
                    }
                    // Neither can overflow: tips are bounded by the fees paid, penalties by
                    // the escrow.
                    let added = rewards
                        .checked_add_reward(reward)
                        .and_then(|()| rewards.checked_add_penalty(penalty));
                    if added.is_none() {
                        #[cfg(feature = "native")]
                        tracing::warn!("a batch's rewards overflowed");
                    }
                    remaining_escrow = remaining_escrow.saturating_sub(penalty);
                    tx_receipts.push(receipt);
                }
            }
        }
    }

    // A failure keeps the escrow in the bank's account (D8).
    let returned = runtime.gas_enforcer().return_escrowed_funds_to_sequencer(
        escrow,
        rewards,
        &sequencer.da_address,
        &mut BlockState::<S>::new(&mut checkpoint),
    );
    if let Err(_error) = returned {
        #[cfg(feature = "native")]
        tracing::warn!(%_error, "the escrow of a batch was not returned");
    }

    let receipt = BatchReceipt::<S> {
        batch_hash: batch.id,
        tx_receipts,
        ignored_tx_receipts,
        inner: BatchSequencerReceipt {
            da_address: sequencer.da_address,
            gas_price: env.price,
            gas_used: slot_gas
                .total_gas_used()
                .checked_sub(gas_before)
                .unwrap_or(S::Gas::ZEROED),
            outcome: BatchSequencerOutcome { rewards },
        },
    };
    (receipt, checkpoint)
}

/// The bounds of a transaction's meters. The pre-execution meter's gas is always
/// [`MAX_SEQUENCER_EXEC_GAS_PER_TX`].
struct PreExecBudget<S: Spec> {
    /// The pre-execution meter's funds: what is left of the escrow.
    funds: Amount,
    /// The gas the call's meter may have: what is left of the slot's for the sequencer.
    call_limit: S::Gas,
}

/// Runs one transaction (the [module docs](self)).
fn process_tx<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    chain: ChainFacts,
    sequencer: &Sequencer<S>,
    raw_tx: &FullyBakedTx,
    budget: PreExecBudget<S>,
    checkpoint: StateCheckpoint<S::Storage>,
) -> (TxResult<S>, StateCheckpoint<S::Storage>) {
    let meter = BasicGasMeter::<S>::new_with_funds_and_gas(
        budget.funds,
        S::Gas::from(MAX_SEQUENCER_EXEC_GAS_PER_TX),
        env.price,
    );
    let mut pre_exec = PreExecWorkingSet::new(TxScratchpad::new(checkpoint), meter);
    if pre_exec.charge_gas(S::GAS_SCHEDULE.settlement).is_err() {
        let finalized = pre_exec.finalize(Err::<(), ()>(()));
        return (TxResult::Ignored, finalized.scratchpad.revert());
    }
    let checked = check_tx(runtime, env, chain, sequencer, raw_tx, &mut pre_exec);
    let finalized = pre_exec.finalize(checked.as_ref().map(|_| ()).map_err(|_| ()));
    let pre_exec_gas = finalized.meter.gas_used();
    // At most the funds: the meter refuses a charge it cannot pay.
    let pre_exec_value = pre_exec_gas
        .checked_value(env.price)
        .map_or(budget.funds, |value| value.min(budget.funds));

    let checked = match (checked, finalized.outcome) {
        (Ok(checked), PhaseOutcome::Committed) => Ok(checked),
        // A failed access the checks did not report: their writes, the reservation's too, are
        // dropped.
        (Ok(checked), PhaseOutcome::Reverted(reason)) => Err(Failure {
            tx_hash: *checked.auth_data.tx_hash(),
            error: TxProcessingError::OutOfGas(match reason {
                RevertReason::Poisoned(error) => error.to_string(),
                RevertReason::Module(()) => "a pre-execution check failed".to_owned(),
            }),
        }),
        (Err(failure), _) => Err(failure),
    };
    let mut scratchpad = finalized.scratchpad;
    let checked = match checked {
        Ok(checked) => checked,
        Err(failure) => {
            let paid = runtime.gas_enforcer().reward_prover_from_sequencer_balance(
                pre_exec_value,
                &sequencer.rollup_address,
                env.mode,
                &mut scratchpad,
            );
            let (error, penalty, checkpoint) = match paid {
                Ok(()) => (failure.error, pre_exec_value, scratchpad.commit()),
                Err(error) => (
                    TxProcessingError::SettlementFailed(error.to_string()),
                    Amount::ZERO,
                    scratchpad.revert(),
                ),
            };
            let result = TxResult::Done {
                receipt: skipped(failure.tx_hash, pre_exec_gas, error),
                gas_used: pre_exec_gas,
                reward: Amount::ZERO,
                penalty,
            };
            return (result, checkpoint);
        }
    };

    let Checked {
        tx,
        auth_data,
        call,
        context,
        reservation,
    } = checked;
    let tx_hash = *auth_data.tx_hash();
    let context = context.with_priority_fee_bips(tx.0.max_priority_fee_bips);
    let mut meter = tx.gas_meter(&reservation, budget.call_limit);
    // A sequencer should have checked that the transaction pays for its own checks.
    let charged = meter.charge_gas(pre_exec_gas);
    let refused = charged.as_ref().err().map(ToString::to_string);
    // What the sequencer pays of them: what the refused meter cannot take.
    let penalty = if refused.is_some() {
        // Within `pre_exec_gas`, whose value is computable.
        let taken = meter.charge_up_to(pre_exec_gas).checked_value(env.price);
        pre_exec_value.saturating_sub(taken.unwrap_or(Amount::ZERO))
    } else {
        Amount::ZERO
    };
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
    let gas_used = finalized.meter.gas_used();
    let mut scratchpad = finalized.scratchpad;

    let settled = settle::<S, R>(
        runtime,
        env,
        reservation,
        &consumption,
        TipTo::Sequencer(&sequencer.rollup_address),
        (penalty != Amount::ZERO).then_some((penalty, &sequencer.rollup_address)),
        &mut scratchpad,
    );
    let outcome = match settled {
        Ok(outcome) => outcome,
        Err(error) => {
            let result = TxResult::Done {
                receipt: skipped(
                    tx_hash,
                    pre_exec_gas,
                    TxProcessingError::SettlementFailed(error),
                ),
                // The work was done: the slot pays for the call too. After a refused charge
                // the call's meter holds only part of the pre-execution gas.
                gas_used: if refused.is_some() {
                    pre_exec_gas
                } else {
                    gas_used
                },
                reward: Amount::ZERO,
                penalty: Amount::ZERO,
            };
            return (result, scratchpad.revert());
        }
    };

    let (receipt, gas_used) = if let Some(refused) = refused {
        let error = TxProcessingError::OutOfGas(refused);
        (skipped(tx_hash, pre_exec_gas, error), pre_exec_gas)
    } else {
        let effect = effect(finalized.outcome, gas_used);
        let events = stored_events::<S, R>(finalized.events, tx_hash);
        (receipt(tx_hash, events, effect), gas_used)
    };
    let result = TxResult::Done {
        receipt,
        gas_used,
        reward: outcome.sequencer_reward().amount(),
        penalty,
    };
    (result, scratchpad.commit())
}

/// Runs the call of a transaction between its hooks.
pub(crate) fn run_call<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    tx: &AuthenticatedTransactionData<S>,
    call: <R as DispatchCall>::Decodable,
    context: &Context<S>,
    state: &mut WorkingSet<S>,
) -> Result<(), ModuleError> {
    runtime
        .pre_dispatch_tx_hook(tx, state)
        .and_then(|()| runtime.dispatch_call(call, state, context))
        .and_then(|()| runtime.post_dispatch_tx_hook(tx, context, state))
}

/// What the receipt says of a call that ran.
pub(crate) fn effect<S: Spec>(outcome: TxOutcome<S, ModuleError>, gas_used: S::Gas) -> TxEffect<S> {
    match outcome {
        PhaseOutcome::Committed => TxEffect::<S>::Successful(SuccessfulTxContents { gas_used }),
        PhaseOutcome::Reverted(reason) => TxEffect::<S>::Reverted(RevertedTxContents {
            gas_used,
            reason: match reason {
                RevertReason::Module(error) => error,
                RevertReason::Poisoned(failure) => ModuleError::from(anyhow::anyhow!("{failure}")),
            },
        }),
    }
}

/// Settles a transaction's reservation on its scratchpad and takes `penalty` (an amount from the
/// batch's escrow, and the sequencer's rollup address). On an error (D8) the caller drops the
/// scratchpad.
pub(crate) fn settle<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    reservation: GasReservation<S>,
    consumption: &TransactionConsumption<S::Gas>,
    tip_to: TipTo<'_, S>,
    penalty: Option<(Amount, &S::Address)>,
    scratchpad: &mut TxScratchpad<S::Storage>,
) -> Result<SettleOutcome, String> {
    let outcome = runtime
        .gas_enforcer()
        .settle(reservation, consumption, tip_to, env.mode, scratchpad)
        .map_err(|error| error.to_string())?;
    if let Some((penalty, payer)) = penalty {
        runtime
            .gas_enforcer()
            .reward_prover_from_sequencer_balance(penalty, payer, env.mode, scratchpad)
            .map_err(|error| error.to_string())?;
    }
    // P8-09: a refused unmetered write leaves the settlement incomplete.
    match scratchpad.refused_writes() {
        Some(_) => Err("an oversized write was refused".to_owned()),
        None => Ok(outcome),
    }
}

/// Authentication, the context, the uniqueness check and mark, and the fee reservation, on the
/// pre-execution state. The caller reverts their writes if one fails.
fn check_tx<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    chain: ChainFacts,
    sequencer: &Sequencer<S>,
    raw_tx: &FullyBakedTx,
    pre_exec: &mut PreExecWorkingSet<S>,
) -> Result<Checked<S, <R as DispatchCall>::Decodable>, Failure> {
    let AuthenticationOutput {
        tx,
        auth_data,
        call,
    } = R::Auth::authenticate(raw_tx, chain.chain_id, pre_exec).map_err(|error| match error {
        AuthenticationError::FatalError(error, tx_hash) => Failure {
            tx_hash,
            error: TxProcessingError::AuthenticationFailed(error.to_string()),
        },
        AuthenticationError::OutOfGas(error) => Failure {
            tx_hash: calculate_hash(raw_tx.data()),
            error: TxProcessingError::OutOfGas(error),
        },
    })?;
    if R::forced_registration_da_address(&call).is_some() {
        return Err(Failure {
            tx_hash: *auth_data.tx_hash(),
            error: TxProcessingError::RegistrationInBatch(
                "a new sequencer posts its registration in a blob of its own".to_owned(),
            ),
        });
    }
    let context = runtime
        .transaction_authorizer()
        .resolve_context(
            &auth_data,
            &sequencer.da_address,
            sequencer.rollup_address,
            pre_exec,
            None,
            env.execution_context,
            sequencer.sequencer_type,
            chain.block_timestamp,
        )
        .map_err(|error| Failure {
            tx_hash: *auth_data.tx_hash(),
            error: TxProcessingError::CannotResolveContext(error.to_string()),
        })?;
    reserve(
        runtime,
        env,
        &sequencer.da_address,
        AuthenticationOutput {
            tx,
            auth_data,
            call,
        },
        context,
        pre_exec,
    )
}

/// The uniqueness check and mark, and the fee reservation, of an authenticated transaction, on
/// the pre-execution state. The caller reverts their writes if one fails.
pub(crate) fn reserve<S: Spec, R: Runtime<S>>(
    runtime: &mut R,
    env: &BlockEnv<S>,
    sequencer: &<S::Da as DaSpec>::Address,
    authenticated: AuthenticationOutput<S, <R as DispatchCall>::Decodable>,
    context: Context<S>,
    pre_exec: &mut PreExecWorkingSet<S>,
) -> Result<Checked<S, <R as DispatchCall>::Decodable>, Failure> {
    let AuthenticationOutput {
        tx,
        auth_data,
        call,
    } = authenticated;
    let failed = |error: TxProcessingError| Failure {
        tx_hash: *auth_data.tx_hash(),
        error,
    };
    runtime
        .transaction_authorizer()
        .check_uniqueness(&auth_data, &context, &env.execution_context, pre_exec)
        .map_err(|error| failed(TxProcessingError::CheckUniquenessFailed(error.to_string())))?;
    runtime
        .transaction_authorizer()
        .mark_tx_attempted(&auth_data, sequencer, pre_exec)
        .map_err(|error| failed(TxProcessingError::MarkTxAttemptedFailed(error.to_string())))?;
    let reservation = runtime
        .gas_enforcer()
        .try_reserve_gas(&tx, R::call_target(&call), env.price, &context, pre_exec)
        .map_err(|error| failed(TxProcessingError::CannotReserveGas(error.to_string())))?;

    Ok(Checked {
        tx,
        auth_data,
        call,
        context,
        reservation,
    })
}

pub(crate) fn receipt<S: Spec>(
    tx_hash: TxHash,
    events: Vec<StoredEvent>,
    effect: TxEffect<S>,
) -> TransactionReceipt<S> {
    TransactionReceipt::<S> {
        tx_hash,
        // Phase 10 decides what is saved.
        body_to_save: None,
        events,
        receipt: effect,
    }
}

pub(crate) fn skipped<S: Spec>(
    tx_hash: TxHash,
    gas_used: S::Gas,
    error: TxProcessingError,
) -> TransactionReceipt<S> {
    receipt(
        tx_hash,
        Vec::new(),
        TxEffect::<S>::Skipped(SkippedTxContents { gas_used, error }),
    )
}

/// A call's committed events as the ledger stores them: the key and the borsh encoding of the
/// runtime's event. Events are kept natively only; in the zk guest there are none.
pub(crate) fn stored_events<S: Spec, R: Runtime<S>>(
    events: Vec<TypeErasedEvent>,
    tx_hash: TxHash,
) -> Vec<StoredEvent> {
    events
        .into_iter()
        .filter_map(|event| {
            let key = event.key().to_owned();
            // Neither fails for a derived runtime: every module has a variant, and events are
            // consensus types.
            let event = <R as RuntimeEventProcessor>::convert_to_runtime_event(event)?;
            let value = borsh::to_vec(&event).ok()?;
            Some(StoredEvent::new(key.as_bytes(), &value, tx_hash.0))
        })
        .collect()
}
