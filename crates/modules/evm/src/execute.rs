//! The `Execute` call: one EVM transaction on revm, its gas charged, its effects committed.
//!
//! Adapted from upstream `sov-evm`'s `call.rs` (see the crate documentation for the execution
//! model and `docs/plans/phase7-s4a-brief.md` for the order of steps and what each failure
//! charges).

use revm::context::result::ExecutionResult;
use revm::primitives::{Address, Bytes, U256};
use selendra_interface::TxHash;
use selendra_interface::common::SafeVec;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    AccountAddress, Amount, ChainInfo, Context, Credential, EventEmitter, GAS_DIMENSIONS, Gas,
    GasArray, Spec, TxState,
};
use selendra_primitives::EthereumAddress;
use selendra_state::metered::PricedByEvmGas;

use crate::db::{EvmDb, EvmDbError};
use crate::executor::{self, Run, RunError, Tx};
use crate::fees::{effective_gas_price, tip_per_gas};
use crate::gas::{
    RlpLimit, affordable_evm_gas, evm_gas_charge, largest_fitting, log_storage_gas, max_leaves_len,
    pending_cost, rlp_effective_gas_limit, rlp_target_total,
};
use crate::pending::{self, PendingBlock, PendingTxEntry};
use crate::types::receipt_leaf_typed;
use crate::{
    AccessListItem, CallData, CreationPolicy, EVM_GAS_RATIO, Event, Evm, EvmError, ExecutionStatus,
    MAX_ACCESS_LIST_ADDRESSES, RlpTransaction, SELENDRA_TX_TYPE, SelendraTransaction, evm_base_fee,
};

/// The EVM gas a validation failure is charged: the intrinsic gas of a plain transfer. It pays
/// for the few uncharged reads done before the failure, and never more than the transaction's
/// effective gas limit (what the meter can pay).
pub const VALIDATION_FAILURE_GAS: u64 = 21_000;

/// A bound on the size the `Executed` event is charged for: its key (`evm/Executed`, 12 bytes) and
/// its borsh encoding (a tag, the sender, the recipient and the created address as options, a
/// status and a `u64`: at most 72 bytes), rounded up. A test pins that the event fits.
pub const EXECUTED_EVENT_UNITS: u64 = 128;

/// What the `Executed` event costs at most: `event_base + event_per_byte·`[`EXECUTED_EVENT_UNITS`]
/// (the most gas if that overflows). The effective gas limit leaves it, so a transaction that
/// uses all the gas it can pay for can still emit its event.
pub fn executed_event_reserve<S: Spec>() -> S::Gas {
    let costs = &S::GAS_SCHEDULE;
    costs
        .event_per_byte
        .checked_scalar_product(EXECUTED_EVENT_UNITS)
        .and_then(|per_byte| costs.event_base.checked_combine(per_byte))
        .unwrap_or(S::Gas::MAX)
}

/// What a call's own work costs at most beyond its EVM gas, for an effective gas limit
/// `gas_limit`, `R(g)`: the `Executed` event ([`executed_event_reserve`]) and the pending entries
/// ([`pending_cost`] of [`max_leaves_len`]). The most gas if that overflows.
pub(crate) fn call_reserve<S: Spec>(transaction_leaf_bound: u64, gas_limit: u64) -> S::Gas {
    executed_event_reserve::<S>()
        .checked_combine(pending_cost::<S>(max_leaves_len(
            transaction_leaf_bound,
            gas_limit,
        )))
        .unwrap_or(S::Gas::MAX)
}

/// How a call's EVM gas is charged.
#[derive(Clone, Copy)]
enum Charge {
    /// An `Execute`: `gas × EVM_GAS_RATIO` on top of the meter's gas, before any write.
    Native,
    /// An `Rlp` call's failure before anything ran (no EVM work was done, so every native unit is
    /// already billed): the meter's total becomes `max(gas × EVM_GAS_RATIO, used)`.
    TopUp,
    /// An `Rlp` call after the run: the meter's total becomes `gas × EVM_GAS_RATIO + (used −
    /// (intrinsic × EVM_GAS_RATIO + logs))⁺`, `intrinsic` being the transaction's initial gas and
    /// `logs` the log storage gas of the receipt (zero on a path that built none).
    AfterRun { intrinsic: u64 },
}

/// The fields of a [`CallMessage::Execute`](crate::CallMessage::Execute).
pub(crate) struct ExecuteCall {
    pub(crate) to: Option<EthereumAddress>,
    pub(crate) value: Amount,
    pub(crate) data: CallData,
    pub(crate) gas_limit: u64,
    pub(crate) access_list: SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES>,
}

/// Where the transaction being run comes from.
pub(crate) enum Origin<'a> {
    /// An `Execute` call: shown in the EVM block as a Selendra transaction (type `0x53`).
    Execute,
    /// An `Rlp` call: an Ethereum transaction, shown in the EVM block as its signed bytes.
    Signed {
        /// The signed EIP-2718 bytes (the transactions-trie leaf).
        encoded: &'a [u8],
        /// The receipt's type byte: the transaction's (`None` for a legacy transaction).
        receipt_type: Option<u8>,
        /// The chain ID the transaction signed, which revm checks against the state's.
        chain_id: u64,
        /// `max_fee_per_gas` (the `gas_price` of a legacy or EIP-2930 transaction).
        max_fee_per_gas: u128,
        /// `max_priority_fee_per_gas` (the `gas_price` of a legacy or EIP-2930 transaction).
        max_priority_fee_per_gas: u128,
    },
}

/// The transaction leaf of the EVM block, before and after the run.
enum Leaf<'a> {
    Selendra(SelendraTransaction<'a>),
    Signed(&'a [u8]),
}

impl Leaf<'_> {
    /// A bound on the leaf's length (the Selendra leaf is measured with the gas limit and price
    /// at their largest, as RLP lengths grow with the integer).
    fn bound(&self) -> u64 {
        match self {
            Self::Selendra(leaf) => u64::try_from(leaf.encoded_len()).unwrap_or(u64::MAX),
            Self::Signed(encoded) => u64::try_from(encoded.len()).unwrap_or(u64::MAX),
        }
    }

    /// The leaf once the transaction ran with `gas_limit` at `gas_price`.
    fn encode(&mut self, gas_limit: u64, gas_price: u128) -> Vec<u8> {
        match self {
            Self::Selendra(leaf) => {
                leaf.gas_limit = gas_limit;
                leaf.gas_price = gas_price;
                let mut tx_leaf = Vec::new();
                leaf.encode_2718(&mut tx_leaf);
                tx_leaf
            }
            Self::Signed(encoded) => encoded.to_vec(),
        }
    }
}

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// Runs an `Rlp` call (see [`CallMessage::Rlp`](crate::CallMessage::Rlp)): the Ethereum
    /// transaction `tx`, authenticated by the RLP authenticator.
    ///
    /// The context's uniqueness nonce must be the transaction's (the authenticator sets it, so
    /// this never fails after it: a defensive check, [`EvmError::Inconsistent`]). Then it runs as
    /// an `Execute` of the same recipient, value, data, gas limit and access list does, with the
    /// differences of [`Origin::Signed`]:
    /// - a signed gas limit above the block's per-transaction cap is a validation failure
    ///   ([`EvmError::GasLimitAboveTxCap`]), where an `Execute`'s is clamped to it;
    /// - `GASPRICE` is the effective price of the transaction's fee fields
    ///   ([`effective_gas_price`], Ethereum's), and a `max_fee_per_gas` below the base fee is a
    ///   validation failure ([`EvmError::MaxFeePerGasBelowBaseFee`]). The reservation refuses such
    ///   a transaction first (the fee enforcer's gas limit check), so the failure is defence in
    ///   depth for a call made without one;
    /// - the transaction pays its EVM gas, and its native overhead is absorbed only into its
    ///   intrinsic gas and the storage of its logs (D1, [`rlp_target_total`]): after the run the
    ///   meter's total becomes `g_used × EVM_GAS_RATIO + (used − (I × EVM_GAS_RATIO + L))⁺`
    ///   (`I` revm's initial gas, `L` the log storage gas), made after everything else, so a
    ///   21,000-gas transfer with gas limit 21,000 pays 21,000 and a transaction with a large
    ///   overhead (call data it hashes and stores) pays its EVM gas plus the overhead above the
    ///   intrinsic gas (the module documentation, "Fees for Ethereum transactions").
    pub(crate) fn execute_rlp(
        &mut self,
        tx: RlpTransaction,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        if context.uniqueness() != Some(UniquenessData::Nonce(tx.nonce())) {
            return Err(EvmError::Inconsistent {
                reason: "the transaction's uniqueness is not its nonce".to_string(),
            });
        }
        let parts = tx.into_parts();
        self.execute(
            ExecuteCall {
                to: parts.to,
                value: parts.value,
                data: parts.data,
                gas_limit: parts.gas_limit,
                access_list: parts.access_list,
            },
            Origin::Signed {
                encoded: &parts.encoded,
                receipt_type: parts.tx_type.type_byte(),
                chain_id: parts.chain_id,
                max_fee_per_gas: parts.max_fee_per_gas,
                max_priority_fee_per_gas: parts.max_priority_fee_per_gas,
            },
            context,
            state,
        )
    }

    /// Runs one EVM transaction (see [`CallMessage::Execute`](crate::CallMessage::Execute)).
    pub(crate) fn execute(
        &mut self,
        call: ExecuteCall,
        origin: Origin<'_>,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        let ExecuteCall {
            to,
            value,
            data,
            gas_limit,
            access_list,
        } = call;
        // 1. The sender is an EVM account.
        let sender = context
            .sender()
            .ethereum_address()
            .ok_or_else(|| EvmError::SenderNotEvm {
                sender: context.sender().to_string(),
            })?;

        // The rollup transaction hash, which makes an `Execute`'s EVM transaction hash unique (a
        // signed Ethereum transaction has its own).
        let rollup_tx_hash: Option<TxHash> = match origin {
            Origin::Execute => Some(context.tx_hash().ok_or(EvmError::MissingTxHash)?),
            Origin::Signed { .. } => None,
        };

        // 2. The environment (uncharged reads: priced by EVM gas, D1-B), and the pending block
        // (the transactions of the EVM block so far, in the per-block cache).
        let height = state.rollup_height_to_access().get();
        let (env, chain_id, pending) = {
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            let env = self.block_env(&mut free)?;
            let chain_id = self.chain_id(&mut free)?;
            let cached = free
                .cache_get::<PendingBlock>(&pending::block_key())
                .map_err(EvmError::state)?;
            (env, chain_id, PendingBlock::at_height(cached, height))
        };
        if env.number != height {
            return Err(EvmError::BlockEnvStale {
                number: env.number,
                height,
            });
        }

        // 3. The caller's nonce is the transaction's (D4).
        let nonce = match context.uniqueness() {
            Some(UniquenessData::Nonce(nonce)) => Some(nonce),
            _ => None,
        };
        if to.is_none() {
            if nonce.is_none() {
                return Err(EvmError::CreateNeedsNonce);
            }
            // Several credentials can act as one `Vm(a)` account (through the accounts module),
            // but the nonce a creation uses follows the credential: only the address's own key
            // may create, so that one address has one sequence of creation nonces.
            let own_key = matches!(
                context.sender_credential(),
                Credential::Secp256k1(key) if key.ethereum_address() == sender
            );
            if !own_key {
                return Err(EvmError::CreateNeedsOwnKey);
            }
        }

        // 4. The effective gas limit: what was asked, the block and transaction limits, and what
        // the meter can pay for (P5-46), less the reserve for what the transaction will cost
        // besides its EVM gas: the pending entries (a function of the gas limit: the logs the
        // receipt holds are bounded by it) and the event. The reserve grows with the gas limit,
        // so the limit is the largest `g` that fits with its own reserve, found by binary search
        // (P7-36: a second pass at `reserve(first)` could leave nothing when the reserve is dear).
        let signed = matches!(origin, Origin::Signed { .. });
        let gas_price = state.gas_price();
        let price: [Amount; GAS_DIMENSIONS] = gas_price.into();
        let evm_price = evm_base_fee(price, EVM_GAS_RATIO);
        // A context built by hand may have no uniqueness data: the run's nonce is `0` then.
        let uniqueness = context.uniqueness().unwrap_or(UniquenessData::Nonce(0));
        let (leaf, receipt_type, tx_chain_id) = match (&origin, rollup_tx_hash) {
            (Origin::Execute, Some(rollup_tx_hash)) => (
                Leaf::Selendra(SelendraTransaction {
                    chain_id,
                    rollup_tx_hash,
                    from: sender,
                    uniqueness,
                    gas_price: u128::from(evm_price.unwrap_or(u64::MAX)),
                    gas_limit: u64::MAX,
                    to,
                    value,
                    input: data.as_bytes(),
                    access_list: &access_list,
                }),
                Some(SELENDRA_TX_TYPE),
                chain_id,
            ),
            (
                Origin::Signed {
                    encoded,
                    receipt_type,
                    chain_id: tx_chain_id,
                    ..
                },
                _,
            ) => (Leaf::Signed(encoded), *receipt_type, *tx_chain_id),
            (Origin::Execute, None) => return Err(EvmError::MissingTxHash),
        };
        let transaction_leaf_bound = leaf.bound();
        let reserve_for =
            |gas_limit: u64| -> S::Gas { call_reserve::<S>(transaction_leaf_bound, gas_limit) };
        let (meter_gas, meter_funds) = (state.remaining_gas(), state.remaining_funds());
        // The transaction in revm's types (its gas limit and price are set below), and its initial
        // gas `I` from revm's own function for the block's fork. An `Rlp` call needs it for the
        // effective limit and for the charge (the native overhead is absorbed into it). It cannot
        // fail; `0` is the value that charges the most.
        let mut transaction = Tx {
            caller: Address::from(sender),
            to: to.map(Address::from),
            value: U256::from(value.get()),
            data: Bytes::copy_from_slice(data.as_bytes()),
            nonce: nonce.unwrap_or(0),
            gas_limit: 0,
            gas_price: 0,
            chain_id: tx_chain_id,
            access_list: access_list.iter().cloned().collect(),
        };
        let intrinsic = if signed {
            executor::initial_gas(&env, chain_id, &transaction).unwrap_or(0)
        } else {
            0
        };
        let effective = if signed {
            // An `Rlp` call: the largest `g` whose worst case fits the meter (`gas::
            // rlp_effective_gas_limit`, with its proof): the EVM gas `g × ratio` plus the overhead
            // above what the intrinsic gas and the logs' storage absorb.
            rlp_effective_gas_limit::<S>(&RlpLimit {
                upper: gas_limit.min(env.gas_limit).min(env.tx_gas_cap),
                intrinsic,
                leaf_bound: transaction_leaf_bound,
                entry: state.gas_info().gas_used,
                remaining_gas: meter_gas,
                remaining_funds: meter_funds,
                gas_price,
            })
        } else {
            let affordable_after = |reserve: S::Gas| -> u64 {
                let remaining: [u64; GAS_DIMENSIONS] = meter_gas
                    .checked_sub(reserve)
                    .unwrap_or(S::Gas::ZEROED)
                    .into();
                let funds = meter_funds.map(|funds| {
                    reserve
                        .checked_value(gas_price)
                        .and_then(|reserved| funds.checked_sub(reserved))
                        .unwrap_or(Amount::ZERO)
                });
                affordable_evm_gas(remaining, funds, price, EVM_GAS_RATIO)
            };
            // `first` ignores the reserve's growth with the gas limit: an upper bound that the
            // search then lowers.
            let first = gas_limit
                .min(env.gas_limit)
                .min(env.tx_gas_cap)
                .min(affordable_after(reserve_for(0)));
            largest_fitting(first, |g| g <= affordable_after(reserve_for(g)))
        };
        // How the call's EVM gas is charged before and after the run.
        let (before_run, after_run) = if signed {
            (Charge::TopUp, Charge::AfterRun { intrinsic })
        } else {
            (Charge::Native, Charge::Native)
        };

        // An `Rlp` call that signs more than the per-transaction cap is invalid, as Ethereum
        // refuses it, and is not run with less than it signed (P7-86). Checked before the block's
        // remaining gas: an invalid transaction is invalid whatever the block holds.
        if signed && gas_limit > env.tx_gas_cap {
            return Err(self.validation_failure(
                effective,
                before_run,
                EvmError::GasLimitAboveTxCap {
                    gas_limit,
                    cap: env.tx_gas_cap,
                },
                state,
            ));
        }

        // The block's gas limit is enforced per block (M3): a transaction whose gas limit
        // exceeds what is left of the block's is refused, not capped. It charges nothing
        // (P7-41): earlier transactions filled the block, so the refusal is not the sender's
        // doing, and the work before it is a few uncharged reads and a length over input the
        // transaction already paid to decode.
        let remaining_block = env.gas_limit.saturating_sub(pending.gas_used);
        if effective > remaining_block {
            return Err(EvmError::BlockGasExceeded {
                gas_limit: effective,
                remaining: remaining_block,
            });
        }

        // 5. The EVM gas price (`GASPRICE`). An `Execute` sees the base fee plus its transaction's
        // tip per gas (from the context); an `Rlp` call sees Ethereum's effective price of its fee
        // fields, and must offer at least the base fee. A validation failure runs no EVM work, so
        // every native unit is already billed: it pays the larger of the meter's total and
        // `min(effective, 21,000) × ratio`.
        let Some(evm_price) = evm_price else {
            return Err(self.validation_failure(
                effective,
                before_run,
                EvmError::GasPriceTooHigh,
                state,
            ));
        };
        let tx_gas_price = match &origin {
            // The tip of a `u64` price and `u64` basis points fits a `u128` with room for the
            // price itself, so no max fee (`u128::MAX`) caps it and the fallback cannot happen.
            Origin::Execute => effective_gas_price(
                evm_price,
                u128::MAX,
                tip_per_gas(evm_price, context.max_priority_fee_bips()),
            )
            .unwrap_or_else(|| u128::from(evm_price)),
            Origin::Signed {
                max_fee_per_gas,
                max_priority_fee_per_gas,
                ..
            } => {
                let Some(price) =
                    effective_gas_price(evm_price, *max_fee_per_gas, *max_priority_fee_per_gas)
                else {
                    return Err(self.validation_failure(
                        effective,
                        before_run,
                        EvmError::MaxFeePerGasBelowBaseFee {
                            max_fee_per_gas: Amount::new(*max_fee_per_gas),
                            base_fee: evm_price,
                        },
                        state,
                    ));
                };
                price
            }
        };

        // 6. The creation policy, for a top-level creation: before running anything.
        if to.is_none() && env.creation_policy == CreationPolicy::Allowlist {
            let allowed = {
                let mut free = state.metered().uncharged::<PricedByEvmGas>();
                self.is_creator(&sender, &mut free)?
            };
            if !allowed {
                return Err(self.validation_failure(
                    effective,
                    before_run,
                    EvmError::CreatorNotAllowed { address: sender },
                    state,
                ));
            }
        }

        // 7. Run revm.
        transaction.gas_limit = effective;
        transaction.gas_price = tx_gas_price;
        let run = {
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            let db = EvmDb::new(&*self, &mut free, Address::from(sender), nonce.unwrap_or(0));
            executor::run(db, &env, chain_id, transaction)
        };
        let run = match run {
            Ok(run) => run,
            Err(RunError::Invalid { reason }) => {
                return Err(self.validation_failure(
                    effective,
                    before_run,
                    EvmError::InvalidTransaction { reason },
                    state,
                ));
            }
            // A failure while running (a precompile provider's `Err`: Selendra's never returns
            // one) can come after all the gas ran: it is charged the whole effective limit.
            Err(RunError::Custom { reason }) => {
                return Err(self.failure(
                    effective,
                    after_run,
                    EvmError::InvalidTransaction { reason },
                    state,
                ));
            }
            // Code that is missing for a stored hash (corrupt state) is found after running
            // too: the whole effective limit.
            Err(RunError::Database(error @ EvmDbError::CodeMissing { .. })) => {
                return Err(self.failure(effective, after_run, EvmError::state(error), state));
            }
            // A failed state access (out of gas, corrupt bytes) poisons the phase: there is
            // nothing left to charge to.
            Err(RunError::Database(error)) => return Err(EvmError::state(error)),
        };

        // 8. Charge the gas used. An `Execute` is charged before any write (a failed charge then
        // wrote nothing). An `Rlp` call is charged last (below): its charge counts everything
        // charged since the meter was built, the pending entries and the event included. That
        // order is safe because a refused charge poisons the phase, and a poisoned phase reverts
        // every write of the call.
        let gas_used = run.result.tx_gas_used();
        if !signed {
            charge_evm_gas(gas_used, state)?;
        }
        let status = match &run.result {
            ExecutionResult::Success { .. } => ExecutionStatus::Success,
            ExecutionResult::Revert { .. } => ExecutionStatus::Revert,
            ExecutionResult::Halt { .. } => ExecutionStatus::Halt,
        };

        // 9 to 12: the rest of the call.
        let finished = self.finish(
            &run,
            Finish {
                creation_policy: env.creation_policy,
                sender,
                to,
                status,
                gas_used,
                effective,
                evm_price,
                tx_gas_price,
                receipt_type,
                pending: &pending,
                leaf,
            },
            state,
        );
        if !signed {
            return finished.map(|_| ());
        }
        // An `Rlp` call: every exit after the run is charged before it returns, so the sender
        // pays for the gas the EVM used even when what came after failed. A poisoned phase cannot
        // be charged: its error is returned as it is. The log storage the receipt took is
        // absorbed on the success path; a failure built no receipt (`logs` is zero: the same
        // formula, the most it charges).
        match finished {
            Ok(receipt_len) => top_up_after_run(
                gas_used,
                intrinsic,
                log_storage_gas::<S>(receipt_len),
                state,
            ),
            Err(error @ EvmError::State { .. }) => Err(error),
            Err(error) => Err(
                match top_up_after_run(gas_used, intrinsic, S::Gas::ZEROED, state) {
                    Ok(()) => error,
                    Err(charge_error) => charge_error,
                },
            ),
        }
    }

    /// Steps 9 to 12 of a call, after the run (and, for an `Execute`, after its charge): the
    /// creation policy in full, the commit, the EVM block's entry for the transaction and the
    /// event. Charges what the cache puts and the event charge, and nothing more. Returns the
    /// length of the receipt leaf it built.
    fn finish(
        &mut self,
        run: &Run,
        done: Finish<'_>,
        state: &mut impl TxState<S>,
    ) -> Result<u64, EvmError> {
        let Finish {
            creation_policy,
            sender,
            to,
            status,
            gas_used,
            effective,
            evm_price,
            tx_gas_price,
            receipt_type,
            pending,
            mut leaf,
        } = done;

        // 9. The creation policy, in full: nothing may have created an account (a nested
        // `CREATE` or `CREATE2` included) unless the sender is a creator.
        if creation_policy == CreationPolicy::Allowlist
            && run.state.iter().any(|(_, account)| account.is_created())
        {
            let allowed = {
                let mut free = state.metered().uncharged::<PricedByEvmGas>();
                self.is_creator(&sender, &mut free)?
            };
            if !allowed {
                return Err(EvmError::CreatorNotAllowed { address: sender });
            }
        }

        // 10. Commit, whatever the status (a revert's state writes nothing of its own).
        {
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            self.commit_effects(Address::from(sender), &run.state, &run.loaded, &mut free)?;
        }

        // 11. The EVM block's entry for this transaction: its leaves, in the per-block cache,
        // charged by the cache's own puts (the reserve covers them: section 4 of the brief).
        let receipt_len;
        {
            let tx_leaf = leaf.encode(effective, u128::from(evm_price));
            let cumulative =
                pending
                    .gas_used
                    .checked_add(gas_used)
                    .ok_or_else(|| EvmError::Inconsistent {
                        reason: "the block's cumulative gas overflows".to_string(),
                    })?;
            let logs = run.result.logs();
            let (receipt, bloom) = receipt_leaf_typed(
                receipt_type,
                status == ExecutionStatus::Success,
                cumulative,
                logs,
            );
            let mut totals = pending.clone();
            totals.count = pending.count.checked_add(1).ok_or_else(overflow)?;
            totals.gas_used = cumulative;
            totals.logs = u64::try_from(logs.len())
                .ok()
                .and_then(|len| pending.logs.checked_add(len))
                .ok_or_else(overflow)?;
            for (byte, add) in totals.bloom.iter_mut().zip(bloom.0.iter()) {
                *byte |= add;
            }
            let entry = PendingTxEntry {
                tx_len: u64::try_from(tx_leaf.len()).map_err(|_| overflow())?,
                receipt_len: u64::try_from(receipt.len()).map_err(|_| overflow())?,
                gas_price: tx_gas_price,
            };
            receipt_len = entry.receipt_len;
            let index = pending.count;
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            for (number, chunk) in pending::chunks(&tx_leaf, &receipt).into_iter().enumerate() {
                let number = u32::try_from(number).map_err(|_| overflow())?;
                free.cache_put(&pending::chunk_key(index, number), chunk)
                    .map_err(EvmError::state)?;
            }
            free.cache_put(&pending::entry_key(index), entry)
                .map_err(EvmError::state)?;
            free.cache_put(&pending::block_key(), totals)
                .map_err(EvmError::state)?;
        }

        // 12. The event.
        let created = match (&run.result, to) {
            (ExecutionResult::Success { .. }, None) => {
                run.result.created_address().map(EthereumAddress::from)
            }
            _ => None,
        };
        self.emit_event(
            state,
            Event::Executed {
                sender,
                to,
                created,
                status,
                gas_used,
            },
        )
        .map_err(EvmError::state)?;
        Ok(receipt_len)
    }

    /// A validation failure: charges [`VALIDATION_FAILURE_GAS`] (at most the effective gas limit)
    /// and returns `error`, or the error of a refused charge.
    fn validation_failure(
        &self,
        effective: u64,
        charge: Charge,
        error: EvmError,
        state: &mut impl TxState<S>,
    ) -> EvmError {
        self.failure(effective.min(VALIDATION_FAILURE_GAS), charge, error, state)
    }

    /// A failure that charges `gas` EVM gas (the effective limit for one found after running):
    /// returns `error`, or the error of a refused charge. How the gas is charged is `charge`'s.
    fn failure(
        &self,
        gas: u64,
        charge: Charge,
        error: EvmError,
        state: &mut impl TxState<S>,
    ) -> EvmError {
        let charged = match charge {
            Charge::Native => charge_evm_gas(gas, state),
            Charge::TopUp => top_up(gas, state),
            Charge::AfterRun { intrinsic } => {
                top_up_after_run(gas, intrinsic, S::Gas::ZEROED, state)
            }
        };
        match charged {
            Ok(()) => error,
            Err(charge_error) => charge_error,
        }
    }
}

/// What steps 9 to 12 of a call need from the earlier steps.
struct Finish<'a> {
    creation_policy: CreationPolicy,
    sender: EthereumAddress,
    to: Option<EthereumAddress>,
    status: ExecutionStatus,
    gas_used: u64,
    effective: u64,
    evm_price: u64,
    tx_gas_price: u128,
    receipt_type: Option<u8>,
    pending: &'a PendingBlock,
    leaf: Leaf<'a>,
}

/// A count that cannot overflow in a block bounded by its gas limit.
fn overflow() -> EvmError {
    EvmError::Inconsistent {
        reason: "a count of the EVM block overflows".to_string(),
    }
}

/// Charges `gas_used` EVM gas: `gas_used × EVM_GAS_RATIO[d]` in each dimension (checked, U1).
fn charge_evm_gas<S: Spec>(gas_used: u64, state: &mut impl TxState<S>) -> Result<(), EvmError> {
    let charge = evm_gas_charge(gas_used, EVM_GAS_RATIO).ok_or(EvmError::GasOverflow)?;
    state
        .charge_gas(S::Gas::from(charge))
        .map_err(EvmError::state)
}

/// Tops the meter's gas used up to `gas × EVM_GAS_RATIO[d]` in each dimension: charges
/// `max(gas × EVM_GAS_RATIO[d] − used[d], 0)` (checked). After it the meter's total is
/// `max(gas × EVM_GAS_RATIO[d], used[d])`. It is the charge of an `Rlp` call's validation
/// failure, which ran no EVM work: every native unit is already billed, so the call pays the
/// larger of the overhead and the gas it is charged. Never more than `gas × EVM_GAS_RATIO[d] −
/// used[d]` per dimension, and it cannot underflow.
fn top_up<S: Spec>(gas: u64, state: &mut impl TxState<S>) -> Result<(), EvmError> {
    let target = evm_gas_charge(gas, EVM_GAS_RATIO).ok_or(EvmError::GasOverflow)?;
    let used: [u64; GAS_DIMENSIONS] = state.gas_info().gas_used.into();
    let mut charge = [0u64; GAS_DIMENSIONS];
    for ((charge, target), used) in charge.iter_mut().zip(target).zip(used) {
        *charge = target.saturating_sub(used);
    }
    state
        .charge_gas(S::Gas::from(charge))
        .map_err(EvmError::state)
}

/// Tops the meter's gas used up to [`rlp_target_total`] (D1's promise for an `Rlp` call after
/// the run): `gas × EVM_GAS_RATIO + (used − (intrinsic × EVM_GAS_RATIO + logs))⁺` per dimension.
/// The native overhead is absorbed into the intrinsic gas and the logs' storage only; what
/// exceeds them is paid on top. The charge is that total less `used`, saturating at zero.
fn top_up_after_run<S: Spec>(
    gas: u64,
    intrinsic: u64,
    logs: S::Gas,
    state: &mut impl TxState<S>,
) -> Result<(), EvmError> {
    let used: [u64; GAS_DIMENSIONS] = state.gas_info().gas_used.into();
    let target =
        rlp_target_total(gas, used, intrinsic, logs.into()).ok_or(EvmError::GasOverflow)?;
    let mut charge = [0u64; GAS_DIMENSIONS];
    for ((charge, target), used) in charge.iter_mut().zip(target).zip(used) {
        *charge = target.saturating_sub(used);
    }
    state
        .charge_gas(S::Gas::from(charge))
        .map_err(EvmError::state)
}
