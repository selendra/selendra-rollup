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
use crate::executor::{self, RunError, Tx};
use crate::gas::{
    affordable_evm_gas, evm_gas_charge, largest_fitting, max_leaves_len, pending_cost,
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
    /// differences of [`Origin::Signed`].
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
        // so the limit is the largest `g` with `g <= affordable(reserve(g))`, found by binary
        // search below the limit that ignores the growth (`first`, an upper bound): the meter
        // can then pay `gas_used × ratio + pending_cost(L) + event` after the run (P7-36: a
        // second pass at `reserve(first)` could leave nothing when the reserve is dear).
        let gas_price = state.gas_price();
        let price: [Amount; GAS_DIMENSIONS] = gas_price.into();
        let evm_price = evm_base_fee(price, EVM_GAS_RATIO);
        // A context built by hand may have no uniqueness data: the run's nonce is `0` then.
        let uniqueness = context.uniqueness().unwrap_or(UniquenessData::Nonce(0));
        let (mut leaf, receipt_type, tx_chain_id) = match (&origin, rollup_tx_hash) {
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
                },
                _,
            ) => (Leaf::Signed(encoded), *receipt_type, *tx_chain_id),
            (Origin::Execute, None) => return Err(EvmError::MissingTxHash),
        };
        let transaction_leaf_bound = leaf.bound();
        let reserve_for = |gas_limit: u64| -> S::Gas {
            executed_event_reserve::<S>()
                .checked_combine(pending_cost::<S>(max_leaves_len(
                    transaction_leaf_bound,
                    gas_limit,
                )))
                .unwrap_or(S::Gas::MAX)
        };
        let (meter_gas, meter_funds) = (state.remaining_gas(), state.remaining_funds());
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
        let first = gas_limit
            .min(env.gas_limit)
            .min(env.tx_gas_cap)
            .min(affordable_after(reserve_for(0)));
        let effective = largest_fitting(first, |g| g <= affordable_after(reserve_for(g)));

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

        // 5. The EVM gas price (`GASPRICE`).
        let Some(evm_price) = evm_price else {
            return Err(self.validation_failure(effective, EvmError::GasPriceTooHigh, state));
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
                    EvmError::CreatorNotAllowed { address: sender },
                    state,
                ));
            }
        }

        // 7. Run revm.
        let transaction = Tx {
            caller: Address::from(sender),
            to: to.map(Address::from),
            value: U256::from(value.get()),
            data: Bytes::copy_from_slice(data.as_bytes()),
            nonce: nonce.unwrap_or(0),
            gas_limit: effective,
            gas_price: u128::from(evm_price),
            chain_id: tx_chain_id,
            access_list: access_list.iter().cloned().collect(),
        };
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
                    EvmError::InvalidTransaction { reason },
                    state,
                ));
            }
            // A failure while running (a precompile's fatal error) can come after all the gas
            // ran: it is charged the whole effective limit.
            Err(RunError::Custom { reason }) => {
                return Err(self.failure(
                    effective,
                    EvmError::InvalidTransaction { reason },
                    state,
                ));
            }
            // Code that is missing for a stored hash (corrupt state) is found after running
            // too: the whole effective limit.
            Err(RunError::Database(error @ EvmDbError::CodeMissing { .. })) => {
                return Err(self.failure(effective, EvmError::state(error), state));
            }
            // A failed state access (out of gas, corrupt bytes) poisons the phase: there is
            // nothing left to charge to.
            Err(RunError::Database(error)) => return Err(EvmError::state(error)),
        };

        // 8. Charge the gas used, before any write.
        let gas_used = run.result.tx_gas_used();
        charge_evm_gas(gas_used, state)?;
        let status = match &run.result {
            ExecutionResult::Success { .. } => ExecutionStatus::Success,
            ExecutionResult::Revert { .. } => ExecutionStatus::Revert,
            ExecutionResult::Halt { .. } => ExecutionStatus::Halt,
        };

        // 9. The creation policy, in full: nothing may have created an account (a nested
        // `CREATE` or `CREATE2` included) unless the sender is a creator.
        if env.creation_policy == CreationPolicy::Allowlist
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
            };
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
        .map_err(EvmError::state)
    }

    /// A validation failure: charges [`VALIDATION_FAILURE_GAS`] (at most the effective gas limit)
    /// and returns `error`, or the error of a refused charge.
    fn validation_failure(
        &self,
        effective: u64,
        error: EvmError,
        state: &mut impl TxState<S>,
    ) -> EvmError {
        self.failure(effective.min(VALIDATION_FAILURE_GAS), error, state)
    }

    /// A failure that charges `gas` EVM gas (the effective limit for one found after running):
    /// returns `error`, or the error of a refused charge.
    fn failure(&self, gas: u64, error: EvmError, state: &mut impl TxState<S>) -> EvmError {
        match charge_evm_gas(gas, state) {
            Ok(()) => error,
            Err(charge_error) => charge_error,
        }
    }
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
