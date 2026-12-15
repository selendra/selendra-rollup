//! The `Execute` call: one EVM transaction on revm, its gas charged, its effects committed.
//!
//! Adapted from upstream `sov-evm`'s `call.rs` (see the crate documentation for the execution
//! model and `docs/plans/phase7-s4a-brief.md` for the order of steps and what each failure
//! charges).

use revm::context::result::ExecutionResult;
use revm::primitives::{Address, Bytes, U256};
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
use crate::gas::{affordable_evm_gas, evm_gas_charge};
use crate::{
    AccessListItem, CallData, CreationPolicy, EVM_GAS_RATIO, Event, Evm, EvmError, ExecutionStatus,
    MAX_ACCESS_LIST_ADDRESSES, evm_base_fee,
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

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// Runs an `Execute` call (see [`CallMessage::Execute`](crate::CallMessage::Execute)).
    pub(crate) fn execute(
        &mut self,
        call: ExecuteCall,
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

        // 2. The environment (uncharged reads: priced by EVM gas, D1-B).
        let height = state.rollup_height_to_access().get();
        let (env, chain_id) = {
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            (self.block_env(&mut free)?, self.chain_id(&mut free)?)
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
        // the meter can pay for (P5-46), less what the event will cost (the meter must be able
        // to pay for it after the EVM's gas).
        let reserve = executed_event_reserve::<S>();
        let gas_price = state.gas_price();
        let remaining: [u64; GAS_DIMENSIONS] = state
            .remaining_gas()
            .checked_sub(reserve)
            .unwrap_or(S::Gas::ZEROED)
            .into();
        let funds = state.remaining_funds().map(|funds| {
            reserve
                .checked_value(gas_price)
                .and_then(|reserved| funds.checked_sub(reserved))
                .unwrap_or(Amount::ZERO)
        });
        let price: [Amount; GAS_DIMENSIONS] = gas_price.into();
        let affordable = affordable_evm_gas(remaining, funds, price, EVM_GAS_RATIO);
        let effective = gas_limit
            .min(env.gas_limit)
            .min(env.tx_gas_cap)
            .min(affordable);

        // 5. The EVM gas price (`GASPRICE`).
        let Some(evm_price) = evm_base_fee(price, EVM_GAS_RATIO) else {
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
            chain_id,
            access_list: access_list.into_iter().collect(),
        };
        let run = {
            let mut free = state.metered().uncharged::<PricedByEvmGas>();
            let db = EvmDb::new(&*self, &mut free, Address::from(sender), nonce.unwrap_or(0));
            executor::run(db, &env, transaction)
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

        // 11. The event.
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

/// Charges `gas_used` EVM gas: `gas_used × EVM_GAS_RATIO[d]` in each dimension (checked, U1).
fn charge_evm_gas<S: Spec>(gas_used: u64, state: &mut impl TxState<S>) -> Result<(), EvmError> {
    let charge = evm_gas_charge(gas_used, EVM_GAS_RATIO).ok_or(EvmError::GasOverflow)?;
    state
        .charge_gas(S::Gas::from(charge))
        .map_err(EvmError::state)
}
