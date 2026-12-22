//! Plain revm, the reference of the differential test (Phase 7 S10b, M5): revm's mainnet handler,
//! mainnet instructions and its own precompiles for Prague, over `CacheDB<EmptyDB>`, with the
//! block environment, the chain ID and the limits of a Selendra block.
//!
//! The one thing it does that plain Ethereum does not is the fee correction ([`Plain::run`]):
//! Selendra charges an `Execute` through the gas meter, never the sender's SEL, so the plain side
//! gives back exactly what revm deducted.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, Log, TxKind, U256};
use revm::context::result::{ExecutionResult, HaltReason};
use revm::context::{BlockEnv, CfgEnv, Context, ContextTr, Journal, TxEnv};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::transaction::{AccessList, AccessListItem};
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::KECCAK_EMPTY;
use revm::primitives::hardfork::SpecId;
use revm::state::{AccountInfo, Bytecode};
use revm::{ExecuteCommitEvm, MainBuilder, MainContext, MainnetEvm};
use selendra_evm::{EvmBlockEnv, MAX_EVM_TX_GAS};

type Ctx = Context<BlockEnv, TxEnv, CfgEnv, CacheDB<EmptyDB>, Journal<CacheDB<EmptyDB>>, ()>;

/// How a transaction that plain revm ran ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainStatus {
    Success,
    Revert,
    /// A halt, with revm's reason.
    Halt(String),
}

/// What plain revm made of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainOutcome {
    /// revm's validation refused it (nothing ran), with its message.
    Refused(String),
    Ran {
        status: PlainStatus,
        /// The gas used (after the refund, and at least EIP-7623's floor).
        gas_used: u64,
        /// A call's return data, a revert's data, a creation's code.
        output: Bytes,
        logs: Vec<Log>,
        /// The address a successful creation made.
        created: Option<Address>,
    },
}

/// An account as the comparison sees it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Account {
    pub balance: U256,
    pub nonce: u64,
    pub code: Bytes,
    /// Every slot revm's cache holds for the account, zero values included.
    pub storage: BTreeMap<U256, U256>,
}

/// Plain revm over an in-memory database.
pub struct Plain {
    evm: MainnetEvm<Ctx>,
    gas_price: u128,
}

impl Plain {
    /// An EVM in Selendra's block `env` on chain `chain_id`: the same block fields, the code size
    /// limit (and twice it for init code), the per-transaction cap of Prague (EIP-7825) and
    /// nothing else changed. `gas_price` is what `GASPRICE` shows.
    #[allow(clippy::field_reassign_with_default)]
    pub fn new(env: &EvmBlockEnv, chain_id: u64, gas_price: u128) -> Self {
        let code_limit = usize::try_from(env.max_code_size).unwrap();
        let evm = Context::mainnet()
            .with_db(CacheDB::new(EmptyDB::new()))
            .modify_cfg_chained(|cfg| {
                cfg.set_spec_and_mainnet_gas_params(SpecId::PRAGUE);
                cfg.chain_id = chain_id;
                cfg.limit_contract_code_size = Some(code_limit);
                cfg.limit_contract_initcode_size = Some(code_limit * 2);
                cfg.tx_gas_limit_cap = Some(MAX_EVM_TX_GAS);
            })
            .build_mainnet();
        let mut plain = Self { evm, gas_price };
        plain.set_block(env);
        plain
    }

    /// Moves to the block `env` (the hashes of the blocks before it are set by
    /// [`set_block_hash`](Self::set_block_hash)).
    #[allow(clippy::field_reassign_with_default)]
    pub fn set_block(&mut self, env: &EvmBlockEnv) {
        let mut block = BlockEnv::default();
        block.number = U256::from(env.number);
        block.beneficiary = env.coinbase.into();
        block.timestamp = U256::from(env.timestamp);
        block.gas_limit = env.gas_limit;
        block.basefee = env.base_fee;
        block.difficulty = U256::ZERO;
        block.prevrandao = Some(B256::from(env.prevrandao));
        block.blob_excess_gas_and_price =
            Some(BlobExcessGasAndPrice::new_with_spec(0, SpecId::PRAGUE));
        block.slot_num = env.number;
        self.evm.ctx.modify_block(|b| *b = block);
    }

    /// Sets the hash `BLOCKHASH(number)` returns (zero for a block Selendra keeps none of).
    pub fn set_block_hash(&mut self, number: u64, hash: B256) {
        self.evm
            .ctx
            .db_mut()
            .cache
            .block_hashes
            .insert(U256::from(number), hash);
    }

    pub fn set_gas_price(&mut self, gas_price: u128) {
        self.gas_price = gas_price;
    }

    /// Gives `address` a balance and, if `code` is not empty, a contract with this nonce and
    /// these storage slots.
    pub fn insert(
        &mut self,
        address: Address,
        balance: u128,
        nonce: u64,
        code: &[u8],
        storage: &[(U256, U256)],
    ) {
        let mut info = AccountInfo::default()
            .with_balance(U256::from(balance))
            .with_nonce(nonce);
        if !code.is_empty() {
            info = info.with_code(Bytecode::new_raw(Bytes::copy_from_slice(code)));
        }
        let db = self.evm.ctx.db_mut();
        db.insert_account_info(address, info);
        for (slot, value) in storage {
            let Ok(()) = db.insert_account_storage(address, *slot, *value);
        }
    }

    /// The account's info, if the cache holds one.
    fn info(&mut self, address: Address) -> AccountInfo {
        self.evm
            .ctx
            .db_mut()
            .cache
            .accounts
            .get(&address)
            .map(|account| account.info.clone())
            .unwrap_or_default()
    }

    fn set_info(&mut self, address: Address, info: AccountInfo) {
        self.evm.ctx.db_mut().insert_account_info(address, info);
    }

    /// Runs one transaction from the externally owned account `caller` and commits it.
    ///
    /// The caller's nonce is `nonce` for the run (a creation's address comes from it). With
    /// `keep_nonce` false, the caller's nonce is back to zero afterwards: Selendra does not know
    /// an externally owned account's nonce (D4), so that is what the comparison needs; true
    /// leaves the nonce as Ethereum would (the D4 pin).
    ///
    /// **The fee correction**, and only it: revm deducts `gas_limit × gas_price` from the caller
    /// before the run and refunds the unused gas, so the caller pays `gas_used × gas_price` and
    /// the coinbase gets `gas_used × (gas_price − base_fee)`, which is zero when the price is the
    /// base fee. Selendra charges neither. Revm also refuses a caller who cannot cover
    /// `value + gas_limit × gas_price`, where Selendra needs `value`, so the caller is credited
    /// `gas_limit × gas_price` before the run, and after it debited
    /// `(gas_limit − gas_used) × gas_price` back out: the net is exactly the fee revm took, given
    /// back. A refused transaction changes nothing.
    // revm's environments are `#[non_exhaustive]`: fields are set after construction.
    #[allow(clippy::field_reassign_with_default, clippy::too_many_arguments)]
    pub fn run(
        &mut self,
        caller: Address,
        nonce: u64,
        to: Option<Address>,
        value: u128,
        data: &[u8],
        gas_limit: u64,
        keep_nonce: bool,
    ) -> PlainOutcome {
        self.run_listed(caller, nonce, to, value, data, gas_limit, keep_nonce, &[])
    }

    /// [`run`](Self::run) with an EIP-2930 access list: `(address, storage keys)` entries, as
    /// given (duplicates included).
    #[allow(clippy::field_reassign_with_default, clippy::too_many_arguments)]
    pub fn run_listed(
        &mut self,
        caller: Address,
        nonce: u64,
        to: Option<Address>,
        value: u128,
        data: &[u8],
        gas_limit: u64,
        keep_nonce: bool,
        access_list: &[(Address, Vec<B256>)],
    ) -> PlainOutcome {
        let reserved = u128::from(gas_limit) * self.gas_price;
        let before = self.info(caller);
        let mut info = before.clone();
        info.nonce = nonce;
        info.balance += U256::from(reserved);
        self.set_info(caller, info);

        let mut tx = TxEnv::default();
        tx.tx_type = 1;
        tx.caller = caller;
        tx.kind = to.map_or(TxKind::Create, TxKind::Call);
        tx.value = U256::from(value);
        tx.data = Bytes::copy_from_slice(data);
        tx.nonce = nonce;
        tx.gas_limit = gas_limit;
        tx.gas_price = self.gas_price;
        tx.chain_id = Some(self.evm.ctx.cfg.chain_id);
        tx.access_list = access_list_of(access_list);

        let (outcome, paid) = match self.evm.transact_commit(tx) {
            Err(error) => (PlainOutcome::Refused(error.to_string()), None),
            Ok(result) => {
                let gas_used = result.tx_gas_used();
                let (status, output, logs, created) = match result {
                    ExecutionResult::Success { logs, output, .. } => {
                        let created = output.address().copied();
                        (PlainStatus::Success, output.into_data(), logs, created)
                    }
                    ExecutionResult::Revert { output, logs, .. } => {
                        (PlainStatus::Revert, output, logs, None)
                    }
                    ExecutionResult::Halt { reason, logs, .. } => (
                        PlainStatus::Halt(halt_name(&reason)),
                        Bytes::new(),
                        logs,
                        None,
                    ),
                };
                (
                    PlainOutcome::Ran {
                        status,
                        gas_used,
                        output,
                        logs,
                        created,
                    },
                    Some(gas_used),
                )
            }
        };
        // Give back what revm took: nothing was deducted if it refused, and everything but the
        // gas used was refunded if it ran.
        let mut info = self.info(caller);
        let returned = match paid {
            None => reserved,
            Some(gas_used) => reserved - u128::from(gas_used) * self.gas_price,
        };
        info.balance -= U256::from(returned);
        if !keep_nonce {
            info.nonce = 0;
        }
        self.set_info(caller, info);
        outcome
    }

    /// Runs one signed transaction from `caller` the way Ethereum does, **with no fee
    /// correction**: revm deducts the fee from the caller (`gas_used × effective price`), pays the
    /// priority part to the coinbase and burns the base part, and refuses a caller who cannot
    /// cover `value + gas_limit × max fee`. The caller's nonce is `nonce` for the run and zero
    /// after it (as for [`run`](Self::run): D4). `pricing` is the transaction's type and fee
    /// fields; `gas_price` of [`new`](Self::new) is not used.
    #[allow(clippy::field_reassign_with_default, clippy::too_many_arguments)]
    pub fn run_signed(
        &mut self,
        caller: Address,
        nonce: u64,
        to: Option<Address>,
        value: u128,
        data: &[u8],
        gas_limit: u64,
        pricing: Pricing,
        access_list: &[(Address, Vec<B256>)],
    ) -> PlainOutcome {
        let mut info = self.info(caller);
        info.nonce = nonce;
        self.set_info(caller, info);

        let mut tx = TxEnv::default();
        let (tx_type, price, priority) = match pricing {
            Pricing::Legacy(price) => (0, price, None),
            Pricing::Eip2930(price) => (1, price, None),
            Pricing::Eip1559 { max_fee, priority } => (2, max_fee, Some(priority)),
        };
        tx.tx_type = tx_type;
        tx.caller = caller;
        tx.kind = to.map_or(TxKind::Create, TxKind::Call);
        tx.value = U256::from(value);
        tx.data = Bytes::copy_from_slice(data);
        tx.nonce = nonce;
        tx.gas_limit = gas_limit;
        tx.gas_price = price;
        tx.gas_priority_fee = priority;
        tx.chain_id = Some(self.evm.ctx.cfg.chain_id);
        tx.access_list = access_list_of(access_list);

        let outcome = match self.evm.transact_commit(tx) {
            Err(error) => PlainOutcome::Refused(error.to_string()),
            Ok(result) => {
                let gas_used = result.tx_gas_used();
                let (status, output, logs, created) = match result {
                    ExecutionResult::Success { logs, output, .. } => {
                        let created = output.address().copied();
                        (PlainStatus::Success, output.into_data(), logs, created)
                    }
                    ExecutionResult::Revert { output, logs, .. } => {
                        (PlainStatus::Revert, output, logs, None)
                    }
                    ExecutionResult::Halt { reason, logs, .. } => (
                        PlainStatus::Halt(halt_name(&reason)),
                        Bytes::new(),
                        logs,
                        None,
                    ),
                };
                PlainOutcome::Ran {
                    status,
                    gas_used,
                    output,
                    logs,
                    created,
                }
            }
        };
        let mut info = self.info(caller);
        info.nonce = 0;
        self.set_info(caller, info);
        outcome
    }

    /// The balance of `address` (zero if the cache holds none).
    pub fn balance_of(&mut self, address: Address) -> U256 {
        self.info(address).balance
    }

    /// Every account the cache holds that exists, with its code and storage slots.
    pub fn accounts(&self) -> BTreeMap<Address, Account> {
        let db = &self.evm.ctx.journaled_state.database;
        db.cache
            .accounts
            .iter()
            .filter(|(_, account)| {
                account.account_state != revm::database::AccountState::NotExisting
            })
            .map(|(address, account)| {
                let info = &account.info;
                let code = if info.code_hash == KECCAK_EMPTY || info.code_hash.is_zero() {
                    Bytes::new()
                } else {
                    info.code
                        .clone()
                        .or_else(|| db.cache.contracts.get(&info.code_hash).cloned())
                        .map(|code| code.original_bytes())
                        .unwrap_or_default()
                };
                (
                    *address,
                    Account {
                        balance: info.balance,
                        nonce: info.nonce,
                        code,
                        storage: account.storage.iter().map(|(k, v)| (*k, *v)).collect(),
                    },
                )
            })
            .collect()
    }

    /// The addresses of [`accounts`](Self::accounts).
    pub fn addresses(&self) -> BTreeSet<Address> {
        self.accounts().into_keys().collect()
    }
}

/// How a signed transaction prices its gas (the fields of its type).
#[derive(Debug, Clone, Copy)]
pub enum Pricing {
    /// A legacy transaction with this gas price.
    Legacy(u128),
    /// An EIP-2930 transaction with this gas price.
    Eip2930(u128),
    /// An EIP-1559 transaction.
    Eip1559 { max_fee: u128, priority: u128 },
}

fn access_list_of(list: &[(Address, Vec<B256>)]) -> AccessList {
    AccessList(
        list.iter()
            .map(|(address, keys)| AccessListItem {
                address: *address,
                storage_keys: keys.clone(),
            })
            .collect(),
    )
}

fn halt_name(reason: &HaltReason) -> String {
    format!("{reason:?}")
}
