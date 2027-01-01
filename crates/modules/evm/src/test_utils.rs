//! Test support (the `test-utils` feature; never in a node or guest build): [`TestChainInfo`],
//! a module that implements [`ChainInfo`] for the unit tests (a runtime uses chain-state), and
//! [`run_precompile`], which runs one call through the EVM's precompile provider, and what the
//! Ethereum state-test runner (Phase 7 S10a) drives: [`check_rlp_transaction`] (the RLP
//! authenticator's own checks on raw bytes) and [`run_in_memory`] (one transaction through
//! Selendra's EVM configuration over an in-memory database).

use std::collections::BTreeMap;
use std::convert::Infallible;

use alloy_primitives::{Address, Bytes, Log, U256};
use borsh::{BorshDeserialize, BorshSerialize};
use revm::context::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::database_interface::{Database, DatabaseCommit};
use revm::primitives::{B256, KECCAK_EMPTY};
use revm::state::{AccountInfo, Bytecode};
use selendra_modules_api::{
    Amount, ChainInfo, ConsensusType, Context, ErrorContext, ErrorDetail, Gas, GenesisState,
    Module, ModuleId, ModuleInfo, NotInstantiable, Spec, TxState, required_option, to_json_object,
};
use selendra_state::{
    AccessoryStateMap, AccessoryStateReaderAndWriter, AccessoryStateValue, Kernel,
    KernelStateValue, StateReader, Storage,
};
use serde::{Deserialize, Serialize};

use selendra_interface::da::DaSpec;
use selendra_modules_api::TokenId;
use selendra_modules_api::test_utils::TestSpec;
use selendra_primitives::EthereumAddress;

use crate::executor::{self, RunError, Tx};
use crate::precompiles::memory::{MemoryBank, call_inputs, context};
use crate::precompiles::{BankReader, EvmPrecompiles};
use crate::{
    AccessListItem, BlockRange, ChunkPosition, Evm, EvmBlockEnv, EvmBlockRecord, EvmFork, EvmHash,
    EvmTxRecord, PrecompileSet, TxPosition,
};
use revm::handler::PrecompileProvider;
use revm::interpreter::InstructionResult;

/// A test module that implements [`ChainInfo`] (discriminant 230, `test_chain_info`): the block's
/// base fee and time live in Kernel state, set at genesis and by [`TestChainInfoCall`]s, which
/// anyone may make (test only).
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 230, name = "test_chain_info")]
pub struct TestChainInfo<S: Spec> {
    #[id]
    id: ModuleId,
    /// The base fee per gas of the block being built.
    #[state(item = 0)]
    base_fee: KernelStateValue<<S::Gas as Gas>::Price>,
    /// The block's time in seconds.
    #[state(item = 1)]
    timestamp: KernelStateValue<u64>,
    /// The chain ID.
    #[state(item = 2)]
    chain_id: KernelStateValue<u64>,
}

/// The genesis configuration of [`TestChainInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(bound = "", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "TestChainInfoConfig")]
pub struct TestChainInfoConfig<S: Spec> {
    /// The base fee per gas.
    pub base_fee: <S::Gas as Gas>::Price,
    /// The time in seconds.
    pub timestamp: u64,
    /// The chain ID, which the EVM's genesis must repeat.
    pub chain_id: u64,
}

/// The calls of [`TestChainInfo`]. No authorization (test only). Tags: `0` `Set`, `1` `Clear`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "TestChainInfoCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum TestChainInfoCall<S: Spec> {
    /// Sets the base fee and the time, each only if given.
    Set {
        /// The new base fee, or `None` to leave it.
        #[serde(deserialize_with = "required_option")]
        base_fee: Option<<S::Gas as Gas>::Price>,
        /// The new time, or `None` to leave it.
        #[serde(deserialize_with = "required_option")]
        timestamp: Option<u64>,
    } = 0,
    /// Deletes both, so that the reads return `None`.
    Clear = 1,
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Spec> arbitrary::Arbitrary<'a> for TestChainInfoCall<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary()? {
            let base_fee: Option<
                [selendra_modules_api::Amount; selendra_modules_api::GAS_DIMENSIONS],
            > = u.arbitrary()?;
            Self::Set {
                base_fee: base_fee.map(Into::into),
                timestamp: u.arbitrary()?,
            }
        } else {
            Self::Clear
        })
    }
}

/// Why a [`TestChainInfoCall`] failed: only a failed state access.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "error_code", rename_all = "snake_case")]
pub enum TestChainInfoError {
    /// A state access failed (e.g. out of gas).
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
}

impl ErrorDetail for TestChainInfoError {
    fn error_detail(&self) -> Result<ErrorContext, Box<dyn std::error::Error + Send + Sync>> {
        Ok(to_json_object(self)?)
    }
}

impl TestChainInfoError {
    fn state(error: impl core::fmt::Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }
}

impl<S: Spec> Module for TestChainInfo<S> {
    type Config = TestChainInfoConfig<S>;
    type CallMessage = TestChainInfoCall<S>;
    type Event = NotInstantiable;
    type Error = TestChainInfoError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &TestChainInfoConfig<S>,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.base_fee.set(&config.base_fee, state)?;
        self.timestamp.set(&config.timestamp, state)?;
        self.chain_id.set(&config.chain_id, state)?;
        Ok(())
    }

    fn call(
        &mut self,
        message: TestChainInfoCall<S>,
        _context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), TestChainInfoError> {
        match message {
            TestChainInfoCall::Set {
                base_fee,
                timestamp,
            } => {
                if let Some(base_fee) = base_fee {
                    self.base_fee
                        .set(&base_fee, state)
                        .map_err(TestChainInfoError::state)?;
                }
                if let Some(timestamp) = timestamp {
                    self.timestamp
                        .set(&timestamp, state)
                        .map_err(TestChainInfoError::state)?;
                }
                Ok(())
            }
            TestChainInfoCall::Clear => {
                self.base_fee
                    .delete(state)
                    .map_err(TestChainInfoError::state)?;
                self.timestamp
                    .delete(state)
                    .map_err(TestChainInfoError::state)
            }
        }
    }
}

impl<S: Spec> ChainInfo<S> for TestChainInfo<S> {
    fn chain_id<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64> {
        self.chain_id.get(state).ok().flatten()
    }

    fn base_fee_per_gas<A: StateReader<Kernel>>(
        &self,
        state: &mut A,
    ) -> Option<<S::Gas as Gas>::Price> {
        self.base_fee.get(state).ok().flatten()
    }

    fn block_timestamp<A: StateReader<Kernel>>(&self, state: &mut A) -> Option<u64> {
        self.timestamp.get(state).ok().flatten()
    }
}

/// How a precompile call ended (see [`PrecompileRun`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompileRunStatus {
    /// The precompile succeeded.
    Success,
    /// It reverted (no precompile does today).
    Revert,
    /// It halted out of gas: the call's gas limit was below its cost.
    OutOfGas,
    /// It halted for another reason (an invalid input): all the gas is spent, no output.
    Halt,
    /// The provider returned `Err` (`EVMError::Custom`): it never does, and a test asserts so.
    ProviderError(String),
}

/// The result of [`run_precompile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecompileRun {
    /// How the call ended.
    pub status: PrecompileRunStatus,
    /// The gas spent: a halt spends all of the call's gas limit.
    pub gas_used: u64,
    /// The output bytes (none for a halt).
    pub output: Vec<u8>,
}

/// Runs one call of `address` with `input` and `gas_limit` through the EVM's precompile provider
/// (the one a transaction runs with) at `fork`, with `enabled` Selendra precompiles on and the
/// bank balances `balances` (account, token, amount; SEL included, for the refusal's test) in an
/// in-memory bank. `None` if the address is not a precompile in this configuration.
pub fn run_precompile(
    fork: EvmFork,
    enabled: PrecompileSet,
    address: EthereumAddress,
    input: &[u8],
    gas_limit: u64,
    balances: &[(EthereumAddress, TokenId, u128)],
) -> Option<PrecompileRun> {
    let spec = fork.spec_id();
    let mut bank = MemoryBank::default();
    for (account, token, amount) in balances {
        bank.balances.insert(((*account).into(), *token), *amount);
    }
    let mut context = context(bank, spec);
    let mut provider = EvmPrecompiles::new(spec, enabled);
    let inputs = call_inputs(address.into(), input, gas_limit);
    match provider.run(&mut context, &inputs) {
        Ok(None) => None,
        Ok(Some(result)) => {
            let status = match result.result {
                InstructionResult::Return => PrecompileRunStatus::Success,
                InstructionResult::Revert => PrecompileRunStatus::Revert,
                InstructionResult::PrecompileOOG => PrecompileRunStatus::OutOfGas,
                _ => PrecompileRunStatus::Halt,
            };
            Some(PrecompileRun {
                status,
                gas_used: gas_limit.saturating_sub(result.gas.remaining()),
                output: result.output.to_vec(),
            })
        }
        Err(error) => Some(PrecompileRun {
            status: PrecompileRunStatus::ProviderError(error),
            gas_used: 0,
            output: Vec::new(),
        }),
    }
}

/// The accessory items of the block records (S9), cloned out of an [`Evm`]: a test arranges or
/// damages the stored records with them (through `TestRunner::query_accessory`), which no public
/// call does.
#[derive(Debug, Clone)]
pub struct RecordItems {
    /// Item 10: the block between the end hook and the finalize hook.
    pub unsealed_block: AccessoryStateValue<EvmBlockRecord>,
    /// Item 11: the sealed blocks, by number.
    pub blocks: AccessoryStateMap<u64, EvmBlockRecord>,
    /// Item 12: a block's number, by its hash.
    pub block_numbers: AccessoryStateMap<EvmHash, u64>,
    /// Item 13: the range of blocks kept.
    pub block_range: AccessoryStateValue<BlockRange>,
    /// Item 14: the transactions' records.
    pub transactions: AccessoryStateMap<TxPosition, EvmTxRecord>,
    /// Item 15: the chunks of the transactions' leaves.
    pub tx_chunks: AccessoryStateMap<ChunkPosition, Vec<u8>>,
    /// Item 16: a transaction's position, by its hash.
    pub tx_positions: AccessoryStateMap<EvmHash, TxPosition>,
}

/// The block record items of `evm`.
pub fn record_items<S: Spec, C: ChainInfo<S>>(evm: &Evm<S, C>) -> RecordItems {
    RecordItems {
        unsealed_block: evm.unsealed_block.clone(),
        blocks: evm.blocks.clone(),
        block_numbers: evm.block_numbers.clone(),
        block_range: evm.block_range.clone(),
        transactions: evm.transactions.clone(),
        tx_chunks: evm.tx_chunks.clone(),
        tx_positions: evm.tx_positions.clone(),
    }
}

/// Runs the finalize hook's work again for the newest sealed block, with `kept` blocks kept
/// instead of [`BLOCK_RECORDS_KEPT`](crate::BLOCK_RECORDS_KEPT): the block's record goes back
/// as the unsealed block (state root zero), then it is sealed with `root` and the old blocks are
/// pruned as the real hook does (the same function). `root` must be the root the runner passed
/// the real hook (the runner's `root()` after the block ended), so the block's hash is the
/// same. Nothing happens if no block is sealed.
pub fn finalize_with_kept<S: Spec, C: ChainInfo<S>>(
    evm: &mut Evm<S, C>,
    root: &<S::Storage as Storage>::Root,
    kept: u64,
    state: &mut impl AccessoryStateReaderAndWriter,
) {
    let Ok(range) = evm.block_range.get(state);
    let Some(range) = range else {
        return;
    };
    let Ok(record) = evm.blocks.get(&range.last, state);
    let Some(mut record) = record else {
        return;
    };
    record.header.state_root = EvmHash::default();
    let Ok(()) = evm.unsealed_block.set(&record, state);
    evm.finalize_records(root, kept, state);
}

/// [`Evm::logs`] with the result caps (`max_results` logs, `max_bytes` bytes of logs) given, to
/// reach the byte cap without 32 MiB of logs. Native only, like the read functions.
#[cfg(feature = "native")]
pub fn logs_capped<S: Spec, C: ChainInfo<S>>(
    evm: &Evm<S, C>,
    filter: &crate::LogFilter,
    max_results: usize,
    max_bytes: usize,
    state: &mut impl selendra_state::StateReader<
        selendra_state::Accessory,
        Error = core::convert::Infallible,
    >,
) -> Result<Vec<crate::EvmLog>, crate::LogQueryError> {
    evm.logs_capped(filter, max_results, max_bytes, state)
}

/// The fields of a signed Ethereum transaction the authenticator's checks produce
/// ([`check_rlp_transaction`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlpTxFacts {
    /// The recovered signer.
    pub sender: Address,
    /// The transaction's nonce.
    pub nonce: u64,
    /// The callee, `None` for a creation.
    pub to: Option<Address>,
    /// The value (it fits a `u128`: R3 checked it).
    pub value: U256,
    /// The call data or init code.
    pub data: Bytes,
    /// The gas limit (at most [`MAX_EVM_TX_GAS`](crate::MAX_EVM_TX_GAS)).
    pub gas_limit: u64,
    /// `max_fee_per_gas`; the `gas_price` of a legacy or EIP-2930 transaction.
    pub max_fee_per_gas: u128,
    /// `max_priority_fee_per_gas`; the `gas_price` for a legacy or EIP-2930 transaction.
    pub max_priority_fee_per_gas: u128,
    /// `gas_limit × max_fee_per_gas`: what the fee enforcer reserves.
    pub max_fee: u128,
    /// The access list (empty for a legacy transaction).
    pub access_list: Vec<AccessListItem>,
}

/// Which recorded decision a refusal by the authenticator is, if it is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlpRefusalKind {
    /// The gas limit is above [`MAX_EVM_TX_GAS`](crate::MAX_EVM_TX_GAS) (D12).
    GasLimitAboveMax,
    /// A legacy transaction without EIP-155 (it signs no chain ID; S5).
    UnprotectedLegacy,
    /// The call data, the access list's addresses or an entry's keys are above S5's bounds
    /// ([`MAX_CALL_DATA_BYTES`](crate::MAX_CALL_DATA_BYTES),
    /// [`MAX_ACCESS_LIST_ADDRESSES`](crate::MAX_ACCESS_LIST_ADDRESSES),
    /// [`MAX_ACCESS_LIST_KEYS`](crate::MAX_ACCESS_LIST_KEYS)).
    BoundsExceeded,
    /// R3's `GasLimitBelowAuthenticationGas`: the gas limit does not cover the authentication's
    /// own gas.
    BelowAuthenticationGas,
    /// Anything else.
    Other,
}

/// Why the authenticator's checks refused a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlpRefusal {
    /// The `FatalError`'s message.
    pub message: String,
    /// The decision it is, if any.
    pub kind: RlpRefusalKind,
}

/// The RLP authenticator's own stages on `raw_tx`, unmetered: decode, the shape and bounds (with
/// the chain ID `chain_id`), the gas limit against the authentication's own gas, and the signer's
/// recovery. They are the authenticator's private functions, not copies.
pub fn check_rlp_transaction(raw_tx: &[u8], chain_id: u64) -> Result<RlpTxFacts, RlpRefusal> {
    crate::authenticate::check_unmetered::<TestSpec>(raw_tx, chain_id)
}

/// An account of the in-memory database [`run_in_memory`] runs over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryAccount {
    /// The balance.
    pub balance: U256,
    /// The nonce.
    pub nonce: u64,
    /// The code (empty for an externally owned account).
    pub code: Bytes,
    /// The storage; zero values are not kept.
    pub storage: BTreeMap<U256, U256>,
}

/// The transaction [`run_in_memory`] runs, unsigned: the sender is `caller`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryTx {
    /// The sender.
    pub caller: Address,
    /// The callee, `None` for a creation.
    pub to: Option<Address>,
    /// The value.
    pub value: U256,
    /// The call data or init code.
    pub data: Bytes,
    /// The sender's nonce.
    pub nonce: u64,
    /// The gas limit.
    pub gas_limit: u64,
    /// The EVM gas price (`GASPRICE`).
    pub gas_price: u128,
    /// The access list.
    pub access_list: Vec<AccessListItem>,
}

/// How a transaction that ran ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryStatus {
    /// It returned or stopped.
    Success,
    /// It reverted.
    Revert,
    /// It halted (out of gas, an invalid opcode, ...), with revm's reason.
    Halt(String),
}

/// How a transaction ended in [`run_in_memory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryOutcome {
    /// revm's validation refused the transaction (before anything ran), with its message.
    Refused(String),
    /// revm failed while running (a precompile provider's `Err`: Selendra's never returns one),
    /// with its message. Nothing is committed.
    Failed(String),
    /// The transaction ran.
    Ran {
        /// How it ended.
        status: MemoryStatus,
        /// The gas used (after the refund, and at least EIP-7623's floor).
        gas_used: u64,
        /// The output (a creation's code, a call's return data, a revert's data).
        output: Bytes,
        /// The logs, in order (kept on a revert or a halt too, as revm reports them: the state
        /// tests' `logs` is the hash of the logs of a successful transaction).
        logs: Vec<Log>,
    },
}

/// The result of [`run_in_memory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRun {
    /// How the transaction ended.
    pub outcome: MemoryOutcome,
    /// The accounts afterwards, sorted by address: revm's own commit (`CacheDB`'s
    /// `DatabaseCommit`) with the EIP-161 clearing of touched empty accounts, which that commit
    /// does not do. A refused or failed transaction leaves the accounts as given (without
    /// empty ones' removal: nothing was touched).
    pub post: Vec<(Address, MemoryAccount)>,
}

/// revm's in-memory database (`block_hash` is `keccak256` of the decimal number, the state tests'
/// convention) as a [`BankReader`]: every token balance is zero.
struct MemoryDb(CacheDB<EmptyDB>);

impl Database for MemoryDb {
    type Error = Infallible;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.0.basic(address)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.0.code_by_hash(code_hash)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.0.storage(address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.0.block_hash(number)
    }
}

impl BankReader for MemoryDb {
    fn token_balance(
        &mut self,
        _account: Address,
        _token: &TokenId,
    ) -> Result<Amount, Self::Error> {
        Ok(Amount::new(0))
    }
}

/// The accounts of `db` that exist, sorted by address (the map is sorted by its key).
fn memory_accounts(db: &CacheDB<EmptyDB>) -> Vec<(Address, MemoryAccount)> {
    let accounts: BTreeMap<Address, MemoryAccount> = db
        .cache
        .accounts
        .iter()
        .filter_map(|(address, account)| {
            let info = account.info()?;
            let code = if info.code_hash == KECCAK_EMPTY || info.code_hash.is_zero() {
                Bytes::new()
            } else {
                let code = info
                    .code
                    .clone()
                    .or_else(|| db.cache.contracts.get(&info.code_hash).cloned())?;
                code.original_bytes()
            };
            let storage = account
                .storage
                .iter()
                .filter(|(_, value)| !value.is_zero())
                .map(|(key, value)| (*key, *value))
                .collect();
            Some((
                *address,
                MemoryAccount {
                    balance: info.balance,
                    nonce: info.nonce,
                    code,
                    storage,
                },
            ))
        })
        .collect();
    accounts.into_iter().collect()
}

/// Runs `tx` through Selendra's EVM configuration (`executor::run_on`: the same configuration,
/// block and transaction environments, handler and precompile provider as an `Execute` or `Rlp`
/// call) over an in-memory database holding `pre`, in `env`'s block on chain `chain_id`, and
/// commits the result with revm's own rules. The bank-balance precompile reads zero for every
/// token. Nothing here is Selendra's state layout, commit or fee layer.
pub fn run_in_memory(
    pre: &[(Address, MemoryAccount)],
    env: &EvmBlockEnv,
    chain_id: u64,
    tx: &MemoryTx,
) -> MemoryRun {
    let mut db = CacheDB::new(EmptyDB::new());
    for (address, account) in pre {
        let info = AccountInfo::default()
            .with_balance(account.balance)
            .with_nonce(account.nonce)
            .with_code(Bytecode::new_raw(account.code.clone()));
        db.insert_account_info(*address, info);
        for (key, value) in &account.storage {
            // `insert_account_storage` fails only for a database that can; this one cannot.
            let Ok(()) = db.insert_account_storage(*address, *key, *value);
        }
    }
    let untouched = |outcome| MemoryRun {
        outcome,
        post: memory_accounts(&db),
    };
    let transaction = Tx {
        caller: tx.caller,
        to: tx.to,
        value: tx.value,
        data: tx.data.clone(),
        nonce: tx.nonce,
        gas_limit: tx.gas_limit,
        gas_price: tx.gas_price,
        chain_id,
        access_list: tx.access_list.clone(),
    };
    let run_db = MemoryDb(db.clone());
    let executed = match executor::run_on(run_db, env, chain_id, transaction) {
        Ok(executed) => executed,
        Err(RunError::Invalid { reason }) => return untouched(MemoryOutcome::Refused(reason)),
        Err(RunError::Custom { reason }) => return untouched(MemoryOutcome::Failed(reason)),
        Err(RunError::Database(error)) => match error {},
    };
    let mut db = executed.db.0;
    // EIP-161 (Spurious Dragon on): a touched account that ends empty is deleted.
    let emptied: Vec<Address> = executed
        .state
        .iter()
        .filter(|(_, account)| {
            account.is_touched() && !account.is_selfdestructed() && account.is_empty()
        })
        .map(|(address, _)| *address)
        .collect();
    db.commit_iter(&mut executed.state.into_iter());
    for address in emptied {
        db.cache.accounts.remove(&address);
    }
    let (status, gas_used, output, logs) = match executed.result {
        ExecutionResult::Success {
            gas, logs, output, ..
        } => (
            MemoryStatus::Success,
            gas.tx_gas_used(),
            output.into_data(),
            logs,
        ),
        ExecutionResult::Revert { gas, logs, output } => {
            (MemoryStatus::Revert, gas.tx_gas_used(), output, logs)
        }
        ExecutionResult::Halt { reason, gas, logs } => (
            MemoryStatus::Halt(format!("{reason:?}")),
            gas.tx_gas_used(),
            Bytes::new(),
            logs,
        ),
    };
    MemoryRun {
        outcome: MemoryOutcome::Ran {
            status,
            gas_used,
            output,
            logs,
        },
        post: memory_accounts(&db),
    }
}
