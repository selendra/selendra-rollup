//! Running one transaction on revm: the configuration, the environment and the run itself.
//!
//! Adapted from upstream `sov-evm`'s `evm/executor.rs` and `evm/conversions.rs` (the values, not
//! the code). revm gets **no cargo feature** (the guest allows none), so every switch revm
//! offers behind one is out of reach: the fee handling is the handler's
//! ([`SelendraHandler`](crate::handler::SelendraHandler)), the per-transaction gas cap is
//! `tx_gas_limit_cap` (a field of every build) and memory is bounded by that cap.

use std::collections::BTreeMap;

use revm::ExecuteEvm;
use revm::context::result::{EVMError, ExecutionResult, HaltReason};
use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
use revm::context_interface::Cfg as _;
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::transaction::{AccessList, AccessListItem as RevmAccessListItem};
use revm::handler::Handler;
use revm::handler::validation::validate_initial_tx_gas_with_gas_params;
use revm::primitives::{Address, B256, Bytes, TxKind, U256};
use revm::state::Account;
use selendra_modules_api::{ChainInfo, Spec};
use selendra_state::{StateReader, User};

use crate::db::{EvmDb, EvmDbError};
use crate::handler::{SelendraHandler, new_evm};
use crate::precompiles::BankReader;
use crate::{AccessListItem, EvmBlockEnv, MAX_EVM_TX_GAS};

/// The transaction to run, in revm's types.
pub(crate) struct Tx {
    pub(crate) caller: Address,
    /// `None`: a contract creation.
    pub(crate) to: Option<Address>,
    pub(crate) value: U256,
    pub(crate) data: Bytes,
    /// The caller's nonce, from the transaction's uniqueness data (D4).
    pub(crate) nonce: u64,
    /// The effective gas limit (never above the block's or the per-transaction cap).
    pub(crate) gas_limit: u64,
    /// The EVM gas price (`GASPRICE`).
    pub(crate) gas_price: u128,
    /// The chain ID the transaction names (revm checks it against the state's: a mismatch is a
    /// validation failure).
    pub(crate) chain_id: u64,
    pub(crate) access_list: Vec<AccessListItem>,
}

/// What a run that was not refused produced.
pub(crate) struct Run {
    /// How the transaction ended.
    pub(crate) result: ExecutionResult<HaltReason>,
    /// The accounts of the final state, **sorted by address** (revm's map iterates in random
    /// order; D13).
    pub(crate) state: Vec<(Address, Account)>,
    /// Every balance the database returned.
    pub(crate) loaded: BTreeMap<Address, U256>,
}

/// What a run on any database produced: [`Run`] without the balances `EvmDb` remembers, and the
/// database itself, returned to the caller.
pub(crate) struct Executed<DB> {
    /// How the transaction ended.
    pub(crate) result: ExecutionResult<HaltReason>,
    /// The accounts of the final state, **sorted by address**.
    pub(crate) state: Vec<(Address, Account)>,
    /// The database the run read from (nothing is committed to it).
    pub(crate) db: DB,
}

/// Why a run produced nothing. `E` is the database's error.
pub(crate) enum RunError<E = EvmDbError> {
    /// revm refused the transaction (`EVMError::Transaction` or `Header`: validation, before
    /// anything ran, so it cost little); `reason` is its message.
    Invalid { reason: String },
    /// revm failed **while running** (`EVMError::Custom`: a precompile provider's `Err`, which
    /// can come after all the gas ran, `revm-handler`'s `frame.rs`); `reason` is its message.
    ///
    /// **Selendra's provider never returns `Err`** ([`EvmPrecompiles`](crate::precompiles)): its
    /// own precompile reports every failure as a halt or a database error (M5), and revm's
    /// precompiles produce no `PrecompileError::Fatal` (`revm-precompile` has none outside
    /// `interface.rs`). The case stays handled, as defence: the sender is charged the whole
    /// effective gas limit, and nothing is committed.
    Custom { reason: String },
    /// Reading the state failed.
    Database(E),
}

/// revm's configuration for the block (`CfgEnv` is `#[non_exhaustive]`: built from its
/// constructor, then fields set). The spec comes with revm's mainnet gas parameters. The init
/// code limit is twice the code size limit (EIP-3860). The nonce check is off because the
/// uniqueness module has done it (D4); the chain ID check is on.
fn cfg(env: &EvmBlockEnv, chain_id: u64) -> CfgEnv {
    let mut cfg = CfgEnv::new().with_spec_and_mainnet_gas_params(env.fork.spec_id());
    let code_limit = usize::try_from(env.max_code_size).unwrap_or(usize::MAX);
    cfg.chain_id = chain_id;
    cfg.tx_chain_id_check = true;
    cfg.limit_contract_code_size = Some(code_limit);
    cfg.limit_contract_initcode_size = Some(code_limit.saturating_mul(2));
    cfg.disable_nonce_check = true;
    cfg.tx_gas_limit_cap = Some(MAX_EVM_TX_GAS);
    cfg
}

/// revm's block environment. `DIFFICULTY` is zero, `PREVRANDAO` the block's (predictable: D13).
/// The blob excess gas is `Some(0)` (revm requires one from Cancun; there are no blobs). The slot
/// number is the block number (revm reads it from Amsterdam; no supported fork does).
// revm's environments are `#[non_exhaustive]`: fields are set after construction.
#[allow(clippy::field_reassign_with_default)]
fn block(env: &EvmBlockEnv) -> BlockEnv {
    let mut block = BlockEnv::default();
    block.number = U256::from(env.number);
    block.beneficiary = env.coinbase.into();
    block.timestamp = U256::from(env.timestamp);
    block.gas_limit = env.gas_limit;
    block.basefee = env.base_fee;
    block.difficulty = U256::ZERO;
    block.prevrandao = Some(B256::from(env.prevrandao));
    block.blob_excess_gas_and_price =
        Some(BlobExcessGasAndPrice::new_with_spec(0, env.fork.spec_id()));
    block.slot_num = env.number;
    block
}

/// revm's transaction: an EIP-2930 one (a fixed gas price and an access list), unsigned: the
/// sender is the call's.
// revm's environments are `#[non_exhaustive]`: fields are set after construction.
#[allow(clippy::field_reassign_with_default)]
fn tx(tx: &Tx) -> TxEnv {
    let mut env = TxEnv::default();
    env.tx_type = 1;
    env.caller = tx.caller;
    env.kind = tx.to.map_or(TxKind::Create, TxKind::Call);
    env.value = tx.value;
    env.data = tx.data.clone();
    env.nonce = tx.nonce;
    env.gas_limit = tx.gas_limit;
    env.gas_price = tx.gas_price;
    env.chain_id = Some(tx.chain_id);
    env.access_list = AccessList(
        tx.access_list
            .iter()
            .map(|item| RevmAccessListItem {
                address: item.address.into(),
                storage_keys: item
                    .storage_keys
                    .iter()
                    .map(|key| B256::new(key.to_be_bytes()))
                    .collect(),
            })
            .collect(),
    );
    env
}

/// The transaction's initial gas, `I`: revm's intrinsic gas for it (`InitialAndFloorGas`'s initial
/// gas, **not** the EIP-7623 floor), computed with revm's own validation function and the
/// configuration the run uses (the block's fork, its gas parameters, the same flags). A
/// transaction whose gas limit is `I` passes revm's validation, and one whose limit is `I - 1`
/// does not (a test pins it). The gas limit is taken as `u64::MAX` here, so that only the amount
/// is computed.
///
/// `None` if revm refuses even that: it cannot happen (the initial gas is far below `u64::MAX`),
/// and a caller treats it as `0`, the value that charges the most.
pub(crate) fn initial_gas(env: &EvmBlockEnv, chain_id: u64, transaction: &Tx) -> Option<u64> {
    let cfg = cfg(env, chain_id);
    let mut tx_env = tx(transaction);
    tx_env.gas_limit = u64::MAX;
    validate_initial_tx_gas_with_gas_params(
        &tx_env,
        cfg.spec,
        cfg.gas_params(),
        cfg.is_eip7623_disabled(),
        cfg.is_amsterdam_eip8037_enabled(),
        cfg.tx_gas_limit_cap(),
        None,
    )
    .ok()
    .map(|gas| gas.initial_total_gas())
}

/// Runs `transaction` on `db` in `env`'s block, on the chain `chain_id` (the state's; the
/// transaction's own chain ID is checked against it).
///
/// `Err(Invalid)` is revm's validation failure (the journal is discarded), `Err(Custom)` a
/// failure while running, `Err(Database)` a failed read. Otherwise the result and the final state.
pub(crate) fn run<S, C, A>(
    db: EvmDb<'_, S, C, A>,
    env: &EvmBlockEnv,
    chain_id: u64,
    transaction: Tx,
) -> Result<Run, RunError>
where
    S: Spec,
    C: ChainInfo<S>,
    A: StateReader<User>,
{
    let Executed {
        result,
        state,
        mut db,
    } = run_on(db, env, chain_id, transaction)?;
    let loaded = db.take_loaded();
    Ok(Run {
        result,
        state,
        loaded,
    })
}

/// [`run`] over any database that can also read the bank: the same configuration, block and
/// transaction environments, handler and precompile provider. The database comes back with the
/// result, for the caller to read what it remembered (or, for a test database, to commit to).
pub(crate) fn run_on<DB: BankReader>(
    db: DB,
    env: &EvmBlockEnv,
    chain_id: u64,
    transaction: Tx,
) -> Result<Executed<DB>, RunError<DB::Error>> {
    let context =
        Context::<BlockEnv, TxEnv, CfgEnv, _, Journal<_>, ()>::new(db, env.fork.spec_id())
            .with_cfg(cfg(env, chain_id))
            .with_block(block(env))
            .with_tx(tx(&transaction));
    let mut evm = new_evm(context, env.fork.spec_id(), env.precompiles);
    let mut handler = SelendraHandler::new();
    match handler.run(&mut evm) {
        Ok(result) => {
            let mut state: Vec<(Address, Account)> = evm.finalize().into_iter().collect();
            state.sort_by_key(|(address, _)| *address);
            let db = evm.ctx.journaled_state.database;
            Ok(Executed { result, state, db })
        }
        Err(EVMError::Database(error)) => Err(RunError::Database(error)),
        Err(error @ (EVMError::Transaction(_) | EVMError::Header(_))) => Err(RunError::Invalid {
            reason: error.to_string(),
        }),
        Err(error) => Err(RunError::Custom {
            reason: error.to_string(),
        }),
    }
}
