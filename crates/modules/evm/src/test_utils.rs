//! Test support (the `test-utils` feature; never in a node or guest build): [`TestChainInfo`],
//! a module that implements [`ChainInfo`] until Phase 8's chain-state does, and
//! [`run_precompile`], which runs one call through the EVM's precompile provider.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_modules_api::{
    ChainInfo, ConsensusType, Context, ErrorContext, ErrorDetail, Gas, GenesisState, Module,
    ModuleId, ModuleInfo, NotInstantiable, Spec, TxState, required_option, to_json_object,
};
use selendra_state::{Kernel, KernelStateValue, StateReader};
use serde::{Deserialize, Serialize};

use selendra_interface::da::DaSpec;
use selendra_modules_api::TokenId;
use selendra_primitives::EthereumAddress;

use crate::precompiles::EvmPrecompiles;
use crate::precompiles::memory::{MemoryBank, call_inputs, context};
use crate::{EvmFork, PrecompileSet};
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
