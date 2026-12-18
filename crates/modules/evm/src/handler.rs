//! [`SelendraHandler`]: revm's transaction handler with its fee handling turned off.
//!
//! Selendra charges gas through the gas meter and the bank (D1-B, D5), not through the EVM's
//! balances: the EVM must not deduct the gas up front, refund the unused part, or pay the block's
//! beneficiary. revm's switches for that (`disable_fee_charge`, `disable_balance_check`,
//! `disable_base_fee`) are cargo features, and the zk guest allows no revm feature, so the
//! handler overrides the three steps instead. Everything else is revm's, unchanged: the
//! environment and initial gas checks (including EIP-7623's floor, which upstream's rollup mode
//! skipped), pre-execution, the frames and the refund.
//!
//! Adapted from upstream `sov-evm`'s `sov_evm/handler.rs` (behaviour, not signatures: revm 43's
//! hooks take one more parameter).

use core::marker::PhantomData;

use revm::context::Evm;
use revm::context::result::{EVMError, HaltReason, InvalidTransaction};
use revm::context::{BlockEnv, CfgEnv, ContextTr, Journal, JournalTr, Transaction, TxEnv};
use revm::context_interface::journaled_state::account::JournaledAccountTr;
use revm::handler::instructions::EthInstructions;
use revm::handler::pre_execution::validate_account_nonce_and_code_with_components;
use revm::handler::{EthFrame, EvmTr, Handler};
use revm::interpreter::InitialAndFloorGas;
use revm::interpreter::interpreter::EthInterpreter;
use revm::primitives::U256;
use revm::primitives::hardfork::SpecId;

use crate::PrecompileSet;
use crate::precompiles::{BankReader, EvmPrecompiles};

/// The context revm runs in: mainnet types over the database `DB`.
pub(crate) type Ctx<DB> = revm::Context<BlockEnv, TxEnv, CfgEnv, DB, Journal<DB>, ()>;

/// The EVM: revm's mainnet instructions and frames over [`Ctx`], with Selendra's precompile
/// provider ([`EvmPrecompiles`]) in place of revm's `EthPrecompiles` (S8).
pub(crate) type SelendraEvm<DB> = Evm<
    Ctx<DB>,
    (),
    EthInstructions<EthInterpreter, Ctx<DB>>,
    EvmPrecompiles,
    EthFrame<EthInterpreter>,
>;

/// The EVM over `ctx` at `spec`, with the Selendra precompiles in `enabled` switched on.
pub(crate) fn new_evm<DB: BankReader>(
    ctx: Ctx<DB>,
    spec: SpecId,
    enabled: PrecompileSet,
) -> SelendraEvm<DB> {
    Evm::new(
        ctx,
        EthInstructions::new_mainnet_with_spec(spec),
        EvmPrecompiles::new(spec, enabled),
    )
}

/// revm's handler with no fee deduction, no reimbursement and no beneficiary reward.
pub(crate) struct SelendraHandler<DB>(PhantomData<fn() -> DB>);

impl<DB> SelendraHandler<DB> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<DB: BankReader> Handler for SelendraHandler<DB> {
    type Evm = SelendraEvm<DB>;
    type Error = EVMError<DB::Error, InvalidTransaction>;
    type HaltReason = HaltReason;

    /// Loads the caller, refuses a caller with code (EIP-3607; the nonce check is off, the
    /// uniqueness module has done it) and a value above the caller's balance, **deducts
    /// nothing**, and bumps the nonce for a call (revm's own behaviour, so the journal is the one
    /// revm expects; the EVM never persists an externally owned account's nonce).
    fn validate_against_state_and_deduct_caller(
        &self,
        evm: &mut Self::Evm,
        _init_and_floor_gas: &mut InitialAndFloorGas,
    ) -> Result<(), Self::Error> {
        let (_, tx, cfg, journal, _, _) = evm.ctx().all_mut();
        let mut caller = journal.load_account_with_code_mut(tx.caller())?.data;
        validate_account_nonce_and_code_with_components(&caller.account().info, tx, cfg)?;
        let balance = *caller.balance();
        let value: U256 = tx.value();
        if value > balance {
            return Err(InvalidTransaction::LackOfFundForMaxFee {
                fee: Box::new(value),
                balance: Box::new(balance),
            }
            .into());
        }
        if tx.kind().is_call() {
            caller.bump_nonce();
        }
        Ok(())
    }

    /// Nothing is reimbursed: nothing was deducted.
    fn reimburse_caller(
        &self,
        _evm: &mut Self::Evm,
        _exec_result: &mut <<Self::Evm as EvmTr>::Frame as revm::handler::FrameTr>::FrameResult,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Nobody is paid: fees are the fee enforcer's.
    fn reward_beneficiary(
        &self,
        _evm: &mut Self::Evm,
        _exec_result: &mut <<Self::Evm as EvmTr>::Frame as revm::handler::FrameTr>::FrameResult,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}
