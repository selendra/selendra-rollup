//! [`EvmPrecompiles`]: the EVM's precompile provider (Phase 7 S8).
//!
//! Ethereum's precompiles of the block's fork, unchanged (revm's [`EthPrecompiles`], with the
//! pure-Rust backends S1 pinned), plus Selendra's own, **read only**: today the bank balance of
//! any non-SEL token ([`SelendraPrecompile::BankBalance`], D11). Adapted from upstream `sov-evm`'s
//! `precompiles/{mod,traits,bank_balance}.rs` (`c7046e2`): the behaviour, not the signatures
//! (upstream is on revm 31).
//!
//! - **Which are on** comes from the block environment's snapshot ([`PrecompileSet`], M4), never
//!   from the live configuration. A disabled Selendra precompile is **not a precompile**: not
//!   warm, and a call reaches an ordinary (empty) account.
//! - **No `Err`.** [`run`](PrecompileProvider::run) never returns `Err` itself (that is
//!   `EVMError::Custom` and aborts the whole transaction, P7-29), and `EthPrecompiles` returns
//!   `Err` only for `PrecompileError::Fatal`, which no revm 43 precompile produces
//!   (`revm-precompile` has no `Fatal(` outside `interface.rs`).
//! - **A failed state read is a database error** (M5): the context error is set and revm returns
//!   `EVMError::Database` at the next frame return, exactly as for any other failed read.

use revm::context::{Cfg, ContextTr, LocalContextTr};
use revm::context_interface::JournalTr;
use revm::context_interface::context::ContextError;
use revm::database_interface::Database;
use revm::handler::{EthPrecompiles, PrecompileProvider, precompile_output_to_interpreter_result};
use revm::interpreter::{CallInputs, InterpreterResult};
use revm::precompile::{PrecompileHalt, PrecompileOutput};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, AddressSet, Bytes, U256};
use selendra_bank::GAS_TOKEN_ID;
use selendra_modules_api::{Amount, TokenId};

use crate::{BANK_BALANCE_GAS, BANK_BALANCE_INPUT_BYTES, PrecompileSet, SelendraPrecompile};

/// A database that can read a bank balance: what the bank-balance precompile needs besides revm's
/// own reads.
pub(crate) trait BankReader: Database {
    /// The balance of `account` in `token`, zero if none. One state read; it never touches the
    /// balances the database remembers for the commit (SEL is refused, so the precompile never
    /// reads the token whose balances move in the journal).
    fn token_balance(&mut self, account: Address, token: &TokenId) -> Result<Amount, Self::Error>;
}

/// The precompile provider the EVM runs with: Ethereum's set for the spec, and the Selendra
/// precompiles that are on.
#[derive(Debug)]
pub(crate) struct EvmPrecompiles {
    eth: EthPrecompiles,
    enabled: PrecompileSet,
    /// Ethereum's addresses for the spec, and the enabled Selendra addresses.
    warm: AddressSet,
}

impl EvmPrecompiles {
    /// The provider for `spec` with `enabled` switched on.
    pub(crate) fn new(spec: SpecId, enabled: PrecompileSet) -> Self {
        let eth = EthPrecompiles::new(spec);
        let warm = warm_set(&eth, enabled);
        Self { eth, enabled, warm }
    }
}

/// Ethereum's precompile addresses for `eth`'s spec, and the Selendra addresses in `enabled`.
fn warm_set(eth: &EthPrecompiles, enabled: PrecompileSet) -> AddressSet {
    let mut warm = AddressSet::default();
    warm.clone_from(eth.warm_addresses());
    for precompile in enabled.iter() {
        warm.insert(precompile.address().into());
    }
    warm
}

impl<CTX> PrecompileProvider<CTX> for EvmPrecompiles
where
    CTX: ContextTr<Db: BankReader>,
{
    type Output = InterpreterResult;

    fn set_spec(&mut self, spec: <CTX::Cfg as Cfg>::Spec) -> bool {
        let changed = <EthPrecompiles as PrecompileProvider<CTX>>::set_spec(&mut self.eth, spec);
        if changed {
            self.warm = warm_set(&self.eth, self.enabled);
        }
        changed
    }

    fn run(
        &mut self,
        context: &mut CTX,
        inputs: &CallInputs,
    ) -> Result<Option<InterpreterResult>, String> {
        let bank_balance = SelendraPrecompile::BankBalance;
        if self.enabled.contains(bank_balance)
            && inputs.bytecode_address == Address::from(bank_balance.address())
        {
            return Ok(Some(bank_balance_run(context, inputs)));
        }
        <EthPrecompiles as PrecompileProvider<CTX>>::run(&mut self.eth, context, inputs)
    }

    fn warm_addresses(&self) -> &AddressSet {
        &self.warm
    }

    fn contains(&self, address: &Address) -> bool {
        self.warm.contains(address)
    }
}

/// Runs the bank-balance precompile, in this order: the gas, the input's length, the token, the
/// read (M2, M3, M5). Every halt spends all the frame's gas and returns no bytes, as for
/// Ethereum's precompiles. Static, delegate and callcode calls run it the same way (it only
/// reads).
fn bank_balance_run<CTX>(context: &mut CTX, inputs: &CallInputs) -> InterpreterResult
where
    CTX: ContextTr<Db: BankReader>,
{
    let finish = |context: &mut CTX, output: PrecompileOutput| {
        // Like `EthPrecompiles`: a top-level halt that is not out of gas leaves its reason in the
        // local context, which becomes the transaction's output.
        if let Some(reason) = output.halt_reason()
            && !reason.is_oog()
            && context.journal().depth() == 1
        {
            context
                .local_mut()
                .set_precompile_error_context(reason.to_string());
        }
        precompile_output_to_interpreter_result(output, inputs.gas_limit)
    };

    // 1. The gas, before anything is read.
    if inputs.gas_limit < BANK_BALANCE_GAS {
        return finish(
            context,
            PrecompileOutput::halt(PrecompileHalt::OutOfGas, inputs.reservoir),
        );
    }

    // 2 and 3. The input: exactly `account ‖ token_id`, and the token is not SEL. The input is
    // copied to the stack (the bytes borrow the context, which the read needs mutably).
    let parsed = {
        let input = inputs.input.as_bytes(context);
        parse_input(&input)
    };
    let (account, token) = match parsed {
        Ok(parsed) => parsed,
        Err(reason) => {
            return finish(
                context,
                PrecompileOutput::halt(PrecompileHalt::other_static(reason), inputs.reservoir),
            );
        }
    };

    // 4. The read, through the transaction's own accessor. A failure is corrupt or poisoned
    // state (the accessor cannot run out of gas), not user input: a database error.
    let balance = match context.db_mut().token_balance(account, &token) {
        Ok(balance) => balance,
        Err(error) => {
            *context.error() = Err(ContextError::Db(error));
            return precompile_output_to_interpreter_result(
                PrecompileOutput::halt(
                    PrecompileHalt::other_static("bank balance read failed"),
                    inputs.reservoir,
                ),
                inputs.gas_limit,
            );
        }
    };

    // 5. The amount as a 32-byte big-endian word.
    let word = U256::from(balance.get()).to_be_bytes::<32>();
    precompile_output_to_interpreter_result(
        PrecompileOutput::new(
            BANK_BALANCE_GAS,
            Bytes::copy_from_slice(&word),
            inputs.reservoir,
        ),
        inputs.gas_limit,
    )
}

/// The account and the token of a bank-balance call, or why the input is refused.
fn parse_input(input: &[u8]) -> Result<(Address, TokenId), &'static str> {
    if input.len() != BANK_BALANCE_INPUT_BYTES {
        return Err("bank balance: the input must be exactly 52 bytes (account, token id)");
    }
    let (account, token) = input
        .split_at_checked(Address::len_bytes())
        .ok_or("bank balance: the input must be exactly 52 bytes (account, token id)")?;
    let account = <[u8; 20]>::try_from(account)
        .map(Address::from)
        .map_err(|_| "bank balance: the account is not 20 bytes")?;
    let token =
        TokenId::try_from(token).map_err(|_| "bank balance: the token id is not 32 bytes")?;
    if token == GAS_TOKEN_ID {
        return Err("bank balance: SEL is refused, use BALANCE");
    }
    Ok((account, token))
}

/// An in-memory [`BankReader`] and the call inputs of a precompile call: what the unit tests and
/// `test_utils::run_precompile` run the provider over.
#[cfg(any(test, feature = "test-utils"))]
pub(crate) mod memory {
    use std::collections::BTreeMap;

    use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
    use revm::database_interface::Database;
    use revm::interpreter::{CallInput, CallScheme, CallValue};
    use revm::primitives::{B256, Bytes, U256};
    use revm::state::{AccountInfo, Bytecode};

    use super::*;
    use crate::db::EvmDbError;

    /// The context the provider runs in over a [`MemoryBank`].
    pub(crate) type MemoryContext =
        Context<BlockEnv, TxEnv, CfgEnv, MemoryBank, Journal<MemoryBank>, ()>;

    /// Balances in a map, and at most one contract. It counts the bank reads, and can fail them.
    #[derive(Debug, Default)]
    pub(crate) struct MemoryBank {
        pub(crate) balances: BTreeMap<(Address, TokenId), u128>,
        /// The contract that exists, if any: its address and code.
        pub(crate) contract: Option<(Address, Bytecode)>,
        /// How many bank balances were read.
        pub(crate) reads: usize,
        /// Whether a bank read fails.
        pub(crate) fail: bool,
    }

    impl Database for MemoryBank {
        type Error = EvmDbError;

        fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
            Ok(self
                .contract
                .as_ref()
                .filter(|(at, _)| *at == address)
                .map(|(_, code)| AccountInfo::from_bytecode(code.clone())))
        }

        fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
            Ok(self
                .contract
                .as_ref()
                .map(|(_, code)| code.clone())
                .filter(|code| code.hash_slow() == code_hash)
                .unwrap_or_default())
        }

        fn storage(&mut self, _address: Address, _index: U256) -> Result<U256, Self::Error> {
            Ok(U256::ZERO)
        }

        fn block_hash(&mut self, _number: u64) -> Result<B256, Self::Error> {
            Ok(B256::ZERO)
        }
    }

    impl BankReader for MemoryBank {
        fn token_balance(
            &mut self,
            account: Address,
            token: &TokenId,
        ) -> Result<Amount, Self::Error> {
            self.reads = self.reads.saturating_add(1);
            if self.fail {
                return Err(EvmDbError::State {
                    message: "the bank read failed".to_string(),
                });
            }
            Ok(Amount::new(
                self.balances.get(&(account, *token)).copied().unwrap_or(0),
            ))
        }
    }

    /// A context over `bank` at `spec`.
    pub(crate) fn context(bank: MemoryBank, spec: SpecId) -> MemoryContext {
        Context::new(bank, spec)
    }

    /// The inputs of a plain call of `address` with `input` and `gas_limit`.
    pub(crate) fn call_inputs(address: Address, input: &[u8], gas_limit: u64) -> CallInputs {
        CallInputs {
            input: CallInput::Bytes(Bytes::copy_from_slice(input)),
            return_memory_offset: 0..0,
            gas_limit,
            reservoir: 0,
            bytecode_address: address,
            known_bytecode: (B256::ZERO, Bytecode::default()),
            target_address: address,
            caller: Address::ZERO,
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            charged_new_account_state_gas: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;
    use revm::context::TxEnv;
    use revm::context::result::{EVMError, ExecutionResult};
    use revm::handler::Handler;
    use revm::interpreter::InstructionResult;
    use revm::primitives::{TxKind, hex};
    use revm::state::Bytecode;
    use selendra_primitives::EthereumAddress;

    use super::memory::{MemoryBank, call_inputs, context};
    use super::*;
    use crate::EvmFork;
    use crate::db::EvmDbError;
    use crate::handler::{SelendraHandler, new_evm};

    const BANK: Address =
        Address::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
    const HOLDER: Address = Address::new([0x11; 20]);
    const TOKEN: [u8; 32] = [0x22; 32];

    fn on() -> PrecompileSet {
        PrecompileSet::EMPTY.with(SelendraPrecompile::BankBalance, true)
    }

    fn input(account: Address, token: [u8; 32]) -> Vec<u8> {
        let mut bytes = account.to_vec();
        bytes.extend(token);
        bytes
    }

    fn bank_with(amount: u128) -> MemoryBank {
        let mut bank = MemoryBank::default();
        bank.balances.insert((HOLDER, TokenId::new(TOKEN)), amount);
        bank
    }

    /// Runs the bank-balance precompile: the result and the number of bank reads.
    fn run_bank(bank: MemoryBank, input: &[u8], gas: u64) -> (InterpreterResult, usize) {
        let mut context = context(bank, SpecId::PRAGUE);
        let mut provider = EvmPrecompiles::new(SpecId::PRAGUE, on());
        let result = provider
            .run(&mut context, &call_inputs(BANK, input, gas))
            .unwrap()
            .unwrap();
        (result, context.journaled_state.database.reads)
    }

    /// A balance, zero for none and `u128::MAX`, as a 32-byte big-endian word.
    #[test]
    fn known_answers() {
        for amount in [1u128, 0x0102_0304, u128::MAX] {
            let (result, reads) = run_bank(bank_with(amount), &input(HOLDER, TOKEN), 5_000);
            assert_eq!(result.result, InstructionResult::Return);
            assert_eq!(reads, 1);
            let mut expected = [0u8; 32];
            expected[16..].copy_from_slice(&amount.to_be_bytes());
            assert_eq!(result.output.as_ref(), expected);
        }
        let (result, reads) =
            run_bank(bank_with(5), &input(Address::new([0x33; 20]), TOKEN), 5_000);
        assert_eq!(result.output.as_ref(), [0u8; 32]);
        assert_eq!(reads, 1);
        let (result, _) = run_bank(bank_with(5), &input(HOLDER, [0x44; 32]), 5_000);
        assert_eq!(result.output.as_ref(), [0u8; 32]);
        // u128::MAX in full.
        let (result, _) = run_bank(bank_with(u128::MAX), &input(HOLDER, TOKEN), 5_000);
        assert_eq!(
            result.output.as_ref(),
            hex!("00000000000000000000000000000000ffffffffffffffffffffffffffffffff")
        );
    }

    /// Exactly 2,100 gas, the rest kept; 2,099 is an out-of-gas halt with nothing read.
    #[test]
    fn gas_is_exactly_2100() {
        let (result, _) = run_bank(bank_with(1), &input(HOLDER, TOKEN), 2_100);
        assert_eq!(result.result, InstructionResult::Return);
        assert_eq!(result.gas.remaining(), 0);
        let (result, _) = run_bank(bank_with(1), &input(HOLDER, TOKEN), 10_000);
        assert_eq!(result.gas.remaining(), 10_000 - 2_100);
        let (result, reads) = run_bank(bank_with(1), &input(HOLDER, TOKEN), 2_099);
        assert_eq!(result.result, InstructionResult::PrecompileOOG);
        assert_eq!(result.gas.remaining(), 0);
        assert!(result.output.is_empty());
        assert_eq!(reads, 0);
        // The gas check comes before the input's: a bad input with too little gas is out of gas.
        let (result, reads) = run_bank(bank_with(1), &[1, 2, 3], 0);
        assert_eq!(result.result, InstructionResult::PrecompileOOG);
        assert_eq!(reads, 0);
    }

    /// Any length but 52, and SEL: a halt that spends all the gas, with nothing read.
    #[test]
    fn bad_inputs_halt_without_a_read() {
        for len in [0usize, 20, 51, 53, 84] {
            let (result, reads) = run_bank(bank_with(1), &vec![0x11; len], 50_000);
            assert_eq!(result.result, InstructionResult::PrecompileError, "{len}");
            assert_eq!(result.gas.remaining(), 0, "{len}");
            assert!(result.output.is_empty());
            assert_eq!(reads, 0, "{len}");
        }
        let (result, reads) = run_bank(
            bank_with(1),
            &input(HOLDER, *GAS_TOKEN_ID.as_bytes()),
            50_000,
        );
        assert_eq!(result.result, InstructionResult::PrecompileError);
        assert_eq!(result.gas.remaining(), 0);
        assert!(result.output.is_empty());
        assert_eq!(reads, 0);
    }

    /// The contract of the full-run tests: it copies its call data (52 bytes) to memory and
    /// `STATICCALL`s the precompile with it, ignoring the result.
    /// `PUSH1 52 PUSH1 0 PUSH1 0 CALLDATACOPY PUSH1 32 PUSH1 0 PUSH1 52 PUSH1 0 PUSH3 0x010000
    /// GAS STATICCALL POP STOP`.
    const CALLER_CODE: [u8; 23] = hex!("603460006000376020600060346000620100005afa5000");

    fn full_run(
        bank: MemoryBank,
        enabled: PrecompileSet,
    ) -> (
        Result<
            ExecutionResult<revm::context::result::HaltReason>,
            EVMError<EvmDbError, revm::context::result::InvalidTransaction>,
        >,
        usize,
    ) {
        let contract = Address::new([0x77; 20]);
        let mut bank = bank;
        bank.contract = Some((contract, Bytecode::new_raw(CALLER_CODE.to_vec().into())));
        // revm's environments are `#[non_exhaustive]`: fields are set after construction.
        #[allow(clippy::field_reassign_with_default)]
        let tx = {
            let mut tx = TxEnv::default();
            tx.caller = Address::new([0x99; 20]);
            tx.kind = TxKind::Call(contract);
            tx.data = input(HOLDER, TOKEN).into();
            tx.gas_limit = 1_000_000;
            tx.gas_price = 0;
            tx
        };
        let ctx = context(bank, SpecId::PRAGUE).with_tx(tx);
        let mut evm = new_evm(ctx, SpecId::PRAGUE, enabled);
        let result = SelendraHandler::new().run(&mut evm);
        let reads = evm.ctx.journaled_state.database.reads;
        (result, reads)
    }

    /// A failing read sets the context error and halts; through a full run the result is
    /// `EVMError::Database`, not `Custom`, and the read happened once.
    ///
    /// This covers the precompile and revm's handling of the error, with a fake `BankReader`
    /// that fails. It does not cover `EvmDb`'s own `BankReader` impl through the module's
    /// `Execute` path (`RunError::Database`): a read failure cannot practically be injected
    /// into `EvmDb` over the real state in an integration test (P7-62).
    #[test]
    fn a_failing_read_is_a_database_error() {
        let mut context = context(
            MemoryBank {
                fail: true,
                ..MemoryBank::default()
            },
            SpecId::PRAGUE,
        );
        let mut provider = EvmPrecompiles::new(SpecId::PRAGUE, on());
        let result = provider
            .run(
                &mut context,
                &call_inputs(BANK, &input(HOLDER, TOKEN), 50_000),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.result, InstructionResult::PrecompileError);
        assert_eq!(result.gas.remaining(), 0);
        assert!(result.output.is_empty());
        assert!(matches!(
            context.error(),
            Err(ContextError::Db(EvmDbError::State { .. }))
        ));

        let (result, reads) = full_run(
            MemoryBank {
                fail: true,
                ..MemoryBank::default()
            },
            on(),
        );
        assert_eq!(reads, 1);
        assert!(
            matches!(result, Err(EVMError::Database(EvmDbError::State { .. }))),
            "{result:?}"
        );
        // The same run with a working bank succeeds, and reads once.
        let (result, reads) = full_run(bank_with(7), on());
        assert!(
            matches!(result, Ok(ExecutionResult::Success { .. })),
            "{result:?}"
        );
        assert_eq!(reads, 1);
        // Disabled: the call reaches an empty account, nothing is read, and a failing bank is
        // never noticed.
        let (result, reads) = full_run(
            MemoryBank {
                fail: true,
                ..MemoryBank::default()
            },
            PrecompileSet::EMPTY,
        );
        assert!(
            matches!(result, Ok(ExecutionResult::Success { .. })),
            "{result:?}"
        );
        assert_eq!(reads, 0);
    }

    /// A disabled precompile is not a precompile: `run` gives `None`, the address is not warm.
    #[test]
    fn a_disabled_precompile_is_not_one() {
        let mut context = context(bank_with(1), SpecId::PRAGUE);
        let mut provider = EvmPrecompiles::new(SpecId::PRAGUE, PrecompileSet::EMPTY);
        let result = provider
            .run(
                &mut context,
                &call_inputs(BANK, &input(HOLDER, TOKEN), 50_000),
            )
            .unwrap();
        assert!(result.is_none());
        assert_eq!(context.journaled_state.database.reads, 0);
        assert!(!PrecompileProvider::<super::memory::MemoryContext>::contains(&provider, &BANK));
        assert!(!provider.warm.contains(&BANK));
        let enabled = EvmPrecompiles::new(SpecId::PRAGUE, on());
        assert!(PrecompileProvider::<super::memory::MemoryContext>::contains(&enabled, &BANK));
        assert!(enabled.warm.contains(&BANK));
    }

    /// `set_spec` rebuilds the warm set with the Selendra addresses kept.
    #[test]
    fn set_spec_keeps_the_selendra_addresses() {
        let mut provider = EvmPrecompiles::new(SpecId::PRAGUE, on());
        let osaka: Address =
            Address::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert!(!provider.warm.contains(&osaka));
        let changed = PrecompileProvider::<super::memory::MemoryContext>::set_spec(
            &mut provider,
            SpecId::OSAKA,
        );
        assert!(changed);
        assert!(provider.warm.contains(&osaka) && provider.warm.contains(&BANK));
        let changed = PrecompileProvider::<super::memory::MemoryContext>::set_spec(
            &mut provider,
            SpecId::OSAKA,
        );
        assert!(!changed);
        assert!(provider.warm.contains(&BANK));
    }

    fn forks() -> [EvmFork; 2] {
        [EvmFork::Prague, EvmFork::Osaka]
    }

    /// Per fork: revm's addresses are all contained and warm, and give the same results as
    /// `EthPrecompiles` for a fixed list of inputs; no Selendra address is revm's; the address
    /// ranges.
    #[test]
    fn ethereum_precompiles_are_unchanged() {
        let patterned = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| u8::try_from(i.wrapping_mul(7).wrapping_add(1) % 251).unwrap_or(0))
                .collect()
        };
        let inputs = [
            vec![],
            vec![1],
            patterned(32),
            patterned(128),
            patterned(192),
        ];
        for fork in forks() {
            let spec = fork.spec_id();
            let eth = EthPrecompiles::new(spec);
            let ours = EvmPrecompiles::new(spec, on());
            let addresses: BTreeSet<Address> = eth.warm_addresses().iter().copied().collect();
            assert!(!addresses.is_empty());
            for selendra in SelendraPrecompile::ALL {
                assert!(!eth.contains(&selendra.address().into()), "{fork:?}");
            }
            for address in &addresses {
                assert!(ours.warm.contains(address), "{fork:?} {address}");
                assert!(
                    PrecompileProvider::<super::memory::MemoryContext>::contains(&ours, address)
                );
                // Ethereum's precompiles: the first 18 bytes zero.
                assert!(address.as_slice()[..18].iter().all(|byte| *byte == 0));
                for input in &inputs {
                    let mut left = context(MemoryBank::default(), spec);
                    let mut right = context(MemoryBank::default(), spec);
                    let call = call_inputs(*address, input, 10_000_000);
                    let mut ours = EvmPrecompiles::new(spec, on());
                    let mut eth = EthPrecompiles::new(spec);
                    let a = ours.run(&mut left, &call).unwrap().unwrap();
                    let b = eth.run(&mut right, &call).unwrap().unwrap();
                    assert_eq!(a.result, b.result, "{fork:?} {address}");
                    assert_eq!(a.gas.remaining(), b.gas.remaining(), "{fork:?} {address}");
                    assert_eq!(a.output, b.output, "{fork:?} {address}");
                }
            }
            // Warm is exactly revm's set and the enabled Selendra addresses.
            let warm: BTreeSet<Address> = ours.warm.iter().copied().collect();
            let mut expected = addresses.clone();
            expected.insert(BANK);
            assert_eq!(warm, expected, "{fork:?}");
        }
        let mut seen = BTreeSet::new();
        for selendra in SelendraPrecompile::ALL {
            let address: EthereumAddress = selendra.address();
            assert!(seen.insert(address), "{selendra:?} is not distinct");
            let bytes = address.as_bytes();
            assert!(bytes[..17].iter().all(|byte| *byte == 0));
            assert!(!bytes[..18].iter().all(|byte| *byte == 0));
        }
    }

    fn known_addresses() -> Vec<Address> {
        let mut all: BTreeSet<Address> = BTreeSet::new();
        for fork in forks() {
            all.extend(
                EthPrecompiles::new(fork.spec_id())
                    .warm_addresses()
                    .iter()
                    .copied(),
            );
        }
        all.insert(BANK);
        all.into_iter().collect()
    }

    /// `run` never returns `Err` (the `Fatal` guarantee), for any address of the set and the
    /// bank's, any input up to 300 bytes and any gas limit up to 20,000,000 (a Blake2 call runs
    /// one round per gas: a larger limit could take seconds on an unlucky draw).
    #[test_strategy::proptest]
    fn run_never_returns_an_error(
        #[strategy(proptest::sample::select(known_addresses()))] address: Address,
        #[strategy(proptest::collection::vec(any::<u8>(), 0..=300))] input: Vec<u8>,
        #[strategy(prop_oneof![0u64..=20_000_000, Just(2_099u64), Just(2_100u64)])] gas: u64,
        osaka: bool,
        enabled: bool,
    ) {
        let spec = if osaka { SpecId::OSAKA } else { SpecId::PRAGUE };
        let mut context = context(MemoryBank::default(), spec);
        let mut provider =
            EvmPrecompiles::new(spec, if enabled { on() } else { PrecompileSet::EMPTY });
        let result = provider.run(&mut context, &call_inputs(address, &input, gas));
        prop_assert!(result.is_ok());
    }
}
