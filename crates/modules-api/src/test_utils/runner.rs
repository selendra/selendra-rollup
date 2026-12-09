//! [`TestRunner`]: runs a test runtime's genesis, its calls and its blocks, the way the state
//! transition function will (Phase 8), without batches, authentication or blob selection.

use std::fmt;

use selendra_interface::common::RollupHeight;
use selendra_interface::crypto::CredentialId;
use selendra_interface::stf::ExecutionContext;
use selendra_mock_da::{MockAddress, MockBlockHeader, MockDaSpec};
use selendra_state::metered::PhaseOutcome;
use selendra_state::test_storage::TestStorage;
use selendra_state::{
    ArrayWitness, CheckpointVersions, StateCheckpoint, StateUpdate, Storage, TxScratchpad,
};

use super::MockKernel;
use crate::transaction::AuthenticatedTransactionData;
use crate::{
    Amount, BasicGasMeter, BlockHooks, BlockState, Context, Credential, DispatchCall, EncodeCall,
    GAS_DIMENSIONS, Gas, Genesis, GenesisStateAccessor, Module, ModuleError, PriorityFeeBips,
    SequencerType, Spec, TxDetails, TxHooks, TxOutcome, TypeErasedEvent, WorkingSet,
};

/// What [`TestRunner`] runs: a runtime (its derives: `DispatchCall`, `Genesis`, `Hooks`) over a
/// spec with the mock DA layer and the in-memory [`TestStorage`].
pub trait TestRuntime<S: Spec>:
    DispatchCall<Spec = S> + Genesis<Spec = S> + TxHooks<Spec = S> + BlockHooks<Spec = S>
{
}

impl<S: Spec, R> TestRuntime<S> for R where
    R: DispatchCall<Spec = S> + Genesis<Spec = S> + TxHooks<Spec = S> + BlockHooks<Spec = S>
{
}

/// Runs a test runtime: its genesis, then calls and blocks, on in-memory storage, as the state
/// transition function will (Phase 8):
/// - [`new`](Self::new) runs the runtime's genesis (at height 0, on a [`GenesisStateAccessor`]),
///   then starts block 1;
/// - [`call`](Self::call) runs one call as a transaction would: the runtime's
///   `pre_dispatch_tx_hook`, the call, then `post_dispatch_tx_hook`, all in one metered phase
///   ([`WorkingSet`]) with the runner's gas limit and price. Its writes and events are kept only if
///   no state access failed and all three returned `Ok` (the outcome says which reverted it);
/// - [`next_block`](Self::next_block) ends the block (`end_rollup_block_hook`), materializes it into
///   the storage (a new root), advances the rollup height and the visible slot number by one
///   ([`MockKernel`]) and starts the next (`begin_rollup_block_hook`, with the new root);
/// - [`query`](Self::query) reads state through the runtime, on a working set whose writes are
///   dropped; [`transact`](Self::transact) is the same but keeps the writes if the closure
///   returns `Ok`.
///
/// Not an STF: no batches, no authentication, no gas reservation or refund (no capabilities), no
/// blob selection, no finalize hook. Module tests use it for what a module does with its calls,
/// genesis and hooks; Phase 8's STF tests cover the rest. Test-only (`test-utils`): never in a
/// node or guest build.
///
/// Events are kept only with the `native` feature (without it, as in the zk guest, they are
/// charged and dropped), so a test that reads them is `#[cfg(feature = "native")]`.
pub struct TestRunner<S: Spec<Storage = TestStorage, Da = MockDaSpec>, R: TestRuntime<S>> {
    runtime: R,
    /// The current block's state: `Some` except while a call or a block change has it.
    checkpoint: Option<StateCheckpoint<TestStorage>>,
    /// The root of the storage the current block runs on (the previous block's post-state).
    root: <TestStorage as Storage>::Root,
    versions: CheckpointVersions,
    gas_limit: S::Gas,
    gas_price: <S::Gas as Gas>::Price,
}

impl<S, R> fmt::Debug for TestRunner<S, R>
where
    S: Spec<Storage = TestStorage, Da = MockDaSpec>,
    R: TestRuntime<S>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestRunner")
            .field("root", &self.root)
            .field("versions", &self.versions)
            .field("gas_limit", &self.gas_limit)
            .field("gas_price", &self.gas_price)
            .finish_non_exhaustive()
    }
}

/// What [`TestRunner::call`] returns.
#[derive(Debug)]
pub struct CallResult<S: Spec> {
    /// Whether the call's writes and events were kept, and if not why.
    pub outcome: TxOutcome<S, ModuleError>,
    /// The events the call emitted, if it was committed (with the `native` feature only).
    pub events: Vec<TypeErasedEvent>,
    /// The gas the call used (whatever the outcome).
    pub gas_used: S::Gas,
}

impl<S: Spec> CallResult<S> {
    /// Whether the call was committed.
    pub fn is_committed(&self) -> bool {
        self.outcome == PhaseOutcome::Committed
    }

    /// The call's result, panicking with its outcome if it was reverted.
    ///
    /// # Panics
    /// If the call was reverted.
    #[track_caller]
    pub fn expect_committed(self) -> Self {
        assert!(
            self.is_committed(),
            "the call was reverted: {:?}",
            self.outcome
        );
        self
    }

    /// The emitted events of type `E` (any module's), in order.
    pub fn events_of<E: 'static>(&self) -> Vec<&E> {
        self.events
            .iter()
            .filter_map(TypeErasedEvent::downcast_ref)
            .collect()
    }
}

impl<S, R> TestRunner<S, R>
where
    S: Spec<Storage = TestStorage, Da = MockDaSpec>,
    R: TestRuntime<S>,
{
    /// Gas per dimension a call may use, by default: plenty for any test call.
    pub const DEFAULT_GAS_LIMIT: u64 = 1_000_000_000;

    /// Runs `runtime`'s genesis with `config` on empty storage, then starts block 1.
    ///
    /// # Errors
    /// The runtime's genesis error (its layout check's included).
    pub fn new(mut runtime: R, config: &R::Config) -> Result<Self, ModuleError> {
        let storage = TestStorage::default();
        let prev_root = storage.root();
        let checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
        // A fresh checkpoint is at the genesis versions.
        let mut state = GenesisStateAccessor::<S>::new(checkpoint)
            .map_err(|_| ModuleError::from(anyhow::anyhow!("not at genesis")))?;
        let result = runtime.genesis(&MockBlockHeader::from_height(0), config, &mut state);
        let finalized = state.finalize(result.clone());
        result?;
        // `Ok` with a failed access (the module ignored it): the writes were dropped.
        if finalized.outcome != PhaseOutcome::Committed {
            return Err(ModuleError::from(anyhow::anyhow!(
                "genesis reverted: {:?}",
                finalized.outcome
            )));
        }
        let (root, storage) = materialize(finalized.checkpoint, prev_root);
        let mut runner = Self {
            runtime,
            checkpoint: None,
            root,
            versions: CheckpointVersions::GENESIS,
            gas_limit: S::Gas::from([Self::DEFAULT_GAS_LIMIT; GAS_DIMENSIONS]),
            gas_price: <S::Gas as Gas>::Price::from([Amount::new(1); GAS_DIMENSIONS]),
        };
        runner.start_block(storage);
        Ok(runner)
    }

    /// Calls run with `gas_limit` per dimension at `gas_price` (from the next call on).
    pub fn set_gas(&mut self, gas_limit: S::Gas, gas_price: <S::Gas as Gas>::Price) {
        self.gas_limit = gas_limit;
        self.gas_price = gas_price;
    }

    /// The runtime.
    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    /// The current block's rollup height (1 after genesis).
    pub fn height(&self) -> RollupHeight {
        self.versions.rollup_height
    }

    /// The root of the storage the current block runs on: the state after the previous block
    /// (after genesis, in block 1).
    pub fn root(&self) -> <TestStorage as Storage>::Root {
        self.root
    }

    /// Runs `call` as a transaction with `context` (see [`TestRunner`]).
    pub fn call(&mut self, call: R::Decodable, context: &Context<S>) -> CallResult<S> {
        let scratchpad = TxScratchpad::new(self.take_checkpoint());
        let meter = BasicGasMeter::new_with_gas(self.gas_limit, self.gas_price);
        let mut state = WorkingSet::new(scratchpad, meter);
        let tx = AuthenticatedTransactionData(TxDetails {
            max_priority_fee_bips: PriorityFeeBips::ZERO,
            max_fee: Amount::MAX,
            gas_limit: Some(self.gas_limit),
            fee_token: None,
            fee_sponsorship: None,
            runtime_version: 0,
        });
        let result = self
            .runtime
            .pre_dispatch_tx_hook(&tx, &mut state)
            .and_then(|()| self.runtime.dispatch_call(call, &mut state, context))
            .and_then(|()| self.runtime.post_dispatch_tx_hook(&tx, context, &mut state));
        let finalized = state.finalize(result);
        self.checkpoint = Some(finalized.scratchpad.commit());
        CallResult {
            outcome: finalized.outcome,
            events: finalized.events,
            gas_used: finalized.meter.gas_used(),
        }
    }

    /// Runs `message`, a call of the runtime's module `M`, as a transaction with `context`.
    pub fn call_module<M: Module>(
        &mut self,
        message: M::CallMessage,
        context: &Context<S>,
    ) -> CallResult<S>
    where
        R: EncodeCall<M>,
    {
        self.call(<R as EncodeCall<M>>::to_decodable(message), context)
    }

    /// Runs `read` on the runtime and a working set over the current state (with the runner's gas
    /// limit), then drops the working set's writes.
    pub fn query<T>(&mut self, read: impl FnOnce(&mut R, &mut WorkingSet<S>) -> T) -> T {
        let scratchpad = TxScratchpad::new(self.take_checkpoint());
        let meter = BasicGasMeter::new_with_gas(self.gas_limit, self.gas_price);
        let mut state = WorkingSet::new(scratchpad, meter);
        let value = read(&mut self.runtime, &mut state);
        let finalized = state.finalize(Err::<(), _>(()));
        self.checkpoint = Some(finalized.scratchpad.commit());
        value
    }

    /// Runs `f` on the runtime and a working set over the current state (with the runner's gas
    /// limit), like [`query`](Self::query), but keeps the working set's writes when `f` returns
    /// `Ok` and no state access failed (the same finalize and commit as [`call`](Self::call));
    /// they are dropped otherwise. For a test that sets state up or runs a module's functions
    /// (not calls) that write, which no call exposes. No transaction hooks run, and the events
    /// `f` emitted are dropped.
    ///
    /// `f`'s own result is returned either way, so a failed access that `f` ignored and
    /// returned `Ok` for drops the writes without telling.
    ///
    /// # Errors
    /// What `f` returns.
    pub fn transact<T, E>(
        &mut self,
        f: impl FnOnce(&mut R, &mut WorkingSet<S>) -> Result<T, E>,
    ) -> Result<T, E> {
        let scratchpad = TxScratchpad::new(self.take_checkpoint());
        let meter = BasicGasMeter::new_with_gas(self.gas_limit, self.gas_price);
        let mut state = WorkingSet::new(scratchpad, meter);
        let result = f(&mut self.runtime, &mut state);
        let finalized = state.finalize(result.as_ref().map(|_| ()).map_err(|_| ()));
        self.checkpoint = Some(finalized.scratchpad.commit());
        result
    }

    /// Ends the current block and starts the next (see [`TestRunner`]).
    pub fn next_block(&mut self) {
        let mut checkpoint = self.take_checkpoint();
        self.runtime
            .end_rollup_block_hook(&mut BlockState::new(&mut checkpoint));
        let (root, storage) = materialize(checkpoint, self.root);
        self.root = root;
        self.start_block(storage);
    }

    /// Runs [`next_block`](Self::next_block) `blocks` times.
    pub fn advance_blocks(&mut self, blocks: u64) {
        for _ in 0..blocks {
            self.next_block();
        }
    }

    /// Starts the block after `self.versions` on `storage`: advances the versions, then runs the
    /// begin-block hooks with the current root.
    fn start_block(&mut self, storage: TestStorage) {
        let mut visible_slot_number = self.versions.visible_slot_number;
        self.versions = CheckpointVersions {
            visible_slot_number: visible_slot_number.advance(1),
            rollup_height: self.versions.rollup_height.saturating_add(1),
        };
        let mut checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
        MockKernel::advance(&mut checkpoint, self.versions);
        self.runtime
            .begin_rollup_block_hook(&self.root, &mut BlockState::new(&mut checkpoint));
        self.checkpoint = Some(checkpoint);
    }

    /// The current block's checkpoint, which the caller puts back. `Some` between the runner's
    /// methods: each puts it back before it returns, and none returns early while holding it.
    fn take_checkpoint(&mut self) -> StateCheckpoint<TestStorage> {
        self.checkpoint
            .take()
            .unwrap_or_else(|| unreachable!("the runner's checkpoint is always put back"))
    }
}

/// `checkpoint`'s writes (user, kernel and accessory) applied to its storage: the new root and
/// storage.
fn materialize(
    checkpoint: StateCheckpoint<TestStorage>,
    prev_root: <TestStorage as Storage>::Root,
) -> (<TestStorage as Storage>::Root, TestStorage) {
    let (root, mut update, accessory, _witness, storage) = checkpoint.materialize_update(prev_root);
    update.add_accessory_items(accessory.freeze());
    (root, storage.materialize_changes(update))
}

/// A context for a call from `sender`, included by `sequencer`, on a node, by the preferred
/// sequencer with the DA address `[0; 32]`. The sender's credential is `credential`.
pub fn context_with<S: Spec<Da = MockDaSpec>>(
    sender: S::Address,
    credential: Credential,
    sequencer: S::Address,
) -> Context<S> {
    Context::new(
        sender,
        credential,
        sequencer,
        MockAddress::new([0; 32]),
        ExecutionContext::Node,
        SequencerType::Preferred,
    )
}

/// A context for a call from `sender` (also the sequencer), for tests where the credential does
/// not matter: it is a placeholder, the multisig credential id `[0; 32]`. A test of credentials
/// (accounts, uniqueness) builds its context with [`context_with`].
pub fn context<S: Spec<Da = MockDaSpec>>(sender: S::Address) -> Context<S> {
    context_with(
        sender,
        Credential::Multisig(CredentialId::from_bytes([0; 32])),
        sender,
    )
}

/// The address of 28 `byte`s: for Selendra's addresses (`MultiAddressEvm`), the `Standard`
/// (`sel1…`) account of those bytes.
///
/// # Panics
/// If the spec's addresses are not built from 28 bytes.
pub fn standard_address<S: Spec>(byte: u8) -> S::Address {
    S::Address::try_from(&[byte; 28][..])
        .unwrap_or_else(|error| panic!("not an address of 28 bytes: {error}"))
}

/// The address of 20 `byte`s: for Selendra's addresses (`MultiAddressEvm`), the `Vm` (`0x…`)
/// account of those bytes.
///
/// # Panics
/// If the spec's addresses are not built from 20 bytes.
pub fn evm_address<S: Spec>(byte: u8) -> S::Address {
    S::Address::try_from(&[byte; 20][..])
        .unwrap_or_else(|error| panic!("not an address of 20 bytes: {error}"))
}
