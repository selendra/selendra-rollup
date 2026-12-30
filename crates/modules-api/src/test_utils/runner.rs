//! [`TestRunner`]: runs a test runtime's genesis, its calls and its blocks, the way the state
//! transition function will (Phase 8), without batches, authentication or blob selection.

use std::fmt;

use selendra_interface::common::RollupHeight;
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::BlockHeaderTrait;
use selendra_interface::stf::ExecutionContext;
use selendra_mock_da::{MockAddress, MockBlockHeader, MockDaSpec};
use selendra_state::metered::PhaseOutcome;
use selendra_state::test_storage::TestStorage;
use selendra_state::{
    ArrayWitness, CheckpointVersions, StateCheckpoint, StateUpdate, Storage, TxScratchpad,
};

use super::MockKernel;
use crate::capabilities::{GasEnforcer, SettleOutcome, TipTo};
use crate::transaction::{AuthenticatedTransactionData, TransactionConsumption};
use crate::{
    Amount, BasicGasMeter, BlockHooks, BlockState, CallTarget, Context, Credential, DispatchCall,
    EncodeCall, FinalizeHook, GAS_DIMENSIONS, Gas, GasArray, GasMeter, Genesis,
    GenesisStateAccessor, KernelStateAccessor, Module, ModuleError, OperatingMode,
    PreExecWorkingSet, PriorityFeeBips, SequencerType, Spec, TxDetails, TxHooks, TxOutcome,
    TypeErasedEvent, WorkingSet,
};

/// What [`TestRunner`] runs: a runtime (its derives: `DispatchCall`, `Genesis`, `Hooks`) over a
/// spec with the mock DA layer and the in-memory [`TestStorage`].
pub trait TestRuntime<S: Spec>:
    DispatchCall<Spec = S>
    + Genesis<Spec = S>
    + TxHooks<Spec = S>
    + BlockHooks<Spec = S>
    + FinalizeHook<Spec = S>
{
}

impl<S: Spec, R> TestRuntime<S> for R where
    R: DispatchCall<Spec = S>
        + Genesis<Spec = S>
        + TxHooks<Spec = S>
        + BlockHooks<Spec = S>
        + FinalizeHook<Spec = S>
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
///   ([`MockKernel`]) and starts the next (`begin_rollup_block_hook`, with the new root).
///   The block clock ([`block_timestamp`](Self::block_timestamp)) starts at the genesis header's
///   time in seconds, `next_block` advances it by one and
///   [`set_block_timestamp`](Self::set_block_timestamp) sets it. Every call runs at the clock's
///   time, whatever time its context was built with.
///   **With the `native` feature** it also runs the runtime's `finalize_hook` on the block's
///   Accessory writes before they are stored (after genesis too), with that same new root: the
///   one the next begin hook gets, as Phase 8's STF will pass both;
/// - [`call_with_fees`](Self::call_with_fees) is [`call`](Self::call) paid through the runtime's
///   gas enforcer, and [`call_with_fees_after_pre_exec`](Self::call_with_fees_after_pre_exec) is
///   the same after a pre-execution gas was charged to the call's meter;
///   [`with_block_state`](Self::with_block_state) runs a closure on the block's unmetered state
///   (the escrow's return, or a settlement on its own);
/// - [`query`](Self::query) reads state through the runtime, on a working set whose writes are
///   dropped; [`transact`](Self::transact) is the same but keeps the writes if the closure
///   returns `Ok`;
/// - [`query_accessory`](Self::query_accessory) (`native` only) reads the Accessory state: what
///   the finalize hooks and earlier blocks stored, and the current block's pending writes.
///
/// Not an STF: no batches, no authentication, no blob selection, and no gas
/// reservation or refund unless the runtime has a gas enforcer ([`HasGasEnforcer`]), which
/// [`call_with_fees`](Self::call_with_fees) then reserves from and settles with. Module tests
/// use it for what a module does with its calls, genesis and hooks; Phase 8's STF tests cover
/// the rest. Test-only (`test-utils`): never in a
/// node or guest build.
///
/// Events are kept only with the `native` feature (without it, as in the zk guest, they are
/// charged and dropped), so a test that reads them is `#[cfg(feature = "native")]`. So are the
/// finalize hook, which the guest never runs, and the Accessory reads.
pub struct TestRunner<S: Spec<Storage = TestStorage, Da = MockDaSpec>, R: TestRuntime<S>> {
    runtime: R,
    /// The current block's state: `Some` except while a call or a block change has it.
    checkpoint: Option<StateCheckpoint<TestStorage>>,
    /// The root of the storage the current block runs on (the previous block's post-state).
    root: <TestStorage as Storage>::Root,
    versions: CheckpointVersions,
    /// The current block's time in seconds.
    block_timestamp: u64,
    gas_limit: S::Gas,
    gas_price: <S::Gas as Gas>::Price,
    /// A funds budget for the meters of `call`, `query` and `transact`; `None`: no budget.
    funds: Option<Amount>,
    /// The gas genesis used (the meter's record).
    genesis_gas_used: S::Gas,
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
            .field("funds", &self.funds)
            .finish_non_exhaustive()
    }
}

/// A test runtime that builds a real gas enforcer over its modules, for
/// [`TestRunner::call_with_fees`] (the fee enforcer of `selendra-capabilities`: this crate cannot
/// name it).
pub trait HasGasEnforcer<S: Spec> {
    /// The runtime's gas enforcer, borrowing its modules.
    fn gas_enforcer(&mut self) -> impl GasEnforcer<S>;
}

/// What [`TestRunner::call_with_fees`] returns for a transaction that reserved its fees.
#[derive(Debug)]
pub struct FeeCallResult<S: Spec> {
    /// The call's result: its outcome (the call's writes are kept or not, the reservation and
    /// the settlement are kept either way), events and gas.
    pub call: CallResult<S>,
    /// What the settlement left for the batch (the SEL tip).
    pub outcome: SettleOutcome,
    /// The consumption of the call's meter, which the settlement was computed from.
    pub consumption: TransactionConsumption<S::Gas>,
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

    /// Runs `runtime`'s genesis with `config` on empty storage, at height 0 and the current
    /// time, then starts block 1.
    ///
    /// # Errors
    /// The runtime's genesis error (its layout check's included).
    pub fn new(runtime: R, config: &R::Config) -> Result<Self, ModuleError> {
        Self::with_genesis_header(runtime, &MockBlockHeader::from_height(0), config)
    }

    /// [`new`](Self::new) with the genesis DA header `header` (a test of what genesis takes from
    /// it).
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn with_genesis_header(
        mut runtime: R,
        header: &MockBlockHeader,
        config: &R::Config,
    ) -> Result<Self, ModuleError> {
        let storage = TestStorage::default();
        let prev_root = storage.root();
        let checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
        // A fresh checkpoint is at the genesis versions.
        let mut state = GenesisStateAccessor::<S>::new(checkpoint)
            .map_err(|_| ModuleError::from(anyhow::anyhow!("not at genesis")))?;
        let result = runtime.genesis(header, config, &mut state);
        let finalized = state.finalize(result.clone());
        let genesis_gas_used = finalized.meter.gas_used();
        result?;
        // `Ok` with a failed access (the module ignored it): the writes were dropped.
        if finalized.outcome != PhaseOutcome::Committed {
            return Err(ModuleError::from(anyhow::anyhow!(
                "genesis reverted: {:?}",
                finalized.outcome
            )));
        }
        let (root, storage) = materialize::<S, R>(&mut runtime, finalized.checkpoint, prev_root);
        let mut runner = Self {
            runtime,
            checkpoint: None,
            root,
            versions: CheckpointVersions::GENESIS,
            block_timestamp: header.time().unix_secs(),
            gas_limit: S::Gas::from([Self::DEFAULT_GAS_LIMIT; GAS_DIMENSIONS]),
            gas_price: <S::Gas as Gas>::Price::from([Amount::new(1); GAS_DIMENSIONS]),
            funds: None,
            genesis_gas_used,
        };
        runner.start_block(storage);
        Ok(runner)
    }

    /// Calls run with `gas_limit` per dimension at `gas_price` (from the next call on).
    pub fn set_gas(&mut self, gas_limit: S::Gas, gas_price: <S::Gas as Gas>::Price) {
        self.gas_limit = gas_limit;
        self.gas_price = gas_price;
    }

    /// Calls, queries and transactions run with a funds budget of `funds` when it is `Some`
    /// (their meters are [`BasicGasMeter::new_with_funds_and_gas`]: a charge must fit the gas
    /// and the funds), from the next one on. `None` (the default): gas only. Each call gets the
    /// whole budget again. [`call_with_fees`](Self::call_with_fees) is not affected: its meter
    /// comes from the reservation.
    pub fn set_funds(&mut self, funds: Option<Amount>) {
        self.funds = funds;
    }

    /// The meter of a call, query or transaction: the runner's gas limit and price, and its
    /// funds budget if it has one.
    fn meter(&self) -> BasicGasMeter<S> {
        match self.funds {
            Some(funds) => {
                BasicGasMeter::new_with_funds_and_gas(funds, self.gas_limit, self.gas_price)
            }
            None => BasicGasMeter::new_with_gas(self.gas_limit, self.gas_price),
        }
    }

    /// The runtime.
    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    /// The gas the runtime's genesis used (its meter's record: genesis is not paid for).
    pub fn genesis_gas_used(&self) -> S::Gas {
        self.genesis_gas_used
    }

    /// The current block's rollup height (1 after genesis).
    pub fn height(&self) -> RollupHeight {
        self.versions.rollup_height
    }

    /// The current block's time in seconds (the block clock, see [`TestRunner`]).
    pub fn block_timestamp(&self) -> u64 {
        self.block_timestamp
    }

    /// Sets the block clock, forwards or backwards, from the current block on.
    pub fn set_block_timestamp(&mut self, block_timestamp: u64) {
        self.block_timestamp = block_timestamp;
    }

    /// The root of the storage the current block runs on: the state after the previous block
    /// (after genesis, in block 1).
    pub fn root(&self) -> <TestStorage as Storage>::Root {
        self.root
    }

    /// Runs `call` as a transaction with `context`, at the block clock's time (see
    /// [`TestRunner`]).
    pub fn call(&mut self, call: R::Decodable, context: &Context<S>) -> CallResult<S> {
        let context = &context.clone().with_block_timestamp(self.block_timestamp);
        let scratchpad = TxScratchpad::new(self.take_checkpoint());
        let meter = self.meter();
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

    /// Runs `call` as a transaction that pays its fees through the runtime's gas enforcer
    /// ([`HasGasEnforcer`]), the way the state transition function will:
    /// 1. the gas is reserved on a [`PreExecWorkingSet`] (at the runner's gas price, with
    ///    `details` and `target`); a refusal is returned with nothing changed;
    /// 2. the call and the transaction hooks run as in [`call`](Self::call), on a meter built on
    ///    the reservation ([`AuthenticatedTransactionData::gas_meter`], limited by the runner's
    ///    gas limit), in a phase of their own: the reservation survives a reverted call;
    /// 3. the reservation is settled, whatever the call's outcome, on the transaction's
    ///    [`TxScratchpad`] (with `tip_to` and `operating_mode`), which is then committed.
    ///
    /// A settlement that fails drops the scratchpad: the call's and the reservation's writes are
    /// gone, as the STF will treat it (the error is returned, with the enforcer's error inside it
    /// for a downcast).
    ///
    /// # Errors
    /// The reservation was refused (or its phase was reverted), or the settlement failed.
    pub fn call_with_fees(
        &mut self,
        details: TxDetails<S>,
        target: CallTarget,
        call: R::Decodable,
        context: &Context<S>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
    ) -> anyhow::Result<FeeCallResult<S>>
    where
        R: HasGasEnforcer<S>,
    {
        self.call_with_fees_after_pre_exec(
            details,
            target,
            call,
            context,
            tip_to,
            operating_mode,
            S::Gas::ZEROED,
        )
    }

    /// [`call_with_fees`](Self::call_with_fees) for a transaction that already used gas before its
    /// call: `pre_exec_gas` is charged to the call's meter right after it is built, before the
    /// pre-dispatch hook. This is what Phase 8's state transition function does with the gas of
    /// the pre-execution checks (the authenticator's, the authorizer's: the docs of
    /// [`GasEnforcer::try_reserve_gas`] say the gas is "charged to the meter built on the
    /// reservation"), so the hooks and the call see a meter that is not fresh. A test passes the
    /// gas its authenticator used.
    ///
    /// A refused charge (more than the meter can pay) ends the call's phase as a failure, like
    /// any refused charge: the call and the hooks do not run, the phase is reverted, and the
    /// reservation is settled as usual on the gas the meter did use.
    ///
    /// # Errors
    /// As [`call_with_fees`](Self::call_with_fees).
    #[allow(clippy::too_many_arguments)]
    pub fn call_with_fees_after_pre_exec(
        &mut self,
        details: TxDetails<S>,
        target: CallTarget,
        call: R::Decodable,
        context: &Context<S>,
        tip_to: TipTo<'_, S>,
        operating_mode: OperatingMode,
        pre_exec_gas: S::Gas,
    ) -> anyhow::Result<FeeCallResult<S>>
    where
        R: HasGasEnforcer<S>,
    {
        // As the state transition function: the block's time and the transaction's tip.
        let context = &context
            .clone()
            .with_block_timestamp(self.block_timestamp)
            .with_priority_fee_bips(details.max_priority_fee_bips);
        let tx = AuthenticatedTransactionData(details);
        let scratchpad = TxScratchpad::new(self.take_checkpoint());
        let meter = BasicGasMeter::<S>::new_with_gas(self.gas_limit, self.gas_price);
        let mut pre_exec = PreExecWorkingSet::new(scratchpad, meter);
        let reserved = HasGasEnforcer::gas_enforcer(&mut self.runtime).try_reserve_gas(
            &tx,
            target,
            self.gas_price,
            context,
            &mut pre_exec,
        );
        let finalized = pre_exec.finalize(reserved.as_ref().map(|_| ()).map_err(|_| ()));
        let committed = finalized.outcome == PhaseOutcome::Committed;
        let (reservation, scratchpad) = match reserved {
            Ok(reservation) if committed => (reservation, finalized.scratchpad),
            // The reservation's writes are dropped (an error, or a failed access).
            other => {
                self.checkpoint = Some(finalized.scratchpad.commit());
                return Err(other.err().unwrap_or_else(|| {
                    anyhow::anyhow!("the reservation's phase reverted: {:?}", finalized.outcome)
                }));
            }
        };

        let meter = tx.gas_meter(&reservation, self.gas_limit);
        let mut state = WorkingSet::new(scratchpad, meter);
        // Nothing to charge when there is no pre-execution gas: a charge of zero is skipped, so
        // `call_with_fees` behaves as it always did.
        let pre_exec_charged = if pre_exec_gas == S::Gas::ZEROED {
            Ok(())
        } else {
            state.charge_gas(pre_exec_gas).map_err(|error| {
                ModuleError::from(anyhow::anyhow!("the pre-execution gas: {error}"))
            })
        };
        let result = pre_exec_charged
            .and_then(|()| self.runtime.pre_dispatch_tx_hook(&tx, &mut state))
            .and_then(|()| self.runtime.dispatch_call(call, &mut state, context))
            .and_then(|()| self.runtime.post_dispatch_tx_hook(&tx, context, &mut state));
        let finalized = state.finalize(result);
        let consumption =
            TransactionConsumption::from_meter(&finalized.meter, tx.0.max_priority_fee_bips);
        // Settled on the transaction's scratchpad, before it is committed, as the STF will: a
        // failed settlement drops the scratchpad (the call's and the reservation's writes too).
        let mut scratchpad = finalized.scratchpad;
        let settled = HasGasEnforcer::gas_enforcer(&mut self.runtime).settle(
            reservation,
            &consumption,
            tip_to,
            operating_mode,
            &mut scratchpad,
        );
        let outcome = match settled {
            Ok(outcome) => {
                self.checkpoint = Some(scratchpad.commit());
                outcome
            }
            Err(error) => {
                self.checkpoint = Some(scratchpad.revert());
                return Err(error.context("the settlement failed"));
            }
        };
        Ok(FeeCallResult {
            call: CallResult {
                outcome: finalized.outcome,
                events: finalized.events,
                gas_used: finalized.meter.gas_used(),
            },
            outcome,
            consumption,
        })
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
        let meter = self.meter();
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
        let meter = self.meter();
        let mut state = WorkingSet::new(scratchpad, meter);
        let result = f(&mut self.runtime, &mut state);
        let finalized = state.finalize(result.as_ref().map(|_| ()).map_err(|_| ()));
        self.checkpoint = Some(finalized.scratchpad.commit());
        result
    }

    /// Reads the Accessory state through the runtime (`native` only): the committed accessory
    /// state (the finalize hooks' writes included) and the current block's pending Accessory
    /// writes. Writes `f` makes are pending writes of the current block (a test that arranges
    /// stored state uses them); they are stored when the block ends.
    #[cfg(feature = "native")]
    pub fn query_accessory<T>(
        &mut self,
        f: impl FnOnce(&mut R, &mut selendra_state::AccessoryStateCheckpoint<'_, TestStorage>) -> T,
    ) -> T {
        let mut checkpoint = self.take_checkpoint();
        let value = f(&mut self.runtime, &mut checkpoint.accessory_state());
        self.checkpoint = Some(checkpoint);
        value
    }

    /// Runs `f` on the runtime and the current block's [`BlockState`]: unmetered, infallible
    /// state that is not rolled back, which is what the escrow's return runs on (and a settlement
    /// outside a transaction). Its writes are kept.
    pub fn with_block_state<T>(
        &mut self,
        f: impl FnOnce(&mut R, &mut BlockState<'_, S>) -> T,
    ) -> T {
        let mut checkpoint = self.take_checkpoint();
        let value = f(&mut self.runtime, &mut BlockState::new(&mut checkpoint));
        self.checkpoint = Some(checkpoint);
        value
    }

    /// Runs `f` on the runtime and a [`KernelStateAccessor`] over the current block's state, to
    /// drive a kernel's methods. Its writes are kept. The runner's own versions are its
    /// [`MockKernel`]'s, kept apart from any module's state: the accessor reports those, and
    /// what `f` writes does not move them.
    pub fn with_kernel_state<T>(
        &mut self,
        f: impl FnOnce(&mut R, &mut KernelStateAccessor<'_, S>) -> T,
    ) -> T {
        let mut checkpoint = self.take_checkpoint();
        let value = f(
            &mut self.runtime,
            &mut KernelStateAccessor::new(&mut checkpoint),
        );
        self.checkpoint = Some(checkpoint);
        value
    }

    /// Ends the current block and starts the next (see [`TestRunner`]).
    pub fn next_block(&mut self) {
        let mut checkpoint = self.take_checkpoint();
        self.runtime
            .end_rollup_block_hook(&mut BlockState::new(&mut checkpoint));
        let (root, storage) = materialize::<S, R>(&mut self.runtime, checkpoint, self.root);
        self.root = root;
        self.block_timestamp = self.block_timestamp.saturating_add(1);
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
            // Based sequencing: the true slot advances with the visible one.
            true_slot_number: self.versions.true_slot_number.saturating_add(1),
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
/// storage. With the `native` feature the runtime's finalize hook runs first, on the accessory
/// writes, with the new root (M2: the root the next begin hook gets).
fn materialize<S, R>(
    runtime: &mut R,
    checkpoint: StateCheckpoint<TestStorage>,
    prev_root: <TestStorage as Storage>::Root,
) -> (<TestStorage as Storage>::Root, TestStorage)
where
    S: Spec<Storage = TestStorage, Da = MockDaSpec>,
    R: TestRuntime<S>,
{
    #[cfg_attr(not(feature = "native"), allow(unused_mut, unused_variables))]
    let (root, mut update, mut accessory, _witness, storage) =
        checkpoint.materialize_update(prev_root);
    #[cfg(feature = "native")]
    runtime.finalize_hook(&root, &mut accessory);
    #[cfg(not(feature = "native"))]
    let _ = runtime;
    update.add_accessory_items(accessory.freeze());
    (root, storage.materialize_changes(update))
}

/// The time of a context that no [`TestRunner`] has dispatched: the far future, so that a test
/// that forgets the time does not pass by accident. Read at this time, every price is too old;
/// set at this time, a price is stamped after any block time, which the oracle also refuses as
/// stale.
pub const UNDISPATCHED_TIMESTAMP: u64 = u64::MAX;

/// A context for a call from `sender`, included by `sequencer`, on a node, by the preferred
/// sequencer with the DA address `[0; 32]`. The sender's credential is `credential`.
///
/// Its time is [`UNDISPATCHED_TIMESTAMP`]: [`TestRunner`] replaces it with its block clock on
/// every call. A test that hands a context straight to a function sets the time it means with
/// [`Context::with_block_timestamp`].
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
        UNDISPATCHED_TIMESTAMP,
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
