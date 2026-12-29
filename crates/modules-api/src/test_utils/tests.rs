//! The runner ([`TestRunner`]) and the module checks, on a test runtime of two modules.

use std::marker::PhantomData;

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_interface::da::Time;
use selendra_state::metered::{PhaseOutcome, RevertReason};
use selendra_state::{
    AccessoryStateReaderAndWriter, BorshCodec, KernelStateValue, Prefix, ProvableNamespace,
    SlotKey, StateRoot, StateValue, Storage,
};
use serde::{Deserialize, Serialize};

use super::*;
use crate::test_utils::MockKernel;
use crate::transaction::AuthenticatedTransactionData;
use crate::*;

type S = TestSpec;

const TALLY: u8 = 250;
const SECOND: u8 = 251;

/// Which hook ran, in order: `(hook, module)`, in a value outside both modules.
type Log = Vec<(u8, u8)>;
const BEGIN: u8 = 1;
const END: u8 = 2;
const PRE: u8 = 3;
const POST: u8 = 4;

/// Logged by `tally`'s end hook, with the `u8` it found in the per-block cache.
const CACHE_SEEN: u8 = 5;

/// The per-block cache key the end hook looks at (a prefix outside both modules).
fn cache_key() -> SlotKey {
    SlotKey::from_parts(&Prefix::new(229, 1), &[0])
}

fn log() -> StateValue<Log> {
    StateValue::with_codec(Prefix::new(229, 0), BorshCodec)
}

/// The user root each begin hook of `second` was given, in order.
fn begun_roots() -> StateValue<Vec<[u8; 32]>> {
    StateValue::with_codec(Prefix::new(229, 2), BorshCodec)
}

/// The user root each finalize hook of `second` was given, in order (Accessory state).
fn finalized_roots() -> selendra_state::AccessoryStateValue<Vec<[u8; 32]>> {
    selendra_state::AccessoryStateValue::with_codec(Prefix::new(229, 3), BorshCodec)
}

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
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary, proptest_derive::Arbitrary)
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum TallyCall {
    /// Adds to the total, and emits `Added`.
    Add(u64) = 0,
    /// Adds to the total, then fails.
    FailAfterAdding(u64) = 1,
    /// Writes until out of gas, ignores the error and returns `Ok`.
    Exhaust = 2,
}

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
    ModuleEvent,
)]
pub enum TallyEvent {
    Added { total: u64 },
}

/// Keeps a total, and records the height its begin-block hook saw.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 250, name = "tally")]
pub struct Tally<S: Spec> {
    #[id]
    id: ModuleId,
    #[state(item = 0)]
    total: StateValue<u64>,
    #[state(item = 1)]
    begun_at: StateValue<u64>,
    #[state(item = 2)]
    scratch: StateValue<Vec<u8>>,
    #[phantom]
    spec: PhantomData<S>,
}

impl<S: Spec> Module for Tally<S> {
    /// The initial total; `u64::MAX` fails genesis.
    type Config = u64;
    type CallMessage = TallyCall;
    type Event = TallyEvent;
    type Error = anyhow::Error;

    fn genesis(
        &mut self,
        _header: &<S::Da as selendra_interface::da::DaSpec>::BlockHeader,
        config: &u64,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(*config != u64::MAX, "bad initial total");
        self.total.set(config, state)?;
        Ok(())
    }

    fn call(
        &mut self,
        message: TallyCall,
        _context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> anyhow::Result<()> {
        match message {
            TallyCall::Add(amount) => {
                let total = self.total.get(state)?.unwrap_or_default() + amount;
                self.total.set(&total, state)?;
                self.emit_event(state, TallyEvent::Added { total })?;
            }
            TallyCall::FailAfterAdding(amount) => {
                let total = self.total.get(state)?.unwrap_or_default() + amount;
                self.total.set(&total, state)?;
                anyhow::bail!("failed after adding");
            }
            TallyCall::Exhaust => {
                let total = self.total.get(state)?.unwrap_or_default() + 1;
                self.total.set(&total, state)?;
                for _ in 0..1_000 {
                    if self.scratch.set(&vec![7; 1_000], state).is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn begin_rollup_block_hook(
        &mut self,
        _visible_hash: &<S::Storage as Storage>::Root,
        state: &mut BlockState<'_, S>,
    ) {
        let height = state.rollup_height_to_access().get();
        let Ok(()) = self.begun_at.set(&height, state);
        append_in_block(state, (BEGIN, TALLY));
    }

    fn end_rollup_block_hook(&mut self, state: &mut BlockState<'_, S>) {
        append_in_block(state, (END, TALLY));
        // What the block's committed transactions put in the per-block cache (D8).
        if let Some(seen) = state.cache_get::<u8>(&cache_key()).copied() {
            append_in_block(state, (CACHE_SEEN, seen));
        }
    }

    fn pre_dispatch_tx_hook<T: TxState<S>>(
        &mut self,
        _tx: &AuthenticatedTransactionData<S>,
        state: &mut T,
    ) -> anyhow::Result<()> {
        append_in_tx(state, (PRE, TALLY))
    }

    fn post_dispatch_tx_hook<T: TxState<S>>(
        &mut self,
        _tx: &AuthenticatedTransactionData<S>,
        _context: &Context<S>,
        state: &mut T,
    ) -> anyhow::Result<()> {
        append_in_tx(state, (POST, TALLY))
    }
}

/// Appends `entry` to the log, in a block hook.
fn append_in_block<Sp: Spec>(state: &mut BlockState<'_, Sp>, entry: (u8, u8)) {
    let Ok(entries) = log().get(state);
    let mut entries = entries.unwrap_or_default();
    entries.push(entry);
    let Ok(()) = log().set(&entries, state);
}

/// Appends `entry` to the log, in a transaction hook.
fn append_in_tx<Sp: Spec>(state: &mut impl TxState<Sp>, entry: (u8, u8)) -> anyhow::Result<()> {
    let mut entries = log().get(state)?.unwrap_or_default();
    entries.push(entry);
    log().set(&entries, state)?;
    Ok(())
}

/// Takes no calls; logs its block and transaction hooks.
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 251, name = "second")]
pub struct Second<S: Spec> {
    #[id]
    id: ModuleId,
    #[phantom]
    spec: PhantomData<S>,
}

impl<S: Spec> Module for Second<S> {
    type Config = ();
    type CallMessage = NotInstantiable;
    type Event = NotInstantiable;
    type Error = anyhow::Error;

    fn call(
        &mut self,
        message: NotInstantiable,
        _context: &Context<S>,
        _state: &mut impl TxState<S>,
    ) -> anyhow::Result<()> {
        match message {}
    }

    fn begin_rollup_block_hook(
        &mut self,
        visible_hash: &<S::Storage as Storage>::Root,
        state: &mut BlockState<'_, S>,
    ) {
        append_in_block(state, (BEGIN, SECOND));
        let Ok(roots) = begun_roots().get(state);
        let mut roots = roots.unwrap_or_default();
        roots.push(visible_hash.namespace_root(ProvableNamespace::User));
        let Ok(()) = begun_roots().set(&roots, state);
    }

    fn end_rollup_block_hook(&mut self, state: &mut BlockState<'_, S>) {
        append_in_block(state, (END, SECOND));
    }

    fn finalize_hook(
        &mut self,
        root_hash: &<S::Storage as Storage>::Root,
        state: &mut impl AccessoryStateReaderAndWriter,
    ) {
        let Ok(roots) = finalized_roots().get(state);
        let mut roots = roots.unwrap_or_default();
        roots.push(root_hash.namespace_root(ProvableNamespace::User));
        let Ok(()) = finalized_roots().set(&roots, state);
    }

    fn pre_dispatch_tx_hook<T: TxState<S>>(
        &mut self,
        _tx: &AuthenticatedTransactionData<S>,
        state: &mut T,
    ) -> anyhow::Result<()> {
        append_in_tx(state, (PRE, SECOND))
    }
}

/// `second` first: field order, not discriminant order.
#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub second: Second<S>,
    pub tally: Tally<S>,
}

type Runner = TestRunner<S, Rt<S>>;

fn runner(total: u64) -> Runner {
    TestRunner::new(
        Rt::default(),
        &RtGenesisConfig {
            second: (),
            tally: total,
        },
    )
    .unwrap()
}

fn sender() -> <S as Spec>::Address {
    selendra_primitives::MultiAddressEvm::Standard(selendra_primitives::Address::new([1; 28]))
}

fn total(runner: &mut Runner) -> Option<u64> {
    runner.query(|rt, state| rt.tally.total.get(state).unwrap())
}

fn hook_log(runner: &mut Runner) -> Log {
    runner.query(|_, state| log().get(state).unwrap().unwrap_or_default())
}

// -------------------------------------------------------------------------------------------
// The runner

/// Genesis runs at height 0; the runner then starts block 1, whose begin-block hooks run in
/// field order and see height 1.
#[test]
fn genesis_then_block_one() {
    let mut runner = runner(5);
    assert_eq!(runner.height(), RollupHeight::new(1));
    assert_ne!(runner.root(), TestStorage::default().root());
    assert_eq!(total(&mut runner), Some(5));
    assert_eq!(hook_log(&mut runner), [(BEGIN, SECOND), (BEGIN, TALLY)]);
    assert_eq!(
        runner.query(|rt, state| rt.tally.begun_at.get(state).unwrap()),
        Some(1)
    );
}

/// A genesis error is returned (`u64::MAX` fails `tally`'s).
/// P8-13: the runner sequences as a based rollup: starting a block advances the true slot number
/// with the visible one.
#[test]
fn a_new_block_advances_the_true_slot_with_the_visible_one() {
    let mut runner = runner(0);
    runner.advance_blocks(3);
    let (true_slot, visible) = runner.with_block_state(|_, state| {
        let value =
            KernelStateValue::<SlotNumber>::with_codec(MockKernel::TRUE_SLOT_NUMBER, BorshCodec);
        let Ok(true_slot) = value.get(state);
        (true_slot, state.current_visible_slot_number().get())
    });
    assert_eq!(visible, 4);
    assert_eq!(true_slot, Some(SlotNumber::new(4)));
}

#[test]
fn genesis_error_is_returned() {
    let error = TestRunner::<S, Rt<S>>::new(
        Rt::default(),
        &RtGenesisConfig {
            second: (),
            tally: u64::MAX,
        },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "bad initial total");
}

/// A committed call keeps its writes, its hooks' writes (pre-dispatch in field order, then the
/// call, then post-dispatch) and its events, and reports the gas it used.
#[test]
fn committed_call_keeps_writes_hooks_and_events() {
    let mut runner = runner(5);
    let result = runner
        .call_module::<Tally<S>>(TallyCall::Add(2), &context(sender()))
        .expect_committed();
    assert_eq!(total(&mut runner), Some(7));
    assert_ne!(result.gas_used, <S as Spec>::Gas::ZEROED);
    assert_eq!(
        hook_log(&mut runner),
        [
            (BEGIN, SECOND),
            (BEGIN, TALLY),
            (PRE, SECOND),
            (PRE, TALLY),
            (POST, TALLY),
        ]
    );
    #[cfg(feature = "native")]
    assert_eq!(
        result.events_of::<TallyEvent>(),
        [&TallyEvent::Added { total: 7 }]
    );
    #[cfg(not(feature = "native"))]
    assert!(result.events.is_empty());
}

/// A module error reverts the call's writes and its hooks' writes, and drops its events.
#[test]
fn module_error_reverts_the_call() {
    let mut runner = runner(5);
    let root = runner.root();
    let result = runner.call_module::<Tally<S>>(TallyCall::FailAfterAdding(2), &context(sender()));
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("{:?}", result.outcome)
    };
    assert_eq!(error.to_string(), "failed after adding");
    assert!(!result.is_committed());
    assert!(result.events.is_empty());
    assert_ne!(result.gas_used, <S as Spec>::Gas::ZEROED);
    assert_eq!(total(&mut runner), Some(5));
    assert_eq!(hook_log(&mut runner), [(BEGIN, SECOND), (BEGIN, TALLY)]);
    assert_eq!(runner.root(), root);
}

/// Out of gas reverts the call though the module ignored the error and returned `Ok`; the gas
/// limit is the runner's.
#[test]
fn out_of_gas_reverts_even_if_the_module_returns_ok() {
    let mut runner = runner(5);
    runner.set_gas(
        <S as Spec>::Gas::from([20_000; 2]),
        <<S as Spec>::Gas as Gas>::Price::from([Amount::new(1); 2]),
    );
    let result = runner.call_module::<Tally<S>>(TallyCall::Exhaust, &context(sender()));
    assert!(
        matches!(
            result.outcome,
            PhaseOutcome::Reverted(RevertReason::Poisoned(_))
        ),
        "{:?}",
        result.outcome
    );
    assert_eq!(total(&mut runner), Some(5));
}

/// Blocks: the end-block hooks run, the block is materialized (a new root), the height and the
/// visible slot number advance by one, and the next block's begin-block hooks run with them;
/// committed writes persist across blocks.
#[test]
fn blocks_advance_and_run_hooks_in_field_order() {
    let mut runner = runner(5);
    runner
        .call_module::<Tally<S>>(TallyCall::Add(1), &context(sender()))
        .expect_committed();
    let root = runner.root();
    runner.next_block();
    assert_eq!(runner.height(), RollupHeight::new(2));
    assert_ne!(runner.root(), root);
    assert_eq!(total(&mut runner), Some(6));
    assert_eq!(
        runner.query(|rt, state| rt.tally.begun_at.get(state).unwrap()),
        Some(2)
    );
    assert_eq!(
        hook_log(&mut runner),
        [
            (BEGIN, SECOND),
            (BEGIN, TALLY),
            (PRE, SECOND),
            (PRE, TALLY),
            (POST, TALLY),
            (END, SECOND),
            (END, TALLY),
            (BEGIN, SECOND),
            (BEGIN, TALLY),
        ]
    );
    runner.advance_blocks(3);
    assert_eq!(runner.height(), RollupHeight::new(5));
    assert_eq!(
        runner.query(|_, state| state.current_visible_slot_number().get()),
        5
    );
}

/// With the `native` feature the runner runs the runtime's finalize hook once for genesis and
/// once for each block ended, on the block's Accessory writes, with the root the next block's
/// begin hook gets (M2): the roots they saw are the same, in order, and the last is the runner's.
/// Without the feature (the zk guest) the finalize hook never runs.
#[cfg(feature = "native")]
#[test]
fn the_finalize_hook_runs_once_per_block_with_the_root_the_next_begin_hook_gets() {
    let mut runner = runner(5);
    let finalized = |runner: &mut Runner| {
        runner
            .query_accessory(|_, state| finalized_roots().get(state))
            .unwrap_or_else(|never| match never {})
            .unwrap_or_default()
    };
    // After genesis: one finalize (the genesis root) and one begin (block 1's, the same root).
    let genesis_root = runner.root().namespace_root(ProvableNamespace::User);
    assert_eq!(finalized(&mut runner), [genesis_root]);
    runner
        .call_module::<Tally<S>>(TallyCall::Add(1), &context(sender()))
        .expect_committed();
    runner.advance_blocks(3);
    let finalized = finalized(&mut runner);
    let begun = runner.query(|_, state| begun_roots().get(state).unwrap().unwrap_or_default());
    assert_eq!(finalized.len(), 4);
    assert_eq!(finalized, begun);
    assert_eq!(finalized[0], genesis_root);
    assert_ne!(finalized[1], genesis_root);
    assert_eq!(
        finalized.last(),
        Some(&runner.root().namespace_root(ProvableNamespace::User))
    );
}

/// The end hook sees what the block's committed transactions put in the per-block cache, not
/// what a reverted one put, and the next block starts with an empty cache.
#[test]
fn end_hook_sees_the_blocks_committed_cache_puts() {
    let mut runner = runner(5);
    let cached = |runner: &mut Runner| {
        runner.with_block_state(|_, block| block.cache_get::<u8>(&cache_key()).copied())
    };
    let reverted: Result<(), &str> = runner.transact(|_, state| {
        state.metered().cache_put(&cache_key(), 9u8).unwrap();
        Err("module error")
    });
    assert!(reverted.is_err());
    assert_eq!(cached(&mut runner), None);
    let kept: Result<(), &str> = runner.transact(|_, state| {
        state.metered().cache_put(&cache_key(), 7u8).unwrap();
        Ok(())
    });
    assert!(kept.is_ok());
    assert_eq!(cached(&mut runner), Some(7));
    // A block hook puts one too, unmetered.
    runner.with_block_state(|_, block| block.cache_put(&cache_key(), 8u16));
    // It is read back (P7-15: a no-op `BlockState::cache_put` would fail here), and does not
    // shadow the `u8` under the same key.
    let hook_put = |runner: &mut Runner| {
        runner.with_block_state(|_, block| block.cache_get::<u16>(&cache_key()).copied())
    };
    assert_eq!(hook_put(&mut runner), Some(8));
    assert_eq!(cached(&mut runner), Some(7));

    runner.next_block();
    let log = hook_log(&mut runner);
    assert_eq!(
        log.iter()
            .filter(|(hook, _)| *hook == CACHE_SEEN)
            .collect::<Vec<_>>(),
        [&(CACHE_SEEN, 7)]
    );
    // The next block starts with an empty cache: this is the check that a new checkpoint holds
    // nothing of the last block (P7-16), for both entries.
    assert_eq!(cached(&mut runner), None);
    assert_eq!(hook_put(&mut runner), None);
    runner.next_block();
    let log = hook_log(&mut runner);
    assert_eq!(
        log.iter().filter(|(hook, _)| *hook == CACHE_SEEN).count(),
        1
    );
}

/// A query's writes are dropped.
#[test]
fn query_drops_writes() {
    let mut runner = runner(5);
    runner.query(|rt, state| rt.tally.total.set(&99, state).unwrap());
    assert_eq!(total(&mut runner), Some(5));
}

/// `transact` keeps the working set's writes when the closure returns `Ok`, and drops them when
/// it returns `Err` (a `query` drops them always), whatever the closure returns with.
#[test]
fn transact_keeps_writes_only_on_ok() {
    let mut runner = runner(5);
    let root = runner.root();

    let error = runner
        .transact(|rt, state| {
            rt.tally.total.set(&99, state).unwrap();
            Err::<(), _>("refused")
        })
        .unwrap_err();
    assert_eq!(error, "refused");
    assert_eq!(total(&mut runner), Some(5));

    let value = runner
        .transact(|rt, state| {
            rt.tally.total.set(&42, state).unwrap();
            Ok::<_, &str>("kept")
        })
        .unwrap();
    assert_eq!(value, "kept");
    assert_eq!(total(&mut runner), Some(42));
    // The writes are in the block's state, as a call's are: the root changes with the next block.
    assert_eq!(runner.root(), root);
    runner.next_block();
    assert_ne!(runner.root(), root);
    assert_eq!(total(&mut runner), Some(42));
}

/// The address helpers: 28 bytes are a `Standard` address, 20 a `Vm` one.
#[test]
fn address_helpers() {
    assert_eq!(
        standard_address::<S>(7),
        selendra_primitives::MultiAddressEvm::Standard(selendra_primitives::Address::new([7; 28]))
    );
    assert!(matches!(
        evm_address::<S>(7),
        selendra_primitives::MultiAddressEvm::Vm(_)
    ));
    assert_eq!(evm_address::<S>(7).as_ref(), [7; 20]);
}

/// `set_funds` gives the meters of `query`, `transact` and `call` a funds budget that the
/// module-facing meter reports (`remaining_funds`), and a charge must fit it; by default there is
/// none.
#[test]
fn set_funds_gives_the_meters_a_budget() {
    let mut runner = runner(5);
    runner.set_gas(
        GasUnit::from([1_000, 1_000]),
        GasPrice::from([Amount::new(2); 2]),
    );
    assert_eq!(runner.query(|_, state| state.remaining_funds()), None);

    runner.set_funds(Some(Amount::new(10)));
    assert_eq!(
        runner.query(|_, state| state.remaining_funds()),
        Some(Amount::new(10))
    );
    // 3 gas in each dimension at price 2 is worth 12: more than the funds.
    let refused = runner.query(|_, state| state.charge_gas(GasUnit::from([3, 3])));
    assert!(refused.is_err());
    // 2 and 2 is worth 8; the budget is 10 again for the next call (each gets the whole).
    let paid = runner.query(|_, state| {
        state.charge_gas(GasUnit::from([2, 2])).unwrap();
        state.remaining_funds()
    });
    assert_eq!(paid, Some(Amount::new(2)));
    let kept = runner
        .transact(|_, state| Ok::<_, ()>(state.remaining_funds()))
        .unwrap();
    assert_eq!(kept, Some(Amount::new(10)));

    runner.set_funds(None);
    assert_eq!(runner.query(|_, state| state.remaining_funds()), None);
}

/// The unlimited meter has no funds budget.
#[test]
fn unlimited_meter_has_no_funds() {
    let meter = UnlimitedGasMeter::<S>::default();
    assert_eq!(TxMeter::<S>::remaining_funds(&meter), None);
}

/// A context built by hand has no uniqueness data until it is given some.
#[test]
fn context_uniqueness() {
    use crate::transaction::UniquenessData;

    let context = context::<S>(sender());
    assert_eq!(context.uniqueness(), None);
    let with = context.clone().with_uniqueness(UniquenessData::Nonce(4));
    assert_eq!(with.uniqueness(), Some(UniquenessData::Nonce(4)));
    assert_ne!(with, context);
}

/// A context built by hand has no transaction hash until it is given one.
#[test]
fn context_tx_hash() {
    let context = context::<S>(sender());
    assert_eq!(context.tx_hash(), None);
    let hash = selendra_interface::TxHash::new([7; 32]);
    let with = context.clone().with_tx_hash(hash);
    assert_eq!(with.tx_hash(), Some(hash));
    assert_ne!(with, context);
}

/// The placeholder context: the sender also includes the call.
#[test]
fn placeholder_context() {
    let context = context::<S>(sender());
    assert_eq!(context.sender(), &sender());
    assert_eq!(context.sequencer(), &sender());
}

// -------------------------------------------------------------------------------------------
// The module checks

#[test]
fn module_layout_check() {
    assert_module_layout::<Tally<S>>(
        TALLY,
        "tally",
        &[
            StateItem::new(0, "total"),
            StateItem::new(1, "begun_at"),
            StateItem::new(2, "scratch"),
        ],
        &[],
    );
    assert_module_layout::<Second<S>>(SECOND, "second", &[], &[]);
}

#[test]
#[should_panic(expected = "state layout of tally")]
fn module_layout_check_fails_on_another_layout() {
    assert_module_layout::<Tally<S>>(TALLY, "tally", &[StateItem::new(0, "total")], &[]);
}

#[test]
#[should_panic(expected = "discriminant of tally")]
fn module_layout_check_fails_on_another_discriminant() {
    assert_module_layout::<Tally<S>>(1, "tally", &[], &[]);
}

#[test]
fn call_tags_check() {
    assert_call_tags(&[
        (0, TallyCall::Add(1)),
        (1, TallyCall::FailAfterAdding(1)),
        (2, TallyCall::Exhaust),
    ]);
}

#[test]
#[should_panic(expected = "the tag of Exhaust")]
fn call_tags_check_fails_on_another_tag() {
    assert_call_tags(&[(3, TallyCall::Exhaust)]);
}

#[test]
#[should_panic(expected = "both have the tag 0")]
fn call_tags_check_fails_on_a_repeated_tag() {
    assert_call_tags(&[(0, TallyCall::Add(1)), (0, TallyCall::Add(2))]);
}

#[test]
fn consensus_roundtrip_check() {
    assert_consensus_roundtrip(&TallyCall::Add(u64::MAX));
    assert_consensus_roundtrip(&TallyEvent::Added { total: 3 });
    assert_consensus_roundtrip(&Amount::new(7));
}

/// A type whose decoder is stricter than its encoder: `7` encodes, but does not decode.
#[derive(Debug, PartialEq, BorshSerialize, ConsensusType)]
struct Strict(u8);

impl BorshDeserialize for Strict {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let value = u8::deserialize_reader(reader)?;
        if value == 7 {
            return Err(borsh::io::Error::other("7 is rejected"));
        }
        Ok(Self(value))
    }
}

#[test]
#[should_panic(expected = "does not decode")]
fn consensus_roundtrip_check_fails_on_a_stricter_decoder() {
    assert_consensus_roundtrip(&Strict(7));
}

#[cfg(feature = "arbitrary")]
crate::consensus_roundtrip_tests! {
    tally_call_round_trips: TallyCall,
    amount_round_trips: Amount,
    percent_round_trips: Percent,
    sponsorship_id_round_trips: crate::SponsorshipId,
    call_target_round_trips: crate::CallTarget,
}

/// The block clock starts at the genesis header's seconds, advances by one with each block, and
/// can be set.
#[test]
fn the_block_clock_advances_with_the_blocks() {
    let header = MockBlockHeader::new(0, Time::from_millis(1_700_000_000_999));
    let mut runner = TestRunner::<S, Rt<S>>::with_genesis_header(
        Rt::default(),
        &header,
        &RtGenesisConfig {
            second: (),
            tally: 0,
        },
    )
    .unwrap();
    assert_eq!(runner.block_timestamp(), 1_700_000_000);
    runner.next_block();
    runner.advance_blocks(2);
    assert_eq!(runner.block_timestamp(), 1_700_000_003);
    runner.set_block_timestamp(5);
    runner.next_block();
    assert_eq!(runner.block_timestamp(), 6);
}
