//! Shared by the test files: the test runtime (governance, fee_params, chain_state), its
//! genesis, and helpers driving chain-state's kernel methods and reading its items.
//!
//! These tests drive chain-state directly: the runner's `MockKernel` keeps its own versions
//! (module byte 0), apart from chain-state's items. The state transition function's wiring is a
//! later step.
#![allow(dead_code)]

use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::da::Time;
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::test_utils::{MockKernel, TestRunner, TestSpec, standard_address};
use selendra_modules_api::{
    Amount, BlockGasInfo, ChainState, ConsensusType, DispatchCall, GasPrice, GasUnit, Genesis,
    GenesisStateAccessor, Hooks, KernelStateAccessor, MessageCodec, Percent, RollupBlockInfo, Spec,
};
use selendra_state::test_storage::TestStorage;
use selendra_state::{
    ArrayWitness, BorshCodec, KernelStateMap, KernelStateValue, Prefix, StateCheckpoint, StateRoot,
    Storage,
};

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;
pub type Params = FeeParams<GasUnit<2>>;
pub type Root = <TestStorage as Storage>::Root;
pub type Header = selendra_mock_da::MockBlockHeader;
pub type State<'a> = KernelStateAccessor<'a, S>;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub fee_params: FeeParamsModule<S>,
    pub chain_state: ChainStateModule<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

pub const A: u8 = 1;
pub const CHAIN_ID: u64 = 1961;
pub const INITIAL_BASE_FEE: u128 = 1_000_000_000;
/// A DA time after any genesis time the runner's header (the current time) can have.
pub const T: u64 = 100_000_000_000;

pub fn addr(byte: u8) -> Address {
    standard_address::<S>(byte)
}

pub fn gas(value: u64) -> GasUnit<2> {
    GasUnit::from([value; 2])
}

pub fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

fn params(limit: u64, floor: u128) -> Params {
    FeeParams::new(
        gas(limit),
        gas(1_000_000_000),
        gas(500_000),
        price(floor),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap()
}

/// The devnet values, as in `selendra-fee-params`' tests.
pub fn devnet_params() -> Params {
    params(100_000_000_000, 100_000_000)
}

pub fn other_params() -> Params {
    params(200_000_000_000, 2_000_000_000)
}

pub fn config(chain_id: u64) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        fee_params: FeeParamsConfig {
            params: devnet_params(),
            initial_base_fee_per_gas: price(INITIAL_BASE_FEE),
        },
        chain_state: ChainStateConfig {
            chain_id,
            inner_code_commitment: MockCodeCommitment([1; 32]),
            outer_code_commitment: MockCodeCommitment([2; 32]),
        },
    }
}

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &config(CHAIN_ID)).unwrap()
}

pub fn root(byte: u8) -> Root {
    Root::from_namespace_roots([byte; 32], [byte.wrapping_add(100); 32])
}

pub fn zero_root() -> Root {
    Root::from_namespace_roots([0; 32], [0; 32])
}

pub fn header(millis: i64) -> Header {
    Header::new(1, Time::from_millis(millis))
}

/// The header of a DA block at `secs` seconds.
pub fn header_at(secs: u64) -> Header {
    header(i64::try_from(secs).unwrap() * 1000)
}

/// A checkpoint over empty storage: nothing is set.
pub fn empty_checkpoint() -> StateCheckpoint<TestStorage> {
    MockKernel::checkpoint(TestStorage::default(), ArrayWitness::default())
}

/// The runtime after a genesis with a DA header at `genesis_millis`.
pub fn genesis_at(genesis_millis: i64) -> (Rt<S>, StateCheckpoint<TestStorage>) {
    let mut runtime = Rt::<S>::default();
    let mut state = GenesisStateAccessor::<S>::new(empty_checkpoint()).unwrap();
    runtime
        .genesis(&header(genesis_millis), &config(CHAIN_ID), &mut state)
        .unwrap();
    let finalized = state.finalize(Ok::<(), ()>(()));
    (runtime, finalized.checkpoint)
}

pub fn block(increase: u64, timestamp: Option<u64>) -> RollupBlockInfo {
    RollupBlockInfo {
        visible_slot_number_increase: increase,
        timestamp,
    }
}

pub fn sync(runner: &mut Runner, header: &Header, pre_state_root: Root) {
    runner.with_kernel_state(|rt, state| {
        rt.chain_state
            .synchronize_chain(header, &pre_state_root, state);
    });
}

pub fn begin(runner: &mut Runner, info: RollupBlockInfo) -> BlockGasInfo<GasUnit<2>> {
    runner.with_kernel_state(|rt, state| rt.chain_state.begin_rollup_block(&info, state))
}

pub fn end(runner: &mut Runner, used: u64) {
    runner.with_kernel_state(|rt, state| rt.chain_state.end_rollup_block(&gas(used), state));
}

pub fn visible_hash(runner: &mut Runner) -> Root {
    runner.with_kernel_state(|rt, state| rt.chain_state.visible_hash(state))
}

// Chain-state's items, read and written by their prefixes (module 13).

fn value<V>(item: u8) -> KernelStateValue<V>
where
    V: borsh::BorshSerialize + borsh::BorshDeserialize + ConsensusType,
{
    KernelStateValue::with_codec(Prefix::new(13, item), BorshCodec)
}

pub fn true_slot(state: &mut State<'_>) -> Option<SlotNumber> {
    let Ok(slot) = value(0).get(state);
    slot
}

pub fn set_true_slot(state: &mut State<'_>, slot: SlotNumber) {
    let Ok(()) = value(0).set(&slot, state);
}

pub fn visible_slot(state: &mut State<'_>) -> Option<VisibleSlotNumber> {
    let Ok(slot) = value(1).get(state);
    slot
}

pub fn height(state: &mut State<'_>) -> Option<RollupHeight> {
    let Ok(height) = value(2).get(state);
    height
}

pub fn slot_roots() -> KernelStateMap<SlotNumber, Root> {
    KernelStateMap::with_codec(Prefix::new(13, 3), BorshCodec)
}

pub fn slot_root(state: &mut State<'_>, slot: u64) -> Option<Root> {
    let Ok(root) = slot_roots().get(&SlotNumber::new(slot), state);
    root
}

pub fn slot_da_time(state: &mut State<'_>, slot: u64) -> Option<u64> {
    let map = KernelStateMap::<SlotNumber, u64>::with_codec(Prefix::new(13, 4), BorshCodec);
    let Ok(time) = map.get(&SlotNumber::new(slot), state);
    time
}

pub fn block_time(state: &mut State<'_>) -> Option<u64> {
    let Ok(time) = value(5).get(state);
    time
}

pub fn block_gas(state: &mut State<'_>) -> Option<BlockGasInfo<GasUnit<2>>> {
    let Ok(info) = value(6).get(state);
    info
}

/// Removes `fee_params`' item (`0`: the parameters, `1`: the initial base fee).
pub fn delete_fee_params_item(state: &mut State<'_>, item: u8) {
    let Ok(()) = KernelStateValue::<u8>::with_codec(Prefix::new(5, item), BorshCodec).delete(state);
}
