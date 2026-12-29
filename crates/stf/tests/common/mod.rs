//! The test runtime, its genesis, the mock blobs and the helpers running slots through the state
//! transition function.
//!
//! The runtime is `selendra-kernels`' test runtime with `selendra-capabilities`' modules and
//! the probe. Its kernel is [`BasicKernel`], except that a batch blob from [`SECOND_BLOCK`]
//! makes a second rollup block in the slot ([`TestKernel`]).
//!
//! Genesis: `SEQ` is the genesis (preferred) sequencer, DA address `da(0)`; the chain ID is
//! 1961.
#![allow(dead_code)]

pub mod probe;

use selendra_accounts::{Accounts, AccountsConfig};
use selendra_bank::{Bank, BankConfig};
use selendra_blob_storage::BlobStorage;
use selendra_capabilities::SelendraCapabilities;
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::{FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::VisibleSlotNumber;
use selendra_interface::da::{BlobReaderTrait, DaSpec, RelevantBlobIters, Time};
use selendra_interface::stf::{
    ApplySlotOutput, DiscardedBlob, ExecutionContext, FullyBakedTx, StateTransitionFunction,
};
use selendra_kernels::BasicKernel;
use selendra_mock_da::{MockAddress, MockBlob, MockBlockHeader};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::authenticator::{RuntimeVersions, SelendraAuthenticator};
use selendra_modules_api::capabilities::{Guard, HasCapabilities};
use selendra_modules_api::test_utils::{TestSpec, standard_address};
use selendra_modules_api::transaction::{VersionTable, VersionWindow};
use selendra_modules_api::{
    Amount, BlobSelector, BlobSelectorOutput, BlockGasInfo, ChainState, DispatchCall, Event,
    GasPrice, GasUnit, Genesis, HasKernel, Hooks, Kernel, KernelOperatingMode, KernelStateAccessor,
    MessageCodec, OperatingMode, Percent, RollupBlockInfo, Runtime, SelectedBlob,
    SelectedRollupBlock, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{PriceOracle, PriceOracleConfig};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, BootstrapReader, CheckpointVersions, Storage};
use selendra_stf::{GenesisError, GenesisParams, StfBlueprint};
use selendra_uniqueness::Uniqueness;

use self::probe::Probe;

pub type S = TestSpec;
pub type Root = <TestStorage as Storage>::Root;
pub type Stf = StfBlueprint<S, Rt<S>>;
pub type Output = ApplySlotOutput<<S as Spec>::Da, Stf>;

/// The modules in an order their hooks may run: each after the modules it holds.
#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Event, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub accounts: Accounts<S>,
    pub uniqueness: Uniqueness<S>,
    pub fee_params: FeeParamsModule<S>,
    pub sequencer_registry: SequencerRegistry<S>,
    pub operator_incentives: OperatorIncentives<S>,
    pub prover_incentives: ProverIncentives<S>,
    pub price_oracle: PriceOracle<S>,
    pub fee_tokens: FeeTokens<S>,
    pub fee_sponsor: FeeSponsor<S>,
    pub operating_mode: OperatingModeModule<S>,
    pub chain_state: ChainStateModule<S>,
    pub blob_storage: BlobStorage<S>,
    pub probe: Probe<S>,
}

impl HasCapabilities<S> for Rt<S> {
    type Capabilities<'a> = SelendraCapabilities<'a, S>;

    fn capabilities(&mut self) -> Guard<SelendraCapabilities<'_, S>> {
        Guard::new(SelendraCapabilities {
            bank: &mut self.bank,
            fee_tokens: &self.fee_tokens,
            fee_sponsor: &mut self.fee_sponsor,
            fee_params: &self.fee_params,
            operator_incentives: &self.operator_incentives,
            prover_incentives: &self.prover_incentives,
            sequencer_registry: &mut self.sequencer_registry,
            accounts: &self.accounts,
            uniqueness: &mut self.uniqueness,
        })
    }
}

impl RuntimeVersions for Rt<S> {
    const VERSIONS: VersionTable<'static> =
        VersionTable::new_or_panic(&[VersionWindow::open(1, [1; 32], 0)]);
}

impl HasKernel<S> for Rt<S> {
    type Kernel<'a> = TestKernel<'a>;

    fn kernel(&mut self) -> Self::Kernel<'_> {
        TestKernel(BasicKernel::new(
            &mut self.chain_state,
            &mut self.blob_storage,
            &self.operating_mode,
        ))
    }
}

impl Runtime<S> for Rt<S> {
    type Auth = SelendraAuthenticator<S, Rt<S>, Rt<S>>;
}

/// The DA sender whose batch blob makes a slot's second rollup block. It is not registered, so
/// `BasicKernel` discards the blob itself.
pub const SECOND_BLOCK: u8 = 0xFE;

/// The DA sender whose batch blob leaves a slot without rollup blocks. It is not registered.
pub const NO_BLOCKS: u8 = 0xFD;

/// [`BasicKernel`], with two test-only cases: a slot with a batch blob from [`SECOND_BLOCK`]
/// has a second, empty block, which does not advance the visible slot, and one with a batch
/// blob from [`NO_BLOCKS`] has no block.
pub struct TestKernel<'a>(BasicKernel<'a, S>);

impl Kernel<S> for TestKernel<'_> {
    fn read_versions(&self, reader: &mut BootstrapReader<'_, TestStorage>) -> CheckpointVersions {
        self.0.read_versions(reader)
    }
}

impl KernelOperatingMode<S> for TestKernel<'_> {
    fn operating_mode(&self, state: &mut KernelStateAccessor<'_, S>) -> OperatingMode {
        self.0.operating_mode(state)
    }
}

impl ChainState for TestKernel<'_> {
    type Spec = S;

    fn synchronize_chain(
        &mut self,
        header: &MockBlockHeader,
        pre_state_root: &Root,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        self.0.synchronize_chain(header, pre_state_root, state);
    }

    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<<S as Spec>::Gas> {
        self.0.begin_rollup_block(block, state)
    }

    fn end_rollup_block(
        &mut self,
        gas_used: &<S as Spec>::Gas,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        self.0.end_rollup_block(gas_used, state);
    }

    fn visible_hash(&self, state: &mut KernelStateAccessor<'_, S>) -> Root {
        self.0.visible_hash(state)
    }
}

impl BlobSelector for TestKernel<'_> {
    type Spec = S;

    fn get_blobs_for_this_slot(
        &mut self,
        blobs: RelevantBlobIters<&mut [<<S as Spec>::Da as DaSpec>::BlobTransaction]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (BlobSelectorOutput<SelectedBlob<S>>, Vec<DiscardedBlob>) {
        let second = blobs
            .batch_blobs
            .iter()
            .any(|blob| blob.sender() == da(SECOND_BLOCK));
        let none = blobs
            .batch_blobs
            .iter()
            .any(|blob| blob.sender() == da(NO_BLOCKS));
        let (mut output, discarded) = self.0.get_blobs_for_this_slot(blobs, state);
        if second {
            output.blocks.push(SelectedRollupBlock {
                info: RollupBlockInfo {
                    visible_slot_number_increase: 0,
                    timestamp: None,
                },
                blobs: Vec::new(),
            });
        }
        if none {
            output.blocks.clear();
        }
        (output, discarded)
    }
}

pub const A: u8 = 1;
pub const SEQ: u8 = 10;
pub const OP: u8 = 50;
pub const T: u8 = 90;

pub const BOND: u128 = 1_000_000_000_000;
pub const FUNDS: u128 = 10_000_000_000_000;
pub const GENESIS_MILLIS: i64 = 1_700_000_000_000;
pub const CHAIN_ID: u64 = 1961;

pub fn addr(byte: u8) -> <S as Spec>::Address {
    standard_address::<S>(byte)
}

/// The DA address of 32 `byte`s. `da(0)` is the genesis sequencer's.
pub fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

fn gas(value: u64) -> GasUnit<2> {
    GasUnit::from([value; 2])
}

fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

/// The header of DA slot `number` (genesis: 0), 20 s apart.
pub fn header(number: u64) -> MockBlockHeader {
    let millis = GENESIS_MILLIS + i64::try_from(number).unwrap() * 20_000;
    MockBlockHeader::new(number, Time::from_millis(millis))
}

pub fn config(chain_id: u64) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![(addr(SEQ), Amount::new(FUNDS))],
            tokens: Vec::new(),
        },
        accounts: AccountsConfig {
            accounts: Vec::new(),
            enable_custom_account_mappings: true,
        },
        uniqueness: (),
        fee_params: FeeParamsConfig {
            params: FeeParams::new(
                gas(100_000_000_000),
                gas(1_000_000_000),
                gas(500_000),
                price(1),
                48,
                2,
                Percent::new(10).unwrap(),
            )
            .unwrap(),
            initial_base_fee_per_gas: price(10),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: Amount::new(BOND),
            minimum_bond: Amount::new(500),
            is_preferred_sequencer: true,
        },
        operator_incentives: OperatorIncentivesConfig {
            reward_address: addr(OP),
        },
        prover_incentives: ProverIncentivesConfig {
            minimum_bond: Amount::new(500),
            initial_provers: Vec::new(),
        },
        price_oracle: PriceOracleConfig { feeds: Vec::new() },
        fee_tokens: FeeTokensConfig {
            tokens: Vec::new(),
            treasury: addr(T),
        },
        fee_sponsor: (),
        operating_mode: (),
        chain_state: ChainStateConfig {
            chain_id,
            inner_code_commitment: MockCodeCommitment([1; 32]),
            outer_code_commitment: MockCodeCommitment([2; 32]),
        },
        blob_storage: (),
        probe: (),
    }
}

pub fn init_chain(
    pre_state: TestStorage,
    chain_id: u64,
) -> Result<(Root, TestStorage), GenesisError> {
    Stf::new().init_chain(
        &header(0),
        pre_state,
        GenesisParams {
            runtime: config(chain_id),
            genesis_slot_number: 0,
        },
    )
}

/// The blobs of a slot.
#[derive(Default)]
pub struct Blobs {
    pub batches: Vec<MockBlob>,
    pub proofs: Vec<MockBlob>,
}

impl Blobs {
    pub fn batches(batches: Vec<MockBlob>) -> Self {
        Self {
            batches,
            proofs: Vec::new(),
        }
    }
}

/// A blob of `da(sender)` with the id `[id; 32]`, read in full ahead: a node reads it itself
/// (if blob-storage has its `native` feature); the guest gets it verified.
pub fn blob(id: u8, sender: u8, data: Vec<u8>) -> MockBlob {
    let mut blob = MockBlob::new(data, da(sender), [id; 32]);
    blob.advance_all();
    blob
}

/// A batch blob's bytes: `count` transactions of one byte.
pub fn batch(count: usize) -> Vec<u8> {
    let tx = FullyBakedTx::new(vec![7].into()).unwrap();
    borsh::to_vec(&vec![tx; count]).unwrap()
}

/// `apply_slot` of DA slot `number`.
pub fn apply(
    number: u64,
    pre_state_root: Root,
    pre_state: TestStorage,
    witness: ArrayWitness,
    mut blobs: Blobs,
) -> Output {
    Stf::new().apply_slot(
        &pre_state_root,
        pre_state,
        witness,
        &header(number),
        RelevantBlobIters {
            proof_blobs: blobs.proofs.as_mut_slice(),
            batch_blobs: blobs.batches.as_mut_slice(),
        },
        ExecutionContext::Node,
    )
}

/// A chain: the latest root and storage, run natively slot by slot.
pub struct Chain {
    pub root: Root,
    pub storage: TestStorage,
    pub slot: u64,
}

impl Chain {
    pub fn genesis() -> Self {
        let (root, storage) = init_chain(TestStorage::default(), CHAIN_ID).unwrap();
        Self {
            root,
            storage,
            slot: 0,
        }
    }

    pub fn next(&mut self, blobs: Blobs) -> Output {
        self.slot += 1;
        let output = apply(
            self.slot,
            self.root,
            self.storage.clone(),
            ArrayWitness::default(),
            blobs,
        );
        self.root = output.state_root;
        self.storage = output.change_set.clone();
        output
    }
}

/// The visible slot number chain-state holds in `storage`.
pub fn visible_slot_number(storage: &TestStorage) -> Option<VisibleSlotNumber> {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .chain_state
        .visible_slot_number(&mut checkpoint)
}
