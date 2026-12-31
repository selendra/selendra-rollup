//! Shared by the test files: the test runtime with its [`HasKernel`], its genesis, the mock blobs
//! (as in blob-storage's tests) and the helpers driving a DA slot through the kernel in the
//! state transition function's order.
//!
//! The runner's `MockKernel` keeps its own versions, apart from chain-state's items: a slot
//! refreshes the checkpoint's versions from the kernel, as the state transition function will.
//!
//! Genesis: the base fee is 10 per unit of gas. `SEQ` is the genesis (preferred) sequencer, DA
//! address `da(0)`, bonding [`BOND`]; `P` is a bonded prover.
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig};
use selendra_blob_storage::BlobStorage;
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::RelevantBlobIters;
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob, ExecutionContext, FullyBakedTx};
use selendra_kernels::BasicKernel;
use selendra_mock_da::{MockAddress, MockBlob, MockBlockHeader};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::test_utils::{
    TestRunner, TestSpec, UNDISPATCHED_TIMESTAMP, standard_address,
};
use selendra_modules_api::{
    Amount, BlobDataWithId, BlobSelector, BlobSelectorOutput, ChainState, Context, Credential,
    DispatchCall, GasPrice, GasUnit, Genesis, HasKernel, Hooks, Kernel, MessageCodec, Percent,
    PrivilegedKernelAccessor, SelectedBlob, SequencerType, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{CallMessage, SequencerRegistry, SequencerRegistryConfig};
use selendra_state::test_storage::TestStorage;
use selendra_state::{StateRoot, Storage, VersionReader};

pub type S = TestSpec;
pub type Root = <TestStorage as Storage>::Root;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub sequencer_registry: SequencerRegistry<S>,
    pub prover_incentives: ProverIncentives<S>,
    pub operating_mode: OperatingModeModule<S>,
    pub fee_params: FeeParamsModule<S>,
    pub chain_state: ChainStateModule<S>,
    pub blob_storage: BlobStorage<S>,
}

impl HasKernel<S> for Rt<S> {
    type Kernel<'a> = BasicKernel<'a, S>;

    fn kernel(&mut self) -> Self::Kernel<'_> {
        BasicKernel::new(
            &mut self.chain_state,
            &mut self.blob_storage,
            &self.operating_mode,
        )
    }
}

pub type Runner = TestRunner<S, Rt<S>>;

pub const A: u8 = 1;
pub const U: u8 = 2;
pub const P: u8 = 3;
pub const SEQ: u8 = 10;

pub const BOND: u128 = 1_000_000_000_000;
pub const MINIMUM_BOND: u128 = 500;
pub const FUNDS: u128 = 10_000_000_000_000;
pub const PRICE: u128 = 10;
/// The non-preferred senders' bytes of a slot.
pub const BUDGET: usize = 5_033_172;
/// What registered senders among them may take: 5 000 are kept for emergency registrations.
pub const REGISTERED_BUDGET: usize = BUDGET - 5_000;

pub fn addr(byte: u8) -> <S as Spec>::Address {
    standard_address::<S>(byte)
}

/// The DA address of 32 `byte`s. `da(0)` is the genesis sequencer's.
pub fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

pub fn gas(value: u64) -> GasUnit<2> {
    GasUnit::from([value; 2])
}

pub fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

pub fn root(byte: u8) -> Root {
    Root::from_namespace_roots([byte; 32], [byte.wrapping_add(100); 32])
}

pub fn runner() -> Runner {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![
                (addr(U), Amount::new(FUNDS)),
                (addr(P), Amount::new(FUNDS)),
                (addr(SEQ), Amount::new(FUNDS)),
            ],
            tokens: Vec::new(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: Amount::new(BOND),
            minimum_bond: Amount::new(MINIMUM_BOND),
            is_preferred_sequencer: true,
        },
        prover_incentives: ProverIncentivesConfig {
            proving_penalty: Amount::ZERO,
            minimum_bond: Amount::new(MINIMUM_BOND),
            initial_provers: vec![(addr(P), Amount::new(BOND))],
        },
        operating_mode: (),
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
            initial_base_fee_per_gas: price(PRICE),
        },
        chain_state: ChainStateConfig {
            chain_id: 1961,
            inner_code_commitment: MockCodeCommitment([1; 32]),
            outer_code_commitment: MockCodeCommitment([2; 32]),
        },
        blob_storage: (),
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

pub fn context(sender: u8, da_address: u8) -> Context<S> {
    Context::new(
        addr(sender),
        Credential::Multisig(CredentialId::from_bytes([0; 32])),
        addr(SEQ),
        da(da_address),
        ExecutionContext::Node,
        SequencerType::NonPreferred,
        // The runner sets its clock.
        UNDISPATCHED_TIMESTAMP,
    )
}

/// `U` registers `da(5)` with `bond`.
pub fn register(runner: &mut Runner, bond: u128) {
    let message = CallMessage::Register {
        da_address: da(5),
        amount: Amount::new(bond),
    };
    runner
        .call_module::<SequencerRegistry<S>>(message, &context(U, 5))
        .expect_committed();
}

/// A blob of `da(sender)` with the id `[id; 32]`. A node reads it itself; the guest gets it
/// verified.
pub fn blob(id: u8, sender: u8, data: Vec<u8>) -> MockBlob {
    #[allow(unused_mut)]
    let mut blob = MockBlob::new(data, da(sender), [id; 32]);
    #[cfg(not(feature = "native"))]
    blob.advance_all();
    blob
}

pub fn tx(len: usize) -> FullyBakedTx {
    FullyBakedTx::new(vec![7; len].into()).unwrap()
}

/// A batch blob's bytes: `count` transactions of one byte.
pub fn batch(count: usize) -> Vec<u8> {
    borsh::to_vec(&vec![tx(1); count]).unwrap()
}

/// A proof blob's bytes, `len` bytes of proof.
pub fn proof(len: usize) -> Vec<u8> {
    borsh::to_vec(&vec![9u8; len]).unwrap()
}

/// An emergency registration blob's bytes.
pub fn registration() -> Vec<u8> {
    borsh::to_vec(&tx(10)).unwrap()
}

/// What a DA slot did.
#[derive(Debug)]
pub struct Slot {
    pub output: BlobSelectorOutput<SelectedBlob<S>>,
    pub discarded: Vec<DiscardedBlob>,
    /// The visible hash each block got.
    pub visible_hashes: Vec<Root>,
    /// The base fee each block began with.
    pub base_fees: Vec<GasPrice<2>>,
    /// The versions after the slot.
    pub true_slot: SlotNumber,
    pub visible: VisibleSlotNumber,
    pub height: RollupHeight,
}

impl Slot {
    /// The slot's one block.
    pub fn block(&self) -> &selendra_modules_api::SelectedRollupBlock<SelectedBlob<S>> {
        assert_eq!(self.output.blocks.len(), 1, "exactly one block per slot");
        &self.output.blocks[0]
    }

    /// The id bytes of the block's blobs, in order.
    pub fn ids(&self) -> Vec<u8> {
        self.block().blobs.iter().map(id).collect()
    }

    /// The discarded blobs as `(id byte, reason)`.
    pub fn reasons(&self) -> Vec<(u8, BlobDiscardReason)> {
        self.discarded
            .iter()
            .map(|blob| (blob.hash.0[0], blob.reason.clone()))
            .collect()
    }

    /// That the slot left `visible == true == height == slot`.
    pub fn assert_versions(&self, slot: u64) {
        assert_eq!(self.true_slot, SlotNumber::new(slot));
        assert_eq!(self.visible.get(), slot);
        assert_eq!(self.height, RollupHeight::new(slot));
    }
}

pub fn id(blob: &SelectedBlob<S>) -> u8 {
    match &blob.blob_data {
        BlobDataWithId::Batch(batch) => batch.id[0],
        BlobDataWithId::Proof { id, .. } | BlobDataWithId::EmergencyRegistration { id, .. } => {
            id[0]
        }
    }
}

/// One DA slot, in the order of the `selendra_modules_api::kernel` docs. `pre_state_root` is the
/// state root after the previous slot.
pub fn run_slot(
    runner: &mut Runner,
    pre_state_root: Root,
    batches: Vec<MockBlob>,
    proofs: Vec<MockBlob>,
) -> Slot {
    run_slot_using(runner, pre_state_root, batches, proofs, gas(0))
}

/// [`run_slot`] whose block ends having used `gas_used`.
pub fn run_slot_using(
    runner: &mut Runner,
    pre_state_root: Root,
    mut batches: Vec<MockBlob>,
    mut proofs: Vec<MockBlob>,
    gas_used: GasUnit<2>,
) -> Slot {
    runner.with_kernel_state(|rt, state| {
        let mut kernel = rt.kernel();
        kernel.synchronize_chain(&MockBlockHeader::from_height(1), &pre_state_root, state);
        state.refresh_versions(|reader| kernel.read_versions(reader));
        let blobs = RelevantBlobIters {
            proof_blobs: proofs.as_mut_slice(),
            batch_blobs: batches.as_mut_slice(),
        };
        let (output, discarded) = kernel.get_blobs_for_this_slot(blobs, state);
        let mut visible_hashes = Vec::new();
        let mut base_fees = Vec::new();
        for block in &output.blocks {
            let gas_info = kernel.begin_rollup_block(&block.info, state);
            base_fees.push(*gas_info.base_fee_per_gas());
            state.refresh_versions(|reader| kernel.read_versions(reader));
            visible_hashes.push(kernel.visible_hash(state));
            kernel.end_rollup_block(&gas_used, state);
        }
        Slot {
            output,
            discarded,
            visible_hashes,
            base_fees,
            true_slot: state.true_slot_number(),
            visible: state.current_visible_slot_number(),
            height: state.rollup_height_to_access(),
        }
    })
}
