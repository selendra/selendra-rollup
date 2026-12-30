//! The runtime's and kernel's traits (`Runtime`, `HasKernel`, `Kernel`, `ChainState`,
//! `BlobSelector`) compose: a stub kernel and a derived runtime, driven through a DA slot by a
//! function generic over `Runtime`, as the state transition function will. And the derived
//! `From` a module's call message (`#[runtime(call_from)]`).

use std::marker::PhantomData;
use std::sync::Arc;

use selendra_interface::common::HexHash;
use selendra_interface::da::{BlobReaderTrait, DaSpec, RelevantBlobIters};
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob};
use selendra_mock_da::{MockBlob, MockBlockHeader};
use selendra_modules_api::authenticator::{RuntimeVersions, SelendraAuthenticator};
use selendra_modules_api::capabilities::{Guard, HasCapabilities};
use selendra_modules_api::test_utils::{
    MockAddress, MockCapabilities, MockKernel, TestSpec, TestStorage,
};
use selendra_modules_api::transaction::{VersionTable, VersionWindow};
use selendra_modules_api::*;
use selendra_state::{ArrayWitness, CheckpointVersions, StateCheckpoint, Storage};

type S = TestSpec;
type Root = <TestStorage as Storage>::Root;
type Blob = <<S as Spec>::Da as DaSpec>::BlobTransaction;

#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 244, name = "echo")]
pub struct Echo<S: Spec> {
    #[id]
    id: ModuleId,
    #[phantom]
    spec: PhantomData<S>,
}

impl<S: Spec> Module for Echo<S> {
    type Config = ();
    type CallMessage = u16;
    type Event = NotInstantiable;
    type Error = anyhow::Error;

    fn call(
        &mut self,
        _message: u16,
        _context: &Context<S>,
        _state: &mut impl TxState<S>,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Default, DispatchCall, MessageCodec, Genesis, Event, Hooks)]
pub struct StubRuntime<S: Spec> {
    #[runtime(call_from)]
    pub echo: Echo<S>,
}

impl RuntimeVersions for StubRuntime<S> {
    const VERSIONS: VersionTable<'static> =
        VersionTable::new_or_panic(&[VersionWindow::open(1, [1; 32], 0)]);
}

impl HasCapabilities<S> for StubRuntime<S> {
    type Capabilities<'a> = MockCapabilities<S>;

    fn capabilities(&mut self) -> Guard<Self::Capabilities<'_>> {
        Guard::new(MockCapabilities::new())
    }
}

/// Borrows a module of the runtime, as a real kernel borrows chain-state and blob-storage.
pub struct StubKernel<'a> {
    _echo: &'a mut Echo<S>,
}

impl HasKernel<S> for StubRuntime<S> {
    type Kernel<'a> = StubKernel<'a>;

    fn kernel(&mut self) -> Self::Kernel<'_> {
        StubKernel {
            _echo: &mut self.echo,
        }
    }
}

impl Runtime<S> for StubRuntime<S> {
    type Auth = SelendraAuthenticator<S, StubRuntime<S>, StubRuntime<S>>;
}

impl Kernel<S> for StubKernel<'_> {
    fn read_versions(
        &self,
        reader: &mut selendra_state::BootstrapReader<'_, TestStorage>,
    ) -> CheckpointVersions {
        <MockKernel as Kernel<S>>::read_versions(&MockKernel, reader)
    }
}

/// The versions as the accessor sees them.
fn versions(state: &KernelStateAccessor<'_, S>) -> CheckpointVersions {
    CheckpointVersions {
        true_slot_number: state.true_slot_number(),
        visible_slot_number: state.current_visible_slot_number(),
        rollup_height: state.rollup_height_to_access(),
    }
}

impl KernelOperatingMode<S> for StubKernel<'_> {
    fn operating_mode(&self, _state: &mut KernelStateAccessor<'_, S>) -> OperatingMode {
        OperatingMode::Operator
    }
}

impl ChainState for StubKernel<'_> {
    type Spec = S;

    fn synchronize_chain(
        &mut self,
        _header: &MockBlockHeader,
        _pre_state_root: &Root,
        state: &mut KernelStateAccessor<'_, S>,
    ) {
        let mut next = versions(state);
        next.true_slot_number = next.true_slot_number.saturating_add(1);
        MockKernel::write_versions(state, next);
    }

    fn begin_rollup_block(
        &mut self,
        block: &RollupBlockInfo,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> BlockGasInfo<<S as Spec>::Gas> {
        let mut next = versions(state);
        next.rollup_height = next.rollup_height.saturating_add(1);
        next.visible_slot_number = next
            .visible_slot_number
            .checked_advance(block.visible_slot_number_increase)
            .unwrap();
        MockKernel::write_versions(state, next);
        BlockGasInfo::new(
            GasUnit::from([100, 100]),
            GasPrice::from_dimensions([Amount::new(1); 2]),
        )
    }

    fn end_rollup_block(
        &mut self,
        _gas_used: &<S as Spec>::Gas,
        _state: &mut KernelStateAccessor<'_, S>,
    ) {
    }

    fn chain_id(&self, _state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        Some(1961)
    }

    fn block_timestamp(&self, _state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        Some(0)
    }

    fn max_forced_tx_gas(
        &self,
        _state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<<S as Spec>::Gas> {
        None
    }

    fn visible_hash(&self, _state: &mut KernelStateAccessor<'_, S>) -> Root {
        TestStorage::default().root()
    }
}

impl BlobSelector for StubKernel<'_> {
    type Spec = S;

    fn get_blobs_for_this_slot(
        &mut self,
        blobs: RelevantBlobIters<&mut [Blob]>,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> (BlobSelectorOutput<SelectedBlob<S>>, Vec<DiscardedBlob>) {
        let increase = state
            .true_slot_number()
            .get()
            .saturating_sub(state.current_visible_slot_number().get());
        let selected = blobs
            .batch_blobs
            .iter()
            .map(|blob| SelectedBlob {
                blob_data: BlobDataWithId::Batch(BatchWithId {
                    batch: Arc::new(Vec::new()),
                    id: blob.hash().0,
                    sequencer_address: selendra_primitives::MultiAddressEvm::Standard(
                        selendra_primitives::Address::new([9; 28]),
                    ),
                }),
                sender: blob.sender(),
                reserved_gas_tokens: None,
            })
            .collect();
        let discarded = blobs
            .proof_blobs
            .iter()
            .map(|blob| DiscardedBlob {
                hash: HexHash::new(blob.hash().0),
                reason: BlobDiscardReason::OutOfCapacity,
            })
            .collect();
        let block = SelectedRollupBlock {
            info: RollupBlockInfo {
                visible_slot_number_increase: increase,
                timestamp: None,
            },
            blobs: selected,
        };
        (
            BlobSelectorOutput {
                blocks: vec![block],
            },
            discarded,
        )
    }
}

/// One DA slot through the kernel of any runtime: the versions after it, the blob ids of each
/// block, and the number of blobs discarded.
fn run_slot<R: Runtime<S>>(
    mut batch_blobs: Vec<Blob>,
    mut proof_blobs: Vec<Blob>,
) -> (Vec<CheckpointVersions>, Vec<Vec<[u8; 32]>>, usize) {
    let mut runtime = R::default();
    let mut checkpoint =
        StateCheckpoint::new_with(TestStorage::default(), ArrayWitness::default(), |reader| {
            runtime.kernel().read_versions(reader)
        });
    let mut seen = Vec::new();
    let mut ids = Vec::new();

    let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
    seen.push(versions(&state));
    let header = MockBlockHeader::from_height(0);
    let pre_state_root = TestStorage::default().root();
    runtime
        .kernel()
        .synchronize_chain(&header, &pre_state_root, &mut state);
    state.refresh_versions(|reader| runtime.kernel().read_versions(reader));
    seen.push(versions(&state));

    let blobs = RelevantBlobIters {
        batch_blobs: batch_blobs.as_mut_slice(),
        proof_blobs: proof_blobs.as_mut_slice(),
    };
    let (output, discarded) = runtime.kernel().get_blobs_for_this_slot(blobs, &mut state);
    for block in output.blocks {
        let gas = runtime.kernel().begin_rollup_block(&block.info, &mut state);
        state.refresh_versions(|reader| runtime.kernel().read_versions(reader));
        seen.push(versions(&state));
        ids.push(
            block
                .blobs
                .into_iter()
                .filter_map(|blob| match blob.blob_data {
                    BlobDataWithId::Batch(batch) => Some(batch.id),
                    _ => None,
                })
                .collect(),
        );
        runtime
            .kernel()
            .end_rollup_block(gas.gas_used(), &mut state);
    }
    (seen, ids, discarded.len())
}

#[test]
fn a_slot_runs_through_a_runtimes_kernel() {
    use selendra_interface::common::VisibleSlotNumber;

    let blob = |byte| MockBlob::new(vec![byte], MockAddress::new([byte; 32]), [byte; 32]);
    let (seen, ids, discarded) = run_slot::<StubRuntime<S>>(vec![blob(1), blob(2)], vec![blob(3)]);

    let genesis = CheckpointVersions::GENESIS;
    let synchronized = CheckpointVersions {
        true_slot_number: genesis.true_slot_number.saturating_add(1),
        ..genesis
    };
    let in_block = CheckpointVersions {
        visible_slot_number: VisibleSlotNumber::new_dangerous(synchronized.true_slot_number.get()),
        rollup_height: genesis.rollup_height.saturating_add(1),
        ..synchronized
    };
    assert_eq!(seen, [genesis, synchronized, in_block]);
    assert_eq!(ids, [vec![[1; 32], [2; 32]]]);
    assert_eq!(discarded, 1);
}

/// `From` a marked module's call message wraps it in the module's variant: borsh is the
/// module's discriminant, then the message.
#[test]
fn a_marked_modules_message_converts_into_the_runtimes_call() {
    let call = StubRuntimeCall::<S>::from(0x0201u16);
    assert_eq!(call, StubRuntimeCall::Echo(0x0201));
    assert_eq!(borsh::to_vec(&call).unwrap(), [244, 1, 2]);
}
