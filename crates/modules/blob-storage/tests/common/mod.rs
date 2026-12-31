//! Shared by the test files: the test runtime, its genesis, the mock blobs and helpers running
//! the selection.
//!
//! Genesis: the base fee is 10 per unit of gas, so a decoding charge is 20 per byte and a
//! pre-execution check is escrowed at [`CHECK`]. `SEQ` is the genesis (preferred) sequencer, DA
//! address `da(0)`, bonding [`BOND`].
#![allow(dead_code)]

use selendra_bank::{Bank, BankConfig, DerivedHolder, GAS_TOKEN_ID, TokenHolder};
use selendra_blob_storage::{BlobStorage, PreferredBatchData, PreferredProofData};
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_interface::crypto::CredentialId;
use selendra_interface::da::{RelevantBlobIters, Time};
use selendra_interface::stf::{BlobDiscardReason, DiscardedBlob, ExecutionContext, FullyBakedTx};
use selendra_mock_da::{MockAddress, MockBlob, MockBlockHeader};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::test_utils::{
    TestRunner, TestSpec, UNDISPATCHED_TIMESTAMP, standard_address,
};
use selendra_modules_api::{
    Amount, BlobDataWithId, ChainState, Context, Credential, DispatchCall, GasPrice, GasUnit,
    Genesis, Hooks, Kernel, MessageCodec, Percent, PrivilegedKernelAccessor, SelectedBlob,
    SelectedRollupBlock, SequencerType, Spec, VersionReader,
};
use selendra_sequencer_registry::{CallMessage, SequencerRegistry, SequencerRegistryConfig};
use selendra_state::StateRoot;
use sha2::{Digest, Sha256};

pub type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub governance: Governance<S>,
    pub bank: Bank<S>,
    pub sequencer_registry: SequencerRegistry<S>,
    pub fee_params: FeeParamsModule<S>,
    pub chain_state: ChainStateModule<S>,
    pub blob_storage: BlobStorage<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

pub const A: u8 = 1;
pub const U: u8 = 2;
pub const SEQ: u8 = 10;

pub const BOND: u128 = 1_000_000_000_000;
pub const MINIMUM_BOND: u128 = 500;
pub const FUNDS: u128 = 10_000_000_000_000;
pub const PRICE: u128 = 10;
/// The decoding charge per byte: `decode_per_byte` `[1, 1]` at [`PRICE`].
pub const PER_BYTE: u128 = 2 * PRICE;
/// The escrow of one pre-execution check: `[1e9, 1e9]` at [`PRICE`].
pub const CHECK: u128 = 2 * 1_000_000_000 * PRICE;
/// The non-preferred senders' bytes of a slot.
pub const BUDGET: usize = 5_033_172;
/// What registered ones among them may take: 5 000 are kept for emergency registrations.
pub const REGISTERED_BUDGET: usize = BUDGET - 5_000;

pub fn addr(byte: u8) -> <S as Spec>::Address {
    standard_address::<S>(byte)
}

/// The DA address of 32 `byte`s. `da(0)` is the genesis sequencer's.
pub fn da(byte: u8) -> MockAddress {
    MockAddress::new([byte; 32])
}

pub fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

pub fn runner() -> Runner {
    let gas = |value| GasUnit::<2>::from([value; 2]);
    let params = FeeParams::new(
        gas(100_000_000_000),
        gas(1_000_000_000),
        gas(500_000),
        price(1),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap();
    runner_with(params, BOND)
}

/// [`runner`] with these fee parameters and this bond of the genesis sequencer.
pub fn runner_with(params: FeeParams<<S as Spec>::Gas>, seq_bond: u128) -> Runner {
    let config = RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![
                (addr(U), Amount::new(FUNDS)),
                (addr(SEQ), Amount::new(FUNDS.max(seq_bond))),
            ],
            tokens: Vec::new(),
        },
        sequencer_registry: SequencerRegistryConfig {
            seq_rollup_address: addr(SEQ),
            seq_da_address: da(0),
            seq_bond: Amount::new(seq_bond),
            minimum_bond: Amount::new(MINIMUM_BOND),
            is_preferred_sequencer: true,
        },
        fee_params: FeeParamsConfig {
            params,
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

fn context(sender: u8, da_address: u8) -> Context<S> {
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

fn call(runner: &mut Runner, sender: u8, da_address: u8, message: CallMessage<S>) {
    runner
        .call_module::<SequencerRegistry<S>>(message, &context(sender, da_address))
        .expect_committed();
}

/// `U` registers `da(5)` with `bond`.
pub fn register(runner: &mut Runner, bond: u128) {
    let message = CallMessage::Register {
        da_address: da(5),
        amount: Amount::new(bond),
    };
    call(runner, U, 5, message);
}

/// `U` registers `da(byte)` with `bond`.
pub fn register_at(runner: &mut Runner, byte: u8, bond: u128) {
    let message = CallMessage::Register {
        da_address: da(byte),
        amount: Amount::new(bond),
    };
    call(runner, U, byte, message);
}

/// The preferred sequencer's owner starts its withdrawal.
pub fn withdraw_preferred(runner: &mut Runner) {
    let message = CallMessage::InitiateWithdrawal { da_address: da(0) };
    call(runner, SEQ, 7, message);
}

/// The admin schedules `params` from the rollup height `at`.
pub fn set_fee_params(runner: &mut Runner, params: FeeParams<<S as Spec>::Gas>, at: u64) {
    let message = selendra_fee_params::CallMessage::SetFeeParams {
        params,
        activate_at: RollupHeight::new(at),
    };
    runner
        .call_module::<FeeParamsModule<S>>(message, &context(A, 7))
        .expect_committed();
}

/// `da(5)`'s owner adds `amount` to its stake.
pub fn deposit(runner: &mut Runner, amount: u128) {
    let message = CallMessage::Deposit {
        da_address: da(5),
        amount: Amount::new(amount),
    };
    call(runner, U, 5, message);
}

/// `da(5)`'s owner starts its withdrawal: it is no longer active.
pub fn start_withdrawal(runner: &mut Runner) {
    let message = CallMessage::InitiateWithdrawal { da_address: da(5) };
    call(runner, U, 7, message);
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

/// The preferred sequencer's batch blob bytes: `count` transactions of one byte.
pub fn preferred(sequence_number: u64, advance: u8, count: usize) -> Vec<u8> {
    borsh::to_vec(&PreferredBatchData {
        sequence_number,
        visible_slots_to_advance: advance,
        timestamp: 1_000 + sequence_number,
        txs: vec![tx(1); count],
    })
    .unwrap()
}

/// The preferred sequencer's proof blob bytes, `len` bytes of proof.
pub fn preferred_proof(sequence_number: u64, len: usize) -> Vec<u8> {
    borsh::to_vec(&PreferredProofData {
        sequence_number,
        proof: vec![9; len],
    })
    .unwrap()
}

/// The header of DA slot `number`, 20 s apart.
pub fn header(number: u64) -> MockBlockHeader {
    let millis = 1_700_000_000_000 + i64::try_from(number).unwrap() * 20_000;
    MockBlockHeader::new(number, Time::from_millis(millis))
}

/// What a DA slot under soft confirmations did.
#[derive(Debug)]
pub struct Slot {
    pub blocks: Vec<SelectedRollupBlock<SelectedBlob<S>>>,
    pub discarded: Vec<DiscardedBlob>,
    /// Each block's base fee, in the first dimension.
    pub prices: Vec<u128>,
    /// The versions after the slot.
    pub true_slot: u64,
    pub visible: u64,
}

impl Slot {
    /// Each block's visible increase and blob ids.
    pub fn shape(&self) -> Vec<(u64, Vec<u8>)> {
        self.blocks
            .iter()
            .map(|block| {
                (
                    block.info.visible_slot_number_increase,
                    block.blobs.iter().map(id).collect(),
                )
            })
            .collect()
    }

    /// The ids of every blob that runs, in order.
    pub fn ids(&self) -> Vec<u8> {
        self.blocks
            .iter()
            .flat_map(|block| block.blobs.iter().map(id))
            .collect()
    }

    pub fn blob(&self, wanted: u8) -> &SelectedBlob<S> {
        self.blocks
            .iter()
            .flat_map(|block| block.blobs.iter())
            .find(|blob| id(blob) == wanted)
            .unwrap()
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

/// A runner and the number of the DA slot it last ran under soft confirmations.
pub struct Chain {
    pub runner: Runner,
    pub slot: u64,
}

impl Chain {
    pub fn new() -> Self {
        Self {
            runner: runner(),
            slot: 0,
        }
    }

    /// One DA slot, in the order of the `selendra_modules_api::kernel` docs; its blocks use no
    /// gas.
    pub fn next(&mut self, batches: Vec<MockBlob>, proofs: Vec<MockBlob>) -> Slot {
        self.next_using(batches, proofs, 0)
    }

    /// [`next`](Self::next) whose blocks each use `gas_used` in each dimension.
    pub fn next_using(
        &mut self,
        mut batches: Vec<MockBlob>,
        mut proofs: Vec<MockBlob>,
        gas_used: u64,
    ) -> Slot {
        self.slot += 1;
        let number = self.slot;
        self.runner.with_kernel_state(|rt, state| {
            let root = StateRoot::from_namespace_roots([1; 32], [2; 32]);
            rt.chain_state
                .synchronize_chain(&header(number), &root, state);
            state.refresh_versions(|reader| rt.chain_state.read_versions(reader));
            let blobs = RelevantBlobIters {
                proof_blobs: proofs.as_mut_slice(),
                batch_blobs: batches.as_mut_slice(),
            };
            let (output, discarded) = rt
                .blob_storage
                .select_blobs_for_soft_confirmations(blobs, state);
            let mut prices = Vec::new();
            for block in &output.blocks {
                let info = rt.chain_state.begin_rollup_block(&block.info, state);
                let fees: [Amount; 2] = (*info.base_fee_per_gas()).into();
                prices.push(fees[0].get());
                state.refresh_versions(|reader| rt.chain_state.read_versions(reader));
                let used = GasUnit::<2>::from([gas_used; 2]);
                rt.chain_state.end_rollup_block(&used, state);
            }
            Slot {
                blocks: output.blocks,
                discarded,
                prices,
                true_slot: state.true_slot_number().get(),
                visible: state.current_visible_slot_number().get(),
            }
        })
    }

    /// The SEL reserved for the deferred blob `id`, at its index of true slot `slot`.
    pub fn reserved(&mut self, id: u8, slot: u64, index: u32) -> Option<u128> {
        let mut hasher = Sha256::new();
        hasher.update([id; 32]);
        hasher.update(index.to_le_bytes());
        hasher.update(slot.to_le_bytes());
        let holder = DerivedHolder::from(<[u8; 32]>::from(hasher.finalize()));
        self.runner.query(|rt, state| {
            rt.sequencer_registry
                .escrowed(&holder, state)
                .unwrap()
                .map(Amount::get)
        })
    }

    /// The count and the number of entries stored under true slot `slot`.
    pub fn stored(&mut self, slot: u64) -> (Option<u32>, usize) {
        self.runner.with_kernel_state(|rt, state| {
            rt.blob_storage
                .stored_deferred(SlotNumber::new(slot), state)
        })
    }

    /// The SEL of `U`.
    pub fn balance_of_u(&mut self) -> u128 {
        self.runner.query(|rt, state| {
            rt.bank
                .balance_of(TokenHolder::User(addr(U)), &GAS_TOKEN_ID, state)
                .unwrap()
                .get()
        })
    }
}

pub fn select(
    runner: &mut Runner,
    mut batches: Vec<MockBlob>,
    mut proofs: Vec<MockBlob>,
) -> (Vec<SelectedBlob<S>>, Vec<DiscardedBlob>) {
    runner.with_kernel_state(|rt, state| {
        let blobs = RelevantBlobIters {
            proof_blobs: proofs.as_mut_slice(),
            batch_blobs: batches.as_mut_slice(),
        };
        rt.blob_storage.select_blobs_in_da_order(blobs, state)
    })
}

/// The discarded blobs as `(id byte, reason)`.
pub fn reasons(discarded: &[DiscardedBlob]) -> Vec<(u8, BlobDiscardReason)> {
    discarded
        .iter()
        .map(|blob| (blob.hash.0[0], blob.reason.clone()))
        .collect()
}

/// The SEL selection may move: the stakes of `da(0)` and `da(5)`, `owed_burn`, the registry's and
/// the bank module's accounts, the supply.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Funds {
    pub seq: Option<u128>,
    pub u: Option<u128>,
    pub owed_burn: u128,
    pub registry: u128,
    pub bank_account: u128,
    pub supply: u128,
}

pub fn funds(runner: &mut Runner) -> Funds {
    runner.query(|rt, state| {
        let registry = &rt.sequencer_registry;
        let stake = |byte, state: &mut _| {
            registry
                .sender_balance(&da(byte), state)
                .unwrap()
                .map(Amount::get)
        };
        let seq = stake(0, state);
        let u = stake(5, state);
        let owed_burn = registry.owed_burn(state).unwrap().get();
        let held = |holder: TokenHolder<S>, state: &mut _| {
            rt.bank
                .balance_of(holder, &GAS_TOKEN_ID, state)
                .unwrap()
                .get()
        };
        Funds {
            seq,
            u,
            owed_burn,
            registry: held(registry.account(), state),
            bank_account: held(rt.bank.module_account(), state),
            supply: rt
                .bank
                .total_supply(&GAS_TOKEN_ID, state)
                .unwrap()
                .unwrap()
                .get(),
        }
    })
}
