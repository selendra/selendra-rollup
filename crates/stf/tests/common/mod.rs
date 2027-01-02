//! The test runtime, its genesis, the mock blobs and the helpers running slots through the state
//! transition function.
//!
//! The runtime is `selendra-kernels`' test runtime with `selendra-capabilities`' modules and
//! the probe. Its kernel is [`BasicKernel`] (or, after [`set_soft_confirmations`],
//! [`SoftConfirmationsKernel`]), except that a batch blob from [`SECOND_BLOCK`] makes a second
//! rollup block in the slot ([`TestKernel`]).
//!
//! Genesis: `SEQ` is the genesis (preferred) sequencer, DA address `da(0)`; the chain ID is
//! 1961. The users [`user`]`(A)` and `user(B)` hold [`FUNDS`] SEL; they sign with ed25519.
#![allow(dead_code)]

pub mod probe;
pub mod proofs;
pub mod soft;

use std::cell::Cell;

use ed25519_consensus::SigningKey;
use selendra_accounts::{Accounts, AccountsConfig};
use selendra_bank::{Bank, BankConfig, Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_blob_storage::BlobStorage;
use selendra_capabilities::SelendraCapabilities;
use selendra_chain_state::{ChainStateConfig, ChainStateModule};
use selendra_evm::{
    CreationPolicy, Evm, EvmFork, EvmGenesisConfig, PrecompileSet, RlpAuthenticator,
};
use selendra_fee_params::{FeeParams, FeeParamsConfig, FeeParamsModule};
use selendra_fee_sponsor::FeeSponsor;
use selendra_fee_tokens::{FeeTokens, FeeTokensConfig};
use selendra_governance::{Governance, GovernanceConfig};
use selendra_interface::common::VisibleSlotNumber;
use selendra_interface::crypto::{CredentialId, PublicKey};
use selendra_interface::da::{BlobReaderTrait, DaSpec, RelevantBlobIters, Time};
use selendra_interface::stf::{
    ApplySlotOutput, DiscardedBlob, ExecutionContext, FullyBakedTx, RawTx, StateTransitionFunction,
};
use selendra_kernels::{BasicKernel, SoftConfirmationsKernel};
use selendra_mock_da::{MockAddress, MockBlob, MockBlockHeader};
use selendra_mock_zkvm::MockCodeCommitment;
use selendra_modules_api::authenticator::{
    AuthenticatorInput, RuntimeVersions, SelendraAuthenticator,
};
use selendra_modules_api::capabilities::{Guard, HasCapabilities};
use selendra_modules_api::test_utils::{TestSpec, standard_address};
use selendra_modules_api::transaction::{
    PriorityFeeBips, TxCryptoSpec, TxDetails, UniquenessData, UnsignedTransaction, VersionTable,
    VersionWindow,
};
use selendra_modules_api::{
    AccountAddress, Amount, BlobSelector, BlobSelectorOutput, BlockGasInfo, ChainState,
    DispatchCall, EncodeCall, Event, GasPrice, GasUnit, Genesis, HasKernel, Hooks, Kernel,
    KernelOperatingMode, KernelStateAccessor, MessageCodec, ModuleInfo, OperatingMode, Percent,
    RollupBlockInfo, Runtime, SelectedBlob, SelectedRollupBlock, Spec,
};
use selendra_operating_mode::OperatingModeModule;
use selendra_operator_incentives::{OperatorIncentives, OperatorIncentivesConfig};
use selendra_price_oracle::{PriceOracle, PriceOracleConfig};
use selendra_primitives::crypto::{Ed25519CryptoSpec, Ed25519PublicKey, Ed25519Signature};
use selendra_primitives::{EthereumAddress, MultiAddressEvm};
use selendra_prover_incentives::{ProverIncentives, ProverIncentivesConfig};
use selendra_sequencer_registry::{SequencerRegistry, SequencerRegistryConfig};
use selendra_state::test_storage::TestStorage;
use selendra_state::{ArrayWitness, BootstrapReader, CheckpointVersions, Storage};
use selendra_stf::{GenesisError, GenesisParams, StfBlueprint};
use selendra_uniqueness::Uniqueness;

use self::probe::{Probe, ProbeCall};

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
    pub evm: Evm<S, ChainStateModule<S>>,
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
            prover_incentives: &mut self.prover_incentives,
            chain_state: &self.chain_state,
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
        TestKernel(if SOFT.get() {
            Box::new(SoftConfirmationsKernel::new(
                &mut self.chain_state,
                &mut self.blob_storage,
                &self.operating_mode,
            ))
        } else {
            Box::new(BasicKernel::new(
                &mut self.chain_state,
                &mut self.blob_storage,
                &self.operating_mode,
            ))
        })
    }
}

impl Runtime<S> for Rt<S> {
    type Auth = SelendraAuthenticator<S, Rt<S>, Rt<S>, RlpAuthenticator>;
}

impl From<selendra_evm::CallMessage> for Call {
    fn from(message: selendra_evm::CallMessage) -> Self {
        <Rt<S> as EncodeCall<Evm<S, ChainStateModule<S>>>>::to_decodable(message)
    }
}

/// The DA sender whose batch blob makes a slot's second rollup block. It is not registered, so
/// `BasicKernel` discards the blob itself.
pub const SECOND_BLOCK: u8 = 0xFE;

/// The DA sender whose batch blob leaves a slot without rollup blocks. It is not registered.
pub const NO_BLOCKS: u8 = 0xFD;

/// What both kernels implement.
pub trait Inner:
    Kernel<S> + KernelOperatingMode<S> + ChainState<Spec = S> + BlobSelector<Spec = S>
{
}

impl<T> Inner for T where
    T: Kernel<S> + KernelOperatingMode<S> + ChainState<Spec = S> + BlobSelector<Spec = S>
{
}

thread_local! {
    static SOFT: Cell<bool> = const { Cell::new(false) };
}

/// Makes this thread's kernel [`SoftConfirmationsKernel`].
pub fn set_soft_confirmations(soft: bool) {
    SOFT.set(soft);
}

/// The chosen kernel, with two test-only cases: a slot with a batch blob from [`SECOND_BLOCK`]
/// has a second, empty block, which does not advance the visible slot, and one with a batch
/// blob from [`NO_BLOCKS`] has no block.
pub struct TestKernel<'a>(Box<dyn Inner + 'a>);

impl Kernel<S> for TestKernel<'_> {
    fn read_versions(&self, reader: &mut BootstrapReader<'_, TestStorage>) -> CheckpointVersions {
        self.0.read_versions(reader)
    }
}

impl KernelOperatingMode<S> for TestKernel<'_> {
    fn operating_mode(&self, state: &mut KernelStateAccessor<'_, S>) -> OperatingMode {
        let mode = self.0.operating_mode(state);
        MODE.get().unwrap_or(mode)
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

    fn chain_id(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        let missing = MISSING.get() == Some(Fact::ChainId);
        self.0.chain_id(state).filter(|_| !missing)
    }

    fn block_timestamp(&self, state: &mut KernelStateAccessor<'_, S>) -> Option<u64> {
        let missing = MISSING.get() == Some(Fact::BlockTime);
        self.0.block_timestamp(state).filter(|_| !missing)
    }

    fn max_forced_tx_gas(
        &self,
        state: &mut KernelStateAccessor<'_, S>,
    ) -> Option<<S as Spec>::Gas> {
        let missing = MISSING.get() == Some(Fact::ForcedGas);
        self.0.max_forced_tx_gas(state).filter(|_| !missing)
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
        if let (Some(increase), Some(block)) = (VISIBLE_INCREASE.get(), output.blocks.first_mut()) {
            block.info.visible_slot_number_increase = increase;
        }
        if none {
            output.blocks.clear();
        }
        (output, discarded)
    }
}

thread_local! {
    static VISIBLE_INCREASE: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Makes this thread's blocks advance the visible slot by `increase` (`Some(0)`: it lags the
/// true slot); `None` is [`BasicKernel`]'s own, up to the true slot.
pub fn set_visible_increase(increase: Option<u64>) {
    VISIBLE_INCREASE.set(increase);
}

thread_local! {
    static MODE: Cell<Option<OperatingMode>> = const { Cell::new(None) };
}

/// Makes this thread's blocks run in `mode`, without the operating mode's switch; `None` is the
/// module's own.
pub fn set_mode(mode: Option<OperatingMode>) {
    MODE.set(mode);
}

/// A fact chain-state holds that a test can make [`TestKernel`] miss.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    ChainId,
    BlockTime,
    /// The forced transaction's gas limit.
    ForcedGas,
}

thread_local! {
    static MISSING: Cell<Option<Fact>> = const { Cell::new(None) };
}

/// Makes this thread's kernel miss `fact`, as corrupt state would.
pub fn set_missing(fact: Option<Fact>) {
    MISSING.set(fact);
}

pub const A: u8 = 1;
pub const B: u8 = 2;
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

pub fn price(value: u128) -> GasPrice<2> {
    GasPrice::from([Amount::new(value); 2])
}

/// The header of DA slot `number` (genesis: 0), 20 s apart.
pub fn header(number: u64) -> MockBlockHeader {
    let millis = GENESIS_MILLIS + i64::try_from(number).unwrap() * 20_000;
    MockBlockHeader::new(number, Time::from_millis(millis))
}

/// Fee parameters with the block gas limit `limit`, per dimension, which is also a transaction's.
pub fn fee_params(limit: u64) -> FeeParams<<S as Spec>::Gas> {
    FeeParams::new(
        gas(limit),
        gas(limit.min(1_000_000_000)),
        gas(500_000),
        price(1),
        48,
        2,
        Percent::new(10).unwrap(),
    )
    .unwrap()
}

pub fn config(chain_id: u64) -> RtGenesisConfig<S> {
    RtGenesisConfig {
        governance: GovernanceConfig { admin: addr(A) },
        bank: BankConfig {
            gas_token_balances: vec![
                (addr(SEQ), Amount::new(FUNDS)),
                (user(A).address(), Amount::new(FUNDS)),
                (user(B).address(), Amount::new(FUNDS)),
            ],
            tokens: Vec::new(),
        },
        accounts: AccountsConfig {
            accounts: Vec::new(),
            enable_custom_account_mappings: true,
        },
        uniqueness: (),
        fee_params: FeeParamsConfig {
            params: fee_params(100_000_000_000),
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
            proving_penalty: Amount::ZERO,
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
        evm: EvmGenesisConfig {
            chain_id,
            fork: EvmFork::Prague,
            coinbase: EthereumAddress::new([0; 20]),
            max_code_size: 24_576,
            creation_policy: CreationPolicy::Everyone,
            precompiles: PrecompileSet::EMPTY,
            creators: Vec::new(),
            accounts: Vec::new(),
        },
        blob_storage: (),
        probe: (),
    }
}

pub fn init_chain(
    pre_state: TestStorage,
    chain_id: u64,
) -> Result<(Root, TestStorage), GenesisError> {
    init_with(pre_state, config(chain_id))
}

fn init_with(
    pre_state: TestStorage,
    runtime: RtGenesisConfig<S>,
) -> Result<(Root, TestStorage), GenesisError> {
    Stf::new().init_chain(
        &header(0),
        pre_state,
        GenesisParams {
            runtime,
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
        Self::with_config(config(CHAIN_ID))
    }

    pub fn with_config(config: RtGenesisConfig<S>) -> Self {
        let (root, storage) = init_with(TestStorage::default(), config).unwrap();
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

pub type Call = <Rt<S> as DispatchCall>::Decodable;

pub fn probe_call(message: ProbeCall) -> Call {
    <Rt<S> as EncodeCall<Probe<S>>>::to_decodable(message)
}

pub fn transfer(to: <S as Spec>::Address, amount: u128) -> Call {
    <Rt<S> as EncodeCall<Bank<S>>>::to_decodable(selendra_bank::CallMessage::Transfer {
        to,
        coins: Coins {
            amount: Amount::new(amount),
            token_id: GAS_TOKEN_ID,
        },
    })
}

/// No gas limit, no tip, and a max fee a funded user can reserve.
pub fn details() -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips::ZERO,
        max_fee: Amount::new(1_000_000_000),
        gas_limit: None,
        fee_token: None,
        fee_sponsorship: None,
        runtime_version: 1,
    }
}

/// A user's ed25519 key.
pub struct User(SigningKey);

/// The user of the seed of 32 `byte`s.
pub fn user(byte: u8) -> User {
    User(SigningKey::from([byte; 32]))
}

impl User {
    pub fn credential_id(&self) -> CredentialId {
        self.pub_key().credential_id()
    }

    fn pub_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.0.verification_key().to_bytes()).unwrap()
    }

    pub fn address(&self) -> <S as Spec>::Address {
        <S as Spec>::Address::default_for(&Ed25519CryptoSpec::credential(&self.pub_key()))
    }

    /// The signed transaction of `call`, with the nonce `nonce`, in its envelope.
    pub fn tx(&self, call: Call, nonce: u64, details: TxDetails<S>) -> FullyBakedTx {
        let unsigned =
            UnsignedTransaction::<Rt<S>, S>::new(call, UniquenessData::Nonce(nonce), details, None);
        let pub_key = self.pub_key();
        let bytes = unsigned
            .signing_bytes_v0::<Ed25519CryptoSpec>(&pub_key, CHAIN_ID, &[1; 32])
            .unwrap();
        let signature =
            Ed25519Signature::from_bytes(self.0.sign(bytes.as_bytes()).to_bytes()).unwrap();
        let tx = unsigned.to_signed_tx::<Ed25519CryptoSpec>(pub_key, signature);
        AuthenticatorInput::from_transaction(&tx)
            .unwrap()
            .to_fully_baked_tx()
    }
}

/// A batch blob's bytes.
pub fn txs(txs: Vec<FullyBakedTx>) -> Vec<u8> {
    borsh::to_vec(&txs).unwrap()
}

pub fn balance(storage: &TestStorage, holder: <S as Spec>::Address) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .bank
        .balance_of(TokenHolder::User(holder), &GAS_TOKEN_ID, &mut checkpoint)
        .unwrap()
        .0
}

/// The preferred sequencer's stake, plus what is still owed to a burn: blob selection charges it
/// the decoding of its blobs that way, and the block burns it (D6).
pub fn stake(storage: &TestStorage) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    let registry = Rt::<S>::default().sequencer_registry;
    let mut state = KernelStateAccessor::<S>::new(&mut checkpoint);
    let sequencer = registry
        .known_sequencer(&da(0), &mut state)
        .unwrap()
        .unwrap();
    sequencer.balance.0 + registry.owed_burn(&mut state).unwrap().0
}

/// A `Register` of `da(sequencer)` bonding `amount`.
pub fn register_call(sequencer: u8, amount: u128) -> Call {
    <Rt<S> as EncodeCall<SequencerRegistry<S>>>::to_decodable(
        selendra_sequencer_registry::CallMessage::Register {
            da_address: da(sequencer),
            amount: Amount::new(amount),
        },
    )
}

/// The emergency registration blob of `da(sender)` holding `tx`.
pub fn forced_blob(id: u8, sender: u8, tx: &FullyBakedTx) -> MockBlob {
    blob(id, sender, borsh::to_vec(tx).unwrap())
}

/// The stake of the sequencer of `da(sequencer)`, if it is registered.
pub fn sequencer_stake(storage: &TestStorage, sequencer: u8) -> Option<u128> {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .sequencer_registry
        .sender_balance(
            &da(sequencer),
            &mut KernelStateAccessor::<S>::new(&mut checkpoint),
        )
        .unwrap()
        .map(Amount::get)
}

pub fn owed_burn(storage: &TestStorage) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .sequencer_registry
        .owed_burn(&mut KernelStateAccessor::<S>::new(&mut checkpoint))
        .unwrap()
        .0
}

/// The registry's account.
pub fn registry_account() -> TokenHolder<S> {
    TokenHolder::Module(*Rt::<S>::default().sequencer_registry.id())
}

/// The SEL of `holder`.
pub fn holding(storage: &TestStorage, holder: TokenHolder<S>) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .bank
        .balance_of(holder, &GAS_TOKEN_ID, &mut checkpoint)
        .unwrap()
        .0
}

/// SEL's total supply.
pub fn supply(storage: &TestStorage) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .bank
        .total_supply(&GAS_TOKEN_ID, &mut checkpoint)
        .unwrap()
        .unwrap()
        .0
}

/// Whether `user`'s nonce 0 is used.
pub fn marked(storage: &TestStorage, user: &User) -> bool {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::<S>::default()
        .uniqueness
        .check_uniqueness(
            &user.credential_id(),
            UniquenessData::Nonce(0),
            &[0; 32].into(),
            &ExecutionContext::Node,
            &mut checkpoint,
        )
        .is_err()
}

/// The `0x…` account of the address `hex`.
pub fn eth_address(hex: &str) -> <S as Spec>::Address {
    MultiAddressEvm::Vm(hex.parse().unwrap())
}

/// The `legacy_transfer` vector of `selendra-evm`'s RLP vectors, in its envelope: key 1 sends
/// 10^18 to `0x22…22` on chain 1961, nonce 0, gas price 1 gwei, gas limit 21,000.
pub fn legacy_transfer() -> FullyBakedTx {
    let raw = hex::decode(concat!(
        "f86d80843b9aca00825208942222222222222222222222222222222222222222880de0b6b3a76400",
        "0080820f75a0be97f7c3dedb8e14c872532e748210d66d9c32acacef680be647730308c282f9a040",
        "cb50a74fd29892010fa59488b39ab1785cce97b1e16f7f82efa7c38c291810",
    ))
    .unwrap();
    AuthenticatorInput::EthereumRlp(RawTx::new(raw).unwrap()).to_fully_baked_tx()
}
