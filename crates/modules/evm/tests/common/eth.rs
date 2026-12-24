//! Ethereum transactions for the tests (Phase 7 S5): their parameters, built and signed with
//! alloy's transaction types and `k256` 0.14 (recoverable ECDSA), the test runtime the RLP
//! authenticator is plugged into, and the authenticator's pre-execution state.
#![allow(dead_code)]

use alloy_consensus::{
    SignableTransaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope, TxLegacy,
};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_eips::eip2930::{AccessList, AccessListItem as AlloyItem};
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256};
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_evm::{CallMessage, RlpAuthenticator};
use selendra_interface::common::VisibleSlotNumber;
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_interface::stf::{FullyBakedTx, RawTx};
use selendra_modules_api::authenticator::{
    AuthenticatorInput, RuntimeVersions, SelendraAuthenticator,
};
use selendra_modules_api::test_utils::{DistinctCostSpec, MockKernel, TestStorage};
use selendra_modules_api::transaction::{
    SchemaHash, TransactionCallable, VersionTable, VersionWindow,
};
use selendra_modules_api::{BasicGasMeter, ConsensusType, GasMeter, GasPrice, GasUnit, Metered};
use selendra_modules_api::{GasArray, PreExecWorkingSet};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};
use serde::{Deserialize, Serialize};

pub const CHAIN_ID: u64 = 1961;

/// The runtime's call: the EVM's, or a native test call.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    ConsensusType,
)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum TestCall {
    Evm(CallMessage),
    Ping(u64),
}

impl From<CallMessage> for TestCall {
    fn from(message: CallMessage) -> Self {
        Self::Evm(message)
    }
}

pub struct TestRuntime;

impl TransactionCallable for TestRuntime {
    type Call = TestCall;
}

pub const SCHEMA: SchemaHash = [7; 32];

/// One runtime version, 3, from genesis.
pub struct Versions;

impl RuntimeVersions for Versions {
    const VERSIONS: VersionTable<'static> =
        VersionTable::new_or_panic(&[VersionWindow::open(3, SCHEMA, 0)]);
}

pub type S = DistinctCostSpec;
pub type Auth = SelendraAuthenticator<S, TestRuntime, Versions, RlpAuthenticator>;
pub type Output = selendra_modules_api::capabilities::AuthenticationOutput<S, TestCall>;

/// The runtime version the authenticator reports.
pub const VERSION: u32 = 3;

fn storage(height: u64) -> TestStorage {
    TestStorage::default().commit_with(|state| {
        MockKernel::write_versions(
            state,
            CheckpointVersions {
                true_slot_number: SlotNumber::new(height),
                visible_slot_number: VisibleSlotNumber::new_dangerous(height),
                rollup_height: RollupHeight::new(height),
            },
        );
    })
}

/// The pre-execution state at height 5 with `budget` gas (price zero, no funds budget).
pub fn state_with(budget: [u64; 2]) -> PreExecWorkingSet<S> {
    state_priced(budget, GasPrice::ZEROED)
}

/// The same at gas price `price` (the meter's price is what the authenticator reads, S6).
pub fn state_priced(budget: [u64; 2], price: GasPrice<2>) -> PreExecWorkingSet<S> {
    let checkpoint = MockKernel::checkpoint(storage(5), ArrayWitness::default());
    PreExecWorkingSet::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(GasUnit::from(budget), price),
    )
}

pub fn gas_used(state: &PreExecWorkingSet<S>) -> [u64; 2] {
    *state.gas_info().gas_used.as_ref()
}

pub fn poisoned(state: &PreExecWorkingSet<S>) -> bool {
    state.metered_view().is_poisoned()
}

/// `raw` in the envelope of tag 3.
pub fn baked(raw: &[u8]) -> FullyBakedTx {
    AuthenticatorInput::EthereumRlp(RawTx::new(raw.to_vec()).unwrap()).to_fully_baked_tx()
}

// -------------------------------------------------------------------------------------------
// Transactions

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Legacy,
    Eip2930,
    Eip1559,
}

/// The parameters of a transaction (the vectors' table: `scripts/signing-vectors.py`).
#[derive(Clone, Debug)]
pub struct P {
    pub kind: Kind,
    pub nonce: u64,
    pub gas_limit: u64,
    /// `gas_price` (legacy, EIP-2930) or `max_fee_per_gas`.
    pub price: u128,
    /// `max_priority_fee_per_gas` (EIP-1559; the price for the others).
    pub priority: u128,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
    /// Ignored by a legacy transaction.
    pub access: Vec<([u8; 20], Vec<[u8; 32]>)>,
}

impl P {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            nonce: 0,
            gas_limit: 21_000,
            price: 1_000_000_000,
            priority: 1_000_000_000,
            to: Some([0x22; 20]),
            value: 1,
            data: Vec::new(),
            access: Vec::new(),
        }
    }
}

/// The private key `n` (`n` at most 255).
pub fn secret(n: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[31] = n;
    bytes
}

pub fn word(byte: u8) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[31] = byte;
    word
}

/// The signature of `hash` by `secret`, with the parity of the nonce point: `(r, s, parity)`.
pub fn sign_hash(secret: [u8; 32], hash: B256) -> Signature {
    let key = k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
    let (signature, id) = key.sign_prehash_recoverable(&hash.0);
    let bytes: [u8; 64] = signature.to_bytes().into();
    Signature::new(
        U256::from_be_slice(&bytes[..32]),
        U256::from_be_slice(&bytes[32..]),
        id.is_y_odd(),
    )
}

/// The Ethereum address of the key `secret`.
pub fn address_of(secret: [u8; 32]) -> [u8; 20] {
    let key = k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    alloy_primitives::keccak256(&point.as_bytes()[1..]).0[12..]
        .try_into()
        .unwrap()
}

fn kind_of(to: Option<[u8; 20]>) -> TxKind {
    to.map_or(TxKind::Create, |to| TxKind::Call(Address::from(to)))
}

fn access_list(p: &P) -> AccessList {
    AccessList(
        p.access
            .iter()
            .map(|(address, keys)| AlloyItem {
                address: Address::from(*address),
                storage_keys: keys.iter().map(|key| B256::from(*key)).collect(),
            })
            .collect(),
    )
}

/// A signed transaction in its parts.
#[derive(Clone, Debug)]
pub struct Built {
    pub raw: Vec<u8>,
    pub signing_hash: B256,
    pub signature: Signature,
    /// The signing payload alloy encodes.
    pub payload_len: usize,
}

/// A transaction of any kind signed with `signature` (and built unsigned first, to give its
/// signing hash and payload length).
pub trait Signable {
    fn finish(self, secret: Option<[u8; 32]>, signature: Option<Signature>) -> Built;
}

impl<T> Signable for T
where
    T: SignableTransaction<Signature>,
    alloy_consensus::Signed<T>: Encodable2718,
{
    fn finish(self, secret: Option<[u8; 32]>, signature: Option<Signature>) -> Built {
        let signing_hash = self.signature_hash();
        let payload_len = self.encoded_for_signing().len();
        let signature = signature.unwrap_or_else(|| sign_hash(secret.unwrap(), signing_hash));
        let raw = self.into_signed(signature).encoded_2718();
        Built {
            raw,
            signing_hash,
            signature,
            payload_len,
        }
    }
}

/// The transaction `p` on `chain_id` (`None`: a legacy transaction without EIP-155), as alloy
/// type `T` before signing.
pub fn legacy(p: &P, chain_id: Option<u64>) -> TxLegacy {
    TxLegacy {
        chain_id,
        nonce: p.nonce,
        gas_price: p.price,
        gas_limit: p.gas_limit,
        to: kind_of(p.to),
        value: U256::from(p.value),
        input: Bytes::from(p.data.clone()),
    }
}

pub fn eip2930(p: &P, chain_id: u64) -> TxEip2930 {
    TxEip2930 {
        chain_id,
        nonce: p.nonce,
        gas_price: p.price,
        gas_limit: p.gas_limit,
        to: kind_of(p.to),
        value: U256::from(p.value),
        access_list: access_list(p),
        input: Bytes::from(p.data.clone()),
    }
}

pub fn eip1559(p: &P, chain_id: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id,
        nonce: p.nonce,
        gas_limit: p.gas_limit,
        max_fee_per_gas: p.price,
        max_priority_fee_per_gas: p.priority,
        to: kind_of(p.to),
        value: U256::from(p.value),
        access_list: access_list(p),
        input: Bytes::from(p.data.clone()),
    }
}

pub fn eip4844(p: &P, chain_id: u64) -> TxEip4844 {
    TxEip4844 {
        chain_id,
        nonce: p.nonce,
        gas_limit: p.gas_limit,
        max_fee_per_gas: p.price,
        max_priority_fee_per_gas: p.priority,
        to: Address::from(p.to.unwrap_or([0x22; 20])),
        value: U256::from(p.value),
        access_list: access_list(p),
        blob_versioned_hashes: vec![B256::from([1; 32])],
        max_fee_per_blob_gas: 1,
        input: Bytes::from(p.data.clone()),
    }
}

pub fn eip7702(p: &P, chain_id: u64) -> TxEip7702 {
    TxEip7702 {
        chain_id,
        nonce: p.nonce,
        gas_limit: p.gas_limit,
        max_fee_per_gas: p.price,
        max_priority_fee_per_gas: p.priority,
        to: Address::from(p.to.unwrap_or([0x22; 20])),
        value: U256::from(p.value),
        access_list: access_list(p),
        authorization_list: Vec::<SignedAuthorization>::new(),
        input: Bytes::from(p.data.clone()),
    }
}

/// `p` signed by `secret` on `chain_id`. A legacy transaction is EIP-155.
pub fn build(p: &P, chain_id: u64, secret: [u8; 32]) -> Built {
    match p.kind {
        Kind::Legacy => legacy(p, Some(chain_id)).finish(Some(secret), None),
        Kind::Eip2930 => eip2930(p, chain_id).finish(Some(secret), None),
        Kind::Eip1559 => eip1559(p, chain_id).finish(Some(secret), None),
    }
}

/// `p` with the given signature instead of a signed one.
pub fn build_with(p: &P, chain_id: u64, signature: Signature) -> Built {
    match p.kind {
        Kind::Legacy => legacy(p, Some(chain_id)).finish(None, Some(signature)),
        Kind::Eip2930 => eip2930(p, chain_id).finish(None, Some(signature)),
        Kind::Eip1559 => eip1559(p, chain_id).finish(None, Some(signature)),
    }
}

/// The decoded envelope of `raw`.
pub fn decode(raw: &[u8]) -> TxEnvelope {
    TxEnvelope::decode_2718_exact(raw).unwrap()
}

// -------------------------------------------------------------------------------------------
// The vectors' parameters (`scripts/signing-vectors.py`, `rlp_cases`; the constants are in
// `rlp_vectors.rs`)

pub const GWEI: u128 = 1_000_000_000;

fn to_b() -> [u8; 20] {
    let mut to = [0u8; 20];
    to[19] = 0xbb;
    to
}

pub fn call_data() -> Vec<u8> {
    let mut data = vec![0xa9, 0x05, 0x9c, 0xbb];
    data.extend([0u8; 12]);
    data.extend([0x55; 20]);
    data.extend([0u8; 31]);
    data.push(7);
    data
}

pub fn init_code() -> Vec<u8> {
    vec![
        0x60, 0x80, 0x60, 0x40, 0x52, 0x60, 0x0a, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x0a, 0x60,
        0x00, 0xf3, 0xfe, 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]
}

pub fn access() -> Vec<([u8; 20], Vec<[u8; 32]>)> {
    vec![([0x33; 20], vec![word(1), word(2)]), ([0x44; 20], vec![])]
}

/// `(name, key, parameters)` of the ten vectors, in the script's order.
pub fn vector_params() -> Vec<(&'static str, u8, P)> {
    let p = |kind, nonce, gas_limit, price, priority, to, value, data, access| P {
        kind,
        nonce,
        gas_limit,
        price,
        priority,
        to,
        value,
        data,
        access,
    };
    let (to_a, to_b) = (Some([0x22; 20]), Some(to_b()));
    let max_nonce = u64::MAX - 1;
    vec![
        (
            "legacy_transfer",
            1,
            p(
                Kind::Legacy,
                0,
                21_000,
                GWEI,
                GWEI,
                to_a,
                10u128.pow(18),
                vec![],
                vec![],
            ),
        ),
        (
            "eip2930_transfer",
            2,
            p(
                Kind::Eip2930,
                3,
                21_000,
                2 * GWEI,
                2 * GWEI,
                to_a,
                12_345,
                vec![],
                vec![],
            ),
        ),
        (
            "eip1559_transfer",
            1,
            p(
                Kind::Eip1559,
                1,
                21_000,
                3 * GWEI,
                GWEI,
                to_b,
                10u128.pow(18),
                vec![],
                vec![],
            ),
        ),
        (
            "legacy_call",
            2,
            p(
                Kind::Legacy,
                5,
                100_000,
                GWEI,
                GWEI,
                to_b,
                0,
                call_data(),
                vec![],
            ),
        ),
        (
            "eip2930_call",
            1,
            p(
                Kind::Eip2930,
                2,
                200_000,
                GWEI,
                GWEI,
                to_b,
                0,
                call_data(),
                access(),
            ),
        ),
        (
            "eip1559_call",
            2,
            p(
                Kind::Eip1559,
                9,
                200_000,
                5 * GWEI,
                2 * GWEI,
                to_a,
                1,
                call_data(),
                access(),
            ),
        ),
        (
            "eip1559_creation",
            1,
            p(
                Kind::Eip1559,
                7,
                300_000,
                2 * GWEI,
                GWEI,
                None,
                0,
                init_code(),
                vec![],
            ),
        ),
        (
            "legacy_creation",
            2,
            p(
                Kind::Legacy,
                4,
                300_000,
                GWEI,
                GWEI,
                None,
                0,
                init_code(),
                vec![],
            ),
        ),
        (
            "eip1559_edges",
            1,
            p(
                Kind::Eip1559,
                max_nonce,
                16_777_216,
                GWEI,
                0,
                to_a,
                u128::MAX,
                vec![],
                vec![],
            ),
        ),
        (
            "legacy_edges",
            2,
            p(
                Kind::Legacy,
                max_nonce,
                16_777_216,
                1u128 << 64,
                1u128 << 64,
                to_b,
                u128::MAX,
                vec![],
                vec![],
            ),
        ),
    ]
}

/// Native (tag 1) transactions of the secp256k1 key `n` (node only: private keys).
#[cfg(feature = "native")]
pub mod native {
    use selendra_modules_api::test_utils::TestUser;
    use selendra_modules_api::transaction::{UniquenessData, UnsignedTransaction};
    use selendra_modules_api::{Amount, PriorityFeeBips, TxDetails};
    use selendra_primitives::crypto::{EthereumPrivateKey, EvmCryptoSpec};

    use super::*;

    pub fn user(n: u8) -> TestUser<EvmCryptoSpec> {
        TestUser::new(EthereumPrivateKey::from_bytes(secret(n)).unwrap())
    }

    /// The details of the native test transactions: a `max_fee` of 10, nothing else set.
    pub fn details() -> TxDetails<S> {
        TxDetails {
            max_priority_fee_bips: PriorityFeeBips::ZERO,
            max_fee: Amount::new(10),
            gas_limit: None,
            fee_token: None,
            fee_sponsorship: None,
            runtime_version: VERSION,
        }
    }

    pub fn unsigned(call: TestCall, nonce: u64) -> UnsignedTransaction<TestRuntime, S> {
        UnsignedTransaction::new(call, UniquenessData::Nonce(nonce), details(), None)
    }

    /// The native secp256k1 (tag 1) transaction of key `n`.
    pub fn native_tx(n: u8, call: TestCall, nonce: u64) -> selendra_interface::stf::FullyBakedTx {
        let tx = user(n)
            .sign(unsigned(call, nonce), CHAIN_ID, &SCHEMA)
            .unwrap();
        TestUser::bake(&tx).unwrap()
    }

    /// The EIP-712 (tag 2) transaction of key `n` with these `details`, signed for chain 1961 and
    /// the test runtime's schema hash.
    pub fn eip712_tx_with(
        n: u8,
        call: TestCall,
        nonce: u64,
        details: TxDetails<S>,
    ) -> selendra_interface::stf::FullyBakedTx {
        let tx = user(n)
            .sign_eip712::<TestRuntime, S>(
                call,
                UniquenessData::Nonce(nonce),
                details,
                CHAIN_ID,
                &SCHEMA,
            )
            .unwrap();
        TestUser::bake_eip712(&tx).unwrap()
    }

    /// The EIP-712 (tag 2) transaction of key `n`, with [`details`].
    pub fn eip712_tx(n: u8, call: TestCall, nonce: u64) -> selendra_interface::stf::FullyBakedTx {
        eip712_tx_with(n, call, nonce, details())
    }
}
