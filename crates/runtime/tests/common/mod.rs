//! The devnet genesis, test keys and the state reads shared by the runtime's tests.
#![allow(dead_code)]

pub mod chain;
pub mod slots;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEip2930, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256};
use ed25519_consensus::SigningKey;
use selendra_bank::{GAS_TOKEN_ID, TokenHolder};
use selendra_interface::crypto::{CredentialId, PublicKey};
use selendra_interface::stf::{FullyBakedTx, RawTx};
use selendra_modules_api::authenticator::AuthenticatorInput;
use selendra_modules_api::test_utils::TestSpec;
use selendra_modules_api::transaction::{
    PriorityFeeBips, SchemaHash, TxCryptoSpec, TxDetails, UniquenessData, UnsignedTransaction,
};
use selendra_modules_api::{AccountAddress, Amount, DispatchCall, Spec};
use selendra_primitives::EthereumAddress;
use selendra_primitives::crypto::{Ed25519CryptoSpec, Ed25519PublicKey, Ed25519Signature};
use selendra_runtime::{SCHEMA_HASH, SelendraRuntime, SelendraRuntimeGenesisConfig};
use selendra_state::test_storage::TestStorage;

pub type S = TestSpec;
pub type Rt = SelendraRuntime<S>;
pub type Call = <Rt as DispatchCall>::Decodable;
pub type Config = SelendraRuntimeGenesisConfig<S>;
pub type Address_ = <S as Spec>::Address;

pub const DEVNET: &str = include_str!("../../genesis/devnet.json");
pub const CHAIN_ID: u64 = 1961;
pub const SEL: u128 = 1_000_000_000_000_000_000;
/// The team's ed25519 account: admin, preferred sequencer, prover, operator and treasury.
pub const TEAM: &str = "sel1fs6stajfuu65eavsgujjx2slhydhk7xakzlqum35cs72ydqpl45";
/// The team's secp256k1 account.
pub const TEAM_EVM: &str = "0x02f9647E14d07ac4c76295ed34eBa30a47b626A3";

pub fn devnet() -> Config {
    serde_json::from_str(DEVNET).expect("devnet.json parses")
}

pub fn team() -> Address_ {
    TEAM.parse().unwrap()
}

/// A test ed25519 user (seed of 32 `byte`s).
pub struct User(SigningKey);

pub fn user(byte: u8) -> User {
    User(SigningKey::from([byte; 32]))
}

impl User {
    fn pub_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.0.verification_key().to_bytes()).unwrap()
    }

    pub fn credential_id(&self) -> CredentialId {
        self.pub_key().credential_id()
    }

    pub fn address(&self) -> Address_ {
        Address_::default_for(&Ed25519CryptoSpec::credential(&self.pub_key()))
    }

    /// The signed transaction of `call`, signed for `schema_hash`, in its envelope.
    pub fn tx_for(
        &self,
        call: Call,
        details: TxDetails<S>,
        schema_hash: &SchemaHash,
    ) -> FullyBakedTx {
        self.sign(call, details, schema_hash, 0)
    }

    /// The signed transaction of `call` with the nonce `nonce`, in its envelope.
    pub fn tx_at(&self, call: Call, details: TxDetails<S>, nonce: u64) -> FullyBakedTx {
        self.sign(call, details, &SCHEMA_HASH, nonce)
    }

    fn sign(
        &self,
        call: Call,
        details: TxDetails<S>,
        schema_hash: &SchemaHash,
        nonce: u64,
    ) -> FullyBakedTx {
        let unsigned =
            UnsignedTransaction::<Rt, S>::new(call, UniquenessData::Nonce(nonce), details, None);
        let pub_key = self.pub_key();
        let bytes = unsigned
            .signing_bytes_v0::<Ed25519CryptoSpec>(&pub_key, CHAIN_ID, schema_hash)
            .unwrap();
        let signature =
            Ed25519Signature::from_bytes(self.0.sign(bytes.as_bytes()).to_bytes()).unwrap();
        let tx = unsigned.to_signed_tx::<Ed25519CryptoSpec>(pub_key, signature);
        AuthenticatorInput::from_transaction(&tx)
            .unwrap()
            .to_fully_baked_tx()
    }

    pub fn tx(&self, call: Call) -> FullyBakedTx {
        self.tx_for(call, details(), &SCHEMA_HASH)
    }
}

pub fn details() -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips::ZERO,
        max_fee: Amount::new(SEL),
        gas_limit: None,
        fee_token: None,
        fee_sponsorship: None,
        runtime_version: 1,
    }
}

/// The secp256k1 test key.
const ETH_SECRET: [u8; 32] = [9; 32];

pub fn eth_key() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&ETH_SECRET.into()).unwrap()
}

pub fn eth_sender() -> Address_ {
    let point = eth_key().verifying_key().to_sec1_point(false);
    let hash = alloy_primitives::keccak256(&point.as_bytes()[1..]);
    let bytes: [u8; 20] = hash.0[12..].try_into().unwrap();
    Address_::Vm(EthereumAddress::new(bytes))
}

/// A signed EIP-1559 transfer of `value` to `to` (nonce 0, gas 21,000, at most 10 gwei, no tip),
/// as raw EIP-2718 bytes in its envelope.
pub fn eth_transfer(to: [u8; 20], value: u128) -> FullyBakedTx {
    eth_transfer_at(0, to, value)
}

/// [`eth_transfer`] with the nonce `nonce`.
pub fn eth_transfer_at(nonce: u64, to: [u8; 20], value: u128) -> FullyBakedTx {
    let to = TxKind::Call(Address::from(to));
    eth_tx(EthType::Eip1559, nonce, to, value, Vec::new(), 21_000)
}

/// The Ethereum transaction types.
#[derive(Clone, Copy)]
pub enum EthType {
    Legacy,
    Eip2930,
    Eip1559,
}

/// A signed Ethereum transaction of the test key (a price of at most 10 gwei, no tip, an empty
/// access list), as raw EIP-2718 bytes in its envelope.
pub fn eth_tx(
    kind: EthType,
    nonce: u64,
    to: TxKind,
    value: u128,
    input: Vec<u8>,
    gas_limit: u64,
) -> FullyBakedTx {
    let value = U256::from(value);
    let input = Bytes::from(input);
    let sign = |hash: B256| {
        let (signature, id) = eth_key().sign_prehash_recoverable(&hash.0);
        let bytes: [u8; 64] = signature.to_bytes().into();
        Signature::new(
            U256::from_be_slice(&bytes[..32]),
            U256::from_be_slice(&bytes[32..]),
            id.is_y_odd(),
        )
    };
    let envelope = match kind {
        EthType::Legacy => {
            let tx = TxLegacy {
                chain_id: Some(CHAIN_ID),
                nonce,
                gas_price: 10_000_000_000,
                gas_limit,
                to,
                value,
                input,
            };
            let signature = sign(tx.signature_hash());
            TxEnvelope::Legacy(tx.into_signed(signature))
        }
        EthType::Eip2930 => {
            let tx = TxEip2930 {
                chain_id: CHAIN_ID,
                nonce,
                gas_price: 10_000_000_000,
                gas_limit,
                to,
                value,
                access_list: Default::default(),
                input,
            };
            let signature = sign(tx.signature_hash());
            TxEnvelope::Eip2930(tx.into_signed(signature))
        }
        EthType::Eip1559 => {
            let tx = TxEip1559 {
                chain_id: CHAIN_ID,
                nonce,
                max_fee_per_gas: 10_000_000_000,
                max_priority_fee_per_gas: 0,
                access_list: Default::default(),
                gas_limit,
                to,
                value,
                input,
            };
            let signature = sign(tx.signature_hash());
            TxEnvelope::Eip1559(tx.into_signed(signature))
        }
    };
    let raw = envelope.encoded_2718();
    AuthenticatorInput::EthereumRlp(RawTx::new(raw).unwrap()).to_fully_baked_tx()
}

pub fn balance(storage: &TestStorage, holder: Address_) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::default()
        .bank
        .balance_of(TokenHolder::User(holder), &GAS_TOKEN_ID, &mut checkpoint)
        .unwrap()
        .0
}

pub fn supply(storage: &TestStorage) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    Rt::default()
        .bank
        .total_supply(&GAS_TOKEN_ID, &mut checkpoint)
        .unwrap()
        .unwrap()
        .0
}

/// The preferred sequencer's stake plus what is still owed to a burn: blob selection charges it
/// the decoding of its blobs that way, and the block burns it.
pub fn sequencer_stake(storage: &TestStorage) -> u128 {
    let mut checkpoint = selendra_state::StateCheckpoint::new(storage.clone());
    let registry = Rt::default().sequencer_registry;
    let mut state = selendra_modules_api::KernelStateAccessor::<S>::new(&mut checkpoint);
    let sequencer = registry
        .known_sequencer(&selendra_mock_da::MockAddress::new([0; 32]), &mut state)
        .unwrap()
        .unwrap();
    sequencer.balance.0 + registry.owed_burn(&mut state).unwrap().0
}
