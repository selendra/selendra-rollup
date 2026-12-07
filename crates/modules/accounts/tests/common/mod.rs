//! Shared by the test files: the test runtime (`accounts` only), typed test users and helpers.
//!
//! The users are built from public keys (`Credential::Ed25519`, `Credential::Secp256k1`) rather
//! than `TestUser`, which needs the `native` feature: these tests also run in the guest
//! configuration. The keys are of private keys `[1; 32]` to `[4; 32]` (ed25519, computed with
//! RFC 8032) and `1` and `2` (secp256k1, the generator and its double).
#![allow(dead_code)]

use selendra_accounts::{Accounts, AccountsConfig, AccountsError, CallMessage};
use selendra_interface::common::HexHash;
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::test_utils::{CallResult, TestRunner, TestSpec, context_with};
use selendra_modules_api::transaction::{AuthorizationData, UniquenessData};
use selendra_modules_api::{AccountAddress, DispatchCall, Genesis, Hooks, MessageCodec, Spec};
use selendra_primitives::crypto::{Ed25519PublicKey, EthereumPublicKey};
use selendra_state::metered::{PhaseOutcome, RevertReason};

pub use selendra_modules_api::Credential;

pub type S = TestSpec;
pub type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub accounts: Accounts<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

/// Public keys of the ed25519 private keys `[n; 32]`, n = 1 to 4.
const ED25519_KEYS: [&str; 4] = [
    "0x8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
    "0x8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
    "0xed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1",
    "0xca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c",
];
/// Compressed public keys of the secp256k1 private keys 1 and 2.
const SECP256K1_KEYS: [&str; 2] = [
    "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "0x02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
];

/// A signer: a typed credential, its id and the account it owns.
#[derive(Clone, Debug)]
pub struct User {
    pub credential: Credential,
    pub id: CredentialId,
    pub address: Address,
}

impl User {
    pub fn new(credential: Credential) -> Self {
        let (address, id) = Address::default_and_credential_id(&credential);
        Self {
            credential,
            id,
            address,
        }
    }

    /// The ed25519 user of private key `[n; 32]`, `n` in 1..=4.
    pub fn ed25519(n: usize) -> Self {
        let key: Ed25519PublicKey = ED25519_KEYS[n - 1].parse().unwrap();
        Self::new(Credential::Ed25519(key))
    }

    /// The secp256k1 user of private key `n`, 1 or 2 (an account of the `Vm` kind).
    pub fn secp256k1(n: usize) -> Self {
        let key: EthereumPublicKey = SECP256K1_KEYS[n - 1].parse().unwrap();
        Self::new(Credential::Secp256k1(key))
    }

    /// A multisig credential of the id `[byte; 32]` (the account is the `Standard` address of
    /// its first 28 bytes).
    pub fn multisig(byte: u8) -> Self {
        Self::new(Credential::Multisig(cred(byte)))
    }
}

/// The credential id of 32 `byte`s: a credential of no user.
pub fn cred(byte: u8) -> CredentialId {
    CredentialId::from_bytes([byte; 32])
}

/// The `Standard` address of 28 `byte`s.
pub fn addr(byte: u8) -> Address {
    selendra_modules_api::test_utils::standard_address::<S>(byte)
}

/// A runtime whose accounts module has the flag `enabled` and the entries `accounts` (each
/// `true`).
pub fn runner_with(accounts: &[(Address, CredentialId)], enabled: bool) -> Runner {
    let config = RtGenesisConfig {
        accounts: AccountsConfig {
            accounts: accounts
                .iter()
                .map(|(address, credential_id)| selendra_accounts::AccountEntry {
                    address: *address,
                    credential_id: *credential_id,
                })
                .collect(),
            enable_custom_account_mappings: enabled,
        },
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

/// The flag on, no entries.
pub fn runner() -> Runner {
    runner_with(&[], true)
}

/// Runs `message` as a transaction that runs as `address` and was signed by `credential`.
pub fn call_as(
    runner: &mut Runner,
    address: Address,
    credential: &Credential,
    message: CallMessage<S>,
) -> CallResult<S> {
    runner.call_module::<Accounts<S>>(message, &context_with(address, credential.clone(), address))
}

/// Runs `message` as `user`, on the user's own account.
pub fn call(runner: &mut Runner, user: &User, message: CallMessage<S>) -> CallResult<S> {
    call_as(runner, user.address, &user.credential, message)
}

/// The module error that reverted `result`, as its detail (`{"error_code": …}`).
pub fn rejected(result: &CallResult<S>) -> serde_json::Map<String, serde_json::Value> {
    let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
        panic!("not reverted by the module: {:?}", result.outcome)
    };
    error.error_detail().unwrap()
}

/// Asserts that `result` was reverted by exactly `error`.
#[track_caller]
pub fn assert_rejected(result: &CallResult<S>, error: AccountsError) {
    use selendra_modules_api::ErrorDetail;
    assert_eq!(rejected(result), error.error_detail().unwrap());
    assert!(result.events.is_empty());
}

/// The raw entry.
pub fn entry(runner: &mut Runner, address: &Address, id: &CredentialId) -> Option<bool> {
    runner
        .query(|rt, state| rt.accounts.entry(address, id, state))
        .unwrap()
}

pub fn enabled(runner: &mut Runner) -> bool {
    runner
        .query(|rt, state| rt.accounts.mappings_enabled(state))
        .unwrap()
}

/// What the authenticator would hand over for a transaction signed by `credential`, which
/// declared `address_override`.
pub fn auth(credential: &Credential, address_override: Option<Address>) -> AuthorizationData<S> {
    AuthorizationData::new(
        UniquenessData::Nonce(0),
        HexHash::new([1; 32]),
        HexHash::new([2; 32]),
        credential.clone(),
        address_override,
    )
}

/// The admission of a transaction signed by `credential` that declared `address_override`.
pub fn resolve(
    runner: &mut Runner,
    credential: &Credential,
    address_override: Option<Address>,
) -> Result<Address, AccountsError> {
    let data = auth(credential, address_override);
    runner.query(|rt, state| rt.accounts.resolve_sender(&data, state))
}
