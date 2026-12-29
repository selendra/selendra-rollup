//! [`AccountsAuthorizer`] over a runtime of `accounts` and `uniqueness`: the context it
//! resolves, and the replay protection it applies. Signing and the state transition function are
//! not here (Phase 8): the tests build the [`AuthorizationData`] the authenticator would hand
//! over, from typed credentials.
//!
//! The users are built from public keys (private keys `[1; 32]` (ed25519, by RFC 8032) and `1`
//! (secp256k1: the generator)) and not `TestUser`, which needs `native`: these tests also run in
//! the guest configuration.

use selendra_accounts::{Accounts, AccountsConfig, AccountsError, CallMessage};
use selendra_capabilities::AccountsAuthorizer;
use selendra_interface::Bytes;
use selendra_interface::common::HexHash;
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::capabilities::TransactionAuthorizer;
use selendra_modules_api::test_utils::{MockAddress, TestRunner, TestSpec, context_with};
use selendra_modules_api::transaction::{AuthorizationData, UniquenessData};
use selendra_modules_api::{
    AccountAddress, Context, Credential, DispatchCall, ExecutionContext, Genesis, Hooks,
    MessageCodec, SequencerType, Spec,
};
use selendra_primitives::crypto::{Ed25519PublicKey, EthereumPublicKey};
use selendra_primitives::{EthereumAddress, MultiAddressEvm};
use selendra_uniqueness::{Uniqueness, UniquenessError};

type S = TestSpec;
type Address = <S as Spec>::Address;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    accounts: Accounts<S>,
    uniqueness: Uniqueness<S>,
}

type Runner = TestRunner<S, Rt<S>>;

/// A signer: a typed credential, its id and its default address.
struct User {
    credential: Credential,
    id: CredentialId,
    address: Address,
}

impl User {
    fn new(credential: Credential) -> Self {
        let (address, id) = Address::default_and_credential_id(&credential);
        Self {
            credential,
            id,
            address,
        }
    }

    /// The ed25519 user of private key `[1; 32]`: a `Standard` account.
    fn ed25519() -> Self {
        let key: Ed25519PublicKey =
            "0x8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
                .parse()
                .unwrap();
        Self::new(Credential::Ed25519(key))
    }

    /// The secp256k1 user of private key 1: the `Vm` account `0x7E5F…5Bdf`.
    fn secp256k1() -> Self {
        let key: EthereumPublicKey =
            "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .unwrap();
        Self::new(Credential::Secp256k1(key))
    }

    fn multisig(byte: u8) -> Self {
        Self::new(Credential::Multisig(CredentialId::from_bytes([byte; 32])))
    }
}

fn addr(byte: u8) -> Address {
    selendra_modules_api::test_utils::standard_address::<S>(byte)
}

fn runner_with(accounts: &[(Address, CredentialId)]) -> Runner {
    let config = RtGenesisConfig {
        accounts: AccountsConfig {
            accounts: accounts
                .iter()
                .map(|(address, credential_id)| selendra_accounts::AccountEntry {
                    address: *address,
                    credential_id: *credential_id,
                })
                .collect(),
            enable_custom_account_mappings: true,
        },
        uniqueness: (),
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

fn runner() -> Runner {
    runner_with(&[])
}

fn hash(byte: u8) -> HexHash {
    HexHash::new([byte; 32])
}

/// The authorization of a transaction signed by `credential`, with `uniqueness`, hashes `tx`
/// and `non_malleable`, that declared `address_override`.
fn auth(
    credential: &Credential,
    uniqueness: UniquenessData,
    tx: u8,
    non_malleable: u8,
    address_override: Option<Address>,
) -> AuthorizationData<S> {
    AuthorizationData::new(
        uniqueness,
        hash(tx),
        hash(non_malleable),
        credential.clone(),
        address_override,
    )
}

/// Admission only: the uniqueness data does not matter.
fn admission(credential: &Credential, address_override: Option<Address>) -> AuthorizationData<S> {
    auth(credential, UniquenessData::Nonce(0), 1, 2, address_override)
}

const SEQUENCER_DA: [u8; 32] = [3; 32];
const BLOCK_TIME: u64 = 1_700_000_000;

fn da() -> MockAddress {
    MockAddress::new(SEQUENCER_DA)
}

fn resolve(runner: &mut Runner, data: &AuthorizationData<S>) -> anyhow::Result<Context<S>> {
    runner.query(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).resolve_context(
            data,
            &da(),
            addr(0x55),
            state,
            None,
            ExecutionContext::Node,
            SequencerType::Preferred,
            BLOCK_TIME,
        )
    })
}

fn resolve_unregistered(
    runner: &mut Runner,
    data: &AuthorizationData<S>,
) -> anyhow::Result<Context<S>> {
    runner.query(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).resolve_unregistered_context(
            data,
            &da(),
            state,
            ExecutionContext::Node,
            BLOCK_TIME,
        )
    })
}

fn check_in(
    runner: &mut Runner,
    data: &AuthorizationData<S>,
    execution_context: ExecutionContext,
) -> anyhow::Result<()> {
    // The context is not read by the check (any will do).
    let context = context_with::<S>(addr(1), data.credential().clone(), addr(1));
    runner.query(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).check_uniqueness(
            data,
            &context,
            &execution_context,
            state,
        )
    })
}

fn check(runner: &mut Runner, data: &AuthorizationData<S>) -> anyhow::Result<()> {
    check_in(runner, data, ExecutionContext::Node)
}

fn mark(runner: &mut Runner, data: &AuthorizationData<S>) -> anyhow::Result<()> {
    runner.transact(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).mark_tx_attempted(
            data,
            &da(),
            state,
        )
    })
}

/// What the state transition function does with a transaction it includes: check, then mark.
fn submit(runner: &mut Runner, data: &AuthorizationData<S>) -> anyhow::Result<()> {
    check(runner, data)?;
    mark(runner, data)
}

fn uniqueness_error(error: &anyhow::Error) -> &UniquenessError {
    error.downcast_ref().expect("a UniquenessError")
}

fn accounts_error(error: &anyhow::Error) -> &AccountsError {
    error.downcast_ref().expect("an AccountsError")
}

/// Every field of the `Context` of a transaction that runs as `sender`.
#[track_caller]
fn assert_context(context: &Context<S>, sender: Address, user: &User, sequencer: Address) {
    assert_eq!(*context.sender(), sender);
    assert_eq!(*context.sender_credential(), user.credential);
    assert_eq!(*context.sequencer(), sequencer);
    assert_eq!(*context.sequencer_da_address(), da());
}

/// Both resolve functions put the authorization data's uniqueness data into the context (the
/// EVM reads its nonce from it, Phase 7, D4), whatever its kind.
#[test]
fn contexts_carry_the_uniqueness_data() {
    let user = User::ed25519();
    for uniqueness in [
        UniquenessData::Nonce(7),
        UniquenessData::Generation(10),
        UniquenessData::Window(3),
    ] {
        let mut runner = runner();
        let data = auth(&user.credential, uniqueness, 1, 2, None);
        let registered = resolve(&mut runner, &data).unwrap();
        assert_eq!(registered.uniqueness(), Some(uniqueness));
        let unregistered = resolve_unregistered(&mut runner, &data).unwrap();
        assert_eq!(unregistered.uniqueness(), Some(uniqueness));
    }
    // A context built by hand has none.
    assert_eq!(
        context_with::<S>(addr(1), user.credential, addr(1)).uniqueness(),
        None
    );
}

/// Both resolve functions put the authorization data's transaction hash (not the non-malleable
/// one) into the context (the EVM block carries it, Phase 7 S4b).
#[test]
fn contexts_carry_the_transaction_hash() {
    let user = User::ed25519();
    let mut runner = runner();
    let data = auth(&user.credential, UniquenessData::Nonce(1), 11, 22, None);
    let registered = resolve(&mut runner, &data).unwrap();
    assert_eq!(registered.tx_hash(), Some(hash(11)));
    let unregistered = resolve_unregistered(&mut runner, &data).unwrap();
    assert_eq!(unregistered.tx_hash(), Some(hash(11)));
    // A context built by hand has none.
    assert_eq!(
        context_with::<S>(addr(1), user.credential, addr(1)).tx_hash(),
        None
    );
}

/// With no address override, the sender is the credential's default address (an ed25519 key's
/// `Standard` account, a secp256k1 key's `Vm` account), and the context carries the given
/// sequencer, execution context and type, and the credential that signed. `sequencing_data` changes
/// nothing.
#[test]
fn resolve_context_uses_the_default_address() {
    let eth: EthereumAddress = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        .parse()
        .unwrap();
    let ed = User::ed25519();
    let secp = User::secp256k1();
    assert!(matches!(ed.address, MultiAddressEvm::Standard(_)));
    assert_eq!(secp.address, MultiAddressEvm::Vm(eth));

    for user in [&ed, &secp] {
        let mut runner = runner();
        let data = admission(&user.credential, None);
        let context = resolve(&mut runner, &data).unwrap();
        assert_context(&context, user.address, user, addr(0x55));
        assert_eq!(context.execution_context(), ExecutionContext::Node);
        assert_eq!(context.block_timestamp(), BLOCK_TIME);
        assert_eq!(context.sequencer_type(), SequencerType::Preferred);
        assert!(context.sequencer_is_preferred());

        // Sequencing data is ignored; the other arguments pass through.
        let with_data = runner.query(|rt, state| {
            AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).resolve_context(
                &data,
                &da(),
                addr(0x56),
                state,
                Some(Bytes::from_static(b"sequencing")),
                ExecutionContext::SequencerWarmUp,
                SequencerType::NonPreferred,
                BLOCK_TIME + 1,
            )
        });
        let with_data = with_data.unwrap();
        assert_context(&with_data, user.address, user, addr(0x56));
        assert_eq!(
            with_data.execution_context(),
            ExecutionContext::SequencerWarmUp
        );
        assert_eq!(with_data.sequencer_type(), SequencerType::NonPreferred);
        assert_eq!(with_data.block_timestamp(), BLOCK_TIME + 1);
    }
}

/// An address override with no explicit entry for (override, credential) is rejected with the
/// accounts module's error, also when the override is the credential's own default address.
#[test]
fn override_without_explicit_entry_is_rejected() {
    let user = User::ed25519();
    let other = addr(0x42);
    for address in [other, user.address] {
        let mut runner = runner();
        let error = resolve(&mut runner, &admission(&user.credential, Some(address))).unwrap_err();
        assert_eq!(
            *accounts_error(&error),
            AccountsError::OverrideNotAuthorized {
                address: address.to_string(),
                credential_id: user.id.to_string(),
            }
        );
    }
}

/// With an explicit entry the override is the sender, and the context still carries the
/// credential that signed. An entry for another credential does not admit it.
#[test]
fn override_with_entry_resolves_to_it() {
    let user = User::ed25519();
    let other_user = User::multisig(7);
    let other = addr(0x42);
    let mut runner = runner_with(&[(other, user.id)]);
    let context = resolve(&mut runner, &admission(&user.credential, Some(other))).unwrap();
    assert_context(&context, other, &user, addr(0x55));
    assert!(resolve(&mut runner, &admission(&other_user.credential, Some(other))).is_err());
}

/// A revoked default address is rejected on the default path, not on another credential's.
#[test]
fn revoked_default_path_is_rejected() {
    let user = User::ed25519();
    let mut runner = runner();
    runner
        .call_module::<Accounts<S>>(
            CallMessage::RemoveCredentialFromAddress {
                address: user.address,
                credential_id: user.id,
            },
            &context_with(user.address, user.credential.clone(), user.address),
        )
        .expect_committed();
    let error = resolve(&mut runner, &admission(&user.credential, None)).unwrap_err();
    assert_eq!(
        *accounts_error(&error),
        AccountsError::DefaultAddressRevoked {
            address: user.address.to_string(),
            credential_id: user.id.to_string(),
        }
    );
    // The unregistered path applies the same rule.
    assert!(resolve_unregistered(&mut runner, &admission(&user.credential, None)).is_err());
    let other = User::multisig(7);
    assert!(resolve(&mut runner, &admission(&other.credential, None)).is_ok());
}

/// An unregistered sequencer's transaction pays for its own sequencing: the sequencer's rollup
/// address is the sender, and the sequencer is not preferred. With an override both are the
/// override.
#[test]
fn unregistered_context_pays_its_own_sequencing() {
    let user = User::secp256k1();
    let other = addr(0x42);
    let mut runner = runner_with(&[(other, user.id)]);

    let context = resolve_unregistered(&mut runner, &admission(&user.credential, None)).unwrap();
    assert_eq!(context.block_timestamp(), BLOCK_TIME);
    assert_context(&context, user.address, &user, user.address);
    assert_eq!(context.sequencer_type(), SequencerType::NonPreferred);
    assert!(!context.sequencer_is_preferred());
    assert_eq!(context.execution_context(), ExecutionContext::Node);

    let context =
        resolve_unregistered(&mut runner, &admission(&user.credential, Some(other))).unwrap();
    assert_context(&context, other, &user, other);
    assert_eq!(context.sequencer_type(), SequencerType::NonPreferred);

    // An override without an entry is rejected here too.
    let error =
        resolve_unregistered(&mut runner, &admission(&user.credential, Some(addr(9)))).unwrap_err();
    assert!(matches!(
        accounts_error(&error),
        AccountsError::OverrideNotAuthorized { .. }
    ));
}

/// The EVM key's account is its `Vm` address on every path of the authorizer (L121 / P5-60): the
/// context's sender is `Vm` by default and by an override that an explicit entry allows, and the
/// uniqueness state is keyed by the credential id whichever address the transaction runs as (one
/// nonce for both). Upstream resolved the key's account to the `Standard` address of the padded
/// id's first 28 bytes, which this test would reject.
#[test]
fn evm_key_account_is_vm_on_every_path() {
    let user = User::secp256k1();
    let vm = user.address;
    assert!(matches!(vm, MultiAddressEvm::Vm(_)));
    let padded_standard = {
        let bytes: &[u8] = user.id.0.as_ref();
        Address::try_from(&bytes[..28]).unwrap()
    };
    assert!(matches!(padded_standard, MultiAddressEvm::Standard(_)));

    let mut runner = runner_with(&[(vm, user.id)]);
    // Default and explicit path: `Vm`.
    for address_override in [None, Some(vm)] {
        let context = resolve(&mut runner, &admission(&user.credential, address_override)).unwrap();
        assert_eq!(*context.sender(), vm);
    }
    // The `Standard` address of the id's first 28 bytes is never admitted.
    let error = resolve(
        &mut runner,
        &admission(&user.credential, Some(padded_standard)),
    )
    .unwrap_err();
    assert!(matches!(
        accounts_error(&error),
        AccountsError::OverrideNotAuthorized { .. }
    ));

    // One credential, one nonce, whichever address it runs as.
    submit(
        &mut runner,
        &auth(&user.credential, UniquenessData::Nonce(0), 1, 2, None),
    )
    .unwrap();
    submit(
        &mut runner,
        &auth(&user.credential, UniquenessData::Nonce(1), 3, 4, Some(vm)),
    )
    .unwrap();
    let id = user.id;
    assert_eq!(
        runner.query(|rt, state| rt.uniqueness.next_nonce(&id, state)),
        Ok(2)
    );
}

/// The generation mode remembers the non-malleable hash, not the transaction hash: after a
/// transaction is marked, the same non-malleable hash with another `tx_hash` is a duplicate, and
/// another non-malleable hash with the same `tx_hash` is accepted. A different credential is
/// independent.
#[test]
fn replay_by_non_malleable_hash_is_rejected() {
    let user = User::ed25519();
    let generation = UniquenessData::Generation(10);
    let mut runner = runner();
    let first = auth(&user.credential, generation, 1, 2, None);
    submit(&mut runner, &first).unwrap();

    // The same transaction again.
    let error = check(&mut runner, &first).unwrap_err();
    assert_eq!(
        *uniqueness_error(&error),
        UniquenessError::DuplicateTransaction {
            credential_id: user.id.to_string(),
            generation: 10,
        }
    );
    // The same non-malleable hash, another `tx_hash` (a re-encoding of the same signed bytes).
    let reencoded = auth(&user.credential, generation, 9, 2, None);
    assert!(matches!(
        uniqueness_error(&check(&mut runner, &reencoded).unwrap_err()),
        UniquenessError::DuplicateTransaction { .. }
    ));
    // Another non-malleable hash, the same `tx_hash`.
    submit(&mut runner, &auth(&user.credential, generation, 1, 3, None)).unwrap();
    // Another credential, the same hashes.
    let other = User::multisig(7);
    submit(
        &mut runner,
        &auth(&other.credential, generation, 1, 2, None),
    )
    .unwrap();
}

/// The nonce mode: the check does not write; the mark advances the nonce; the replay and a gap
/// are rejected; the warm-up context accepts a nonce ahead.
#[test]
fn nonce_check_then_mark() {
    let user = User::ed25519();
    let mut runner = runner();
    let nonce = |n| auth(&user.credential, UniquenessData::Nonce(n), 1, 2, None);

    check(&mut runner, &nonce(0)).unwrap();
    check(&mut runner, &nonce(0)).unwrap();
    mark(&mut runner, &nonce(0)).unwrap();

    let error = check(&mut runner, &nonce(0)).unwrap_err();
    assert_eq!(
        *uniqueness_error(&error),
        UniquenessError::BadNonce {
            credential_id: user.id.to_string(),
            expected: 1,
            found: 0,
        }
    );
    let error = check(&mut runner, &nonce(2)).unwrap_err();
    assert!(matches!(
        uniqueness_error(&error),
        UniquenessError::BadNonce {
            expected: 1,
            found: 2,
            ..
        }
    ));
    check(&mut runner, &nonce(1)).unwrap();
    check_in(&mut runner, &nonce(2), ExecutionContext::SequencerWarmUp).unwrap();
}

/// The window mode: out-of-order nonces are accepted once each; the check does not write, the
/// mark does.
#[test]
fn window_check_then_mark() {
    let user = User::ed25519();
    let mut runner = runner();
    let nonce = |n| auth(&user.credential, UniquenessData::Window(n), 1, 2, None);

    check(&mut runner, &nonce(5)).unwrap();
    check(&mut runner, &nonce(5)).unwrap();
    mark(&mut runner, &nonce(5)).unwrap();
    assert_eq!(
        *uniqueness_error(&check(&mut runner, &nonce(5)).unwrap_err()),
        UniquenessError::WindowNonceDuplicate {
            credential_id: user.id.to_string(),
            nonce: 5,
        }
    );
    // Below it and above it, once each.
    submit(&mut runner, &nonce(2)).unwrap();
    submit(&mut runner, &nonce(7)).unwrap();
    assert!(check(&mut runner, &nonce(2)).is_err());
    assert!(check(&mut runner, &nonce(7)).is_err());
    check(&mut runner, &nonce(6)).unwrap();
}

/// The errors keep their types inside the `anyhow::Error`: admission fails with an
/// `AccountsError`, the check and the mark with a `UniquenessError`, and the other type does not
/// match.
#[test]
fn errors_are_typed() {
    let user = User::ed25519();
    let mut runner = runner();

    let error = resolve(&mut runner, &admission(&user.credential, Some(addr(0x42)))).unwrap_err();
    assert!(error.downcast_ref::<AccountsError>().is_some());
    assert!(error.downcast_ref::<UniquenessError>().is_none());

    let stale = auth(&user.credential, UniquenessData::Nonce(4), 1, 2, None);
    let error = check(&mut runner, &stale).unwrap_err();
    assert!(error.downcast_ref::<UniquenessError>().is_some());
    assert!(error.downcast_ref::<AccountsError>().is_none());

    // A mark that the check would reject returns the check's error too, and writes nothing.
    let duplicate = auth(&user.credential, UniquenessData::Window(3), 1, 2, None);
    submit(&mut runner, &duplicate).unwrap();
    let error = mark(&mut runner, &duplicate).unwrap_err();
    assert!(matches!(
        uniqueness_error(&error),
        UniquenessError::WindowNonceDuplicate { nonce: 3, .. }
    ));
}
