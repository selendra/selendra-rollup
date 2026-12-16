//! D4 (Phase 7 S5): a native (tag 1) transaction and an Ethereum RLP transaction of one
//! secp256k1 key share the credential id, the default address `Vm(0x…)` and **one nonce
//! sequence**, through the authenticator and the transaction authorizer's check-and-mark.
#![cfg(feature = "native")]

mod common;
#[path = "common/eth.rs"]
mod eth;
mod rlp_vectors;

use eth::native::native_tx;
use eth::*;
use selendra_accounts::{Accounts, AccountsConfig};
use selendra_capabilities::AccountsAuthorizer;
use selendra_modules_api::capabilities::{TransactionAuthenticator, TransactionAuthorizer};
use selendra_modules_api::test_utils::{MockAddress, TestRunner, TestSpec};
use selendra_modules_api::transaction::AuthorizationData;
use selendra_modules_api::{
    AccountAddress, DispatchCall, ExecutionContext, Genesis, Hooks, MessageCodec, Spec,
};
use selendra_primitives::{EthereumAddress, MultiAddressEvm};
use selendra_uniqueness::{Uniqueness, UniquenessError};

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
struct Rt<S: Spec> {
    accounts: Accounts<S>,
    uniqueness: Uniqueness<S>,
}

type Runner = TestRunner<TestSpec, Rt<TestSpec>>;

fn runner() -> Runner {
    let config = RtGenesisConfig {
        accounts: AccountsConfig {
            accounts: vec![],
            enable_custom_account_mappings: true,
        },
        uniqueness: (),
    };
    TestRunner::new(Rt::default(), &config).unwrap()
}

/// Authenticates (the authenticator's own state is separate from the runner's).
fn authenticate(tx: &selendra_interface::stf::FullyBakedTx) -> AuthorizationData<TestSpec> {
    let mut state = state_with([u64::MAX; 2]);
    let output = Auth::authenticate(tx, CHAIN_ID, &mut state).unwrap();
    // The authenticator's auth data is for `DistinctCostSpec`, the runner's for `TestSpec`: the
    // same types, rebuilt.
    let data = output.auth_data;
    AuthorizationData::new(
        data.uniqueness(),
        *data.tx_hash(),
        *data.non_malleable_hash(),
        data.credential().clone(),
        None,
    )
}

/// What the state transition function does with an included transaction: check, then mark.
fn submit(runner: &mut Runner, data: &AuthorizationData<TestSpec>) -> anyhow::Result<()> {
    runner.query(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).check_uniqueness(
            data,
            &selendra_modules_api::test_utils::context::<TestSpec>(
                selendra_modules_api::test_utils::standard_address::<TestSpec>(1),
            ),
            &ExecutionContext::Node,
            state,
        )
    })?;
    runner.transact(|rt, state| {
        AccountsAuthorizer::new(&rt.accounts, &mut rt.uniqueness).mark_tx_attempted(
            data,
            &MockAddress::new([3; 32]),
            state,
        )
    })
}

/// The RLP transaction of key 1 with this nonce.
fn rlp_tx(nonce: u64) -> selendra_interface::stf::FullyBakedTx {
    let p = P {
        nonce,
        ..P::new(Kind::Eip1559)
    };
    baked(&build(&p, CHAIN_ID, secret(1)).raw)
}

#[test]
fn a_native_and_an_rlp_transaction_share_one_nonce_sequence() {
    let mut runner = runner();
    let native = |nonce| authenticate(&native_tx(1, TestCall::Ping(nonce), nonce));
    let rlp = |nonce| authenticate(&rlp_tx(nonce));

    // Native nonce 0, then RLP nonce 1.
    let first = native(0);
    submit(&mut runner, &first).unwrap();
    let second = rlp(1);
    // One credential id and one default address, `Vm(0x7e5f…bdf)`, on both paths.
    let vm = MultiAddressEvm::Vm(
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            .parse::<EthereumAddress>()
            .unwrap(),
    );
    assert_eq!(first.credential_id(), second.credential_id());
    assert_eq!(first.default_address(), second.default_address());
    assert_eq!(*first.default_address(), vm);
    assert_eq!(first.credential(), second.credential());
    submit(&mut runner, &second).unwrap();

    // Replaying the RLP transaction is refused (the nonce is spent), and so is a gap.
    let error = submit(&mut runner, &second).unwrap_err();
    assert!(
        error.downcast_ref::<UniquenessError>().is_some(),
        "{error:?}"
    );
    let error = submit(&mut runner, &rlp(5)).unwrap_err();
    assert!(
        error.downcast_ref::<UniquenessError>().is_some(),
        "{error:?}"
    );
    // The native nonce 2 passes, and the RLP one after it is 3.
    submit(&mut runner, &native(2)).unwrap();
    submit(&mut runner, &rlp(3)).unwrap();
    // A native replay of nonce 1 is refused too.
    assert!(submit(&mut runner, &native(1)).is_err());
    // The sender of an RLP transaction is the credential's default address.
    let sender = <TestSpec as Spec>::Address::default_for(second.credential());
    assert_eq!(sender, vm);
}

/// The Ethereum hash is the non-malleable hash: the same RLP transaction is one transaction;
/// it is not the SHA-256 the transaction hash is.
#[test]
fn the_hashes_of_an_rlp_transaction() {
    let raw = build(&P::new(Kind::Eip1559), CHAIN_ID, secret(1)).raw;
    let data = authenticate(&baked(&raw));
    assert_eq!(
        data.non_malleable_hash().0,
        alloy_primitives::keccak256(&raw).0
    );
    assert_ne!(data.tx_hash(), data.non_malleable_hash());
}
