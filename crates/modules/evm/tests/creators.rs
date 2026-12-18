//! The creators list and the creation policy (upstream `test_update_contract_creation_policy`).
//!
//! Upstream kept the live allowlist as an unbounded `BTreeSet` inside the config value, and the
//! `contract_creation_allowlist` state item was dead (U20): here a state map and a policy value;
//! a call changes at most 32 + 32 entries.

mod common;

use common::*;
use selendra_evm::{CallMessage, CreationPolicy, EvmConfig, EvmError, PrecompileSet};
use selendra_interface::common::SafeVec;
use selendra_primitives::EthereumAddress;

fn list(addresses: &[EthereumAddress]) -> SafeVec<EthereumAddress, 32> {
    SafeVec::try_from(addresses.to_vec()).unwrap()
}

fn update(add: &[EthereumAddress], remove: &[EthereumAddress]) -> CallMessage {
    CallMessage::UpdateCreators {
        add: list(add),
        remove: list(remove),
    }
}

fn policy(runner: &mut Runner) -> CreationPolicy {
    runner
        .query(|rt, state| rt.evm.config(state))
        .unwrap()
        .creation_policy
}

#[test]
fn add_and_remove_are_idempotent() {
    let mut runner = runner();
    call(&mut runner, A, update(&[eth(1), eth(2)], &[])).expect_committed();
    assert!(is_creator(&mut runner, eth(1)));
    assert!(is_creator(&mut runner, eth(2)));
    // Adding again, and removing one that is not there, change nothing and succeed.
    call(&mut runner, A, update(&[eth(1)], &[eth(9)])).expect_committed();
    assert!(is_creator(&mut runner, eth(1)));
    assert!(!is_creator(&mut runner, eth(9)));
    call(&mut runner, A, update(&[eth(3)], &[eth(1)])).expect_committed();
    assert!(!is_creator(&mut runner, eth(1)));
    assert!(is_creator(&mut runner, eth(2)));
    assert!(is_creator(&mut runner, eth(3)));
    // An empty update is a no-op that succeeds.
    call(&mut runner, A, update(&[], &[])).expect_committed();
    assert!(is_creator(&mut runner, eth(2)));
}

#[test]
fn only_the_admin_changes_anything() {
    let mut runner = runner();
    for message in [
        update(&[eth(1)], &[]),
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Allowlist,
        },
    ] {
        let result = call(&mut runner, U, message);
        assert_rejected(
            &result,
            EvmError::NotAdmin {
                sender: addr(U).to_string(),
            },
        );
    }
    assert!(!is_creator(&mut runner, eth(1)));
    assert_eq!(policy(&mut runner), CreationPolicy::Everyone);
}

/// An address in both lists is refused, and nothing is written (not even the other entries).
#[test]
fn an_address_in_both_lists_is_refused_and_nothing_is_written() {
    let mut runner = runner();
    call(&mut runner, A, update(&[eth(5)], &[])).expect_committed();
    let result = call(&mut runner, A, update(&[eth(1), eth(2)], &[eth(5), eth(2)]));
    assert_rejected(&result, EvmError::CreatorInBothLists { address: eth(2) });
    assert!(!is_creator(&mut runner, eth(1)));
    assert!(!is_creator(&mut runner, eth(2)));
    // The entry the call would have removed is still there.
    assert!(is_creator(&mut runner, eth(5)));
}

/// 32 entries are accepted; 33 are refused when the message is decoded, before the module sees it.
#[test]
fn thirty_three_entries_are_refused_at_decode() {
    let many = |n: u8| (0..n).map(|b| eth(b + 1)).collect::<Vec<_>>();
    let mut runner = runner();
    call(&mut runner, A, update(&many(32), &[])).expect_committed();
    assert!(is_creator(&mut runner, eth(32)));
    assert!(SafeVec::<EthereumAddress, 32>::try_from(many(33)).is_err());

    let mut bytes = vec![5u8];
    bytes.extend(33u32.to_le_bytes());
    for b in 0..33u8 {
        bytes.extend([b; 20]);
    }
    bytes.extend(0u32.to_le_bytes());
    assert!(borsh::from_slice::<CallMessage>(&bytes).is_err());
    // JSON: the same.
    let json = |n: usize| {
        let addresses: Vec<String> = (0..n).map(|b| format!("0x{:040x}", b + 1)).collect();
        format!(
            r#"{{"update_creators":{{"add":{},"remove":[]}}}}"#,
            serde_json::to_string(&addresses).unwrap()
        )
    };
    assert!(serde_json::from_str::<CallMessage>(&json(32)).is_ok());
    assert!(serde_json::from_str::<CallMessage>(&json(33)).is_err());
}

/// The JSON of a call accepts an EIP-55 address and an all-lowercase one, and refuses a bad
/// checksum (closing the TODO note on `ContractCreationPolicyUpdate::Allowlist`).
#[test]
fn eip55_and_lowercase_json_are_accepted_and_a_bad_checksum_is_refused() {
    // The EIP-55 test vector from the EIP.
    let checksummed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let call_json = |address: &str| format!(r#"{{"set_coinbase":{{"coinbase":"{address}"}}}}"#);
    let expected = {
        let message = serde_json::from_str::<CallMessage>(&call_json(checksummed)).unwrap();
        let CallMessage::SetCoinbase { coinbase } = message else {
            panic!("not a SetCoinbase")
        };
        coinbase
    };
    let CallMessage::SetCoinbase { coinbase } =
        serde_json::from_str::<CallMessage>(&call_json(&checksummed.to_lowercase())).unwrap()
    else {
        panic!("not a SetCoinbase")
    };
    assert_eq!(coinbase, expected);
    // One letter's case flipped: the checksum no longer matches.
    let bad = checksummed.replace("5aAeb", "5AAeb");
    assert!(serde_json::from_str::<CallMessage>(&call_json(&bad)).is_err());
    // The same through the list of an `update_creators`.
    let update_json = format!(
        r#"{{"update_creators":{{"add":["{checksummed}","{}"],"remove":[]}}}}"#,
        checksummed.to_lowercase()
    );
    assert!(serde_json::from_str::<CallMessage>(&update_json).is_ok());
    assert!(serde_json::from_str::<CallMessage>(&update_json.replace(checksummed, &bad)).is_err());
}

/// Switching to `Everyone` keeps the entries; switching back to `Allowlist` reinstates them.
#[test]
fn everyone_to_allowlist_keeps_old_entries() {
    let mut runner = runner();
    assert_eq!(policy(&mut runner), CreationPolicy::Everyone);
    call(&mut runner, A, update(&[eth(1)], &[])).expect_committed();
    call(
        &mut runner,
        A,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Allowlist,
        },
    )
    .expect_committed();
    assert_eq!(policy(&mut runner), CreationPolicy::Allowlist);
    call(
        &mut runner,
        A,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Everyone,
        },
    )
    .expect_committed();
    assert_eq!(policy(&mut runner), CreationPolicy::Everyone);
    // Setting the same policy again is fine.
    call(
        &mut runner,
        A,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Everyone,
        },
    )
    .expect_committed();
    // Still on the list, and the other settings did not change.
    assert!(is_creator(&mut runner, eth(1)));
    assert_eq!(
        runner.query(|rt, state| rt.evm.config(state)).unwrap(),
        EvmConfig {
            coinbase: EthereumAddress::new([0; 20]),
            max_code_size: 24_576,
            creation_policy: CreationPolicy::Everyone,
            precompiles: PrecompileSet::EMPTY,
        }
    );
}

#[test]
fn the_calls_emit_events() {
    #[cfg(feature = "native")]
    {
        use selendra_evm::Event;
        let mut runner = runner();
        let result = call(&mut runner, A, update(&[eth(1), eth(2)], &[eth(3)])).expect_committed();
        assert_eq!(
            result.events_of::<Event>(),
            vec![&Event::CreatorsUpdated {
                added: list(&[eth(1), eth(2)]),
                removed: list(&[eth(3)]),
            }]
        );
        let result = call(
            &mut runner,
            A,
            CallMessage::SetCreationPolicy {
                policy: CreationPolicy::Allowlist,
            },
        )
        .expect_committed();
        assert_eq!(
            result.events_of::<Event>(),
            vec![&Event::CreationPolicySet {
                policy: CreationPolicy::Allowlist
            }]
        );
    }
}

/// Regression (P7-23): the creation policy is part of the block's snapshot. `SetCreationPolicy`
/// in block `h` leaves `block_env.creation_policy` unchanged in `h` and changes it in `h + 1`.
/// (The creators list is live: `UpdateCreators` applies at once.)
#[test]
fn the_policy_is_snapshotted_in_the_block_environment() {
    let mut runner = runner();
    assert_eq!(env(&mut runner).creation_policy, CreationPolicy::Everyone);
    call(
        &mut runner,
        A,
        CallMessage::SetCreationPolicy {
            policy: CreationPolicy::Allowlist,
        },
    )
    .expect_committed();
    assert_eq!(policy(&mut runner), CreationPolicy::Allowlist);
    assert_eq!(env(&mut runner).creation_policy, CreationPolicy::Everyone);
    runner.next_block();
    assert_eq!(env(&mut runner).creation_policy, CreationPolicy::Allowlist);
}
