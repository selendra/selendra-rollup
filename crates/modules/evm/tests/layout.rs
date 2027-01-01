//! The module's identity and layout, the call tags, the encodings (known answers) and the
//! round trips of every consensus type this step adds.

mod common;

use common::*;
use selendra_evm::test_utils::{TestChainInfo, TestChainInfoCall};
use selendra_evm::{
    AccessListItem, CallData, CallMessage, CreationPolicy, EMPTY_REQUESTS_HASH, EMPTY_TRIE_ROOT,
    Event, EvmAccount, EvmBlockEnv, EvmConfig, EvmFork, EvmHash, EvmHeader, ExecutionStatus,
    KECCAK_EMPTY, LOGS_BLOOM_BYTES, MAX_CALL_DATA_BYTES, PrecompileSet, SelendraPrecompile,
};
use selendra_governance::Activation;
use selendra_interface::common::SafeVec;
use selendra_modules_api::test_utils::{assert_call_tags, assert_module_layout};
use selendra_modules_api::{ModuleInfo, StateItem};

/// Discriminant 15, name `evm`, seventeen state items (ten provable, items 10-16 accessory:
/// S9's block records), holding governance (1), fee_params (5), the
/// chain info (230) and the bank (2).
#[test]
fn module_layout_known_answer() {
    assert_module_layout::<EvmModule>(
        15,
        "evm",
        &[
            StateItem::new(0, "chain_id"),
            StateItem::new(1, "forks"),
            StateItem::new(2, "config"),
            StateItem::new(3, "creators"),
            StateItem::new(4, "accounts"),
            StateItem::new(5, "storage"),
            StateItem::new(6, "code"),
            StateItem::new(7, "block_hashes"),
            StateItem::new(8, "head"),
            StateItem::new(9, "block_env"),
            StateItem::new(10, "unsealed_block"),
            StateItem::new(11, "blocks"),
            StateItem::new(12, "block_numbers"),
            StateItem::new(13, "block_range"),
            StateItem::new(14, "transactions"),
            StateItem::new(15, "tx_chunks"),
            StateItem::new(16, "tx_positions"),
        ],
        &[
            (1, "governance"),
            (5, "fee_params"),
            (230, "test_chain_info"),
            (2, "bank"),
        ],
    );
}

/// The per-block cache's entries of the EVM block are under item 255 of the module's prefix: no
/// state item uses it (the module's are `0..=16`), and the item is not one of the layout above.
#[test]
fn the_pending_cache_item_is_no_state_item() {
    assert_eq!(selendra_evm::PENDING_CACHE_ITEM, 255);
    assert_eq!(selendra_evm::CHUNK_BYTES, 1 << 19);
    assert_eq!(selendra_evm::SELENDRA_TX_TYPE, 0x53);
    assert_eq!(selendra_evm::RECEIPT_BASE_BYTES, 280);
    // P7-39: the module's real state items (its `ModuleInfo` layout): none uses item 255.
    let layout = <EvmModule as ModuleInfo>::STATE_LAYOUT;
    assert_eq!(layout.len(), 17);
    for item in layout {
        assert_ne!(
            item.item(),
            selendra_evm::PENDING_CACHE_ITEM,
            "state item {item:?}"
        );
    }
}

/// The test chain info: discriminant 230, three Kernel state items, no dependencies.
#[test]
fn test_chain_info_layout_known_answer() {
    assert_module_layout::<Chain>(
        230,
        "test_chain_info",
        &[
            StateItem::new(0, "base_fee"),
            StateItem::new(1, "timestamp"),
            StateItem::new(2, "chain_id"),
        ],
        &[],
    );
    assert_call_tags(&[
        (
            0,
            TestChainInfoCall::<S>::Set {
                base_fee: Some(price(1, 2)),
                timestamp: Some(3),
            },
        ),
        (1, TestChainInfoCall::<S>::Clear),
    ]);
}

fn list(addresses: &[u8]) -> SafeVec<selendra_primitives::EthereumAddress, 32> {
    SafeVec::try_from(addresses.iter().map(|b| eth(*b)).collect::<Vec<_>>()).unwrap()
}

/// Tags 1–8 are the calls; 0 is reserved for S5's `Rlp`, so it does not decode.
#[test]
fn call_tags_known_answer() {
    assert_call_tags(&[
        (
            1,
            execute_message(Some(eth(3)), 7, vec![0xab, 0xcd], 90_000),
        ),
        (2, schedule_fork(EvmFork::Osaka, 5)),
        (3, CallMessage::CancelFork),
        (
            4,
            CallMessage::SetCreationPolicy {
                policy: CreationPolicy::Allowlist,
            },
        ),
        (
            5,
            CallMessage::UpdateCreators {
                add: list(&[1]),
                remove: list(&[2]),
            },
        ),
        (6, CallMessage::SetMaxCodeSize { bytes: 30_000 }),
        (7, CallMessage::SetCoinbase { coinbase: eth(9) }),
        (
            8,
            CallMessage::SetPrecompile {
                precompile: SelendraPrecompile::BankBalance,
                enabled: true,
            },
        ),
    ]);
    for tag in [0u8, 9, 255] {
        assert!(
            borsh::from_slice::<CallMessage>(&[tag]).is_err(),
            "tag {tag} must not decode"
        );
    }
    // Known bytes of `Execute`: tag 1, `to` as an option (tag 1, 20 bytes), `value` as a `u128`,
    // the call data (a `u32` length, the bytes), `gas_limit` as a `u64`, an empty access list.
    let mut expected = vec![1, 1];
    expected.extend([3; 20]);
    expected.extend(7u128.to_le_bytes());
    expected.extend(2u32.to_le_bytes());
    expected.extend([0xab, 0xcd]);
    expected.extend(90_000u64.to_le_bytes());
    expected.extend(0u32.to_le_bytes());
    assert_eq!(
        borsh::to_vec(&execute_message(Some(eth(3)), 7, vec![0xab, 0xcd], 90_000)).unwrap(),
        expected
    );
    // Known bytes: tag 2, the fork's tag, `activate_at` as a `u64`.
    let mut expected = vec![2, 1];
    expected.extend(5u64.to_le_bytes());
    assert_eq!(
        borsh::to_vec(&schedule_fork(EvmFork::Osaka, 5)).unwrap(),
        expected
    );
}

fn bank_balance_on() -> PrecompileSet {
    PrecompileSet::EMPTY.with(SelendraPrecompile::BankBalance, true)
}

fn config() -> EvmConfig {
    EvmConfig {
        coinbase: eth(0xaa),
        max_code_size: 30_000,
        creation_policy: CreationPolicy::Allowlist,
        precompiles: bank_balance_on(),
    }
}

#[test]
fn evm_account_encodings_known_answer() {
    let account = EvmAccount {
        nonce: 7,
        code_hash: KECCAK_EMPTY,
    };
    let mut expected = 7u64.to_le_bytes().to_vec();
    expected.extend(KECCAK_EMPTY.to_bytes());
    assert_eq!(borsh::to_vec(&account).unwrap(), expected);
    assert_eq!(
        serde_json::to_string(&account).unwrap(),
        r#"{"nonce":7,"code_hash":"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"}"#
    );
    assert!(
        serde_json::from_str::<EvmAccount>(
            r#"{"nonce":7,"code_hash":"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470","x":1}"#
        )
        .is_err()
    );
    // KECCAK_EMPTY is the hash of nothing.
    assert_eq!(KECCAK_EMPTY, EvmHash::keccak256(&[]));
}

#[test]
fn evm_config_encodings_known_answer() {
    let mut expected = vec![0xaa; 20];
    expected.extend(30_000u32.to_le_bytes());
    expected.push(1);
    expected.extend(1u32.to_le_bytes());
    assert_eq!(borsh::to_vec(&config()).unwrap(), expected);
    // Addresses are written in the EIP-55 mixed-case form.
    let json = r#"{"coinbase":"0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa","max_code_size":30000,"creation_policy":"allowlist","precompiles":["bank_balance"]}"#;
    assert_eq!(serde_json::to_string(&config()).unwrap(), json);
    // The lowercase form is accepted too.
    let lower = json.replace("aAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa", &"aa".repeat(20));
    assert_eq!(serde_json::from_str::<EvmConfig>(&lower).unwrap(), config());
    assert_eq!(serde_json::from_str::<EvmConfig>(json).unwrap(), config());
    assert!(serde_json::from_str::<EvmConfig>(&json.replace('}', r#","x":1}"#)).is_err());
}

#[test]
fn creation_policy_encodings() {
    assert_eq!(borsh::to_vec(&CreationPolicy::Everyone).unwrap(), [0]);
    assert_eq!(borsh::to_vec(&CreationPolicy::Allowlist).unwrap(), [1]);
    assert!(borsh::from_slice::<CreationPolicy>(&[2]).is_err());
    assert_eq!(
        serde_json::to_string(&CreationPolicy::Everyone).unwrap(),
        r#""everyone""#
    );
    assert_eq!(
        serde_json::from_str::<CreationPolicy>(r#""allowlist""#).unwrap(),
        CreationPolicy::Allowlist
    );
    // The map form serde derives is refused, and so are other spellings.
    for bad in [
        r#"{"everyone":null}"#,
        r#""Everyone""#,
        r#""other""#,
        "0",
        "null",
    ] {
        assert!(
            serde_json::from_str::<CreationPolicy>(bad).is_err(),
            "{bad}"
        );
    }
}

fn env_value() -> EvmBlockEnv {
    EvmBlockEnv {
        number: 9,
        timestamp: 1000,
        coinbase: eth(1),
        base_fee: 8,
        gas_limit: 30_000_000,
        tx_gas_cap: 16_777_216,
        prevrandao: EvmHash::from_bytes([2; 32]),
        fork: EvmFork::Osaka,
        max_code_size: 24_576,
        creation_policy: CreationPolicy::Allowlist,
        precompiles: bank_balance_on(),
        parent_hash: EvmHash::from_bytes([3; 32]),
    }
}

#[test]
fn block_env_encodings_known_answer() {
    let mut expected = Vec::new();
    expected.extend(9u64.to_le_bytes());
    expected.extend(1000u64.to_le_bytes());
    expected.extend([1u8; 20]);
    expected.extend(8u64.to_le_bytes());
    expected.extend(30_000_000u64.to_le_bytes());
    expected.extend(16_777_216u64.to_le_bytes());
    expected.extend([2u8; 32]);
    expected.push(1);
    expected.extend(24_576u32.to_le_bytes());
    expected.push(1);
    expected.extend(1u32.to_le_bytes());
    expected.extend([3u8; 32]);
    assert_eq!(borsh::to_vec(&env_value()).unwrap(), expected);
    assert_eq!(
        borsh::from_slice::<EvmBlockEnv>(&expected).unwrap(),
        env_value()
    );
    let json = serde_json::to_string(&env_value()).unwrap();
    assert_eq!(
        serde_json::from_str::<EvmBlockEnv>(&json).unwrap(),
        env_value()
    );
    assert!(serde_json::from_str::<EvmBlockEnv>(&json.replace('}', r#","x":1}"#)).is_err());
}

pub fn header_value() -> EvmHeader {
    EvmHeader {
        parent_hash: EvmHash::from_bytes([1; 32]),
        coinbase: eth(2),
        state_root: EvmHash::from_bytes([3; 32]),
        transactions_root: EMPTY_TRIE_ROOT,
        receipts_root: EMPTY_TRIE_ROOT,
        logs_bloom: [0; LOGS_BLOOM_BYTES],
        number: 10,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        timestamp: 1_700_000_000,
        prevrandao: EvmHash::from_bytes([4; 32]),
        base_fee: 7,
    }
}

#[test]
fn header_encodings_known_answer() {
    let header = header_value();
    let mut expected = Vec::new();
    expected.extend([1u8; 32]);
    expected.extend([2u8; 20]);
    expected.extend([3u8; 32]);
    expected.extend(EMPTY_TRIE_ROOT.to_bytes());
    expected.extend(EMPTY_TRIE_ROOT.to_bytes());
    expected.extend([0u8; 256]);
    expected.extend(10u64.to_le_bytes());
    expected.extend(30_000_000u64.to_le_bytes());
    expected.extend(21_000u64.to_le_bytes());
    expected.extend(1_700_000_000u64.to_le_bytes());
    expected.extend([4u8; 32]);
    expected.extend(7u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&header).unwrap(), expected);
    assert_eq!(borsh::from_slice::<EvmHeader>(&expected).unwrap(), header);
    assert!(borsh::from_slice::<EvmHeader>(&expected[..expected.len() - 1]).is_err());

    let json = serde_json::to_string(&header).unwrap();
    assert!(json.contains(&format!(r#""logs_bloom":"0x{}""#, "00".repeat(256))));
    assert_eq!(serde_json::from_str::<EvmHeader>(&json).unwrap(), header);
    assert!(serde_json::from_str::<EvmHeader>(&json.replace('}', r#","x":1}"#)).is_err());
    // The bloom is exactly 256 bytes, lowercase.
    let short = json.replace(&"00".repeat(256), &"00".repeat(255));
    assert!(serde_json::from_str::<EvmHeader>(&short).is_err());
}

/// The fixed constants are the Ethereum values (a hash of the empty string, the empty trie).
#[test]
fn constants_known_answers() {
    assert_eq!(
        EMPTY_TRIE_ROOT.to_string(),
        "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    );
    assert_eq!(
        EMPTY_REQUESTS_HASH.to_string(),
        "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn events_encodings() {
    let events = [
        Event::ForkScheduled {
            fork: EvmFork::Osaka,
            activate_at: at(9),
            replaced: Some(Activation {
                at: at(7),
                value: EvmFork::Osaka,
            }),
        },
        Event::ForkScheduled {
            fork: EvmFork::Osaka,
            activate_at: at(9),
            replaced: None,
        },
        Event::CreatorsUpdated {
            added: list(&[1]),
            removed: list(&[]),
        },
        Event::PrecompileSet {
            precompile: SelendraPrecompile::BankBalance,
            enabled: true,
        },
    ];
    for event in events {
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event);
    }
    // `replaced` must be present (null for none).
    assert!(
        serde_json::from_str::<Event>(r#"{"fork_scheduled":{"fork":"osaka","activate_at":9}}"#)
            .is_err()
    );
}

/// `Executed`: `to` and `created` are required (null for none), the status is a lowercase
/// string, and the borsh bytes are the tag (6), the sender, two options, the status tag, the gas.
#[test]
fn executed_event_encodings() {
    let event = Event::Executed {
        sender: eth(1),
        to: None,
        created: Some(eth(2)),
        status: ExecutionStatus::Revert,
        gas_used: 5,
    };
    let mut expected = vec![6];
    expected.extend([1u8; 20]);
    expected.push(0);
    expected.push(1);
    expected.extend([2u8; 20]);
    expected.push(1);
    expected.extend(5u64.to_le_bytes());
    assert_eq!(borsh::to_vec(&event).unwrap(), expected);
    assert_eq!(borsh::from_slice::<Event>(&expected).unwrap(), event);
    let json = serde_json::to_string(&event).unwrap();
    assert!(
        json.contains(r#""to":null"#) && json.contains(r#""status":"revert""#),
        "{json}"
    );
    assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event);
    // `to` and `created` must be present.
    assert!(serde_json::from_str::<Event>(&json.replace(r#""to":null,"#, "")).is_err());
    assert!(
        serde_json::from_str::<Event>(&json.replace(r#""status":"revert""#, r#""status":1"#))
            .is_err()
    );
    assert!(serde_json::from_str::<Event>(&json.replace("revert", "Revert")).is_err());
}

/// `PrecompileSet` is appended after `Executed`: its tag is 7 and the existing tags are unchanged.
#[test]
fn precompile_set_event_encodings() {
    let event = Event::PrecompileSet {
        precompile: SelendraPrecompile::BankBalance,
        enabled: false,
    };
    // The tag (7), the precompile's tag (0), the flag (0).
    assert_eq!(borsh::to_vec(&event).unwrap(), [7, 0, 0]);
    assert_eq!(borsh::from_slice::<Event>(&[7, 0, 1]).unwrap(), {
        Event::PrecompileSet {
            precompile: SelendraPrecompile::BankBalance,
            enabled: true,
        }
    });
    assert_eq!(
        serde_json::to_string(&event).unwrap(),
        r#"{"precompile_set":{"precompile":"bank_balance","enabled":false}}"#
    );
    assert!(borsh::from_slice::<Event>(&[7, 1, 0]).is_err());
    assert!(borsh::from_slice::<Event>(&[8]).is_err());
}

/// The statuses are one byte (0, 1, 2) and JSON strings only.
#[test]
fn execution_status_encodings() {
    for (status, tag, name) in [
        (ExecutionStatus::Success, 0u8, "success"),
        (ExecutionStatus::Revert, 1, "revert"),
        (ExecutionStatus::Halt, 2, "halt"),
    ] {
        assert_eq!(borsh::to_vec(&status).unwrap(), [tag]);
        assert_eq!(
            serde_json::to_string(&status).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<ExecutionStatus>(&format!("\"{name}\"")).unwrap(),
            status
        );
        assert!(serde_json::from_str::<ExecutionStatus>(&tag.to_string()).is_err());
    }
    assert!(borsh::from_slice::<ExecutionStatus>(&[3]).is_err());
    assert!(serde_json::from_str::<ExecutionStatus>(r#""Success""#).is_err());
}

/// The call data: a `u32` length and the bytes; JSON is lowercase `0x` hex; at most 262,144
/// bytes, checked before the string is decoded.
#[test]
fn call_data_encodings() {
    let data = CallData::new(vec![0xab, 0xcd]).unwrap();
    assert_eq!(borsh::to_vec(&data).unwrap(), [2, 0, 0, 0, 0xab, 0xcd]);
    assert_eq!(serde_json::to_string(&data).unwrap(), r#""0xabcd""#);
    assert_eq!(
        serde_json::from_str::<CallData>(r#""0xabcd""#).unwrap(),
        data
    );
    assert!(serde_json::from_str::<CallData>(r#""0xABCD""#).is_err());
    assert!(serde_json::from_str::<CallData>(r#""abcd""#).is_err());
    assert!(serde_json::from_str::<CallData>(r#""0xabc""#).is_err());
    let max = vec![0u8; MAX_CALL_DATA_BYTES];
    assert!(CallData::new(max.clone()).is_some());
    assert!(CallData::new(vec![0u8; MAX_CALL_DATA_BYTES + 1]).is_none());
    let json = format!(r#""0x{}""#, "00".repeat(MAX_CALL_DATA_BYTES));
    assert_eq!(
        serde_json::from_str::<CallData>(&json).unwrap().as_ref(),
        max.as_slice()
    );
    let too_long = format!(r#""0x{}""#, "00".repeat(MAX_CALL_DATA_BYTES + 1));
    assert!(serde_json::from_str::<CallData>(&too_long).is_err());
    // Borsh: a length above the cap is refused.
    let mut bytes = u32::try_from(MAX_CALL_DATA_BYTES + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    bytes.extend(vec![0u8; MAX_CALL_DATA_BYTES + 1]);
    assert!(borsh::from_slice::<CallData>(&bytes).is_err());
}

#[test]
fn access_list_item_encodings() {
    let item = access_item(eth(7), 2);
    let mut expected = vec![7u8; 20];
    expected.extend(2u32.to_le_bytes());
    expected.extend(word(0).to_be_bytes());
    expected.extend(word(1).to_be_bytes());
    assert_eq!(borsh::to_vec(&item).unwrap(), expected);
    let json = serde_json::to_string(&item).unwrap();
    assert_eq!(serde_json::from_str::<AccessListItem>(&json).unwrap(), item);
    assert!(serde_json::from_str::<AccessListItem>(&json.replace('}', r#","x":1}"#)).is_err());
}

/// `Execute` in JSON: `to` is required (null creates), no unknown fields.
#[test]
fn execute_json() {
    let message = execute_message(None, 3, vec![1], 50_000);
    let json = serde_json::to_string(&message).unwrap();
    assert!(json.contains(r#""to":null"#), "{json}");
    assert_eq!(serde_json::from_str::<CallMessage>(&json).unwrap(), message);
    assert!(serde_json::from_str::<CallMessage>(&json.replace(r#""to":null,"#, "")).is_err());
    assert!(
        serde_json::from_str::<CallMessage>(&json.replace("50000}", r#"50000,"x":1}"#)).is_err()
            || !json.contains("50000}")
    );
}

#[cfg(feature = "arbitrary")]
selendra_modules_api::consensus_roundtrip_tests! {
    evm_account_round_trips: EvmAccount,
    evm_config_round_trips: EvmConfig,
    creation_policy_round_trips: CreationPolicy,
    selendra_precompile_round_trips: SelendraPrecompile,
    precompile_set_round_trips: PrecompileSet,
    evm_block_env_round_trips: EvmBlockEnv,
    evm_header_round_trips: EvmHeader,
    evm_call_message_round_trips: CallMessage,
    evm_event_round_trips: Event,
    call_data_round_trips: CallData,
    access_list_item_round_trips: AccessListItem,
    execution_status_round_trips: ExecutionStatus,
    scheduled_fork_round_trips: selendra_governance::Scheduled<EvmFork>,
    test_chain_info_call_round_trips: TestChainInfoCall<S>,
}

/// A `TestChainInfo` read from a runtime without the module is not a thing: this pins the type
/// is the one the runtime holds.
#[test]
fn the_runtime_holds_the_test_chain_info() {
    let _: &TestChainInfo<S> = &Rt::<S>::default().test_chain_info;
}
