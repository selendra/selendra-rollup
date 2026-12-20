//! The module's genesis: what is written, and every rule it refuses.
//!
//! Upstream (`sov-evm` `tests/integration/genesis.rs`): `test_genesis_data`, `test_genesis_cfg`
//! and `test_genesis_block` map to the first three tests here. `test_empty_spec_defaults_to_cancun`
//! and `test_cfg_missing_specs` do not apply: the fork is one required value, not a list of
//! `(height, SpecId)` pairs with defaults.

mod common;

use common::*;
use selendra_evm::{
    CreationPolicy, EMPTY_TRIE_ROOT, EvmAccount, EvmConfig, EvmFork, EvmGenesisConfig, EvmHash,
    GenesisStorage, KECCAK_EMPTY, MAX_CHAIN_ID, MAX_CODE_BYTES, MAX_GENESIS_ACCOUNTS,
    MAX_GENESIS_CREATORS, MAX_GENESIS_STORAGE_SLOTS, PrecompileSet, SelendraPrecompile, Word,
};
use selendra_modules_api::test_utils::TestRunner;
use selendra_primitives::EthereumAddress;

fn config_with_accounts() -> EvmGenesisConfig {
    let mut config = evm_config();
    config.coinbase = eth(0xcc);
    config.max_code_size = 30_000;
    config.creation_policy = CreationPolicy::Allowlist;
    config.creators = vec![eth(0x22), eth(0x11)];
    let mut first = predeploy(eth(0xa2), code(1));
    first.nonce = 5;
    first.storage = GenesisStorage(vec![(word(2), word(9)), (word(1), word(8))]);
    // The same code as the second predeploy: stored once.
    let mut second = predeploy(eth(0xa1), code(1));
    second.storage = GenesisStorage(vec![(word(7), word(6))]);
    config.accounts = vec![first, second, predeploy(eth(0xa3), code(3))];
    config
}

/// Upstream `test_genesis_data` and `test_genesis_cfg`: every item is written as configured, the
/// code hash is computed from the code (U18), and the code is shared by two predeploys.
#[test]
fn genesis_writes_every_item_as_configured() {
    let mut runner = runner_with(config_with_accounts());
    runner.query(|rt, state| {
        assert_eq!(rt.evm.chain_id(state).unwrap(), 1961);
        assert_eq!(rt.evm.fork_at(at(1), state).unwrap(), EvmFork::Prague);
        assert_eq!(
            rt.evm.fork_at(at(u64::MAX), state).unwrap(),
            EvmFork::Prague
        );
        assert_eq!(rt.evm.pending_fork(at(1), state).unwrap(), None);
        assert_eq!(
            rt.evm.config(state).unwrap(),
            EvmConfig {
                coinbase: eth(0xcc),
                max_code_size: 30_000,
                creation_policy: CreationPolicy::Allowlist,
                precompiles: PrecompileSet::EMPTY,
            }
        );
        assert!(rt.evm.is_creator(&eth(0x11), state).unwrap());
        assert!(rt.evm.is_creator(&eth(0x22), state).unwrap());
        assert!(!rt.evm.is_creator(&eth(0x33), state).unwrap());

        // The code hash is the keccak-256 of the code (U18), not a config value.
        let hash1 = code(1).code_hash();
        assert_eq!(hash1, EvmHash::keccak256(code(1).as_bytes()));
        assert_eq!(
            rt.evm.account(&eth(0xa2), state).unwrap(),
            Some(EvmAccount {
                nonce: 5,
                code_hash: hash1
            })
        );
        assert_eq!(
            rt.evm.account(&eth(0xa1), state).unwrap(),
            Some(EvmAccount {
                nonce: 1,
                code_hash: hash1
            })
        );
        assert_eq!(
            rt.evm
                .account(&eth(0xa3), state)
                .unwrap()
                .unwrap()
                .code_hash,
            code(3).code_hash()
        );
        assert_eq!(rt.evm.account(&eth(0x99), state).unwrap(), None);
        assert_ne!(hash1, KECCAK_EMPTY);

        // Two predeploys share one code entry.
        assert_eq!(rt.evm.code(&hash1, state).unwrap(), Some(code(1)));
        assert_eq!(
            rt.evm.code(&code(3).code_hash(), state).unwrap(),
            Some(code(3))
        );
        assert_eq!(rt.evm.code(&KECCAK_EMPTY, state).unwrap(), None);

        // Storage is readable; an unset slot reads zero.
        assert_eq!(
            rt.evm.storage_at(&eth(0xa2), &word(1), state).unwrap(),
            word(8)
        );
        assert_eq!(
            rt.evm.storage_at(&eth(0xa2), &word(2), state).unwrap(),
            word(9)
        );
        assert_eq!(
            rt.evm.storage_at(&eth(0xa1), &word(7), state).unwrap(),
            word(6)
        );
        assert_eq!(
            rt.evm.storage_at(&eth(0xa1), &word(1), state).unwrap(),
            Word::ZERO
        );
        assert_eq!(
            rt.evm.storage_at(&eth(0xa3), &word(1), state).unwrap(),
            Word::ZERO
        );
    });
}

/// Upstream `test_genesis_block`: header 0 has the empty-trie roots, a zero bloom, the chain info's
/// time and base fee (through the ratio), the gas limit from `fee_params`, and the coinbase. At
/// block 1 it is sealed with the genesis user root.
#[test]
fn genesis_header() {
    let mut config = evm_config();
    config.coinbase = eth(0xcc);
    let mut runner = runner_with(config);
    let root = runner.root();
    let header = head(&mut runner);
    // Block 1's begin hook sealed block 0: only the state root and the hash differ from the
    // genesis header.
    let user_root = {
        use selendra_state::{ProvableNamespace, StateRoot};
        root.namespace_root(ProvableNamespace::User)
    };
    assert_eq!(header.state_root, EvmHash::from_bytes(user_root));
    assert_eq!(header.parent_hash, EvmHash::default());
    assert_eq!(header.coinbase, eth(0xcc));
    assert_eq!(header.transactions_root, EMPTY_TRIE_ROOT);
    assert_eq!(header.receipts_root, EMPTY_TRIE_ROOT);
    assert_eq!(header.logs_bloom, [0; 256]);
    assert_eq!(header.number, 0);
    assert_eq!(header.gas_limit, 100_000_000_000);
    assert_eq!(header.gas_used, 0);
    assert_eq!(header.timestamp, 1000);
    assert_eq!(header.prevrandao, EvmHash::default());
    // Base fee [3, 5] through the ratio [1, 1].
    assert_eq!(header.base_fee, 8);
    assert_eq!(block_hash(&mut runner, 0), Some(header.hash()));
}

fn rejects(config: EvmGenesisConfig, rule: &str) {
    let error = TestRunner::new(Rt::<S>::default(), &config_with(config)).unwrap_err();
    let text = format!("{error}");
    assert!(text.contains(rule), "expected `{rule}` in `{text}`");
}

#[test]
fn chain_id_bounds() {
    for id in [0, MAX_CHAIN_ID + 1, u64::MAX] {
        let mut config = evm_config();
        config.chain_id = id;
        rejects(config, "chain ID");
    }
    for id in [1, MAX_CHAIN_ID] {
        let mut config = evm_config();
        config.chain_id = id;
        let mut runner = runner_with(config);
        assert_eq!(
            runner.query(|rt, state| rt.evm.chain_id(state)).unwrap(),
            id
        );
    }
}

#[test]
fn code_size_limit_bounds() {
    for bytes in [0, 24_575, 131_073, u32::MAX] {
        let mut config = evm_config();
        config.max_code_size = bytes;
        rejects(config, "code size limit");
    }
    for bytes in [24_576, 131_072] {
        let mut config = evm_config();
        config.max_code_size = bytes;
        runner_with(config);
    }
    // The upper bound is `Code`'s cap.
    assert_eq!(selendra_evm::MAX_CODE_SIZE_LIMIT as usize, MAX_CODE_BYTES);
}

#[test]
fn code_larger_than_the_limit_is_refused() {
    let mut config = evm_config();
    let mut bytes = vec![0u8; 24_577];
    bytes[0] = 0x60;
    let mut account = predeploy(eth(0xa1), selendra_evm::Code::new(bytes.clone()).unwrap());
    config.accounts = vec![account.clone()];
    rejects(config.clone(), "larger than the code size limit");
    // At the limit it is accepted, and so under a raised limit.
    bytes.pop();
    account.code = selendra_evm::Code::new(bytes).unwrap();
    config.accounts = vec![account];
    runner_with(config);
}

#[test]
fn too_many_creators_accounts_and_slots() {
    let creator = |n: usize| {
        EthereumAddress::new({
            let mut b = [1u8; 20];
            b[..8].copy_from_slice(&(n as u64).to_be_bytes());
            b
        })
    };
    let mut config = evm_config();
    config.creators = (0..=MAX_GENESIS_CREATORS).map(creator).collect();
    rejects(config.clone(), "creators");
    config.creators.pop();
    runner_with(config);

    let account = |n: usize| predeploy(creator(n), code(1));
    let mut config = evm_config();
    config.accounts = (0..=MAX_GENESIS_ACCOUNTS).map(account).collect();
    rejects(config.clone(), "predeployed accounts");
    config.accounts.pop();
    runner_with(config);

    // 65,537 slots over several accounts.
    let slots = |count: usize, from: usize| {
        GenesisStorage(
            (from..from + count)
                .map(|n| {
                    let mut slot = [0u8; 32];
                    slot[24..].copy_from_slice(&(n as u64).to_be_bytes());
                    (Word::from_be_bytes(slot), word(1))
                })
                .collect(),
        )
    };
    let mut config = evm_config();
    let mut first = account(1);
    first.storage = slots(MAX_GENESIS_STORAGE_SLOTS, 0);
    let mut second = account(2);
    second.storage = slots(1, 0);
    config.accounts = vec![first.clone(), second.clone()];
    rejects(config.clone(), "storage slots");
    // Exactly the maximum, in one account.
    config.accounts = vec![first];
    runner_with(config);
}

#[test]
fn duplicates_are_refused() {
    let mut config = evm_config();
    config.creators = vec![eth(1), eth(2), eth(1)];
    rejects(config, "duplicate creator");

    let mut config = evm_config();
    config.accounts = vec![predeploy(eth(0xa1), code(1)), predeploy(eth(0xa1), code(2))];
    rejects(config, "duplicate predeployed address");

    let mut config = evm_config();
    let mut account = predeploy(eth(0xa1), code(1));
    account.storage = GenesisStorage(vec![(word(1), word(2)), (word(1), word(3))]);
    config.accounts = vec![account];
    rejects(config, "duplicate storage slot");
}

/// Zero means absent: a zero value is refused, so state stays canonical.
#[test]
fn zero_storage_value_is_refused() {
    let mut config = evm_config();
    let mut account = predeploy(eth(0xa1), code(1));
    account.storage = GenesisStorage(vec![(word(1), Word::ZERO)]);
    config.accounts = vec![account];
    rejects(config, "zero value");
}

#[test]
fn reserved_addresses_are_refused() {
    for n in [0u16, 1, 9, 0x0100, 0xffff] {
        let mut config = evm_config();
        config.accounts = vec![predeploy(low_eth(n), code(1))];
        rejects(config, "reserved range");
    }
    // Selendra's precompile range `0x…01_0000` to `0x…ff_ffff` is reserved too (S8, M1): the
    // first 17 bytes zero.
    for tail in [
        [1u8, 0, 0],
        [0, 0xff, 0xff],
        [0xff, 0xff, 0xff],
        [0x7f, 0, 1],
    ] {
        let mut bytes = [0u8; 20];
        bytes[17..].copy_from_slice(&tail);
        let mut config = evm_config();
        config.accounts = vec![predeploy(EthereumAddress::new(bytes), code(1))];
        rejects(config, "reserved range");
    }
    // `0x…01_00_0000` is the first address outside the range.
    let mut bytes = [0u8; 20];
    bytes[16] = 1;
    let mut config = evm_config();
    config.accounts = vec![predeploy(EthereumAddress::new(bytes), code(1))];
    runner_with(config);
}

#[test]
fn nonce_u64_max_is_refused() {
    let mut config = evm_config();
    let mut account = predeploy(eth(0xa1), code(1));
    account.nonce = u64::MAX;
    config.accounts = vec![account.clone()];
    rejects(config.clone(), "nonce");
    account.nonce = u64::MAX - 1;
    config.accounts = vec![account];
    runner_with(config);
}

/// Genesis writes nothing before it has validated everything (U17): a rejected genesis leaves no
/// trace, and the error names the rule. (The runner drops the storage on error, so this checks
/// the validation also runs standalone, in memory.)
#[test]
fn validate_runs_in_memory() {
    assert!(evm_config().validate().is_ok());
    let mut config = evm_config();
    config.chain_id = 0;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("chain ID")
    );
}

#[test]
fn genesis_json() {
    let json = format!(
        r#"{{"chain_id":1961,"fork":"prague","coinbase":"0x{z}","max_code_size":24576,"creation_policy":"everyone","precompiles":["bank_balance"],"creators":[],"accounts":[{{"address":"0x{a}","nonce":1,"code":"0x600060005ff3","storage":{{"0x{s1}":"0x{s2}"}}}}]}}"#,
        z = "00".repeat(20),
        a = "a1".repeat(20),
        s1 = "00".repeat(32),
        s2 = "00".repeat(31) + "09",
    );
    let config: EvmGenesisConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(config.accounts[0].storage.0.len(), 1);
    let again = serde_json::to_string(&config).unwrap();
    assert_eq!(
        serde_json::from_str::<EvmGenesisConfig>(&again).unwrap(),
        config
    );
    assert_eq!(
        config.precompiles,
        PrecompileSet::EMPTY.with(SelendraPrecompile::BankBalance, true)
    );
    // `precompiles` is required (`[]` for none); an unknown name, a duplicate and the map form
    // are refused.
    let without = json.replace(r#""precompiles":["bank_balance"],"#, "");
    assert!(serde_json::from_str::<EvmGenesisConfig>(&without).is_err());
    let none = json.replace(r#"["bank_balance"]"#, "[]");
    assert!(
        serde_json::from_str::<EvmGenesisConfig>(&none)
            .unwrap()
            .precompiles
            .is_empty()
    );
    for bad in [
        r#"["other"]"#,
        r#"["bank_balance","bank_balance"]"#,
        r#"[{"bank_balance":null}]"#,
        r#""bank_balance""#,
        "null",
    ] {
        let json = json.replace(r#"["bank_balance"]"#, bad);
        assert!(
            serde_json::from_str::<EvmGenesisConfig>(&json).is_err(),
            "{bad}"
        );
    }
    // Unknown fields, a missing field, and a duplicate storage key are refused.
    assert!(
        serde_json::from_str::<EvmGenesisConfig>(
            &json.replace("\"chain_id\"", "\"x\":1,\"chain_id\"")
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EvmGenesisConfig>(&json.replace("\"chain_id\":1961,", "")).is_err()
    );
    let slot = format!(r#""0x{}":"0x{}""#, "00".repeat(32), "00".repeat(31) + "09");
    let duplicated = json.replace(&slot, &format!("{slot},{slot}"));
    let error = serde_json::from_str::<EvmGenesisConfig>(&duplicated).unwrap_err();
    assert!(
        error.to_string().contains("duplicate storage slot"),
        "{error}"
    );
    // A predeploy with an empty code or a code starting with 0xEF does not decode.
    assert!(
        serde_json::from_str::<EvmGenesisConfig>(&json.replace("0x600060005ff3", "0x")).is_err()
    );
    assert!(
        serde_json::from_str::<EvmGenesisConfig>(&json.replace("0x600060005ff3", "0xef00"))
            .is_err()
    );
}

/// P7-69: the gas genesis uses is the same in the node build and the zk guest build. Block 0's
/// record used to be written natively through the metered genesis accessor, which charged the
/// node ~488 gas per dimension more than the guest.
#[test]
fn genesis_gas_is_the_same_in_every_build() {
    use selendra_modules_api::GasUnit;

    let runner = runner_with(config_with_accounts());
    assert_eq!(runner.genesis_gas_used(), GasUnit::from([18_145, 18_145]));
}
