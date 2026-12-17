//! The `Rlp` call (Phase 7 S5): an Ethereum transaction the RLP authenticator authenticated runs
//! through the `Execute` path. Its transaction leaf in the EVM block is the signed bytes, its
//! receipt has the transaction's type (a legacy receipt has none), and its sender, nonce and
//! chain ID are the transaction's.
//!
//! The calls are made by the authenticator itself (`Rlp` has no other way to be made), from
//! transactions built and signed with alloy (`common/eth.rs`). The expected leaves and roots are
//! alloy's (`TxEnvelope`, `ReceiptEnvelope`), not the module's.

mod common;
#[path = "common/eth.rs"]
mod eth;

use alloy_consensus::proofs::ordered_trie_root_encoded;
use alloy_consensus::{Receipt, ReceiptEnvelope, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::Log;
use common::bytecode::*;
use common::{
    EvmModule, Runner, balance, charged, created_by, eth, event_cost, evm_config,
    exec_context_with, exec_runner, executed, head, key, key_address, supply,
};
use eth::{Auth, CHAIN_ID, GWEI, Kind, P, TestCall, build, secret, state_with};
use selendra_evm::{CallMessage, EvmError, ExecutionStatus, VALIDATION_FAILURE_GAS};
use selendra_modules_api::capabilities::TransactionAuthenticator;
use selendra_modules_api::test_utils::{CallResult, context_with};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{Credential, GasArray};
use selendra_primitives::EthereumAddress;

const RICH: u128 = 5_000_000_000_000_000_000_000;
const REVERTER_AT: u8 = 0xa2;
const BOB: u8 = 0x22;

fn config() -> selendra_evm::EvmGenesisConfig {
    let mut config = evm_config();
    config.accounts = vec![common::predeploy(
        eth(REVERTER_AT),
        selendra_evm::Code::new(REVERTER.to_vec()).unwrap(),
    )];
    config
}

fn runner() -> Runner {
    exec_runner(
        config(),
        &[
            (key_address(1), RICH),
            (key_address(2), RICH),
            (eth(BOB), RICH),
        ],
    )
}

/// What the authenticator makes of `raw`: the call, and the credential that signed.
fn authenticated(raw: &[u8]) -> (CallMessage, Credential) {
    authenticated_on(raw, CHAIN_ID)
}

fn authenticated_on(raw: &[u8], chain_id: u64) -> (CallMessage, Credential) {
    let mut state = state_with([u64::MAX; 2]);
    let output = Auth::authenticate(&eth::baked(raw), chain_id, &mut state).unwrap();
    let TestCall::Evm(call) = output.call else {
        panic!("not an EVM call");
    };
    (call, output.auth_data.credential().clone())
}

/// Runs the Ethereum transaction `raw`, as the SDK would after authenticating it.
fn run(runner: &mut Runner, raw: &[u8]) -> CallResult<common::S> {
    let (call, credential) = authenticated(raw);
    let CallMessage::Rlp(tx) = &call else {
        panic!("not an Rlp call");
    };
    let Credential::Secp256k1(signer) = &credential else {
        panic!("not a secp256k1 credential");
    };
    let sender = signer.ethereum_address();
    let context = exec_context_with(sender, credential, UniquenessData::Nonce(tx.nonce()));
    runner.call_module::<EvmModule>(call, &context)
}

fn address_of(n: u8) -> EthereumAddress {
    EthereumAddress::new(eth::address_of(secret(n)))
}

/// The receipt leaf alloy makes for a transaction of this kind: the type byte of the kind (none
/// for legacy), then the receipt's RLP.
fn receipt_leaf(kind: Kind, success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
    let receipt = Receipt {
        status: success.into(),
        cumulative_gas_used: cumulative,
        logs: logs.to_vec(),
    };
    let with_bloom = receipt.with_bloom();
    match kind {
        Kind::Legacy => ReceiptEnvelope::Legacy(with_bloom),
        Kind::Eip2930 => ReceiptEnvelope::Eip2930(with_bloom),
        Kind::Eip1559 => ReceiptEnvelope::Eip1559(with_bloom),
    }
    .encoded_2718()
}

/// What an `Rlp` call that ran for `gas` EVM gas charges (S6, D1): the meter's total is
/// `max(gas × ratio, overhead)` per dimension, where the overhead is what the call charges besides
/// its EVM gas, the pending entries of its leaves and the event. The transaction pays its EVM
/// gas, the overhead being paid out of it.
fn expected_charge(
    raw: &[u8],
    receipt: &[u8],
    gas: u64,
    event: &selendra_evm::Event,
) -> selendra_modules_api::GasUnit<2> {
    let overhead: [u64; 2] = common::block::pending_charge(raw.len(), receipt.len())
        .checked_combine(event_cost(event))
        .unwrap()
        .into();
    let evm: [u64; 2] = charged(gas).into();
    selendra_modules_api::GasUnit::from([evm[0].max(overhead[0]), evm[1].max(overhead[1])])
}

fn transfer(kind: Kind, nonce: u64, to: u8, value: u128) -> P {
    P {
        nonce,
        to: Some([to; 20]),
        value,
        ..P::new(kind)
    }
}

// -------------------------------------------------------------------------------------------

/// A transfer of each type: the balances, the `Executed` event, the gas (21,000 EVM gas, the
/// pending entries of the signed bytes and the typed receipt), and the EVM block's leaves and
/// roots. The call needs no rollup transaction hash (the context has none).
#[test]
fn a_transfer_of_each_type_runs() {
    for (kind, signer) in [(Kind::Legacy, 1u8), (Kind::Eip2930, 2), (Kind::Eip1559, 1)] {
        let mut runner = runner();
        let supply_before = supply(&mut runner);
        let p = transfer(kind, 0, BOB, 777);
        let raw = build(&p, CHAIN_ID, secret(signer)).raw;
        let sender = address_of(signer);
        let result = run(&mut runner, &raw);
        let event = executed(
            sender,
            Some(eth(BOB)),
            None,
            ExecutionStatus::Success,
            21_000,
        );
        assert!(result.is_committed(), "{:?}", result.outcome);
        let receipt = receipt_leaf(kind, true, 21_000, &[]);
        assert_eq!(
            result.gas_used,
            expected_charge(&raw, &receipt, 21_000, &event),
            "{kind:?}"
        );
        // The overhead (the pending entries and the event) is below 21,000 in each dimension, so
        // the transaction pays exactly its 21,000 EVM gas: D1's promise.
        assert_eq!(result.gas_used, charged(21_000), "{kind:?}");
        #[cfg(feature = "native")]
        assert_eq!(result.events_of::<selendra_evm::Event>(), [&event]);
        assert_eq!(balance(&mut runner, sender), RICH - 777);
        assert_eq!(balance(&mut runner, eth(BOB)), RICH + 777);
        assert_eq!(supply(&mut runner), supply_before);

        // The EVM block: the transaction leaf is the input bytes, the receipt has the
        // transaction's type (legacy: none).
        runner.next_block();
        let header = head(&mut runner);
        let envelope = TxEnvelope::decode_2718_exact(&raw).unwrap();
        assert_eq!(envelope.encoded_2718(), raw);
        assert_eq!(
            header.transactions_root.to_bytes(),
            ordered_trie_root_encoded(std::slice::from_ref(&raw)).0,
            "{kind:?}"
        );
        assert_eq!(
            header.receipts_root.to_bytes(),
            ordered_trie_root_encoded(std::slice::from_ref(&receipt)).0,
            "{kind:?}"
        );
        assert_eq!(header.gas_used, 21_000);
        assert_eq!(
            receipt.first().copied(),
            kind_byte(kind),
            "the receipt's type byte"
        );
    }
}

fn kind_byte(kind: Kind) -> Option<u8> {
    match kind {
        // A legacy receipt starts with its RLP list header (a list of 259 bytes and more).
        Kind::Legacy => Some(0xf9),
        Kind::Eip2930 => Some(1),
        Kind::Eip1559 => Some(2),
    }
}

/// A creation signed by the sender's own key, with a nonce above zero: the address is
/// `Address::create(sender, nonce)` (D4), which is what wallets predict.
#[test]
fn a_creation_makes_the_address_wallets_predict() {
    for (kind, signer, nonce) in [(Kind::Eip1559, 1u8, 7u64), (Kind::Legacy, 2, 4)] {
        let mut runner = runner();
        let p = P {
            nonce,
            to: None,
            value: 0,
            gas_limit: 300_000,
            data: eth::init_code(),
            ..P::new(kind)
        };
        let raw = build(&p, CHAIN_ID, secret(signer)).raw;
        let sender = address_of(signer);
        let result = run(&mut runner, &raw);
        assert!(result.is_committed(), "{:?}", result.outcome);
        let created = created_by(sender, nonce);
        #[cfg(feature = "native")]
        {
            let events = result.events_of::<selendra_evm::Event>();
            let [
                selendra_evm::Event::Executed {
                    created: got,
                    status,
                    to,
                    ..
                },
            ] = events.as_slice()
            else {
                panic!("{events:?}");
            };
            assert_eq!(
                (*got, *status, *to),
                (Some(created), ExecutionStatus::Success, None)
            );
        }
        let record = common::account(&mut runner, created).expect("the contract has a record");
        assert_eq!(record.nonce, 1);
    }
}

/// A call that reverts: status revert, the gas it used charged, nothing else changed.
#[test]
fn a_revert_charges_gas_and_changes_nothing() {
    let mut runner = runner();
    let sender = address_of(1);
    let p = P {
        to: Some([REVERTER_AT; 20]),
        value: 5,
        gas_limit: 100_000,
        ..P::new(Kind::Eip1559)
    };
    let raw = build(&p, CHAIN_ID, secret(1)).raw;
    let before = balance(&mut runner, sender);
    let result = run(&mut runner, &raw);
    assert!(result.is_committed(), "{:?}", result.outcome);
    #[cfg(feature = "native")]
    {
        let events = result.events_of::<selendra_evm::Event>();
        let [
            selendra_evm::Event::Executed {
                status, gas_used, ..
            },
        ] = events.as_slice()
        else {
            panic!("{events:?}");
        };
        assert_eq!(*status, ExecutionStatus::Revert);
        assert!(*gas_used > 21_000);
    }
    assert_eq!(balance(&mut runner, sender), before);
    assert_eq!(balance(&mut runner, eth(REVERTER_AT)), 0);
    // The reverted transaction is in the block, with status 0.
    runner.next_block();
    let header = head(&mut runner);
    assert_eq!(
        header.transactions_root.to_bytes(),
        ordered_trie_root_encoded(&[raw]).0
    );
    assert!(header.gas_used > 21_000);
}

/// A block of `Execute` and `Rlp` transactions: the roots are alloy's over the same leaves (the
/// RLP ones decoded as `TxEnvelope` and encoded again, the Selendra ones as their bytes), with
/// the cumulative gas and the bloom.
#[test]
fn a_block_mixing_execute_and_rlp_transactions() {
    let mut runner = runner();
    let mut txs: Vec<Vec<u8>> = Vec::new();
    let mut receipts: Vec<Vec<u8>> = Vec::new();
    let mut cumulative = 0u64;

    // 1. An RLP legacy transfer from key 1.
    let raw = build(&transfer(Kind::Legacy, 0, BOB, 1), CHAIN_ID, secret(1)).raw;
    assert!(run(&mut runner, &raw).is_committed());
    cumulative += 21_000;
    txs.push(TxEnvelope::decode_2718_exact(&raw).unwrap().encoded_2718());
    receipts.push(receipt_leaf(Kind::Legacy, true, cumulative, &[]));

    // 2. An `Execute` from key 2.
    let message = common::execute_message(Some(eth(BOB)), 2, vec![], 100_000);
    let result = common::exec(&mut runner, address_of(2), 0, message.clone());
    assert!(result.is_committed(), "{:?}", result.outcome);
    cumulative += 21_000;
    let fields = common::block::fields_of(
        address_of(2),
        UniquenessData::Nonce(0),
        &message,
        100_000,
        common::block::last_tx_hash(),
    );
    txs.push(fields.leaf());
    receipts.push(common::block::receipt_leaf(true, cumulative, &[]));

    // 3. An RLP EIP-2930 transfer from key 2, and 4. an EIP-1559 one from key 1.
    for (kind, signer, nonce) in [(Kind::Eip2930, 2u8, 1u64), (Kind::Eip1559, 1, 1)] {
        let raw = build(&transfer(kind, nonce, BOB, 3), CHAIN_ID, secret(signer)).raw;
        assert!(run(&mut runner, &raw).is_committed());
        cumulative += 21_000;
        txs.push(TxEnvelope::decode_2718_exact(&raw).unwrap().encoded_2718());
        receipts.push(receipt_leaf(kind, true, cumulative, &[]));
    }

    runner.next_block();
    let header = head(&mut runner);
    assert_eq!(
        header.transactions_root.to_bytes(),
        ordered_trie_root_encoded(&txs).0
    );
    assert_eq!(
        header.receipts_root.to_bytes(),
        ordered_trie_root_encoded(&receipts).0
    );
    assert_eq!(header.gas_used, cumulative);
    assert_eq!(header.logs_bloom, [0u8; 256]);
    // The types in the block: legacy (a list), then 0x53, 0x01, 0x02.
    assert_eq!(
        txs.iter().map(|tx| tx[0]).collect::<Vec<_>>(),
        [0xf8, 0x53, 0x01, 0x02]
    );
    assert_eq!(
        receipts
            .iter()
            .map(|receipt| receipt[0])
            .collect::<Vec<_>>(),
        [0xf9, 0x53, 0x01, 0x02]
    );
}

/// The context's uniqueness nonce must be the transaction's: it always is through the
/// authenticator, so a context built by hand gets `Inconsistent`, and nothing is charged or
/// changed.
#[test]
fn a_nonce_mismatch_is_inconsistent() {
    let mut runner = runner();
    let raw = build(&transfer(Kind::Eip1559, 3, BOB, 1), CHAIN_ID, secret(1)).raw;
    let (call, credential) = authenticated(&raw);
    let sender = address_of(1);
    let before = balance(&mut runner, sender);
    let inconsistent = EvmError::Inconsistent {
        reason: "the transaction's uniqueness is not its nonce".to_string(),
    };
    for uniqueness in [
        Some(UniquenessData::Nonce(4)),
        Some(UniquenessData::Generation(3)),
        Some(UniquenessData::Window(3)),
        None,
    ] {
        let mut context = context_with(common::vm(sender), credential.clone(), common::vm(sender));
        if let Some(uniqueness) = uniqueness {
            context = context.with_uniqueness(uniqueness);
        }
        let result = runner.call_module::<EvmModule>(call.clone(), &context);
        common::assert_rejected(&result, inconsistent.clone());
        assert_eq!(result.gas_used, selendra_modules_api::GasUnit::ZEROED);
        assert_eq!(balance(&mut runner, sender), before);
    }
}

/// A transaction for another chain than the state's (the authenticator was asked for that
/// chain: Phase 8 makes the two equal): revm refuses it, a validation failure charged as such.
#[test]
fn a_chain_id_other_than_the_states_is_a_validation_failure() {
    let mut runner = runner();
    let p = transfer(Kind::Eip1559, 0, BOB, 1);
    let raw = build(&p, 7, secret(1)).raw;
    let (call, credential) = authenticated_on(&raw, 7);
    let sender = address_of(1);
    let context = exec_context_with(sender, credential, UniquenessData::Nonce(0));
    let before = (balance(&mut runner, sender), supply(&mut runner));
    let result = runner.call_module::<EvmModule>(call, &context);
    let detail = common::rejected(&result);
    assert_eq!(detail["error_code"], "invalid_transaction");
    assert!(
        detail["reason"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("chain"),
        "{detail:?}"
    );
    assert_eq!(result.gas_used, charged(VALIDATION_FAILURE_GAS));
    assert_eq!((balance(&mut runner, sender), supply(&mut runner)), before);
    // It is not in the block.
    runner.next_block();
    assert_eq!(head(&mut runner).gas_used, 0);
}

/// A call from a credential that is not the sender's own key still cannot be an `Rlp`
/// creation: the authenticator makes the credential the signer's key, and a creation needs it
/// (`CreateNeedsOwnKey`), here with a credential of another key.
#[test]
fn a_creation_needs_the_senders_own_key() {
    let mut runner = runner();
    let p = P {
        to: None,
        data: eth::init_code(),
        gas_limit: 300_000,
        ..P::new(Kind::Eip1559)
    };
    let raw = build(&p, CHAIN_ID, secret(1)).raw;
    let (call, _) = authenticated(&raw);
    let credential = Credential::Secp256k1(key(2));
    let context = exec_context_with(address_of(1), credential, UniquenessData::Nonce(0));
    let result = runner.call_module::<EvmModule>(call, &context);
    common::assert_rejected(&result, EvmError::CreateNeedsOwnKey);
}

/// A transaction signed with the largest gas limit it may sign, `MAX_EVM_TX_GAS` (2^24: EIP-7825,
/// capped by design, S4 and D12), runs. This is the runner's plain call, with no gas enforcer:
/// no fee is reserved or settled here, only the value moves (the fee tests are
/// `tests/fees.rs`).
#[test]
fn the_signed_gas_limit_at_the_cap_runs_and_no_fee_is_charged() {
    let mut runner = runner();
    let sender = address_of(1);
    let p = P {
        gas_limit: selendra_evm::MAX_EVM_TX_GAS,
        price: 2 * GWEI,
        priority: GWEI,
        ..transfer(Kind::Eip1559, 0, BOB, 9)
    };
    let raw = build(&p, CHAIN_ID, secret(1)).raw;
    let before = balance(&mut runner, sender);
    let result = run(&mut runner, &raw);
    assert!(result.is_committed(), "{:?}", result.outcome);
    // Only the value left the sender: no gas enforcer is in this call.
    assert_eq!(balance(&mut runner, sender), before - 9);
}
