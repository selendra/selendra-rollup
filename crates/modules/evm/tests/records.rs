//! The EVM block records (Phase 7 S9): the codecs of the stored records, the records each block
//! leaves in accessory state (known answers, hash consistency with `BLOCKHASH`, the chunks), and
//! the pruning of old blocks.
//!
//! The codecs run in every configuration; what reads accessory state is native only.

mod common;
#[cfg(feature = "native")]
#[path = "common/eth.rs"]
mod eth;
#[cfg(feature = "native")]
#[path = "common/history.rs"]
mod history;

use alloy_primitives::hex;
use common::block::TxFields;
use proptest::prelude::*;
use selendra_evm::{
    AccessListItem, BlockRange, ChunkPosition, EvmBlockRecord, EvmHash, EvmHeader, EvmTxRecord,
    MAX_ACCESS_LIST_ADDRESSES, MAX_CALL_DATA_BYTES, OwnedSelendraTransaction,
    SelendraTransactionError, TxPosition,
};
use selendra_interface::TxHash;
use selendra_modules_api::transaction::UniquenessData;
use selendra_primitives::EthereumAddress;

fn address(byte: u8) -> EthereumAddress {
    EthereumAddress::new([byte; 20])
}

fn borsh_of<T: borsh::BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).unwrap()
}

// -------------------------------------------------------------------------------------------
// The codecs

#[test]
fn positions_known_answers() {
    let tx = TxPosition { block: 1, index: 2 };
    let mut expected = 1u64.to_le_bytes().to_vec();
    expected.extend(2u64.to_le_bytes());
    assert_eq!(borsh_of(&tx), expected);
    assert_eq!(borsh::from_slice::<TxPosition>(&expected).unwrap(), tx);
    assert!(borsh::from_slice::<TxPosition>(&expected[..15]).is_err());
    assert_eq!(tx.to_string(), "1:2");
    assert_eq!("1:2".parse::<TxPosition>().unwrap(), tx);

    let chunk = ChunkPosition {
        block: 0x0102,
        index: 3,
        chunk: 0x0405_0607,
    };
    let mut expected = 0x0102u64.to_le_bytes().to_vec();
    expected.extend(3u64.to_le_bytes());
    expected.extend([7, 6, 5, 4]);
    assert_eq!(borsh_of(&chunk), expected);
    assert_eq!(expected.len(), 20);
    assert_eq!(
        borsh::from_slice::<ChunkPosition>(&expected).unwrap(),
        chunk
    );
    assert!(borsh::from_slice::<ChunkPosition>(&expected[..19]).is_err());
    assert_eq!(chunk.to_string(), "258:3:67438087");
    assert_eq!("258:3:67438087".parse::<ChunkPosition>().unwrap(), chunk);

    // The text form is canonical only.
    for bad in [
        "", "1", "1:", ":2", "01:2", "+1:2", "1:2:3", "1:-2", " 1:2", "a:b",
    ] {
        assert!(bad.parse::<TxPosition>().is_err(), "{bad:?}");
    }
    for bad in ["1:2", "1:2:3:4", "1:2:4294967296", "1:2:03", "1:2:x"] {
        assert!(bad.parse::<ChunkPosition>().is_err(), "{bad:?}");
    }
}

#[test]
fn block_range_known_answer_and_refusal() {
    let range = BlockRange { first: 5, last: 9 };
    let mut expected = 5u64.to_le_bytes().to_vec();
    expected.extend(9u64.to_le_bytes());
    assert_eq!(borsh_of(&range), expected);
    assert_eq!(borsh::from_slice::<BlockRange>(&expected).unwrap(), range);
    assert!(borsh::from_slice::<BlockRange>(&expected[..15]).is_err());
    // One block, and the extremes, are fine.
    let one = BlockRange { first: 7, last: 7 };
    assert_eq!(
        borsh::from_slice::<BlockRange>(&borsh_of(&one)).unwrap(),
        one
    );
    let all = BlockRange {
        first: 0,
        last: u64::MAX,
    };
    assert_eq!(
        borsh::from_slice::<BlockRange>(&borsh_of(&all)).unwrap(),
        all
    );
    // `first > last` is refused.
    let mut bad = 9u64.to_le_bytes().to_vec();
    bad.extend(5u64.to_le_bytes());
    assert!(borsh::from_slice::<BlockRange>(&bad).is_err());
}

fn header() -> EvmHeader {
    EvmHeader {
        parent_hash: EvmHash::from_bytes([1; 32]),
        coinbase: address(2),
        state_root: EvmHash::from_bytes([3; 32]),
        transactions_root: EvmHash::from_bytes([5; 32]),
        receipts_root: EvmHash::from_bytes([6; 32]),
        logs_bloom: [7; 256],
        number: 10,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        timestamp: 1_700_000_000,
        prevrandao: EvmHash::from_bytes([4; 32]),
        base_fee: 7,
    }
}

#[test]
fn block_record_known_answer() {
    let record = EvmBlockRecord {
        header: header(),
        tx_count: 3,
    };
    let mut expected = Vec::new();
    expected.extend([1u8; 32]);
    expected.extend([2u8; 20]);
    expected.extend([3u8; 32]);
    expected.extend([5u8; 32]);
    expected.extend([6u8; 32]);
    expected.extend([7u8; 256]);
    expected.extend(10u64.to_le_bytes());
    expected.extend(30_000_000u64.to_le_bytes());
    expected.extend(21_000u64.to_le_bytes());
    expected.extend(1_700_000_000u64.to_le_bytes());
    expected.extend([4u8; 32]);
    expected.extend(7u64.to_le_bytes());
    expected.extend(3u64.to_le_bytes());
    assert_eq!(borsh_of(&record), expected);
    assert_eq!(
        borsh::from_slice::<EvmBlockRecord>(&expected).unwrap(),
        record
    );
    assert!(borsh::from_slice::<EvmBlockRecord>(&expected[..expected.len() - 1]).is_err());
    let mut longer = expected.clone();
    longer.push(0);
    assert!(borsh::from_slice::<EvmBlockRecord>(&longer).is_err());
}

fn tx_record(contract_address: Option<EthereumAddress>) -> EvmTxRecord {
    EvmTxRecord {
        hash: EvmHash::from_bytes([0xaa; 32]),
        from: address(0xbb),
        contract_address,
        gas_used: 21_000,
        effective_gas_price: 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
        log_index_start: 5,
        tx_len: 100,
        receipt_len: 300,
    }
}

#[test]
fn tx_record_known_answers() {
    for contract in [None, Some(address(0xcc))] {
        let record = tx_record(contract);
        let mut expected = Vec::new();
        expected.extend([0xaa; 32]);
        expected.extend([0xbb; 20]);
        match contract {
            None => expected.push(0),
            Some(contract) => {
                expected.push(1);
                expected.extend(contract.as_bytes());
            }
        }
        expected.extend(21_000u64.to_le_bytes());
        expected.extend(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128.to_le_bytes());
        expected.extend(5u64.to_le_bytes());
        expected.extend(100u64.to_le_bytes());
        expected.extend(300u64.to_le_bytes());
        assert_eq!(borsh_of(&record), expected);
        assert_eq!(borsh::from_slice::<EvmTxRecord>(&expected).unwrap(), record);
        assert!(borsh::from_slice::<EvmTxRecord>(&expected[..expected.len() - 1]).is_err());
    }
    // The `Option` tag is 0 or 1 only.
    let mut bad = borsh_of(&tx_record(None));
    bad[52] = 2;
    assert!(borsh::from_slice::<EvmTxRecord>(&bad).is_err());
}

proptest! {
    /// Every record round trips, and what decodes re-encodes to the same bytes (canonical).
    #[test]
    fn the_records_round_trip(
        block in any::<u64>(),
        index in any::<u64>(),
        chunk in any::<u32>(),
        a in any::<u64>(),
        b in any::<u64>(),
        hash in any::<[u8; 32]>(),
        from in any::<[u8; 20]>(),
        contract in proptest::option::of(any::<[u8; 20]>()),
        gas_used in any::<u64>(),
        price in any::<u128>(),
        lens in any::<(u64, u64, u64)>(),
        bloom_byte in any::<u8>(),
    ) {
        let tx = TxPosition { block, index };
        prop_assert_eq!(borsh::from_slice::<TxPosition>(&borsh_of(&tx)).unwrap(), tx);
        prop_assert_eq!(tx.to_string().parse::<TxPosition>().unwrap(), tx);
        let at = ChunkPosition { block, index, chunk };
        prop_assert_eq!(borsh::from_slice::<ChunkPosition>(&borsh_of(&at)).unwrap(), at);
        prop_assert_eq!(at.to_string().parse::<ChunkPosition>().unwrap(), at);
        let range = BlockRange { first: a.min(b), last: a.max(b) };
        prop_assert_eq!(borsh::from_slice::<BlockRange>(&borsh_of(&range)).unwrap(), range);
        let record = EvmTxRecord {
            hash: EvmHash::from_bytes(hash),
            from: EthereumAddress::new(from),
            contract_address: contract.map(EthereumAddress::new),
            gas_used,
            effective_gas_price: price,
            log_index_start: lens.0,
            tx_len: lens.1,
            receipt_len: lens.2,
        };
        prop_assert_eq!(borsh::from_slice::<EvmTxRecord>(&borsh_of(&record)).unwrap(), record);
        let block_record = EvmBlockRecord {
            header: EvmHeader {
                logs_bloom: [bloom_byte; 256],
                number: block,
                gas_used,
                ..header()
            },
            tx_count: index,
        };
        prop_assert_eq!(
            borsh::from_slice::<EvmBlockRecord>(&borsh_of(&block_record)).unwrap(),
            block_record
        );
    }

    /// Decoding arbitrary bytes never panics, and what decodes is canonical.
    #[test]
    fn decoding_is_total_and_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(value) = borsh::from_slice::<TxPosition>(&bytes) {
            prop_assert_eq!(borsh_of(&value), bytes.clone());
        }
        if let Ok(value) = borsh::from_slice::<ChunkPosition>(&bytes) {
            prop_assert_eq!(borsh_of(&value), bytes.clone());
        }
        if let Ok(value) = borsh::from_slice::<BlockRange>(&bytes) {
            prop_assert!(value.first <= value.last);
            prop_assert_eq!(borsh_of(&value), bytes.clone());
        }
        if let Ok(value) = borsh::from_slice::<EvmTxRecord>(&bytes) {
            prop_assert_eq!(borsh_of(&value), bytes.clone());
        }
        if let Ok(value) = borsh::from_slice::<EvmBlockRecord>(&bytes) {
            prop_assert_eq!(borsh_of(&value), bytes.clone());
        }
    }
}

// -------------------------------------------------------------------------------------------
// The Selendra transaction's decoder

fn tx_fields() -> TxFields {
    TxFields {
        chain_id: 1961,
        tx_hash: TxHash::new([0x11; 32]),
        from: address(0x22),
        uniqueness: UniquenessData::Nonce(5),
        gas_price: 8,
        gas_limit: 21_000,
        to: Some(address(0x33)),
        value: 1000,
        input: vec![0xab, 0xcd],
        access_list: vec![],
    }
}

/// A leaf of these already-encoded fields (0x53 and their RLP list).
fn leaf_of(fields: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = fields.concat();
    let mut leaf = vec![0x53];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut leaf);
    leaf.extend(payload);
    leaf
}

/// The eleven fields of [`tx_fields`], each RLP encoded by hand.
fn encoded_fields() -> Vec<Vec<u8>> {
    let rlp = |value: &dyn alloy_rlp::Encodable| alloy_rlp::encode(value);
    vec![
        rlp(&1961u64),
        rlp(&[0x11u8; 32].as_slice()),
        rlp(&[0x22u8; 20].as_slice()),
        rlp(&0u64),
        rlp(&5u64),
        rlp(&8u128),
        rlp(&21_000u64),
        rlp(&[0x33u8; 20].as_slice()),
        rlp(&1000u128),
        rlp(&[0xabu8, 0xcd].as_slice()),
        hex!("c0").to_vec(),
    ]
}

#[test]
fn the_selendra_transaction_decoder_reads_what_the_encoder_writes() {
    let leaf = tx_fields().leaf();
    assert_eq!(leaf_of(&encoded_fields()), leaf);
    let decoded = OwnedSelendraTransaction::decode(&leaf).unwrap();
    assert_eq!(decoded.chain_id, 1961);
    assert_eq!(decoded.rollup_tx_hash, TxHash::new([0x11; 32]));
    assert_eq!(decoded.from, address(0x22));
    assert_eq!(decoded.uniqueness, UniquenessData::Nonce(5));
    assert_eq!(decoded.gas_price, 8);
    assert_eq!(decoded.gas_limit, 21_000);
    assert_eq!(decoded.to, Some(address(0x33)));
    assert_eq!(decoded.value.get(), 1000);
    assert_eq!(decoded.input, [0xab, 0xcd]);
    assert!(decoded.access_list.is_empty());
    // The borrowed form encodes back to the leaf.
    let mut again = Vec::new();
    decoded.as_transaction().encode_2718(&mut again);
    assert_eq!(again, leaf);

    // A creation of kind 2 with an access list.
    let mut fields = tx_fields();
    fields.to = None;
    fields.uniqueness = UniquenessData::Window(300);
    fields.access_list = vec![common::access_item(address(0x44), 2)];
    let decoded = OwnedSelendraTransaction::decode(&fields.leaf()).unwrap();
    assert_eq!(decoded.to, None);
    assert_eq!(decoded.uniqueness, UniquenessData::Window(300));
    assert_eq!(decoded.access_list, fields.access_list);
}

#[test]
fn the_selendra_transaction_decoder_refuses_what_is_not_a_canonical_leaf() {
    let leaf = tx_fields().leaf();
    let refused = |bytes: &[u8]| OwnedSelendraTransaction::decode(bytes).unwrap_err();

    // The type byte.
    assert_eq!(refused(&[]), SelendraTransactionError::WrongType);
    let mut wrong = leaf.clone();
    wrong[0] = 0x54;
    assert_eq!(refused(&wrong), SelendraTransactionError::WrongType);
    assert_eq!(refused(&leaf[1..]), SelendraTransactionError::WrongType);

    // Bytes after the list, and a list cut short.
    let mut trailing = leaf.clone();
    trailing.push(0);
    assert!(matches!(
        refused(&trailing),
        SelendraTransactionError::Rlp(_)
    ));
    assert!(matches!(
        refused(&leaf[..leaf.len() - 1]),
        SelendraTransactionError::Rlp(_)
    ));
    assert!(matches!(
        refused(&leaf[..1]),
        SelendraTransactionError::Rlp(_)
    ));

    // A length that is not canonical: the list header in a longer form, an integer with a
    // leading zero.
    let mut long_header = vec![0x53, 0xf9, 0x00, leaf[2]];
    long_header.extend(&leaf[3..]);
    assert!(matches!(
        refused(&long_header),
        SelendraTransactionError::Rlp(_)
    ));
    let mut fields = encoded_fields();
    fields[6] = hex!("83005208").to_vec(); // gas_limit 21000 with a leading zero
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));
    let mut fields = encoded_fields();
    fields[9] = hex!("8100").to_vec(); // a single byte below 0x80 in the long form
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));

    // A field of the wrong shape: a list where a number goes, a string where the access list
    // goes, short addresses, a hash of 31 bytes.
    let mut fields = encoded_fields();
    fields[0] = hex!("c0").to_vec();
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));
    let mut fields = encoded_fields();
    fields[10] = hex!("80").to_vec();
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));
    for (index, field) in [(1, "rollup_tx_hash"), (2, "from"), (7, "to")] {
        let mut fields = encoded_fields();
        fields[index] = alloy_rlp::encode([0x11u8; 19].as_slice());
        assert_eq!(
            refused(&leaf_of(&fields)),
            SelendraTransactionError::Length { field },
            "{field}"
        );
    }
    // An access list entry whose address is short, and a key that is.
    let mut fields = encoded_fields();
    fields[10] = hex!("c3 c2 80 c0").to_vec();
    assert_eq!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Length { field: "address" }
    );
    let mut key_short = Vec::new();
    key_short.extend(alloy_rlp::encode([0x44u8; 20].as_slice()));
    key_short.extend(hex!("c2 81 ff"));
    let mut entry = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: key_short.len(),
    }
    .encode(&mut entry);
    entry.extend(key_short);
    let mut list = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: entry.len(),
    }
    .encode(&mut list);
    list.extend(entry);
    let mut fields = encoded_fields();
    fields[10] = list;
    assert_eq!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Length {
            field: "storage_key"
        }
    );
    // An unknown uniqueness kind.
    let mut fields = encoded_fields();
    fields[3] = alloy_rlp::encode(3u64);
    assert_eq!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::UniquenessKind { kind: 3 }
    );
    // Fewer than eleven fields, and more.
    let mut fields = encoded_fields();
    fields.pop();
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));
    let mut fields = encoded_fields();
    fields.push(hex!("80").to_vec());
    assert!(matches!(
        refused(&leaf_of(&fields)),
        SelendraTransactionError::Rlp(_)
    ));
}

#[test]
fn the_selendra_transaction_decoder_bounds_the_input_and_the_access_list() {
    let mut fields = tx_fields();
    fields.input = vec![0; MAX_CALL_DATA_BYTES];
    assert!(OwnedSelendraTransaction::decode(&fields.leaf()).is_ok());
    fields.input = vec![0; MAX_CALL_DATA_BYTES + 1];
    assert_eq!(
        OwnedSelendraTransaction::decode(&fields.leaf()).unwrap_err(),
        SelendraTransactionError::TooLong { field: "input" }
    );
    let mut fields = tx_fields();
    let item = |byte| AccessListItem {
        address: address(byte),
        storage_keys: Default::default(),
    };
    fields.access_list = (0..MAX_ACCESS_LIST_ADDRESSES)
        .map(|n| item(n as u8))
        .collect();
    assert!(OwnedSelendraTransaction::decode(&fields.leaf()).is_ok());
    fields.access_list.push(item(0));
    assert_eq!(
        OwnedSelendraTransaction::decode(&fields.leaf()).unwrap_err(),
        SelendraTransactionError::TooLong {
            field: "access_list"
        }
    );
}

proptest! {
    /// The decoder never panics, and what it accepts is the encoding of what it decodes.
    #[test]
    fn the_selendra_transaction_decoder_is_total_and_canonical(
        bytes in proptest::collection::vec(any::<u8>(), 0..400),
        mutate in 0usize..400,
        with in any::<u8>(),
    ) {
        let mut leaf = tx_fields().leaf();
        let at = mutate % leaf.len();
        leaf[at] = with;
        for candidate in [bytes, leaf] {
            if let Ok(decoded) = OwnedSelendraTransaction::decode(&candidate) {
                let mut again = Vec::new();
                decoded.as_transaction().encode_2718(&mut again);
                prop_assert_eq!(again, candidate);
            }
        }
    }
}

// -------------------------------------------------------------------------------------------
// The records of a block

#[cfg(feature = "native")]
mod native {
    use alloy_consensus::proofs::ordered_trie_root_encoded;
    use selendra_evm::{BLOCK_RECORDS_KEPT, CHUNK_BYTES, MAX_PRUNED_PER_FINALIZE};
    use selendra_modules_api::FinalizeHook as _;

    use super::history::*;
    use super::*;
    use crate::common::{
        Runner, account, block, block_hash, created_by, exec, execute_message, head, key_address,
    };
    use crate::eth::{Kind, P};

    fn alice() -> EthereumAddress {
        key_address(1)
    }

    /// A legacy, an EIP-2930 and an EIP-1559 call with their own fees.
    fn typed(kind: Kind, to: u8, data: Vec<u8>, price: u128, priority: u128) -> P {
        P {
            kind,
            gas_limit: 300_000,
            price,
            priority,
            to: Some([to; 20]),
            value: 0,
            data,
            ..P::new(kind)
        }
    }

    /// A block of seven transactions of every kind: an `Execute` transfer, an `Execute`
    /// creation, a legacy call that logs, an EIP-2930 call that reverts, an EIP-1559 transfer,
    /// an `Execute` call that logs twice, and an `Execute` that halts. Returns the history (the
    /// block ended) and what each is expected to hold.
    fn mixed_block() -> (History, u64, Vec<Sent>) {
        let mut history = History::new();
        history.transfer();
        history.create();
        let topics = [topic(1), topic(2)];
        let logs = vec![log_of(EMITTER_AT + 2, &topics, b"hello")];
        history.rlp(
            typed(
                Kind::Legacy,
                EMITTER_AT + 2,
                emit_data(&topics, b"hello"),
                20,
                20,
            ),
            true,
            logs,
        );
        history.rlp(
            typed(Kind::Eip2930, REVERTER_AT, vec![], 11, 11),
            false,
            vec![],
        );
        history.rlp(typed(Kind::Eip1559, BOB, vec![], 30, 2), true, vec![]);
        // Two logs from one transaction: the second call.
        history.call(
            EMITTER_AT + 1,
            emit_data(&[topic(3)], b"x"),
            300_000,
            true,
            vec![log_of(EMITTER_AT + 1, &[topic(3)], b"x")],
        );
        history.call(LOOP_AT, vec![], 100_000, false, vec![]);
        let sent = history.block.clone();
        let number = history.end_block();
        (history, number, sent)
    }

    /// Every field of every record is the known answer: the hash (keccak of the leaf, the
    /// authenticator's for `Rlp`), the sender (the signer), the contract address, the gas used
    /// (summing to the header's), the effective gas price (the formula with distinct max and
    /// priority fees; the base fee for an `Execute`), the log index and the leaf lengths.
    #[test]
    fn every_record_field_is_a_known_answer() {
        let (mut history, number, sent) = mixed_block();
        let runner = &mut history.runner;
        assert_eq!(sent.len(), 7);
        assert_eq!(
            sent.iter().map(|s| s.price).collect::<Vec<_>>(),
            [8, 8, 20, 11, 10, 8, 8]
        );
        let header = block_by_number(runner, number).unwrap().header;
        assert_eq!(block_by_number(runner, number).unwrap().tx_count, 7);
        let mut total = 0;
        for (index, expected) in (0u64..).zip(&sent) {
            let tx = transaction_at(runner, number, index).unwrap();
            assert_eq!(
                tx.position,
                TxPosition {
                    block: number,
                    index
                }
            );
            assert_eq!(tx.block_hash, header.hash());
            let record = tx.record;
            assert_eq!(record.hash, expected.hash, "hash of {index}");
            assert_eq!(record.hash, EvmHash::keccak256(&expected.leaf));
            assert_eq!(record.from, expected.from);
            assert_eq!(
                record.contract_address, expected.contract_address,
                "{index}"
            );
            assert_eq!(record.gas_used, expected.gas_used, "gas of {index}");
            assert_eq!(
                record.effective_gas_price, expected.price,
                "price of {index}"
            );
            assert_eq!(record.log_index_start, expected.log_index_start, "{index}");
            assert_eq!(record.tx_len as usize, expected.leaf.len());
            assert_eq!(record.receipt_len as usize, expected.receipt_leaf.len());
            assert_eq!(tx.tx, expected.leaf);
            assert_eq!(tx.receipt.success, expected.success, "status of {index}");
            assert_eq!(tx.receipt.logs, expected.logs);
            total += record.gas_used;
            assert_eq!(tx.receipt.cumulative_gas_used, total);
            assert_eq!(
                transaction_by_hash(runner, expected.hash).unwrap().position,
                tx.position
            );
        }
        assert_eq!(total, header.gas_used);
        // The receipts' types: 0x53 for the `Execute`s, 0, 1 and 2 for the Ethereum ones.
        let types: Vec<u8> = block_transactions(runner, number)
            .unwrap()
            .iter()
            .map(|tx| tx.receipt.tx_type)
            .collect();
        assert_eq!(types, [0x53, 0x53, 0, 1, 2, 0x53, 0x53]);
        // The creation: the account that got the code is `alice.create(1)`, and a call has none.
        let created = created_by(alice(), 1);
        assert_eq!(sent[1].contract_address, Some(created));
        assert!(account(runner, created).is_some());
        assert_eq!(sent[0].contract_address, None);
        // The sender of the Ethereum transactions is the signer: Alice's address.
        assert_eq!(sent[2].from, alice());
        // The logs' indexes run across the block.
        assert_eq!(
            sent.iter().map(|s| s.log_index_start).collect::<Vec<_>>(),
            [0, 0, 0, 1, 1, 1, 2]
        );
        // The reverted and the halted transactions are in the block, with status 0.
        assert!(!sent[3].success && !sent[6].success);
    }

    /// The chunks rebuild the two leaves, the ordered trie roots of the leaves are the
    /// sealed header's, and the hash index leads back to the position.
    #[test]
    fn the_chunks_rebuild_the_leaves_the_header_commits_to() {
        let (mut history, number, sent) = mixed_block();
        let runner = &mut history.runner;
        let leaves = stored_leaves(runner, number);
        let txs: Vec<Vec<u8>> = leaves.iter().map(|(tx, _)| tx.clone()).collect();
        let receipts: Vec<Vec<u8>> = leaves.iter().map(|(_, receipt)| receipt.clone()).collect();
        assert_eq!(txs, sent.iter().map(|s| s.leaf.clone()).collect::<Vec<_>>());
        assert_eq!(
            receipts,
            sent.iter()
                .map(|s| s.receipt_leaf.clone())
                .collect::<Vec<_>>()
        );
        let header = block_by_number(runner, number).unwrap().header;
        assert_eq!(
            header.transactions_root.to_bytes(),
            ordered_trie_root_encoded(&txs).0
        );
        assert_eq!(
            header.receipts_root.to_bytes(),
            ordered_trie_root_encoded(&receipts).0
        );
        assert_eq!(header.transactions_root, block::root(&txs));
        let items = items(runner);
        for (index, expected) in (0u64..).zip(&sent) {
            let position = runner
                .query_accessory(|_, state| items.tx_positions.get(&expected.hash, state))
                .unwrap();
            assert_eq!(
                position,
                Some(TxPosition {
                    block: number,
                    index
                })
            );
        }
        // One chunk each (all small), and none after.
        let after = ChunkPosition {
            block: number,
            index: 0,
            chunk: 1,
        };
        assert_eq!(
            runner.query_accessory(|_, state| items.tx_chunks.get(&after, state)),
            Ok(None)
        );
    }

    /// M2: for blocks 0 to 4 (genesis and empty blocks included) the accessory header's hash
    /// is the provable `block_hashes[n]`, its header is the sealed `head` of the time, the hash
    /// index leads to it and the range is `{0, last}`.
    #[test]
    fn the_sealed_hash_is_blockhash_for_every_block() {
        let mut history = History::new();
        let items = items(&mut history.runner);
        let check = |runner: &mut Runner, n: u64, last: u64| {
            let record = block_by_number(runner, n).expect("recorded");
            assert_eq!(record.header.number, n);
            assert_ne!(record.header.state_root, EvmHash::default(), "sealed");
            // After `n + 1` began, block `n` is the sealed head and in the hash window.
            assert_eq!(
                block_hash(runner, n),
                Some(record.header.hash()),
                "block {n}"
            );
            let sealed = head(runner);
            if sealed.number == n {
                assert_eq!(sealed, record.header);
            }
            let hash = record.header.hash();
            assert_eq!(
                runner.query_accessory(|_, state| items.block_numbers.get(&hash, state)),
                Ok(Some(n))
            );
            assert_eq!(
                runner.query_accessory(|rt, state| rt.evm.block_by_hash(&hash, state)),
                Some(record)
            );
            assert_eq!(
                runner.query_accessory(|rt, state| rt.evm.block_range(state)),
                Some(BlockRange { first: 0, last })
            );
        };
        // Genesis: block 1 began, which sealed block 0.
        check(&mut history.runner, 0, 0);
        for n in 1..=4u64 {
            // An empty block, then one with a transaction.
            if n % 2 == 0 {
                history.transfer();
            }
            assert_eq!(history.end_block(), n);
            check(&mut history.runner, n, n);
        }
        // Every earlier block still agrees, and the unsealed block is gone.
        for n in 0..=4 {
            check(&mut history.runner, n, 4);
        }
        assert_eq!(
            history
                .runner
                .query_accessory(|_, state| items.unsealed_block.get(state)),
            Ok(None)
        );
    }

    /// A reverted and a halted transaction are recorded (see the first test); a validation
    /// failure and a call the runner reverts are not.
    #[test]
    fn a_failed_call_leaves_no_record() {
        let mut history = History::new();
        history.transfer();
        let alice = key_address(1);
        // Gas limit below the intrinsic gas: a validation failure, reverted by the module.
        let below = execute_message(Some(crate::common::eth(BOB)), 1, vec![], 20_000);
        let result = exec(&mut history.runner, alice, 1, below);
        assert!(!result.is_committed());
        // A call the meter cannot pay for: reverted by the runner.
        history.runner.set_gas(
            selendra_modules_api::GasUnit::from([1_000; 2]),
            crate::common::price(3, 5),
        );
        let broke = execute_message(Some(crate::common::eth(BOB)), 1, vec![], 100_000);
        let result = exec(&mut history.runner, alice, 1, broke);
        assert!(!result.is_committed());
        history.runner.set_gas(
            selendra_modules_api::GasUnit::from([1_000_000_000; 2]),
            crate::common::price(3, 5),
        );
        history.transfer();
        let sent = history.block.clone();
        let number = history.end_block();
        let transactions = block_transactions(&mut history.runner, number).unwrap();
        assert_eq!(transactions.len(), 2);
        assert_eq!(
            transactions
                .iter()
                .map(|tx| tx.record.hash)
                .collect::<Vec<_>>(),
            sent.iter().map(|s| s.hash).collect::<Vec<_>>()
        );
        assert!(transaction_at(&mut history.runner, number, 2).is_none());
    }

    /// A receipt above 2^19 bytes is several chunks, and reads back whole.
    #[test]
    fn a_transaction_of_several_chunks_is_recorded_and_read_back_whole() {
        let mut history = History::new();
        let logs: Vec<_> = (0..20)
            .map(|_| log_of(BIG_AT, &[], &vec![0u8; 65_536]))
            .collect();
        let sent = history.call(BIG_AT, vec![], 16_000_000, true, logs);
        let number = history.end_block();
        let tx = transaction_at(&mut history.runner, number, 0).unwrap();
        assert!(tx.record.receipt_len > 2 * CHUNK_BYTES);
        assert_eq!(tx.tx, sent.leaf);
        assert_eq!(tx.receipt.logs.len(), 20);
        assert_eq!(tx.receipt.logs, sent.logs);
        // At least three chunks of at most CHUNK_BYTES; the last is the short one.
        let items = items(&mut history.runner);
        let total = tx.record.tx_len + tx.record.receipt_len;
        let chunks = total.div_ceil(CHUNK_BYTES);
        assert!(chunks >= 3);
        let mut sum = 0;
        for chunk in 0..chunks {
            let at = ChunkPosition {
                block: number,
                index: 0,
                chunk: chunk as u32,
            };
            let bytes = history
                .runner
                .query_accessory(|_, state| items.tx_chunks.get(&at, state))
                .unwrap()
                .unwrap();
            assert!(bytes.len() as u64 <= CHUNK_BYTES);
            sum += bytes.len() as u64;
        }
        assert_eq!(sum, total);
        let after = ChunkPosition {
            block: number,
            index: 0,
            chunk: chunks as u32,
        };
        assert_eq!(
            history
                .runner
                .query_accessory(|_, state| items.tx_chunks.get(&after, state)),
            Ok(None)
        );
        let by_hash = transaction_by_hash(&mut history.runner, sent.hash).unwrap();
        assert_eq!(by_hash, tx);
    }

    /// The unsealed block is gone after finalize; finalize with nothing unsealed changes
    /// nothing.
    #[test]
    fn finalize_with_nothing_unsealed_changes_nothing() {
        let mut history = History::new();
        history.transfer();
        history.end_block();
        history.end_block();
        let items = items(&mut history.runner);
        let root = history.runner.root();
        let snapshot = |runner: &mut Runner| {
            runner.query_accessory(|_, state| {
                let blocks: Vec<_> = (0..4)
                    .map(|n| items.blocks.get(&n, state).unwrap())
                    .collect();
                (
                    blocks,
                    items.block_range.get(state).unwrap(),
                    items.unsealed_block.get(state).unwrap(),
                    items
                        .transactions
                        .get(&TxPosition { block: 1, index: 0 }, state)
                        .unwrap(),
                )
            })
        };
        let before = snapshot(&mut history.runner);
        assert_eq!(before.2, None);
        assert_eq!(before.1, Some(BlockRange { first: 0, last: 2 }));
        history
            .runner
            .query_accessory(|rt, state| rt.finalize_hook(&root, state));
        assert_eq!(snapshot(&mut history.runner), before);
    }

    // ---------------------------------------------------------------------------------------
    // Pruning

    fn range(runner: &mut Runner) -> Option<BlockRange> {
        runner.query_accessory(|rt, state| rt.evm.block_range(state))
    }

    /// Everything stored of block `n`, for the pruning tests: its record, its hash's index
    /// entry, and per transaction its record, its first chunk and its hash's index entry.
    #[derive(Debug, PartialEq, Eq)]
    struct Stored {
        block: bool,
        block_index: bool,
        transactions: Vec<(bool, bool, bool)>,
    }

    fn stored(runner: &mut Runner, n: u64, hash: EvmHash, txs: &[EvmHash]) -> Stored {
        let items = items(runner);
        runner.query_accessory(|_, state| Stored {
            block: items.blocks.get(&n, state).unwrap().is_some(),
            block_index: items.block_numbers.get(&hash, state).unwrap().is_some(),
            transactions: (0u64..)
                .zip(txs)
                .map(|(index, tx)| {
                    (
                        items
                            .transactions
                            .get(&TxPosition { block: n, index }, state)
                            .unwrap()
                            .is_some(),
                        items
                            .tx_chunks
                            .get(
                                &ChunkPosition {
                                    block: n,
                                    index,
                                    chunk: 0,
                                },
                                state,
                            )
                            .unwrap()
                            .is_some(),
                        items.tx_positions.get(tx, state).unwrap().is_some(),
                    )
                })
                .collect(),
        })
    }

    /// With three blocks kept: after each block the range
    /// is the last three; block 0 is pruned when block 3 is sealed; a pruned block's record, hash
    /// index entry, transactions, chunks and transaction index entries are gone, the kept ones
    /// whole.
    #[test]
    fn old_blocks_are_pruned_with_everything_they_hold() {
        let mut history = History::new();
        let mut blocks: Vec<(u64, EvmHash, Vec<EvmHash>)> = Vec::new();
        let mut last = 0;
        for n in 1..=8u64 {
            let sent = [history.transfer(), history.transfer()];
            assert_eq!(history.end_block(), n);
            history.finalize_kept(3);
            last = n;
            let hash = block_by_number(&mut history.runner, n)
                .map(|record| record.header.hash())
                .unwrap();
            blocks.push((n, hash, sent.iter().map(|s| s.hash).collect()));
            // The range is the last three blocks (block 0 is the first: 0..=3 is four, so it
            // goes when block 3 is sealed).
            assert_eq!(
                range(&mut history.runner),
                Some(BlockRange {
                    first: n.saturating_sub(2),
                    last
                })
            );
            for (number, hash, txs) in &blocks {
                let kept = *number >= n.saturating_sub(2);
                let found = stored(&mut history.runner, *number, *hash, txs);
                assert_eq!(found.block, kept, "block {number} after {n}");
                assert_eq!(found.block_index, kept);
                assert!(
                    found
                        .transactions
                        .iter()
                        .all(|&(record, chunk, index)| record == kept
                            && chunk == kept
                            && index == kept)
                );
                assert_eq!(
                    transaction_by_hash(&mut history.runner, txs[0]).is_some(),
                    kept
                );
            }
        }
        // Block 0 (no transactions) went when block 3 was sealed.
        assert!(block_by_number(&mut history.runner, 0).is_none());
        assert!(block_by_number(&mut history.runner, last - 2).is_some());
        assert!(block_by_number(&mut history.runner, last - 3).is_none());
    }

    /// The real constants: 10,000 blocks, at most 16 pruned per finalize; a short chain keeps
    /// everything.
    #[test]
    fn the_real_constants() {
        assert_eq!(BLOCK_RECORDS_KEPT, 10_000);
        assert_eq!(MAX_PRUNED_PER_FINALIZE, 16);
        let mut history = History::new();
        history.advance(6);
        assert_eq!(
            range(&mut history.runner),
            Some(BlockRange { first: 0, last: 6 })
        );
        for n in 0..=6 {
            assert!(block_by_number(&mut history.runner, n).is_some());
        }
    }

    /// `kept == 0` counts as 1: the block just sealed is never pruned.
    #[test]
    fn keeping_zero_blocks_keeps_the_newest() {
        let mut history = History::new();
        history.advance(2);
        history.finalize_kept(0);
        assert_eq!(
            range(&mut history.runner),
            Some(BlockRange { first: 2, last: 2 })
        );
        assert!(block_by_number(&mut history.runner, 2).is_some());
        assert!(block_by_number(&mut history.runner, 1).is_none());
    }

    /// Missing pieces of an old block (a transaction record, a chunk, an index entry, the
    /// block's own hash entry) do not panic and the rest of the block is still pruned.
    #[test]
    fn pruning_tolerates_missing_pieces() {
        let mut history = History::new();
        let sent = [history.transfer(), history.transfer(), history.transfer()];
        history.end_block();
        history.finalize_kept(3);
        history.advance_with_kept(2, 3);
        // Block 0 went when block 3 was sealed.
        assert_eq!(
            range(&mut history.runner),
            Some(BlockRange { first: 1, last: 3 })
        );
        let hash = block_by_number(&mut history.runner, 1)
            .unwrap()
            .header
            .hash();
        let mut items = items(&mut history.runner);
        let hashes: Vec<EvmHash> = sent.iter().map(|s| s.hash).collect();
        history.runner.query_accessory(|_, state| {
            // Transaction 0: its record. Transaction 1: its first chunk. Transaction 2: its index
            // entry. And the block's hash entry.
            items
                .transactions
                .delete(&TxPosition { block: 1, index: 0 }, state)
                .unwrap();
            items
                .tx_chunks
                .delete(
                    &ChunkPosition {
                        block: 1,
                        index: 1,
                        chunk: 0,
                    },
                    state,
                )
                .unwrap();
            items.tx_positions.delete(&hashes[2], state).unwrap();
            items.block_numbers.delete(&hash, state).unwrap();
        });
        history.end_block();
        history.finalize_kept(3);
        // Block 1 is pruned.
        assert_eq!(
            range(&mut history.runner),
            Some(BlockRange { first: 2, last: 4 })
        );
        let found = stored(&mut history.runner, 1, hash, &hashes);
        assert!(!found.block && !found.block_index);
        // Transaction 0's record was missing, so its chunk and index entry stay (nothing says how
        // many chunks); the other two transactions' pieces are gone.
        assert_eq!(found.transactions[0], (false, true, true));
        assert_eq!(found.transactions[1], (false, false, false));
        assert_eq!(found.transactions[2], (false, false, false));
    }

    /// An index entry that points elsewhere is kept: a transaction hash re-pointed at another
    /// position, and a block hash re-pointed at another number.
    #[test]
    fn an_index_entry_that_points_elsewhere_is_kept() {
        let mut history = History::new();
        let sent = history.transfer();
        history.end_block();
        history.advance_with_kept(2, 3);
        let hash = block_by_number(&mut history.runner, 1)
            .unwrap()
            .header
            .hash();
        let mut items = items(&mut history.runner);
        let elsewhere = TxPosition {
            block: 99,
            index: 0,
        };
        history.runner.query_accessory(|_, state| {
            items
                .tx_positions
                .set(&sent.hash, &elsewhere, state)
                .unwrap();
            items.block_numbers.set(&hash, &77, state).unwrap();
        });
        history.end_block();
        history.finalize_kept(3);
        // Block 1 is pruned, its entries stay.
        assert!(block_by_number(&mut history.runner, 1).is_none());
        assert_eq!(
            history
                .runner
                .query_accessory(|_, state| items.tx_positions.get(&sent.hash, state)),
            Ok(Some(elsewhere))
        );
        assert_eq!(
            history
                .runner
                .query_accessory(|_, state| items.block_numbers.get(&hash, state)),
            Ok(Some(77))
        );
        // The record of the transaction itself is gone.
        assert!(
            history
                .runner
                .query_accessory(|_, state| items
                    .transactions
                    .get(&TxPosition { block: 1, index: 0 }, state))
                .unwrap()
                .is_none()
        );
    }

    /// The per-call cap: a range of `kept + 40` shrinks by at most 16 per finalize.
    #[test]
    fn a_long_range_shrinks_by_at_most_sixteen_per_finalize() {
        let mut history = History::new();
        history.advance(1);
        let mut items = items(&mut history.runner);
        let base = block_by_number(&mut history.runner, 1).unwrap();
        let kept = 3u64;
        let last = kept + 40;
        history.runner.query_accessory(|_, state| {
            for number in 0..=last {
                let mut record = base;
                record.tx_count = 0;
                record.header.number = number;
                items.blocks.set(&number, &record, state).unwrap();
            }
            items
                .block_range
                .set(&BlockRange { first: 0, last }, state)
                .unwrap();
        });
        let mut firsts = Vec::new();
        for _ in 0..4 {
            history.finalize_kept(kept);
            firsts.push(range(&mut history.runner).unwrap().first);
        }
        // 0 -> 16 -> 32 -> 41 (the last three are kept: 41, 42, 43) -> 41.
        assert_eq!(firsts, [16, 32, 41, 41]);
        assert_eq!(range(&mut history.runner).unwrap().last, last);
        let present: Vec<bool> = [0, 15, 16, 40, 41, last]
            .iter()
            .map(|n| block_by_number(&mut history.runner, *n).is_some())
            .collect();
        assert_eq!(present, [false, false, false, false, true, true]);
    }
}
