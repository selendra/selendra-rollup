//! The read functions over the EVM block history (Phase 7 S9): lookups, logs by filter, fee
//! history and the gas price suggestions.
//!
//! The pure functions (rewards, suggestions) run in every configuration; what reads accessory
//! state is native only.

mod common;
#[cfg(feature = "native")]
#[path = "common/eth.rs"]
mod eth;
#[cfg(feature = "native")]
#[path = "common/history.rs"]
mod history;

use selendra_evm::{SUGGESTED_PRIORITY_FEE_PER_GAS, block_rewards, suggested_gas_price};

// -------------------------------------------------------------------------------------------
// Pure functions

/// The suggestions: the base fee plus a zero tip.
#[test]
fn the_suggested_gas_price_is_the_next_base_fee() {
    assert_eq!(SUGGESTED_PRIORITY_FEE_PER_GAS, 0);
    for base in [0, 1, 8, 1_000_000_007, u64::MAX] {
        assert_eq!(suggested_gas_price(base), u128::from(base));
    }
}

/// The rewards of a block, by hand. Geth's walk: the transactions sorted by tip; for a
/// percentile `p` the threshold is `⌊gas_used × p / 10,000⌋`; the walk adds gas from the first
/// until the sum reaches it, and the reward is the tip where it stops.
#[test]
fn block_rewards_by_hand() {
    // An empty block: zeros, one per percentile; and none asked for, none given.
    assert_eq!(block_rewards(&[0, 5_000, 10_000], 0, &[]), [0, 0, 0]);
    assert_eq!(block_rewards(&[], 100, &[(1, 10)]), Vec::<u128>::new());
    // One transaction: every percentile is its tip.
    assert_eq!(
        block_rewards(&[0, 1, 5_000, 10_000], 100, &[(7, 100)]),
        [7, 7, 7, 7]
    );

    // Three transactions in position order: (tip 5, gas 100), (1, 300), (3, 100). Sorted by tip:
    // (1, 300), (3, 100), (5, 100); the block used 500. The sums are 300, 400, 500.
    let txs = [(5, 100), (1, 300), (3, 100)];
    // p = 0%: threshold 0, the first. 50%: 250 -> 300 reaches it. 60%: 300 -> 300 reaches it.
    // 70%: 350 -> 400. 80%: 400 -> 400. 90%: 450 -> 500. 100%: 500 -> 500.
    let percentiles = [0, 5_000, 6_000, 7_000, 8_000, 9_000, 10_000];
    assert_eq!(
        block_rewards(&percentiles, 500, &txs),
        [1, 1, 1, 3, 3, 5, 5]
    );
    // The threshold rounds down: 6,001 bps of 500 is 300.05, so 300: still the first.
    assert_eq!(block_rewards(&[6_001, 8_001], 500, &txs), [1, 3]);

    // Equal gas: three transactions of 21,000 with tips 1, 5, 3 in a block of 63,000.
    let equal = [(1, 21_000), (5, 21_000), (3, 21_000)];
    assert_eq!(
        block_rewards(&[0, 2_500, 5_000, 7_500, 10_000], 63_000, &equal),
        [1, 1, 3, 5, 5]
    );

    // A block's gas used above what its transactions sum to (inconsistent records): the walk
    // stops at the last, the highest tip; below it, at the first.
    assert_eq!(block_rewards(&[10_000], u64::MAX, &txs), [5]);
    assert_eq!(block_rewards(&[10_000], 0, &txs), [1]);
    // The same tip twice: the answer does not depend on which is first.
    assert_eq!(
        block_rewards(&[0, 5_000, 10_000], 30, &[(2, 10), (2, 20)]),
        [2, 2, 2]
    );
    // Extremes: no overflow.
    assert_eq!(
        block_rewards(
            &[10_000],
            u64::MAX,
            &[(u128::MAX, u64::MAX), (u128::MAX, u64::MAX)]
        ),
        [u128::MAX]
    );
}

#[cfg(feature = "native")]
mod native {
    use alloy_primitives::Log;
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner as PropRunner;
    use selendra_evm::test_utils::RecordItems;
    use selendra_evm::{
        BlockRange, EvmBlockRecord, EvmFeeHistory, EvmHash, EvmLog, FeeHistoryError, LogFilter,
        LogQueryError, MAX_FEE_HISTORY_BLOCKS, MAX_LOG_BLOCK_RANGE, MAX_LOG_FILTER_ADDRESSES,
        MAX_LOG_FILTER_TOPICS, MAX_LOG_RESULT_BYTES, MAX_LOG_RESULTS, TxPosition,
    };
    use selendra_primitives::EthereumAddress;

    use super::history::*;
    use crate::common::{Runner, eth};
    use crate::eth::{Kind, P};

    fn t(n: u8) -> EvmHash {
        EvmHash::from_bytes(topic(n))
    }

    fn filter(from: u64, to: u64) -> LogFilter {
        LogFilter {
            from_block: from,
            to_block: to,
            addresses: Vec::new(),
            topics: Default::default(),
        }
    }

    fn logs(runner: &mut Runner, filter: &LogFilter) -> Result<Vec<EvmLog>, LogQueryError> {
        runner.query_accessory(|rt, state| rt.evm.logs(filter, state))
    }

    fn history_of(
        runner: &mut Runner,
        newest: u64,
        count: u64,
        percentiles: &[u32],
        next: u64,
    ) -> Result<EvmFeeHistory, FeeHistoryError> {
        runner.query_accessory(|rt, state| {
            rt.evm.fee_history(count, newest, percentiles, next, state)
        })
    }

    // ---------------------------------------------------------------------------------------
    // 11. Lookups

    /// Block 1 holds three transactions, block 2 none, block 3 one.
    fn lookup_chain() -> (History, Vec<Sent>) {
        let mut history = History::new();
        let mut sent = vec![history.transfer(), history.create()];
        sent.push(history.call(
            EMITTER_AT + 1,
            emit_data(&[topic(1)], b"abc"),
            300_000,
            true,
            vec![log_of(EMITTER_AT + 1, &[topic(1)], b"abc")],
        ));
        history.end_block();
        history.end_block();
        sent.push(history.transfer());
        history.end_block();
        (history, sent)
    }

    #[test]
    fn lookups_by_number_hash_position_and_transaction_hash() {
        let (mut history, sent) = lookup_chain();
        let runner = &mut history.runner;
        assert_eq!(
            runner.query_accessory(|rt, state| rt.evm.block_range(state)),
            Some(BlockRange { first: 0, last: 3 })
        );
        assert_eq!(
            runner.query_accessory(|rt, state| rt.evm.latest_block_number(state)),
            Some(3)
        );
        // Blocks by number and by hash, and the genesis block.
        for (number, count) in [(0, 0), (1, 3), (2, 0), (3, 1)] {
            let record = block_by_number(runner, number).unwrap();
            assert_eq!(record.tx_count, count);
            assert_eq!(record.header.number, number);
            let hash = record.header.hash();
            assert_eq!(
                runner.query_accessory(|rt, state| rt.evm.block_by_hash(&hash, state)),
                Some(record)
            );
        }
        assert!(block_by_number(runner, 4).is_none());
        assert!(block_by_number(runner, u64::MAX).is_none());
        // An unknown hash.
        let unknown = EvmHash::from_bytes([9; 32]);
        assert!(
            runner
                .query_accessory(|rt, state| rt.evm.block_by_hash(&unknown, state))
                .is_none()
        );
        assert!(
            runner
                .query_accessory(|rt, state| rt.evm.transaction_by_hash(&unknown, state))
                .is_none()
        );

        // Transactions by position and by hash agree, with their block's hash.
        let positions = [(1u64, 0u64), (1, 1), (1, 2), (3, 0)];
        for ((block, index), expected) in positions.into_iter().zip(&sent) {
            let by_position = transaction_at(runner, block, index).unwrap();
            let by_hash = transaction_by_hash(runner, expected.hash).unwrap();
            assert_eq!(by_position, by_hash);
            assert_eq!(by_position.position, TxPosition { block, index });
            assert_eq!(
                by_position.block_hash,
                block_by_number(runner, block).unwrap().header.hash()
            );
            assert_eq!(by_position.tx, expected.leaf);
        }
        assert!(transaction_at(runner, 1, 3).is_none());
        assert!(transaction_at(runner, 2, 0).is_none());
        assert!(transaction_at(runner, 99, 0).is_none());

        // The transactions of a block, and of an empty one: `Some` of none.
        let block_one = block_transactions(runner, 1).unwrap();
        assert_eq!(block_one.len(), 3);
        assert_eq!(
            block_one
                .iter()
                .map(|tx| tx.record.hash)
                .collect::<Vec<_>>(),
            sent[..3].iter().map(|s| s.hash).collect::<Vec<_>>()
        );
        assert_eq!(block_transactions(runner, 2), Some(Vec::new()));
        assert_eq!(block_transactions(runner, 0), Some(Vec::new()));
        assert!(block_transactions(runner, 4).is_none());
    }

    /// Pruned and wrong-hash entries read as `None`.
    #[test]
    fn pruned_and_wrongly_indexed_entries_read_as_none() {
        let (mut history, sent) = lookup_chain();
        history.finalize_kept(2);
        let runner = &mut history.runner;
        // Blocks 2 and 3 are kept; 0 and 1 are pruned, with their transactions.
        assert!(block_by_number(runner, 1).is_none());
        assert!(transaction_at(runner, 1, 0).is_none());
        assert!(transaction_by_hash(runner, sent[0].hash).is_none());
        assert!(block_transactions(runner, 1).is_none());
        assert!(transaction_by_hash(runner, sent[3].hash).is_some());
        // An index entry that leads to a block with another hash is no answer.
        let mut items = items(runner);
        let other = block_by_number(runner, 3).unwrap().header.hash();
        let fake = EvmHash::from_bytes([7; 32]);
        runner.query_accessory(|_, state| items.block_numbers.set(&fake, &3, state).unwrap());
        assert!(
            runner
                .query_accessory(|rt, state| rt.evm.block_by_hash(&fake, state))
                .is_none()
        );
        assert!(
            runner
                .query_accessory(|rt, state| rt.evm.block_by_hash(&other, state))
                .is_some()
        );
        // The same for a transaction hash.
        runner.query_accessory(|_, state| {
            items
                .tx_positions
                .set(&fake, &TxPosition { block: 3, index: 0 }, state)
                .unwrap();
        });
        assert!(transaction_by_hash(runner, fake).is_none());
    }

    /// A missing or a damaged piece reads as `None`, never a panic.
    #[test]
    fn a_missing_or_damaged_piece_reads_as_none() {
        let (mut history, sent) = lookup_chain();
        let mut items = items(&mut history.runner);
        let runner = &mut history.runner;
        let chunk = selendra_evm::ChunkPosition {
            block: 1,
            index: 1,
            chunk: 0,
        };
        let original = runner
            .query_accessory(|_, state| items.tx_chunks.get(&chunk, state))
            .unwrap()
            .unwrap();
        // A shorter chunk: the lengths do not add up.
        runner.query_accessory(|_, state| {
            items
                .tx_chunks
                .set(&chunk, &original[..original.len() - 1].to_vec(), state)
                .unwrap();
        });
        assert!(transaction_at(runner, 1, 1).is_none());
        assert!(block_transactions(runner, 1).is_none());
        // The other transactions of the block are still there.
        assert!(transaction_at(runner, 1, 0).is_some());
        // A missing chunk, and a missing record.
        runner.query_accessory(|_, state| items.tx_chunks.delete(&chunk, state).unwrap());
        assert!(transaction_at(runner, 1, 1).is_none());
        runner.query_accessory(|_, state| {
            items.tx_chunks.set(&chunk, &original, state).unwrap();
            items
                .transactions
                .delete(&TxPosition { block: 1, index: 1 }, state)
                .unwrap();
        });
        assert!(transaction_at(runner, 1, 1).is_none());
        assert!(transaction_by_hash(runner, sent[1].hash).is_none());
        // Garbage of the right length in place of the leaves: the receipt does not decode.
        let at = selendra_evm::ChunkPosition {
            block: 3,
            index: 0,
            chunk: 0,
        };
        let garbage_len = runner
            .query_accessory(|_, state| items.tx_chunks.get(&at, state))
            .unwrap()
            .unwrap()
            .len();
        runner.query_accessory(|_, state| {
            items
                .tx_chunks
                .set(
                    &selendra_evm::ChunkPosition {
                        block: 3,
                        index: 0,
                        chunk: 0,
                    },
                    &vec![0xff; garbage_len],
                    state,
                )
                .unwrap();
        });
        assert!(transaction_at(runner, 3, 0).is_none());
    }

    // ---------------------------------------------------------------------------------------
    // 12. Logs

    /// A chain of five blocks of `emitter` calls (block 3 is empty): which topics each log
    /// has is a fixed pseudo-random pattern.
    fn corpus() -> History {
        let mut history = History::new();
        for block in 1..=5u8 {
            if block != 3 {
                for index in 0..3u8 {
                    let n = (block * 7 + index * 3) % 5;
                    let topics: Vec<[u8; 32]> =
                        (0..n).map(|i| topic((block + index + i) % 4 + 1)).collect();
                    let data = vec![block, index];
                    history.call(
                        EMITTER_AT + n,
                        emit_data(&topics, &data),
                        300_000,
                        true,
                        vec![log_of(EMITTER_AT + n, &topics, &data)],
                    );
                }
            }
            history.end_block();
        }
        history
    }

    /// Every log of blocks `0..=last`, in order, with where it is.
    fn all_logs(runner: &mut Runner, last: u64) -> Vec<EvmLog> {
        let mut out = Vec::new();
        for number in 0..=last {
            let hash = block_by_number(runner, number).unwrap().header.hash();
            for tx in block_transactions(runner, number).unwrap() {
                for (offset, log) in tx.receipt.logs.iter().enumerate() {
                    out.push(EvmLog {
                        address: log.address.into(),
                        topics: log.data.topics().iter().map(|t| (*t).into()).collect(),
                        data: log.data.data.to_vec(),
                        block_number: number,
                        block_hash: hash,
                        tx_hash: tx.record.hash,
                        tx_index: tx.position.index,
                        log_index: tx.record.log_index_start + offset as u64,
                    });
                }
            }
        }
        out
    }

    /// The filter, applied by brute force to every log.
    fn brute_force(all: &[EvmLog], filter: &LogFilter) -> Vec<EvmLog> {
        all.iter()
            .filter(|log| (filter.from_block..=filter.to_block).contains(&log.block_number))
            .filter(|log| filter.addresses.is_empty() || filter.addresses.contains(&log.address))
            .filter(|log| {
                (0..4).all(|p| {
                    filter.topics[p].is_empty()
                        || log
                            .topics
                            .get(p)
                            .is_some_and(|t| filter.topics[p].contains(t))
                })
            })
            .cloned()
            .collect()
    }

    #[test]
    fn logs_by_address_topics_and_block_range() {
        let mut history = corpus();
        let runner = &mut history.runner;
        let all = all_logs(runner, 5);
        assert_eq!(all.len(), 12);
        // No filter at all: every log, in order, with the right indexes and hashes.
        let found = logs(runner, &filter(0, 5)).unwrap();
        assert_eq!(found, all);
        for (n, log) in all.iter().enumerate() {
            // Within a block, the log index runs 0, 1, 2 and the transaction index likewise.
            assert_eq!(log.log_index, n as u64 % 3);
            assert_eq!(log.tx_index, n as u64 % 3);
        }
        let tx = transaction_at(runner, 1, 1).unwrap();
        let log = all
            .iter()
            .find(|l| l.block_number == 1 && l.tx_index == 1)
            .unwrap();
        assert_eq!(log.tx_hash, tx.record.hash);
        assert_eq!(log.block_hash, tx.block_hash);

        // A range: only its blocks'.
        let some = logs(runner, &filter(2, 4)).unwrap();
        assert_eq!(some, brute_force(&all, &filter(2, 4)));
        assert_eq!(some.len(), 6);
        // The empty block has none, and a single block works.
        assert_eq!(logs(runner, &filter(3, 3)).unwrap(), Vec::new());
        assert_eq!(logs(runner, &filter(1, 1)).unwrap().len(), 3);

        // An address.
        let mut by_address = filter(0, 5);
        by_address.addresses = vec![eth(EMITTER_AT + 2)];
        let found = logs(runner, &by_address).unwrap();
        assert!(!found.is_empty());
        assert!(found.iter().all(|log| log.address == eth(EMITTER_AT + 2)));
        assert_eq!(found, brute_force(&all, &by_address));
        // Several addresses (an OR), one of which emits nothing.
        by_address.addresses = vec![eth(EMITTER_AT + 2), eth(EMITTER_AT + 4), eth(0x99)];
        assert_eq!(
            logs(runner, &by_address).unwrap(),
            brute_force(&all, &by_address)
        );

        // Topics: an OR within a position.
        let mut by_topic = filter(0, 5);
        by_topic.topics[0] = vec![t(1), t(3)];
        let found = logs(runner, &by_topic).unwrap();
        assert!(!found.is_empty());
        assert!(
            found
                .iter()
                .all(|log| [t(1), t(3)].contains(&log.topics[0]))
        );
        assert_eq!(found, brute_force(&all, &by_topic));
        // An AND across positions.
        by_topic.topics[1] = vec![t(2)];
        let found = logs(runner, &by_topic).unwrap();
        assert!(found.iter().all(|log| log.topics[1] == t(2)));
        assert_eq!(found, brute_force(&all, &by_topic));
        // A wildcard first position: the second alone.
        let mut wild = filter(0, 5);
        wild.topics[1] = vec![t(2), t(4)];
        let found = logs(runner, &wild).unwrap();
        assert!(!found.is_empty());
        assert!(found.iter().all(|log| log.topics.len() >= 2));
        assert_eq!(found, brute_force(&all, &wild));
        // A position beyond a log's topics does not match: only logs of four topics have a fourth.
        let mut fourth = filter(0, 5);
        fourth.topics[3] = vec![t(1), t(2), t(3), t(4)];
        let found = logs(runner, &fourth).unwrap();
        assert!(found.iter().all(|log| log.topics.len() == 4));
        assert_eq!(found, brute_force(&all, &fourth));
        // A topic nobody emitted.
        let mut none = filter(0, 5);
        none.topics[0] = vec![t(9)];
        assert_eq!(logs(runner, &none).unwrap(), Vec::new());
    }

    /// The bloom skips nothing that matches: a corpus of filters against brute force.
    #[test]
    fn logs_equal_a_brute_force_over_every_record() {
        let mut history = corpus();
        let runner = &mut history.runner;
        let all = all_logs(runner, 5);
        let addresses: Vec<EthereumAddress> = (0..5)
            .map(|n| eth(EMITTER_AT + n))
            .chain([eth(0x99)])
            .collect();
        let strategy = (
            0u64..=5,
            0u64..=5,
            proptest::collection::vec(0usize..6, 0..4),
            proptest::collection::vec(proptest::collection::vec(1u8..=6, 0..3), 4),
        );
        let mut prop = PropRunner::deterministic();
        let mut nonempty = 0;
        for _ in 0..400 {
            let (a, b, address_picks, topic_picks) =
                strategy.new_tree(&mut prop).unwrap().current();
            let mut filter = filter(a.min(b), a.max(b));
            filter.addresses = address_picks.iter().map(|i| addresses[*i]).collect();
            for (position, picks) in topic_picks.iter().enumerate() {
                filter.topics[position] = picks.iter().map(|n| t(*n)).collect();
            }
            let found = logs(runner, &filter).unwrap();
            assert_eq!(found, brute_force(&all, &filter), "{filter:?}");
            nonempty += usize::from(!found.is_empty());
        }
        // The corpus is not trivially empty.
        assert!(nonempty > 15, "{nonempty}");
    }

    /// Each error, in the stated order.
    #[test]
    fn log_queries_are_refused_in_order() {
        let mut history = corpus();
        let mut items = items(&mut history.runner);
        let runner = &mut history.runner;
        let addresses = |n: usize| vec![eth(EMITTER_AT); n];
        let topics = |n: usize| vec![t(1); n];

        // 1. `from > to`, before anything else.
        let mut bad = filter(4, 3);
        bad.addresses = addresses(MAX_LOG_FILTER_ADDRESSES + 1);
        assert_eq!(
            logs(runner, &bad),
            Err(LogQueryError::InvalidRange { from: 4, to: 3 })
        );
        // 2. A range of more than 10,000 blocks needs no recorded block, and comes before the
        // filter's own limits and the head.
        let mut wide = filter(0, MAX_LOG_BLOCK_RANGE);
        wide.addresses = addresses(MAX_LOG_FILTER_ADDRESSES + 1);
        assert_eq!(
            logs(runner, &wide),
            Err(LogQueryError::RangeTooLarge {
                from: 0,
                to: MAX_LOG_BLOCK_RANGE
            })
        );
        assert_eq!(
            logs(runner, &filter(u64::MAX - MAX_LOG_BLOCK_RANGE, u64::MAX)),
            Err(LogQueryError::RangeTooLarge {
                from: u64::MAX - MAX_LOG_BLOCK_RANGE,
                to: u64::MAX
            })
        );
        // Exactly 10,000 blocks is allowed (and is beyond the head here).
        assert_eq!(
            logs(runner, &filter(0, MAX_LOG_BLOCK_RANGE - 1)),
            Err(LogQueryError::BeyondHead { last: Some(5) })
        );
        // 3. Too many addresses, before the head.
        let mut many = filter(0, 99);
        many.addresses = addresses(MAX_LOG_FILTER_ADDRESSES + 1);
        assert_eq!(
            logs(runner, &many),
            Err(LogQueryError::TooManyAddresses {
                len: MAX_LOG_FILTER_ADDRESSES + 1
            })
        );
        // The limit itself is fine.
        many.addresses = addresses(MAX_LOG_FILTER_ADDRESSES);
        many.to_block = 5;
        assert!(logs(runner, &many).is_ok());
        // 4. Too many topics at a position.
        let mut many = filter(0, 99);
        many.topics[2] = topics(MAX_LOG_FILTER_TOPICS + 1);
        assert_eq!(
            logs(runner, &many),
            Err(LogQueryError::TooManyTopics {
                position: 2,
                len: MAX_LOG_FILTER_TOPICS + 1
            })
        );
        many.topics[2] = topics(MAX_LOG_FILTER_TOPICS);
        many.to_block = 5;
        assert!(logs(runner, &many).is_ok());
        // 5. Beyond the head.
        assert_eq!(
            logs(runner, &filter(0, 6)),
            Err(LogQueryError::BeyondHead { last: Some(5) })
        );
        // No block recorded: no range.
        runner.query_accessory(|_, state| items.block_range.delete(state).unwrap());
        assert_eq!(
            logs(runner, &filter(0, 0)),
            Err(LogQueryError::BeyondHead { last: None })
        );
        runner.query_accessory(|_, state| {
            items
                .block_range
                .set(&BlockRange { first: 2, last: 5 }, state)
                .unwrap();
        });
        // 6. Before the first block kept; the head is checked before it.
        assert_eq!(
            logs(runner, &filter(0, 5)),
            Err(LogQueryError::Pruned { first: 2 })
        );
        assert_eq!(
            logs(runner, &filter(0, 6)),
            Err(LogQueryError::BeyondHead { last: Some(5) })
        );
        assert!(logs(runner, &filter(2, 5)).is_ok());
    }

    /// 10,000 logs in a query is fine, 10,001 is an error and not a truncation.
    #[test]
    fn more_than_ten_thousand_logs_is_an_error() {
        let mut history = History::new();
        // Block 1: 10,000 empty logs from one transaction.
        let exact: Vec<_> = (0..10_000).map(|_| log_of(EXACT_AT, &[], &[])).collect();
        history.call(EXACT_AT, vec![], 16_000_000, true, exact);
        history.end_block();
        // Block 2: 10,001.
        let many: Vec<_> = (0..10_001).map(|_| log_of(MANY_AT, &[], &[])).collect();
        history.call(MANY_AT, vec![], 16_000_000, true, many);
        history.end_block();
        let runner = &mut history.runner;
        assert_eq!(MAX_LOG_RESULTS, 10_000);
        let found = logs(runner, &filter(1, 1)).unwrap();
        assert_eq!(found.len(), 10_000);
        assert_eq!(found[0].log_index, 0);
        assert_eq!(found[9_999].log_index, 9_999);
        assert_eq!(
            logs(runner, &filter(2, 2)),
            Err(LogQueryError::TooManyResults)
        );
        // The error is not a truncation of the first block either: both together.
        assert_eq!(
            logs(runner, &filter(1, 2)),
            Err(LogQueryError::TooManyResults)
        );
        // A filter that leaves them out is fine.
        let mut other = filter(1, 2);
        other.addresses = vec![eth(0x99)];
        assert_eq!(logs(runner, &other), Ok(Vec::new()));
    }

    /// Replaces the receipt of the transaction at `(block, index)` with one that holds `logs`
    /// (the leaf stays), so a query that reads it finds them.
    fn plant_logs(runner: &mut Runner, block: u64, index: u64, leaf: &[u8], logs: &[Log]) {
        let mut items = items(runner);
        let position = TxPosition { block, index };
        let receipt = receipt_leaf(Some(0x53), true, 21_000, logs);
        runner.query_accessory(|_, state| {
            let mut record = items.transactions.get(&position, state).unwrap().unwrap();
            record.receipt_len = receipt.len() as u64;
            items.transactions.set(&position, &record, state).unwrap();
            let chunk = selendra_evm::ChunkPosition {
                block,
                index,
                chunk: 0,
            };
            let bytes = [leaf, receipt.as_slice()].concat();
            items.tx_chunks.set(&chunk, &bytes, state).unwrap();
        });
    }

    fn planted() -> Vec<Log> {
        vec![log_of(EMITTER_AT, &[], b"planted")]
    }

    /// P7-68 (b): a block whose header bloom is all zero has no logs, so a wildcard filter does
    /// not read its transactions: a log planted in a receipt of such a block is not returned
    /// (before the fix the wildcard assembled every transaction).
    #[test]
    fn a_block_with_an_empty_bloom_is_skipped_for_every_filter() {
        let mut history = History::new();
        history.transfer();
        let last = history.transfer();
        history.end_block();
        let runner = &mut history.runner;
        assert!(
            block_by_number(runner, 1)
                .unwrap()
                .header
                .logs_bloom
                .iter()
                .all(|byte| *byte == 0)
        );
        plant_logs(runner, 1, 1, &last.leaf, &planted());
        assert_eq!(logs(runner, &filter(1, 1)), Ok(Vec::new()));
    }

    /// P7-68 (c): a transaction whose log count is zero (the next record's `log_index_start`
    /// equals its own) is not read: a log planted in its receipt is not returned (before the fix
    /// the receipt was read and the planted log came back). The last transaction is read.
    #[test]
    fn a_transaction_known_to_have_no_logs_is_not_read() {
        let mut history = History::new();
        history.transfer();
        let emit = history.call(
            EMITTER_AT + 1,
            emit_data(&[topic(1)], b"abc"),
            300_000,
            true,
            vec![log_of(EMITTER_AT + 1, &[topic(1)], b"abc")],
        );
        history.end_block();
        let runner = &mut history.runner;
        let transfer = transaction_at(runner, 1, 0).unwrap();
        plant_logs(runner, 1, 0, &transfer.tx, &planted());
        let found = logs(runner, &filter(1, 1)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tx_hash, emit.hash);
        assert_eq!(found[0].data, b"abc");
        // The last transaction is read even though nothing follows it: planting there is seen.
        plant_logs(runner, 1, 1, &emit.leaf, &planted());
        let found = logs(runner, &filter(1, 1)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].data, b"planted");
    }

    /// P7-68 (d): the logs come from the receipt's chunks only. A transaction whose leaf spans a
    /// whole chunk and more has its receipt start in chunk 1: with chunk 0 (leaf only) gone the
    /// logs are still read (before the fix chunk 0 was required).
    #[test]
    fn logs_read_only_the_chunks_of_the_receipt() {
        let (mut history, sent) = lookup_chain();
        let runner = &mut history.runner;
        let mut items = items(runner);
        let position = TxPosition { block: 1, index: 2 };
        let chunk_bytes = selendra_evm::CHUNK_BYTES;
        runner.query_accessory(|_, state| {
            let record = items.transactions.get(&position, state).unwrap().unwrap();
            let at = |chunk| selendra_evm::ChunkPosition {
                block: 1,
                index: 2,
                chunk,
            };
            let joined = items.tx_chunks.get(&at(0), state).unwrap().unwrap();
            // The leaf grows to a whole chunk plus its old length; chunk 0 is gone and chunk 1
            // holds the old leaf and the receipt.
            let mut moved = record;
            moved.tx_len += chunk_bytes;
            items.transactions.set(&position, &moved, state).unwrap();
            items.tx_chunks.delete(&at(0), state).unwrap();
            items.tx_chunks.set(&at(1), &joined, state).unwrap();
        });
        assert!(transaction_at(runner, 1, 2).is_none());
        let found = logs(runner, &filter(1, 1)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tx_hash, sent[2].hash);
        assert_eq!(found[0].data, b"abc");
    }

    /// P7-68 (a): logs are capped by bytes as well as count (a log counts
    /// `20 + 32 × topics + data`). 20 logs of 64 KiB are 1,310,800 bytes: the cap accepts that
    /// and refuses one byte less.
    #[test]
    fn logs_are_capped_by_bytes() {
        let mut history = History::new();
        let big: Vec<_> = (0..20)
            .map(|_| log_of(BIG_AT, &[], &vec![0u8; 65_536]))
            .collect();
        history.call(BIG_AT, vec![], 16_000_000, true, big);
        history.call(
            EMITTER_AT + 2,
            emit_data(&[topic(1), topic(2)], b"abc"),
            300_000,
            true,
            vec![log_of(EMITTER_AT + 2, &[topic(1), topic(2)], b"abc")],
        );
        history.end_block();
        let runner = &mut history.runner;
        let capped = |runner: &mut Runner, max_results, max_bytes| {
            runner.query_accessory(|rt, state| {
                selendra_evm::test_utils::logs_capped(
                    &rt.evm,
                    &filter(1, 1),
                    max_results,
                    max_bytes,
                    state,
                )
            })
        };
        // The 21 logs: 20 × (20 + 65,536) and 20 + 64 + 3.
        let total = 20 * (20 + 65_536) + 20 + 64 + 3;
        assert_eq!(capped(runner, 100, total).unwrap().len(), 21);
        assert_eq!(
            capped(runner, 100, total - 1),
            Err(LogQueryError::TooManyResultBytes)
        );
        // The count cap is still the count cap.
        assert_eq!(
            capped(runner, 20, total),
            Err(LogQueryError::TooManyResults)
        );
    }

    /// P7-68 (a): the public query uses `MAX_LOG_RESULT_BYTES` (32 MiB): 25 transactions of
    /// 1,310,800 bytes of logs are under it, a 26th is over, and it is an error, not a
    /// truncation.
    #[test]
    fn the_public_log_query_stops_at_32_mib() {
        assert_eq!(MAX_LOG_RESULT_BYTES, 32 * 1024 * 1024);
        let mut history = History::new();
        for _ in 0..25 {
            let big: Vec<_> = (0..20)
                .map(|_| log_of(BIG_AT, &[], &vec![0u8; 65_536]))
                .collect();
            history.call(BIG_AT, vec![], 16_000_000, true, big);
        }
        history.end_block();
        let big: Vec<_> = (0..20)
            .map(|_| log_of(BIG_AT, &[], &vec![0u8; 65_536]))
            .collect();
        history.call(BIG_AT, vec![], 16_000_000, true, big);
        history.end_block();
        let runner = &mut history.runner;
        assert_eq!(logs(runner, &filter(1, 1)).unwrap().len(), 500);
        assert_eq!(
            logs(runner, &filter(1, 2)),
            Err(LogQueryError::TooManyResultBytes)
        );
    }

    /// P7-70 (a): the position-based reads refuse an index at or past the block record's
    /// `tx_count`, whatever records linger from an earlier run of the height.
    #[test]
    fn a_position_past_the_blocks_count_reads_as_none() {
        let (mut history, sent) = lookup_chain();
        let runner = &mut history.runner;
        let mut items = items(runner);
        let mut record = block_by_number(runner, 1).unwrap();
        record.tx_count = 1;
        runner.query_accessory(|_, state| items.blocks.set(&1, &record, state).unwrap());
        assert!(transaction_at(runner, 1, 0).is_some());
        assert!(transaction_at(runner, 1, 1).is_none());
        assert!(transaction_by_hash(runner, sent[0].hash).is_some());
        assert!(transaction_by_hash(runner, sent[1].hash).is_none());
        assert!(transaction_by_hash(runner, sent[2].hash).is_none());
        assert_eq!(block_transactions(runner, 1).unwrap().len(), 1);
    }

    /// P7-70 (b): a height run again with fewer transactions: the finalize hook prunes the old
    /// run's records past the new count (record, chunks and hash entry).
    #[test]
    fn a_rerun_height_with_fewer_transactions_prunes_the_old_records() {
        use selendra_modules_api::Module;

        let (mut history, sent) = lookup_chain();
        let runner = &mut history.runner;
        let mut items = items(runner);
        let mut record = block_by_number(runner, 1).unwrap();
        record.tx_count = 1;
        record.header.state_root = EvmHash::default();
        let root = runner.root();
        runner.query_accessory(|rt, state| {
            items.unsealed_block.set(&record, state).unwrap();
            rt.evm.finalize_hook(&root, state);
        });
        assert_eq!(block_by_number(runner, 1).unwrap().tx_count, 1);
        runner.query_accessory(|_, state| {
            for index in [1, 2] {
                let position = TxPosition { block: 1, index };
                assert!(items.transactions.get(&position, state).unwrap().is_none());
                let chunk = selendra_evm::ChunkPosition {
                    block: 1,
                    index,
                    chunk: 0,
                };
                assert!(items.tx_chunks.get(&chunk, state).unwrap().is_none());
                assert!(
                    items
                        .tx_positions
                        .get(&sent[index as usize].hash, state)
                        .unwrap()
                        .is_none()
                );
            }
            let first = TxPosition { block: 1, index: 0 };
            assert!(items.transactions.get(&first, state).unwrap().is_some());
            assert!(
                items
                    .tx_positions
                    .get(&sent[0].hash, state)
                    .unwrap()
                    .is_some()
            );
        });
        // The block after it is untouched.
        assert!(transaction_at(runner, 3, 0).is_some());
    }

    // ---------------------------------------------------------------------------------------
    // 13. Fee history

    /// Blocks 0..=4 with base fees 8, 8, 12, 2 and 3 (the chain's price is set one block ahead):
    /// block 1 a transfer (tip 0), block 2 three transfers of equal gas with tips 1, 5 and 3,
    /// block 3 empty, block 4 three Ethereum transfers of different gas with tips 2, 2 and 7.
    fn fee_chain() -> (History, Vec<Sent>, Vec<Sent>) {
        let mut history = History::new();
        // Block 1 has the base fee 8 of genesis.
        history.transfer();
        history.set_next_base_fee(6, 6); // block 2: 12
        history.end_block();
        let tipped = |prio: u128, data: usize| P {
            to: Some([BOB; 20]),
            value: 1,
            data: vec![0x01; data],
            gas_limit: 100_000,
            price: 30,
            priority: prio,
            ..P::new(Kind::Eip1559)
        };
        let equal = vec![
            history.rlp(tipped(1, 0), true, vec![]),
            history.rlp(tipped(5, 0), true, vec![]),
            history.rlp(tipped(3, 0), true, vec![]),
        ];
        history.set_next_base_fee(1, 1); // block 3: 2
        history.end_block();
        history.set_next_base_fee(1, 2); // block 4: 3
        history.end_block();
        let different = vec![
            history.rlp(tipped(2, 100), true, vec![]),
            history.rlp(tipped(2, 10), true, vec![]),
            history.rlp(tipped(7, 1), true, vec![]),
        ];
        history.end_block();
        (history, equal, different)
    }

    #[test]
    fn the_fee_history_of_the_blocks() {
        let (mut history, equal, different) = fee_chain();
        let runner = &mut history.runner;
        let header = |runner: &mut Runner, n| block_by_number(runner, n).unwrap().header;
        assert_eq!(
            (0..=4)
                .map(|n| header(runner, n).base_fee)
                .collect::<Vec<_>>(),
            [8, 8, 12, 2, 3]
        );
        assert_eq!(
            equal.iter().map(|s| s.price).collect::<Vec<_>>(),
            [13, 17, 15]
        );
        assert_eq!(
            equal.iter().map(|s| s.gas_used).collect::<Vec<_>>(),
            [21_000; 3]
        );
        // The last block recorded is 4 (block 5 is in progress).
        assert_eq!(
            runner.query_accessory(|rt, state| rt.evm.latest_block_number(state)),
            Some(4)
        );

        // No percentiles: no rewards; the last base fee is the caller's (block 5 is not
        // recorded); the gas used and limit are the headers'.
        let history_all = history_of(runner, 4, 5, &[], 77).unwrap();
        assert_eq!(history_all.oldest_block, 0);
        assert_eq!(history_all.base_fees, [8, 8, 12, 2, 3, 77]);
        assert_eq!(
            history_all.gas_used_and_limit,
            (0..=4)
                .map(|n| (header(runner, n).gas_used, header(runner, n).gas_limit))
                .collect::<Vec<_>>()
        );
        assert_eq!(history_all.rewards, None);
        assert_eq!(history_all.gas_used_and_limit[2].0, 63_000);

        // The next block's base fee comes from its record when there is one.
        let middle = history_of(runner, 2, 3, &[], 77).unwrap();
        assert_eq!(middle.oldest_block, 0);
        assert_eq!(middle.base_fees, [8, 8, 12, 2]);
        let two = history_of(runner, 4, 2, &[], 77).unwrap();
        assert_eq!(two.oldest_block, 3);
        assert_eq!(two.base_fees, [2, 3, 77]);
        assert_eq!(two.gas_used_and_limit.len(), 2);
        // One block, and more blocks than there are before it.
        let one = history_of(runner, 1, 1, &[], 77).unwrap();
        assert_eq!((one.oldest_block, one.base_fees), (1, vec![8, 12]));
        let before_genesis = history_of(runner, 1, 50, &[], 77).unwrap();
        assert_eq!(before_genesis.oldest_block, 0);
        assert_eq!(before_genesis.base_fees, [8, 8, 12]);

        // Rewards at 0%, 25%, 50%, 75% and 100%.
        let percentiles = [0, 2_500, 5_000, 7_500, 10_000];
        let with = history_of(runner, 4, 5, &percentiles, 77).unwrap();
        let rewards = with.rewards.unwrap();
        assert_eq!(rewards.len(), 5);
        // The genesis block, block 3 (empty): zeros. Block 1: one transfer at the base fee: tip 0.
        assert_eq!(rewards[0], [0, 0, 0, 0, 0]);
        assert_eq!(rewards[1], [0, 0, 0, 0, 0]);
        assert_eq!(rewards[3], [0, 0, 0, 0, 0]);
        // Block 2, by hand: tips 1, 5, 3 at 21,000 gas each (the base fee is 12 and the prices
        // 13, 17, 15), sorted 1, 3, 5, in a block of 63,000: thresholds 0; 15,750; 31,500; 47,250;
        // 63,000 against the sums 21,000, 42,000, 63,000.
        assert_eq!(rewards[2], [1, 1, 3, 5, 5]);
        // Block 4: tips 2, 2, 7 (base fee 3), gas by the calls' own use. Sorted by tip: the two
        // tips of 2 (positions 0, 1), then 7; the cumulative gas is `g0`, `g0 + g1`, all.
        let gas: Vec<u64> = different.iter().map(|s| s.gas_used).collect();
        let total: u64 = gas.iter().sum();
        assert_eq!(header(runner, 4).gas_used, total);
        let tips = [2u128, 2, 7];
        let cumulative = [gas[0], gas[0] + gas[1], total];
        let expected: Vec<u128> = percentiles
            .iter()
            .map(|p| {
                let threshold = u128::from(total) * u128::from(*p) / 10_000;
                let index = cumulative
                    .iter()
                    .position(|c| u128::from(*c) >= threshold)
                    .unwrap();
                tips[index]
            })
            .collect();
        assert_eq!(rewards[4], expected);
        // The 100th percentile is the highest tip, and the 0th the lowest.
        assert_eq!((rewards[4][0], rewards[4][4]), (2, 7));
    }

    #[test]
    fn fee_history_limits_and_errors() {
        let (mut history, _, _) = fee_chain();
        let runner = &mut history.runner;
        // A count of zero is an empty history, even with bad percentiles or an unknown block.
        let empty = history_of(runner, 99, 0, &[20_000], 5).unwrap();
        assert_eq!(
            empty,
            EvmFeeHistory {
                oldest_block: 0,
                base_fees: vec![],
                gas_used_and_limit: vec![],
                rewards: None
            }
        );
        // The newest block must be recorded: not past the head, not pruned.
        assert_eq!(
            history_of(runner, 5, 1, &[], 5),
            Err(FeeHistoryError::BlockNotFound { number: 5 })
        );
        assert_eq!(
            history_of(runner, u64::MAX, 1, &[], 5),
            Err(FeeHistoryError::BlockNotFound { number: u64::MAX })
        );
        // Percentiles: at most 100, each at most 10,000, non-decreasing.
        let hundred: Vec<u32> = (0..100).collect();
        assert!(history_of(runner, 4, 1, &hundred, 5).is_ok());
        let hundred_one: Vec<u32> = (0..101).collect();
        assert_eq!(
            history_of(runner, 4, 1, &hundred_one, 5),
            Err(FeeHistoryError::TooManyPercentiles { len: 101 })
        );
        assert_eq!(
            history_of(runner, 4, 1, &[10_000], 5).map(|h| h.rewards.unwrap().len()),
            Ok(1)
        );
        assert_eq!(
            history_of(runner, 4, 1, &[0, 10_001], 5),
            Err(FeeHistoryError::InvalidPercentile { index: 1 })
        );
        assert_eq!(
            history_of(runner, 4, 1, &[5_000, 4_999], 5),
            Err(FeeHistoryError::InvalidPercentile { index: 1 })
        );
        assert!(history_of(runner, 4, 1, &[5_000, 5_000], 5).is_ok());
        // Pruned blocks clip the start of the history, and cannot be the newest.
        history.finalize_kept(3);
        let runner = &mut history.runner;
        let clipped = history_of(runner, 4, 5, &[], 77).unwrap();
        assert_eq!(clipped.oldest_block, 2);
        assert_eq!(clipped.base_fees, [12, 2, 3, 77]);
        assert_eq!(clipped.gas_used_and_limit.len(), 3);
        assert_eq!(
            history_of(runner, 1, 1, &[], 5),
            Err(FeeHistoryError::BlockNotFound { number: 1 })
        );
    }

    /// More than 1,024 blocks are capped at 1,024.
    #[test]
    fn a_long_fee_history_is_capped() {
        let mut history = History::new();
        history.advance(1);
        let mut items: RecordItems = items(&mut history.runner);
        let base = block_by_number(&mut history.runner, 1).unwrap();
        history.runner.query_accessory(|_, state| {
            for number in 0..=2_000u64 {
                let mut record: EvmBlockRecord = base;
                record.tx_count = 0;
                record.header.number = number;
                record.header.base_fee = number;
                items.blocks.set(&number, &record, state).unwrap();
            }
            items
                .block_range
                .set(
                    &BlockRange {
                        first: 0,
                        last: 2_000,
                    },
                    state,
                )
                .unwrap();
        });
        assert_eq!(MAX_FEE_HISTORY_BLOCKS, 1_024);
        for count in [5_000, 1_025, 1_024 + 1_000_000] {
            let found = history_of(&mut history.runner, 2_000, count, &[], 9).unwrap();
            assert_eq!(found.oldest_block, 2_000 - 1_023);
            assert_eq!(found.gas_used_and_limit.len(), 1_024);
            assert_eq!(found.base_fees.len(), 1_025);
            let expected: Vec<u64> = (977..=2_000).chain([9]).collect();
            assert_eq!(found.base_fees, expected);
        }
        // Exactly 1,024 is not capped, and the next block's record is used when it exists.
        let found = history_of(&mut history.runner, 1_999, 1_024, &[], 9).unwrap();
        assert_eq!(found.oldest_block, 976);
        assert_eq!(*found.base_fees.last().unwrap(), 2_000);
    }
}
