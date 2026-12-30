//! Soft confirmations' blobs, and a second registered sequencer, `da(`[`OTHER`]`)`, whose
//! rollup address is `user(B)`'s.

use selendra_blob_storage::PreferredBatchData;
use selendra_mock_da::MockBlob;

use super::*;

/// The non-preferred sequencer's DA address byte.
pub const OTHER: u8 = 7;
/// Its bond.
pub const OTHER_BOND: u128 = 1_000_000_000_000;

/// The preferred sequencer's batch blob `id`, claiming the time of the header of slot 0 plus
/// `id` seconds.
pub fn preferred_blob(id: u8, number: u64, advance: u8, txs: Vec<FullyBakedTx>) -> MockBlob {
    preferred_blob_at(id, number, advance, 0, txs)
}

pub fn preferred_blob_at(
    id: u8,
    number: u64,
    advance: u8,
    timestamp: u64,
    txs: Vec<FullyBakedTx>,
) -> MockBlob {
    let data = PreferredBatchData {
        sequence_number: number,
        visible_slots_to_advance: advance,
        timestamp,
        txs,
    };
    blob(id, 0, borsh::to_vec(&data).unwrap())
}

/// The emergency registration blob of `da(OTHER)`, by `user(B)`, whose nonce 0 it uses.
pub fn registration_blob(id: u8) -> MockBlob {
    let tx = user(B).tx(register_call(OTHER, OTHER_BOND), 0, details());
    forced_blob(id, OTHER, &tx)
}

/// `da(OTHER)`'s batch blob `id`: `user(A)`'s transfer of 5 to `T`, with the nonce `nonce`.
pub fn non_preferred_blob(id: u8, nonce: u64) -> MockBlob {
    let tx = user(A).tx(transfer(addr(T), 5), nonce, details());
    blob(id, OTHER, txs(vec![tx]))
}

/// Registers `da(OTHER)` in slot 1, which the preferred sequencer's batch 0 makes visible.
pub fn register_non_preferred(chain: &mut Chain) {
    chain.next(Blobs::batches(vec![
        preferred_blob(200, 0, 1, Vec::new()),
        registration_blob(201),
    ]));
    assert_eq!(sequencer_stake(&chain.storage, OTHER), Some(OTHER_BOND));
}
