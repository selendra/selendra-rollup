//! The EVM block as the tests expect it: the Selendra transaction's leaf and the receipt's leaf,
//! built here with code that does not share the module's encoders (the transaction's from
//! `alloy_rlp`'s primitives, field by field; the receipt's from alloy's receipt types), the
//! charge of the pending entries, and the header roots computed from the leaves.
#![allow(dead_code)]

use alloy_consensus::proofs::ordered_trie_root_encoded;
use alloy_consensus::{Receipt, ReceiptWithBloom, RlpEncodableReceipt};
use alloy_primitives::{Bloom, Log};
use alloy_rlp::{Encodable, Header};
use selendra_evm::{
    AccessListItem, CHUNK_BYTES, CallMessage, EVM_GAS_RATIO, EvmHash, affordable_evm_gas,
    executed_event_reserve, max_leaves_len, pending_cost,
};
use selendra_interface::TxHash;
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{Amount, Gas, GasArray, GasPrice, GasUnit, Spec};
use selendra_primitives::EthereumAddress;

use super::{S, TX_HASHES};

/// The fields of one Selendra transaction leaf.
#[derive(Clone)]
pub struct TxFields {
    pub chain_id: u64,
    pub tx_hash: TxHash,
    pub from: EthereumAddress,
    pub uniqueness: UniquenessData,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<EthereumAddress>,
    pub value: u128,
    pub input: Vec<u8>,
    pub access_list: Vec<AccessListItem>,
}

fn rlp<T: Encodable + ?Sized>(value: &T) -> Vec<u8> {
    alloy_rlp::encode(value)
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

impl TxFields {
    /// The leaf: `0x53` and the RLP list of the eleven fields.
    pub fn leaf(&self) -> Vec<u8> {
        let (kind, value) = match self.uniqueness {
            UniquenessData::Nonce(v) => (0u64, v),
            UniquenessData::Generation(v) => (1, v),
            UniquenessData::Window(v) => (2, v),
        };
        let access: Vec<u8> = self
            .access_list
            .iter()
            .flat_map(|item| {
                let keys: Vec<u8> = item
                    .storage_keys
                    .iter()
                    .flat_map(|key| rlp(key.to_be_bytes().as_slice()))
                    .collect();
                let mut entry = rlp(item.address.as_bytes().as_slice());
                entry.extend(list(keys));
                list(entry)
            })
            .collect();
        let fields: [Vec<u8>; 11] = [
            rlp(&self.chain_id),
            rlp(self.tx_hash.0.as_slice()),
            rlp(self.from.as_bytes().as_slice()),
            rlp(&kind),
            rlp(&value),
            rlp(&self.gas_price),
            rlp(&self.gas_limit),
            rlp(self
                .to
                .as_ref()
                .map_or(&[][..], |to| to.as_bytes().as_slice())),
            rlp(&self.value),
            rlp(self.input.as_slice()),
            list(access),
        ];
        let mut leaf = vec![0x53];
        leaf.extend(list(fields.concat()));
        leaf
    }
}

/// The receipt leaf: `0x53` and alloy's `ReceiptWithBloom<Receipt<Log>>` RLP.
pub fn receipt_leaf(success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
    let receipt = Receipt {
        status: success.into(),
        cumulative_gas_used: cumulative,
        logs: logs.to_vec(),
    };
    let with_bloom: ReceiptWithBloom<Receipt<Log>> = receipt.with_bloom();
    let mut leaf = vec![0x53];
    with_bloom
        .receipt
        .rlp_encode_with_bloom(&with_bloom.logs_bloom, &mut leaf);
    leaf
}

/// The bloom of some logs.
pub fn bloom_of<'a>(logs: impl IntoIterator<Item = &'a Log>) -> Bloom {
    logs.into_iter().collect()
}

/// What the cache puts of a transaction with these leaf lengths charge (the module's
/// `pending_cost` of the lengths; its own formula is pinned by `tests/gas.rs`).
pub fn pending_charge(tx_len: usize, receipt_len: usize) -> GasUnit<2> {
    pending_cost::<S>(u64::try_from(tx_len + receipt_len).unwrap())
}

/// The number of chunks leaves of these lengths are stored in.
pub fn chunk_count(tx_len: usize, receipt_len: usize) -> u64 {
    u64::try_from(tx_len + receipt_len)
        .unwrap()
        .div_ceil(CHUNK_BYTES)
}

/// The header's root of some leaves.
pub fn root(leaves: &[Vec<u8>]) -> EvmHash {
    if leaves.is_empty() {
        return selendra_evm::EMPTY_TRIE_ROOT;
    }
    EvmHash::from_bytes(ordered_trie_root_encoded(leaves).0)
}

/// The hash of the last rollup transaction hash [`super::next_tx_hash`] made.
pub fn last_tx_hash() -> TxHash {
    let n = TX_HASHES.with(|counter| counter.get()) - 1;
    let mut bytes = [0xab; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::new(bytes)
}

/// The value of an amount.
pub fn amount(value: Amount) -> u128 {
    value.get()
}

/// The native gas a transaction reserves besides its EVM gas, for the effective gas limit `g`:
/// the event's reserve and the pending entries' (leaves bounded as the module does: the
/// transaction leaf with the gas limit at `u64::MAX`, the receipt at its base size and one byte
/// for every eight gas).
pub fn reserve<Sp: Spec<Gas = GasUnit<2>>>(fields: &TxFields, g: u64) -> GasUnit<2> {
    let bound = TxFields {
        gas_limit: u64::MAX,
        ..fields.clone()
    };
    let t = u64::try_from(bound.leaf().len()).unwrap();
    executed_event_reserve::<Sp>()
        .checked_combine(pending_cost::<Sp>(max_leaves_len(t, g)))
        .unwrap()
}

/// The EVM gas the meter can pay for after the reserve `reserve` (what the module's
/// `affordable_after` is), written out again for the tests.
pub fn affordable_after(
    reserve: GasUnit<2>,
    gas: GasUnit<2>,
    funds: Option<u128>,
    price: GasPrice<2>,
) -> u64 {
    let remaining: [u64; 2] = gas.checked_sub(reserve).unwrap_or(GasUnit::ZEROED).into();
    let funds = funds.map(|funds| {
        Amount::new(funds)
            .checked_sub(reserve.checked_value(price).unwrap())
            .unwrap_or(Amount::ZERO)
    });
    affordable_evm_gas(remaining, funds, price.into(), EVM_GAS_RATIO)
}

/// Whether the effective gas limit `g` fits the meter: `g <= affordable(reserve(g))`, that is
/// `g × ratio + reserve(g)` can be charged.
pub fn fits<Sp: Spec<Gas = GasUnit<2>>>(
    fields: &TxFields,
    g: u64,
    gas: GasUnit<2>,
    funds: Option<u128>,
    price: GasPrice<2>,
) -> bool {
    g <= affordable_after(reserve::<Sp>(fields, g), gas, funds, price)
}

/// The effective gas limit of the brief's section 4 (P7-36), written out again for the tests:
/// the largest `g` that is at most `ask`, `cap` and what the meter can pay for before any
/// reserve, and that fits with its own reserve. `fields` is the transaction (its `gas_limit`
/// is replaced by the bound), `gas` the meter's gas left, `funds` its funds and `price` its
/// price.
pub fn effective_limit<Sp: Spec<Gas = GasUnit<2>>>(
    fields: &TxFields,
    ask: u64,
    cap: u64,
    gas: GasUnit<2>,
    funds: Option<u128>,
    price: GasPrice<2>,
) -> u64 {
    let first = ask.min(cap).min(affordable_after(
        reserve::<Sp>(fields, 0),
        gas,
        funds,
        price,
    ));
    let (mut low, mut high) = (0u128, u128::from(first));
    while low < high {
        let mid = (low + high).div_ceil(2);
        if fits::<Sp>(fields, u64::try_from(mid).unwrap(), gas, funds, price) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    u64::try_from(low).unwrap()
}

/// The hash the next [`super::next_tx_hash`] will make (without making it).
pub fn next_tx_hash_preview() -> TxHash {
    let n = TX_HASHES.with(|counter| counter.get());
    let mut bytes = [0xab; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::new(bytes)
}

/// The fields of the Selendra transaction an `Execute` `message` from `sender` with uniqueness
/// `uniqueness` and rollup transaction hash `tx_hash` becomes, run with the effective gas limit
/// `effective` at the EVM price 8 (the runner's `[3, 5]`).
pub fn fields_of(
    sender: EthereumAddress,
    uniqueness: UniquenessData,
    message: &CallMessage,
    effective: u64,
    tx_hash: TxHash,
) -> TxFields {
    let CallMessage::Execute {
        to,
        value,
        data,
        access_list,
        ..
    } = message
    else {
        panic!("not an Execute")
    };
    TxFields {
        chain_id: 1961,
        tx_hash,
        from: sender,
        uniqueness,
        gas_price: 8,
        gas_limit: effective,
        to: *to,
        value: value.get(),
        input: data.as_bytes().to_vec(),
        access_list: access_list.iter().cloned().collect(),
    }
}

/// The EVM gas whose charge is `total` (the meter's gas less the event's): `g` with
/// `charged(g) + pending_of(g) == total`. The pending charge depends on `g` only through the RLP
/// width of the cumulative gas, so one candidate per width is tried.
#[track_caller]
pub fn solve_gas(total: GasUnit<2>, pending_of: impl Fn(u64) -> GasUnit<2>) -> u64 {
    for width in 0..5u32 {
        let probe = if width == 0 {
            0
        } else {
            1u64 << (8 * (width - 1))
        };
        let Some(rest) = total.checked_sub(pending_of(probe)) else {
            continue;
        };
        let rest: [u64; 2] = rest.into();
        let gas = rest[0] / EVM_GAS_RATIO[0];
        if super::charged(gas)
            .checked_combine(pending_of(gas))
            .is_some_and(|sum| sum == total)
        {
            return gas;
        }
    }
    panic!("no EVM gas explains the charge {total:?}")
}
