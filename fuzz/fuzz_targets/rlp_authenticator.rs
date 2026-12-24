//! The Ethereum RLP authenticator (`selendra_evm::RlpAuthenticator`, envelope tag 3) behind
//! `SelendraAuthenticator` on a test runtime, over a raw transaction that is the fuzz bytes, or
//! one of the signed vectors of `crates/modules/evm/tests/rlp_vectors.rs` with bytes changed,
//! for chain ID 1961 or a fuzzed one, on a meter with a fuzzed gas price:
//!
//! - no panic, ever;
//! - with an unlimited budget authentication is never out of gas; a fatal error carries the
//!   SHA-256 of the envelope; a success has that hash, the Ethereum hash `keccak256(raw)` as its
//!   non-malleable hash, `Nonce(tx.nonce)` as its uniqueness, and `CallMessage::Rlp` with the
//!   fields of the oracle's transaction and the signer the oracle recovers. The oracle is alloy
//!   alone: the per-type `rlp_decode_signed` and `recover_signer`;
//! - a success's transaction details are those the oracle's fields give: `max_fee = gas_limit ×
//!   max_fee_per_gas`, the gas limit `gas_limit × EVM_GAS_RATIO` per dimension, no fee token, no
//!   sponsorship (D7), the runtime version of the table, and the D6 tip
//!   `priority_fee_bips(base, max_fee_per_gas, max_priority_fee_per_gas)` at the meter's price;
//! - a success is within R3's bounds (the gas limit, the value, the data, the access list, the
//!   nonce, the priority fee, the `max_fee`, the authentication's own gas);
//! - an independent refusal side: whatever alloy's envelope decoder (`decode_2718_exact`) reads as
//!   a canonical legacy, EIP-2930 or EIP-1559 transaction of this chain with a recoverable signer
//!   is accepted, or refused as the first of R3's bounds it breaks: never a decode or signature
//!   error;
//! - a success implies the bytes are canonical: re-encoding the decoded envelope gives them;
//! - `decode_rlp` refuses what `authenticate_rlp` refuses, but for the chain-ID comparison and
//!   the signature (its documented differences);
//! - with any budget, the result and the gas used are the unlimited run's if the budget covers
//!   that gas, and otherwise the result is out of gas with no more gas used than the budget or
//!   the unlimited run.
#![no_main]

use std::sync::OnceLock;

use alloy_consensus::transaction::{RlpEcdsaDecodableTx, SignerRecoverable};
use alloy_consensus::{
    SignableTransaction, Transaction, TxEip1559, TxEip2930, TxEnvelope, TxLegacy,
};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{TxKind, keccak256};
use libfuzzer_sys::fuzz_target;
use selendra_evm::{
    CallMessage, EVM_GAS_RATIO, EthereumTxType, MAX_ACCESS_LIST_ADDRESSES, MAX_ACCESS_LIST_KEYS,
    MAX_CALL_DATA_BYTES, MAX_EVM_TX_GAS, RlpAuthenticator, RlpTxError, Word, authentication_gas,
    priority_fee_bips,
};
use selendra_interface::common::{RollupHeight, SlotNumber, VisibleSlotNumber};
use selendra_interface::stf::{FullyBakedTx, RawTx};
use selendra_modules_api::authenticator::{
    AuthenticatorInput, EthereumAuthenticator, RuntimeVersions, SelendraAuthenticator,
};
use selendra_modules_api::capabilities::{
    AuthenticationError, AuthenticationOutput, FatalError, TransactionAuthenticator,
};
use selendra_modules_api::test_utils::{MockKernel, TestSpec, TestStorage};
use selendra_modules_api::transaction::{
    TransactionCallable, UniquenessData, VersionTable, VersionWindow,
};
use selendra_modules_api::{
    Amount, BasicGasMeter, Credential, GasArray, GasMeter, GasPrice, GasUnit, Metered,
    PreExecWorkingSet,
};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};
use sha2::Digest;

#[allow(dead_code)]
#[path = "../../crates/modules/evm/tests/rlp_vectors.rs"]
mod rlp_vectors;

/// The runtime's call: the EVM's.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
    selendra_modules_api::ConsensusType,
)]
#[serde(rename_all = "snake_case")]
enum Call {
    Evm(CallMessage),
}

impl From<CallMessage> for Call {
    fn from(message: CallMessage) -> Self {
        Self::Evm(message)
    }
}

struct Runtime;

impl TransactionCallable for Runtime {
    type Call = Call;
}

struct Versions;

impl RuntimeVersions for Versions {
    const VERSIONS: VersionTable<'static> =
        VersionTable::new_or_panic(&[VersionWindow::open(3, [7; 32], 0)]);
}

const CHAIN_ID: u64 = 1961;

type S = TestSpec;
type Auth = SelendraAuthenticator<S, Runtime, Versions, RlpAuthenticator>;

const VECTORS: [&str; 10] = [
    rlp_vectors::legacy_transfer::SIGNED,
    rlp_vectors::eip2930_transfer::SIGNED,
    rlp_vectors::eip1559_transfer::SIGNED,
    rlp_vectors::legacy_call::SIGNED,
    rlp_vectors::eip2930_call::SIGNED,
    rlp_vectors::eip1559_call::SIGNED,
    rlp_vectors::eip1559_creation::SIGNED,
    rlp_vectors::legacy_creation::SIGNED,
    rlp_vectors::eip1559_edges::SIGNED,
    rlp_vectors::legacy_edges::SIGNED,
];

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn state(budget: GasUnit<2>, price: [u64; 2]) -> PreExecWorkingSet<S> {
    static STORAGE: OnceLock<TestStorage> = OnceLock::new();
    let storage = STORAGE.get_or_init(|| {
        TestStorage::default().commit_with(|state| {
            MockKernel::write_versions(
                state,
                CheckpointVersions {
                    true_slot_number: SlotNumber::new(5),
                    visible_slot_number: VisibleSlotNumber::new_dangerous(5),
                    rollup_height: RollupHeight::new(5),
                },
            );
        })
    });
    let checkpoint = MockKernel::checkpoint(storage.clone(), ArrayWitness::default());
    PreExecWorkingSet::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(
            budget,
            GasPrice::from(price.map(|price| Amount::new(price.into()))),
        ),
    )
}

type Output = Result<AuthenticationOutput<S, Call>, AuthenticationError>;

fn run(
    tx: &FullyBakedTx,
    chain_id: u64,
    budget: GasUnit<2>,
    price: [u64; 2],
) -> (Output, GasUnit<2>, bool) {
    let mut state = state(budget, price);
    let result = Auth::authenticate(tx, chain_id, &mut state);
    let used = state.gas_info().gas_used;
    (result, used, state.metered_view().is_poisoned())
}

/// The oracle: alloy's signed RLP decoder of the type the first byte names, with nothing after
/// the transaction.
fn alloy_decode(raw: &[u8]) -> Option<TxEnvelope> {
    let (&first, mut rest) = raw.split_first()?;
    let envelope = match first {
        0xc0..=0xff => {
            rest = raw;
            TxEnvelope::Legacy(TxLegacy::rlp_decode_signed(&mut rest).ok()?)
        }
        0x01 => TxEnvelope::Eip2930(TxEip2930::rlp_decode_signed(&mut rest).ok()?),
        0x02 => TxEnvelope::Eip1559(TxEip1559::rlp_decode_signed(&mut rest).ok()?),
        _ => return None,
    };
    rest.is_empty().then_some(envelope)
}

/// The length of the signing payload of `envelope`, a type the authenticator accepts.
fn signing_len(envelope: &TxEnvelope) -> usize {
    match envelope {
        TxEnvelope::Legacy(tx) => tx.tx().encoded_for_signing().len(),
        TxEnvelope::Eip2930(tx) => tx.tx().encoded_for_signing().len(),
        TxEnvelope::Eip1559(tx) => tx.tx().encoded_for_signing().len(),
        _ => panic!("not a supported type"),
    }
}

/// The first of R3's bounds (in the authenticator's documented order) that the transaction
/// `expected`, of bytes `raw`, breaks, from alloy's fields and the crate's constants.
fn broken_bound(raw: &[u8], expected: &TxEnvelope) -> Option<RlpTxError> {
    let len = |len: usize| len as u64;
    let gas_limit = expected.gas_limit();
    if gas_limit > MAX_EVM_TX_GAS {
        return Some(RlpTxError::GasLimitTooHigh {
            gas_limit,
            max: MAX_EVM_TX_GAS,
        });
    }
    if u128::try_from(expected.value()).is_err() {
        return Some(RlpTxError::ValueTooHigh {
            value: expected.value().to_string(),
            max: u128::MAX,
        });
    }
    if expected.input().len() > MAX_CALL_DATA_BYTES {
        return Some(RlpTxError::DataTooLong {
            len: len(expected.input().len()),
            max: len(MAX_CALL_DATA_BYTES),
        });
    }
    let list = expected.access_list().map_or(&[][..], |list| &list.0[..]);
    if list.len() > MAX_ACCESS_LIST_ADDRESSES {
        return Some(RlpTxError::AccessListTooLong {
            len: len(list.len()),
            max: len(MAX_ACCESS_LIST_ADDRESSES),
        });
    }
    for (index, item) in list.iter().enumerate() {
        if item.storage_keys.len() > MAX_ACCESS_LIST_KEYS {
            return Some(RlpTxError::AccessListKeysTooLong {
                index: len(index),
                len: len(item.storage_keys.len()),
                max: len(MAX_ACCESS_LIST_KEYS),
            });
        }
    }
    if expected.nonce() == u64::MAX {
        return Some(RlpTxError::NonceTooHigh {
            nonce: u64::MAX,
            max: u64::MAX - 1,
        });
    }
    let max_fee_per_gas = expected.max_fee_per_gas();
    let max_priority_fee_per_gas = expected
        .max_priority_fee_per_gas()
        .unwrap_or(max_fee_per_gas);
    if max_priority_fee_per_gas > max_fee_per_gas {
        return Some(RlpTxError::PriorityFeeAboveMaxFee {
            max_priority_fee_per_gas,
            max_fee_per_gas,
        });
    }
    if u128::from(gas_limit).checked_mul(max_fee_per_gas).is_none() {
        return Some(RlpTxError::MaxFeeOverflow {
            gas_limit,
            max_fee_per_gas,
        });
    }
    let needed = authentication_gas::<S>(len(raw.len()), len(signing_len(expected)))
        .expect("the authentication gas of a fuzz input does not overflow");
    let needed: [u64; 2] = needed.into();
    // `gas_limit <= MAX_EVM_TX_GAS`: no overflow.
    if (0..2).any(|d| gas_limit * EVM_GAS_RATIO[d] < needed[d]) {
        return Some(RlpTxError::GasLimitBelowAuthenticationGas { gas_limit, needed });
    }
    None
}

/// The refusal side, against alloy's envelope decoder: a canonical transaction of this chain with
/// a recoverable signer is accepted, or refused as the bound it breaks.
fn check_refusal(raw: &[u8], chain_id: u64, result: &Output) {
    let Ok(expected) = TxEnvelope::decode_2718_exact(raw) else {
        return;
    };
    if !matches!(
        expected,
        TxEnvelope::Legacy(_) | TxEnvelope::Eip2930(_) | TxEnvelope::Eip1559(_)
    ) || expected.encoded_2718() != raw
        || expected.chain_id() != Some(chain_id)
        || expected.recover_signer().is_err()
    {
        return;
    }
    match (broken_bound(raw, &expected), result) {
        (None, Ok(_)) => {}
        (Some(bound), Err(AuthenticationError::FatalError(FatalError::Other(message), _))) => {
            assert_eq!(*message, bound.to_string());
        }
        (bound, result) => panic!("alloy's transaction, breaking {bound:?}, gave {result:?}"),
    }
}

/// A success against the oracle.
fn check_success(
    raw: &[u8],
    chain_id: u64,
    price: [u64; 2],
    output: &AuthenticationOutput<S, Call>,
) {
    let expected = alloy_decode(raw).expect("alloy does not decode an accepted transaction");
    assert_eq!(expected.encoded_2718(), raw, "non-canonical bytes accepted");
    let signer = expected
        .recover_signer()
        .expect("alloy does not recover an accepted signature");
    let Credential::Secp256k1(key) = output.auth_data.credential() else {
        panic!("not a secp256k1 credential");
    };
    assert_eq!(key.ethereum_address().as_bytes(), &signer.0.0);
    let hash = keccak256(raw).0;
    assert_eq!(output.auth_data.non_malleable_hash().0, hash);
    assert_eq!(
        output.auth_data.uniqueness(),
        UniquenessData::Nonce(expected.nonce())
    );

    let Call::Evm(CallMessage::Rlp(tx)) = &output.call else {
        panic!("not an Rlp call");
    };
    let tx_type = match &expected {
        TxEnvelope::Legacy(_) => EthereumTxType::Legacy,
        TxEnvelope::Eip2930(_) => EthereumTxType::Eip2930,
        TxEnvelope::Eip1559(_) => EthereumTxType::Eip1559,
        _ => panic!("accepted a type that is not supported"),
    };
    assert_eq!(tx.tx_type(), tx_type);
    assert_eq!(expected.chain_id(), Some(chain_id));
    assert_eq!(tx.chain_id(), chain_id);
    assert_eq!(tx.nonce(), expected.nonce());
    assert_eq!(tx.gas_limit(), expected.gas_limit());
    assert_eq!(tx.max_fee_per_gas(), expected.max_fee_per_gas());
    assert_eq!(
        tx.max_priority_fee_per_gas(),
        expected
            .max_priority_fee_per_gas()
            .unwrap_or_else(|| expected.max_fee_per_gas())
    );
    let to = match expected.kind() {
        TxKind::Call(address) => Some(address.0.0),
        TxKind::Create => None,
    };
    assert_eq!(tx.to().map(|to| *to.as_bytes()), to);
    assert_eq!(
        alloy_primitives::U256::from(tx.value().get()),
        expected.value()
    );
    assert_eq!(tx.data().as_bytes(), expected.input().as_ref());
    let list = expected.access_list().map_or(&[][..], |list| &list.0[..]);
    assert_eq!(tx.access_list().len(), list.len());
    for (item, expected) in tx.access_list().iter().zip(list) {
        assert_eq!(item.address.as_bytes(), &expected.address.0.0);
        let keys: Vec<Word> = expected
            .storage_keys
            .iter()
            .map(|key| Word::from_be_bytes(key.0))
            .collect();
        assert_eq!(item.storage_keys.to_vec(), keys);
    }
    assert_eq!(tx.hash().to_bytes(), hash);
    assert_eq!(tx.encoded(), raw);

    // R3's bounds hold on whatever was accepted.
    assert_eq!(broken_bound(raw, &expected), None);

    let details = &output.tx.0;
    let max_fee = u128::from(expected.gas_limit()) * expected.max_fee_per_gas();
    assert_eq!(details.max_fee, Amount::new(max_fee));
    assert_eq!(
        details.gas_limit,
        Some(GasUnit::from(
            EVM_GAS_RATIO.map(|ratio| expected.gas_limit() * ratio)
        ))
    );
    assert_eq!(details.fee_token, None);
    assert_eq!(details.fee_sponsorship, None);
    assert_eq!(details.runtime_version, 3);
    // The EVM base fee at the meter's price: `Σ price × ratio`, none if above a `u64`.
    let base: u128 = price
        .iter()
        .zip(EVM_GAS_RATIO)
        .map(|(price, ratio)| u128::from(*price) * u128::from(ratio))
        .sum();
    let tip = u64::try_from(base).map_or(0, |base| {
        priority_fee_bips(
            base,
            expected.max_fee_per_gas(),
            expected
                .max_priority_fee_per_gas()
                .unwrap_or_else(|| expected.max_fee_per_gas()),
        )
        .0
    });
    assert_eq!(details.max_priority_fee_bips.0, tip);
}

/// `decode_rlp` agrees with the authentication `result` of the same bytes.
fn check_decode(tx: &FullyBakedTx, raw: &[u8], price: [u64; 2], result: &Output) {
    let decoded =
        <RlpAuthenticator as EthereumAuthenticator<S, Call>>::decode_rlp(raw).map_err(|_| ());
    match result {
        Ok(output) => assert_eq!(decoded.as_ref(), Ok(&output.call)),
        // The signature is not checked by `decode_rlp`.
        Err(AuthenticationError::FatalError(FatalError::SigVerificationFailed(_), _)) => {
            assert!(decoded.is_ok());
        }
        // Nor the chain ID compared: it agrees with the authentication for the signed one.
        Err(AuthenticationError::FatalError(
            FatalError::InvalidChainId { got: Some(got), .. },
            _,
        )) => {
            let (result, _, _) = run(tx, *got, GasUnit::MAX, price);
            assert!(!matches!(
                result,
                Err(AuthenticationError::FatalError(
                    FatalError::InvalidChainId { .. },
                    _
                ))
            ));
            check_decode(tx, raw, price, &result);
        }
        Err(error) => assert!(decoded.is_err(), "decode_rlp accepted: {error:?}"),
    }
}

fn check(raw: &[u8], chain_id: u64, budget: [u64; 2], price: [u64; 2]) {
    // An empty or oversized transaction has no envelope.
    let Ok(raw_tx) = RawTx::new(raw.to_vec()) else {
        return;
    };
    let tx = AuthenticatorInput::EthereumRlp(raw_tx).to_fully_baked_tx();
    let tx_hash: [u8; 32] = sha2::Sha256::digest(tx.data()).into();

    let (unlimited, used, poisoned) = run(&tx, chain_id, GasUnit::MAX, price);
    match &unlimited {
        Err(AuthenticationError::OutOfGas(error)) => panic!("out of gas without a limit: {error}"),
        Err(AuthenticationError::FatalError(_, hash)) => {
            assert_eq!(hash.0, tx_hash);
            assert!(!poisoned);
        }
        Ok(output) => {
            assert!(!poisoned);
            assert_eq!(output.auth_data.tx_hash().0, tx_hash);
            check_success(raw, chain_id, price, output);
        }
    }
    check_decode(&tx, raw, price, &unlimited);
    check_refusal(raw, chain_id, &unlimited);

    let budget = GasUnit::from(budget);
    let (limited, limited_used, _) = run(&tx, chain_id, budget, price);
    if used.dim_is_less_or_eq(budget) {
        assert_eq!(limited, unlimited);
        assert_eq!(limited_used, used);
    } else {
        assert!(
            matches!(limited, Err(AuthenticationError::OutOfGas(_))),
            "{limited:?} with {budget} < {used}"
        );
        assert!(limited_used.dim_is_less_or_eq(budget));
        assert!(limited_used.dim_is_less_or_eq(used));
    }
}

/// Reads the fuzz bytes front to back, zeros once they run out.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((first, rest)) => {
                self.0 = rest;
                *first
            }
            None => 0,
        }
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|_| self.u8()))
    }
}

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader(data);
    let mode = reader.u8();
    // A budget around the vectors' costs, per dimension.
    let budget = [u64::from(reader.u16()) * 4, u64::from(reader.u16()) * 4];
    let chain_id = if mode & 2 == 0 {
        CHAIN_ID
    } else {
        reader.u64()
    };
    // The meter's gas price, of any magnitude (small enough that no charge's value overflows).
    let shift = reader.u8() % 64;
    let price = [reader.u64() >> shift, reader.u64() >> shift];
    if mode & 1 == 0 {
        check(reader.0, chain_id, budget, price);
        return;
    }
    // A vector with bytes changed.
    let mut raw = unhex(VECTORS[usize::from(reader.u8()) % VECTORS.len()]);
    let changes = reader.u8() % 4;
    for _ in 0..changes {
        let at = usize::from(reader.u16()) % raw.len();
        raw[at] ^= reader.u8();
    }
    match reader.u8() % 8 {
        0 => {
            let len = raw.len() - usize::from(reader.u8()) % 8;
            raw.truncate(len);
        }
        1 => raw.extend_from_slice(reader.0),
        _ => {}
    }
    check(&raw, chain_id, budget, price);
});
