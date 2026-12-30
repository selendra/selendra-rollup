//! The Ethereum RLP authenticator ([`RlpAuthenticator`]): envelope tag `3`.
//!
//! Adapted from upstream `sov-evm`'s `authenticate.rs` (facts only: the rewrite charges every
//! stage first, accepts the three Ethereum types of D3, recovers with Selendra's k256 0.14 path
//! with EIP-2 low-S, reads the chain ID from the authenticator input and checks Selendra's
//! bounds).
//!
//! # Stages
//! `n` is the transaction's length in bytes. Stage 1 (the envelope's SHA-256) and the envelope
//! are the dispatcher's. Each stage is charged before its work (the spec's `GasSchedule`; no
//! new constants, Phase 12 calibrates them). A refused charge is
//! `AuthenticationError::OutOfGas`, anything else `AuthenticationError::FatalError`:
//! - **R2, decode**: `decode_per_byte·n`, then `hash_update + hash_per_byte·n`; then
//!   the decode by the first byte (empty input, `0x03`, `0x04`, any other first byte, trailing
//!   bytes and non-canonical RLP end here: `DeserializationFailed`; a list header is a legacy
//!   transaction, `0x01` and `0x02` are typed ones; no other decoder runs, and a blob is never
//!   decoded), and the keccak-256 of the bytes, which is the Ethereum transaction hash (the one
//!   wallets show). `RlpEcdsaDecodableTx::rlp_decode_signed` runs no keccak itself (alloy
//!   computes a transaction's hash lazily), so the hash charged here is the only one;
//! - **R3, shape** (constant work, or work over counts R2 paid for; uncharged): the type
//!   (legacy needs EIP-155: [`FatalError::InvalidChainId`] with `got: None`; EIP-4844 and
//!   EIP-7702 are `DeserializationFailed`), the chain ID (equal to the input's, else
//!   [`FatalError::InvalidChainId`]), then Selendra's bounds in this order, each a
//!   [`FatalError::Other`] with the `Display` of an [`RlpTxError`]: the gas limit, the value,
//!   the data, the access list's addresses, each entry's keys, the nonce, the priority fee
//!   against the max fee, the product `gas_limit × max_fee_per_gas`, the EVM gas charge, and last
//!   the gas limit against the authentication's own gas
//!   ([`RlpTxError::GasLimitBelowAuthenticationGas`]): `gas_limit × EVM_GAS_RATIO[d]` must be at
//!   least [`authentication_gas`] plus the schedule's `settlement` (stage 1, R2, R4 and R5, computed statically from the envelope's
//!   length, `n`, `m` and the schedule: a static check like Ethereum's intrinsic-gas check, which
//!   the sequencer can run). It is refused here, so a refused transaction is not charged R4 and R5.
//!   It guarantees that the sender pays for authentication and settlement. The authorizer's
//!   metered checks may exceed a limit set at that bound; then the sequencer pays only the
//!   shortfall;
//! - **R4, signing hash**: `m` is the length of the signing payload (alloy's
//!   `payload_len_for_signature`, no encoding before the charge): `encode_per_byte·m +
//!   hash_update`, then `hash_per_byte·m`; then the signing hash;
//! - **R5, recovery**: `sig_verify.secp256k1 + 2·pubkey_decode.secp256k1` (a verification, the
//!   decompression of `R`, and the address derivation, which V0's `pubkey_decode` also pays
//!   for); then the signature `r ‖ s` is built (a high `s`, a zero or an out-of-range scalar is
//!   `SigVerificationFailed`: EIP-2 low-S is required, as Ethereum has since Homestead) and the
//!   key recovered (`SigVerificationFailed` on failure).
//!
//! The output: the uniqueness is `Nonce(tx.nonce)`, the transaction hash is the dispatcher's
//! SHA-256 and the non-malleable hash is the Ethereum hash (nobody can change it: low-S, canonical
//! RLP, and uniqueness is by nonce anyway), the credential is the recovered `secp256k1` key
//! (the same credential id and default address as a native tag-1 transaction of that key: they
//! share one nonce sequence, D4), and the details are `TxDetails`:
//! - the tip is the D6 one: `max_priority_fee_bips = `[`priority_fee_bips`]`(base, max_fee_per_gas,
//!   max_priority_fee_per_gas)`, with `base` the EVM base fee at the meter's gas price
//!   (`evm_base_fee(price, EVM_GAS_RATIO)`; a legacy or EIP-2930 transaction's two fields are its
//!   gas price, an overflowing base fee gives no tip). It is constant work, so it is not charged;
//! - `max_fee = gas_limit × max_fee_per_gas`, the gas limit `gas_limit × EVM_GAS_RATIO[d]`, SEL,
//!   no fee sponsorship (an Ethereum transaction is always paid by its sender: Phase 7's D7
//!   decision, there is no automatic matching of a sponsorship), the primary runtime version.
//!
//! The call is [`CallMessage::Rlp`].
//!
//! **The base-fee check (D6)** is not made here: a `max_fee_per_gas` below the base fee is not
//! refused at authentication, because the price at execution need not be the one the sequencer
//! saw, so the sequencer must not be slashed for it. The fee enforcer refuses it when it reserves
//! (`GasLimitAboveMaxFee`): the gas limit `gl × EVM_GAS_RATIO` at the meter's price is worth
//! `gl × base`, and the reserved `max_fee` is `gl × max_fee_per_gas`, so the check
//! `gl × base ≤ gl × max_fee_per_gas` is exactly `base ≤ max_fee_per_gas`.
//!
//! The authenticator reads no state (the price is the meter's). It is the same code in the
//! native and the guest builds; only [`decode_rlp`](EthereumAuthenticator::decode_rlp) (no
//! charge, no recovery) is node-only.

use alloy_consensus::transaction::RlpEcdsaDecodableTx as _;
use alloy_consensus::transaction::Transaction as _;
use alloy_consensus::{SignableTransaction, TxEip1559, TxEip2930, TxEnvelope, TxLegacy, Typed2718};
use alloy_primitives::{Signature, TxKind, keccak256};
use selendra_interface::TxHash;
use selendra_interface::common::{HexHash, SafeVec};
use selendra_modules_api::authenticator::EthereumAuthenticator;
use selendra_modules_api::capabilities::{
    AuthenticationError, AuthenticationOutput, AuthenticatorState, FatalError,
};
use selendra_modules_api::transaction::{AuthorizationData, UniquenessData};
use selendra_modules_api::{
    Amount, Credential, GasArray, PriorityFeeBips, Spec, TxDetails, TxStateError,
};
use selendra_primitives::EthereumAddress;
use selendra_primitives::crypto::{EthereumPublicKey, EthereumSignature};
use selendra_state::metered::StateGas;

#[cfg(feature = "test-utils")]
use crate::test_utils::{RlpRefusal, RlpRefusalKind, RlpTxFacts};
use crate::types::RlpParts;
use crate::{
    AccessListItem, CallData, CallMessage, EVM_GAS_RATIO, EthereumTxType, EvmHash,
    MAX_ACCESS_LIST_ADDRESSES, MAX_ACCESS_LIST_KEYS, MAX_CALL_DATA_BYTES, MAX_EVM_TX_GAS,
    RlpTransaction, Word, evm_base_fee, evm_gas_charge, priority_fee_bips,
};

/// Why an Ethereum transaction is refused for one of Selendra's bounds (R3). Each is a
/// [`FatalError::Other`] with this error's `Display`: the sequencer can check every one
/// statically. Some are deviations from Ethereum (the data and access list bounds are
/// `Execute`'s too).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RlpTxError {
    /// The gas limit is above [`MAX_EVM_TX_GAS`]: it could never be used, and its `max_fee`
    /// would reserve gas nobody can spend (EIP-7825).
    #[error("the gas limit {gas_limit} is above the maximum of {max}")]
    GasLimitTooHigh {
        /// The signed gas limit.
        gas_limit: u64,
        /// [`MAX_EVM_TX_GAS`].
        max: u64,
    },
    /// The value does not fit a `u128` (the SEL base unit's amount type).
    #[error("the value {value} is above the maximum of {max}")]
    ValueTooHigh {
        /// The value, in decimal.
        value: String,
        /// `u128::MAX`.
        max: u128,
    },
    /// More than [`MAX_CALL_DATA_BYTES`] bytes of call data.
    #[error("the call data is {len} bytes, more than the maximum of {max}")]
    DataTooLong {
        /// The data's length.
        len: u64,
        /// [`MAX_CALL_DATA_BYTES`].
        max: u64,
    },
    /// More than [`MAX_ACCESS_LIST_ADDRESSES`] addresses in the access list.
    #[error("the access list has {len} addresses, more than the maximum of {max}")]
    AccessListTooLong {
        /// The number of addresses.
        len: u64,
        /// [`MAX_ACCESS_LIST_ADDRESSES`].
        max: u64,
    },
    /// More than [`MAX_ACCESS_LIST_KEYS`] storage keys under one address.
    #[error("access list entry {index} has {len} storage keys, more than the maximum of {max}")]
    AccessListKeysTooLong {
        /// The entry's index.
        index: u64,
        /// The number of keys.
        len: u64,
        /// [`MAX_ACCESS_LIST_KEYS`].
        max: u64,
    },
    /// The nonce is `u64::MAX` (EIP-2681: the largest nonce is `u64::MAX - 1`).
    #[error("the nonce {nonce} is above the maximum of {max}")]
    NonceTooHigh {
        /// The nonce.
        nonce: u64,
        /// `u64::MAX - 1`.
        max: u64,
    },
    /// EIP-1559: `max_priority_fee_per_gas` is above `max_fee_per_gas`.
    #[error(
        "the max priority fee per gas {max_priority_fee_per_gas} is above the max fee per gas \
         {max_fee_per_gas}"
    )]
    PriorityFeeAboveMaxFee {
        /// The signed `max_priority_fee_per_gas`.
        max_priority_fee_per_gas: u128,
        /// The signed `max_fee_per_gas`.
        max_fee_per_gas: u128,
    },
    /// `gas_limit × max_fee_per_gas` does not fit a `u128`.
    #[error("the gas limit {gas_limit} times the max fee per gas {max_fee_per_gas} overflows")]
    MaxFeeOverflow {
        /// The signed gas limit.
        gas_limit: u64,
        /// The signed `max_fee_per_gas` (`gas_price` for a legacy or EIP-2930 transaction).
        max_fee_per_gas: u128,
    },
    /// The EVM gas charge for the gas limit overflows (cannot happen at the bound, with
    /// [`EVM_GAS_RATIO`]).
    #[error("the EVM gas charge for the gas limit {gas_limit} overflows")]
    GasChargeOverflow {
        /// The signed gas limit.
        gas_limit: u64,
    },
    /// The gas limit, at [`EVM_GAS_RATIO`], is below the gas the transaction's own
    /// authentication uses ([`authentication_gas`]) plus the settlement charge: it could never
    /// pay for it. A static check,
    /// like Ethereum's intrinsic-gas check: the sequencer can run it from the bytes.
    #[error(
        "the gas limit {gas_limit} is below the gas the authentication needs, {needed:?} per \
         dimension at the EVM gas ratio"
    )]
    GasLimitBelowAuthenticationGas {
        /// The signed gas limit.
        gas_limit: u64,
        /// [`authentication_gas`] for this transaction plus the settlement charge, per gas
        /// dimension.
        needed: [u64; selendra_modules_api::GAS_DIMENSIONS],
    },
}

/// What the dispatcher's envelope adds to an Ethereum transaction's `n` bytes: the tag (1) and the
/// length (4), which stage 1 hashes with them.
pub const ENVELOPE_HEADER_BYTES: u64 = 5;

/// The gas the authentication of an Ethereum transaction of `n` bytes, whose signing payload is `m`
/// bytes, uses, computed **statically** from the schedule (never from a meter's prior usage): the
/// dispatcher's stage 1 (`hash_update + hash_per_byte·(n + `[`ENVELOPE_HEADER_BYTES`]`)`), R2
/// (`decode_per_byte·n + hash_update + hash_per_byte·n`), R4 (`hash_update + encode_per_byte·m +
/// hash_per_byte·m`) and R5 (`sig_verify.secp256k1 + 2·pubkey_decode.secp256k1`). A test pins that
/// it equals the gas a fresh pre-execution meter used after a successful authentication. `None`
/// on an overflow.
pub fn authentication_gas<S: Spec>(n: u64, m: u64) -> Option<S::Gas> {
    let schedule = &S::GAS_SCHEDULE;
    let costs = &schedule.state;
    let hash = |len: u64| costs.hash_per_byte.checked_scalar_product(len);
    let stage_1 = costs
        .hash_update
        .checked_combine(hash(n.checked_add(ENVELOPE_HEADER_BYTES)?)?)?;
    let r2 = costs
        .decode_per_byte
        .checked_scalar_product(n)?
        .checked_combine(costs.hash_update)?
        .checked_combine(hash(n)?)?;
    let r4 = costs
        .hash_update
        .checked_combine(schedule.encode_per_byte.checked_scalar_product(m)?)?
        .checked_combine(hash(m)?)?;
    let r5 = schedule
        .sig_verify
        .secp256k1
        .checked_combine(schedule.pubkey_decode.secp256k1.checked_scalar_product(2)?)?;
    stage_1
        .checked_combine(r2)?
        .checked_combine(r4)?
        .checked_combine(r5)
}

/// The end of R3: the gas limit, at the EVM gas ratio, must cover the authentication's own gas
/// ([`authentication_gas`], from `n`, `m` and the schedule: constant work, uncharged, so a refused
/// transaction is not charged R4 and R5) and the settlement charge (Phase 8 D7). Else
/// [`RlpTxError::GasLimitBelowAuthenticationGas`].
fn check_covers_authentication<S: Spec>(
    checked: &Checked,
    n: u64,
    m: u64,
) -> Result<(), FatalError> {
    let needed: [u64; selendra_modules_api::GAS_DIMENSIONS] = authentication_gas::<S>(n, m)
        .and_then(|gas| gas.checked_combine(S::GAS_SCHEDULE.settlement))
        .unwrap_or(<S::Gas as GasArray>::MAX)
        .into();
    if checked
        .gas_charge
        .iter()
        .zip(needed)
        .any(|(charge, needed)| *charge < needed)
    {
        return Err(FatalError::Other(
            RlpTxError::GasLimitBelowAuthenticationGas {
                gas_limit: checked.gas_limit,
                needed,
            }
            .to_string(),
        ));
    }
    Ok(())
}

/// The authenticator of Ethereum transactions (envelope tag `3`): see the module documentation
/// for the stages. Plug it into `SelendraAuthenticator` as its fourth parameter. `Call` is the
/// runtime's call, made from an EVM [`CallMessage`] (Phase 8's runtime provides the `From`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RlpAuthenticator;

/// What R2 produces: the decoded transaction and its Ethereum hash.
struct Decoded {
    envelope: TxEnvelope,
    hash: EvmHash,
}

/// What R3 checked: the transaction's fields, in the types of the call.
struct Checked {
    tx_type: EthereumTxType,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Option<EthereumAddress>,
    value: Amount,
    data: CallData,
    access_list: SafeVec<AccessListItem, MAX_ACCESS_LIST_ADDRESSES>,
    /// `gas_limit × max_fee_per_gas`.
    max_fee: u128,
    /// `gas_limit × EVM_GAS_RATIO[d]`.
    gas_charge: [u64; selendra_modules_api::GAS_DIMENSIONS],
}

fn deserialization(message: impl ToString) -> FatalError {
    FatalError::DeserializationFailed(message.to_string())
}

/// R2's work: the decode and the Ethereum hash. The charge for it is the caller's.
///
/// The first byte picks the decoder, before anything is decoded (alloy's whole envelope decoder
/// would try several decoders on a list, and decode a blob sidecar of `0x03`): a list header
/// (`0xc0..=0xff`) is a legacy transaction, `0x01` EIP-2930 and `0x02` EIP-1559, each with its
/// signed RLP decoder (`RlpEcdsaDecodableTx::rlp_decode_signed`, which hashes nothing: the
/// hash of a `Signed` is lazy). `0x03` and `0x04` are refused undecoded. Anything else
/// (including `0x00`, a legacy transaction's non-canonical prefix, and `0x80..=0xbf`, an RLP
/// string) is no transaction. Nothing may follow the transaction.
fn decode(raw_tx: &[u8]) -> Result<Decoded, FatalError> {
    let failed =
        |error: alloy_rlp::Error| deserialization(format!("Ethereum transaction: {error}"));
    let Some((&first, rest)) = raw_tx.split_first() else {
        return Err(deserialization("Ethereum transaction: empty input"));
    };
    let mut buf = rest;
    let envelope = match first {
        0xc0..=0xff => {
            buf = raw_tx;
            TxEnvelope::Legacy(TxLegacy::rlp_decode_signed(&mut buf).map_err(failed)?)
        }
        0x01 => TxEnvelope::Eip2930(TxEip2930::rlp_decode_signed(&mut buf).map_err(failed)?),
        0x02 => TxEnvelope::Eip1559(TxEip1559::rlp_decode_signed(&mut buf).map_err(failed)?),
        ty @ (0x03 | 0x04) => {
            return Err(deserialization(format!(
                "Ethereum transaction type {ty} is not accepted"
            )));
        }
        other => {
            return Err(deserialization(format!(
                "Ethereum transaction: unknown first byte {other:#04x}"
            )));
        }
    };
    if !buf.is_empty() {
        return Err(deserialization(
            "Ethereum transaction: trailing bytes after the transaction",
        ));
    }
    let hash = EvmHash::from_bytes(keccak256(raw_tx).0);
    Ok(Decoded { envelope, hash })
}

/// Why R3 refused: a [`FatalError`] of the type or the chain ID, or one of Selendra's bounds, typed.
enum CheckError {
    Fatal(FatalError),
    Rlp(RlpTxError),
}

impl From<FatalError> for CheckError {
    fn from(error: FatalError) -> Self {
        Self::Fatal(error)
    }
}

impl From<RlpTxError> for CheckError {
    fn from(error: RlpTxError) -> Self {
        Self::Rlp(error)
    }
}

impl From<CheckError> for FatalError {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Fatal(error) => error,
            CheckError::Rlp(error) => Self::Other(error.to_string()),
        }
    }
}

/// R3: the type, the chain ID (compared with `chain_id` if given) and Selendra's bounds.
fn check(envelope: &TxEnvelope, chain_id: Option<u64>) -> Result<Checked, FatalError> {
    check_typed(envelope, chain_id).map_err(FatalError::from)
}

/// [`check`], with the refusal for one of Selendra's bounds as its [`RlpTxError`] (the conformance
/// runner classifies on it).
fn check_typed(envelope: &TxEnvelope, chain_id: Option<u64>) -> Result<Checked, CheckError> {
    let tx_type = match envelope {
        TxEnvelope::Legacy(_) => EthereumTxType::Legacy,
        TxEnvelope::Eip2930(_) => EthereumTxType::Eip2930,
        TxEnvelope::Eip1559(_) => EthereumTxType::Eip1559,
        TxEnvelope::Eip4844(_) | TxEnvelope::Eip7702(_) => {
            return Err(deserialization(format!(
                "Ethereum transaction type {} is not accepted",
                envelope.ty()
            ))
            .into());
        }
    };
    // `None`: a legacy transaction without EIP-155 (its `v` is 27 or 28). Every legacy
    // transaction alloy accepts has `v` of 27, 28 or `35 + 2·chain_id + parity`.
    let signed_chain_id = envelope.chain_id();
    let Some(tx_chain_id) = signed_chain_id else {
        // Without a chain ID to compare (`decode_rlp`) there is no `expected` to report.
        return Err(match chain_id {
            Some(expected) => FatalError::InvalidChainId {
                expected,
                got: None,
            },
            None => deserialization(
                "Ethereum transaction: a legacy transaction without EIP-155 (no chain ID)",
            ),
        }
        .into());
    };
    if let Some(expected) = chain_id.filter(|expected| *expected != tx_chain_id) {
        return Err(FatalError::InvalidChainId {
            expected,
            got: Some(tx_chain_id),
        }
        .into());
    }
    let other = CheckError::Rlp;
    let gas_limit = envelope.gas_limit();
    if gas_limit > MAX_EVM_TX_GAS {
        return Err(other(RlpTxError::GasLimitTooHigh {
            gas_limit,
            max: MAX_EVM_TX_GAS,
        }));
    }
    let value = envelope.value();
    let Ok(value) = u128::try_from(value) else {
        return Err(other(RlpTxError::ValueTooHigh {
            value: value.to_string(),
            max: u128::MAX,
        }));
    };
    let input = envelope.input();
    if input.len() > MAX_CALL_DATA_BYTES {
        return Err(other(RlpTxError::DataTooLong {
            len: u64::try_from(input.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_CALL_DATA_BYTES).unwrap_or(u64::MAX),
        }));
    }
    let list = envelope.access_list().map_or(&[][..], |list| &list.0[..]);
    if list.len() > MAX_ACCESS_LIST_ADDRESSES {
        return Err(other(RlpTxError::AccessListTooLong {
            len: u64::try_from(list.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_ACCESS_LIST_ADDRESSES).unwrap_or(u64::MAX),
        }));
    }
    for (index, item) in list.iter().enumerate() {
        if item.storage_keys.len() > MAX_ACCESS_LIST_KEYS {
            return Err(other(RlpTxError::AccessListKeysTooLong {
                index: u64::try_from(index).unwrap_or(u64::MAX),
                len: u64::try_from(item.storage_keys.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_ACCESS_LIST_KEYS).unwrap_or(u64::MAX),
            }));
        }
    }
    let nonce = envelope.nonce();
    if nonce == u64::MAX {
        return Err(other(RlpTxError::NonceTooHigh {
            nonce,
            max: u64::MAX - 1,
        }));
    }
    // A legacy or EIP-2930 transaction has one price: `max_fee_per_gas` is its `gas_price` and
    // it has no separate tip cap.
    let max_fee_per_gas = envelope.max_fee_per_gas();
    let max_priority_fee_per_gas = envelope
        .max_priority_fee_per_gas()
        .unwrap_or(max_fee_per_gas);
    if max_priority_fee_per_gas > max_fee_per_gas {
        return Err(other(RlpTxError::PriorityFeeAboveMaxFee {
            max_priority_fee_per_gas,
            max_fee_per_gas,
        }));
    }
    let Some(max_fee) = u128::from(gas_limit).checked_mul(max_fee_per_gas) else {
        return Err(other(RlpTxError::MaxFeeOverflow {
            gas_limit,
            max_fee_per_gas,
        }));
    };
    let Some(gas_charge) = evm_gas_charge(gas_limit, EVM_GAS_RATIO) else {
        return Err(other(RlpTxError::GasChargeOverflow { gas_limit }));
    };
    let data = CallData::new(input.to_vec()).ok_or_else(|| {
        other(RlpTxError::DataTooLong {
            len: u64::try_from(input.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_CALL_DATA_BYTES).unwrap_or(u64::MAX),
        })
    })?;
    // The bounds were checked above, so none of these can fail: each is still checked, never
    // dropped.
    let items = list
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let keys: Vec<Word> = item
                .storage_keys
                .iter()
                .map(|key| Word::from_be_bytes(key.0))
                .collect();
            let len = keys.len();
            let storage_keys = SafeVec::try_from(keys).map_err(|_| {
                other(RlpTxError::AccessListKeysTooLong {
                    index: u64::try_from(index).unwrap_or(u64::MAX),
                    len: u64::try_from(len).unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_ACCESS_LIST_KEYS).unwrap_or(u64::MAX),
                })
            })?;
            Ok(AccessListItem {
                address: EthereumAddress::new(item.address.into_array()),
                storage_keys,
            })
        })
        .collect::<Result<Vec<AccessListItem>, CheckError>>()?;
    let item_count = items.len();
    let access_list = SafeVec::try_from(items).map_err(|_| {
        other(RlpTxError::AccessListTooLong {
            len: u64::try_from(item_count).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_ACCESS_LIST_ADDRESSES).unwrap_or(u64::MAX),
        })
    })?;
    let to = match envelope.kind() {
        TxKind::Call(address) => Some(EthereumAddress::new(address.into_array())),
        TxKind::Create => None,
    };
    Ok(Checked {
        tx_type,
        chain_id: tx_chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to,
        value: Amount::new(value),
        data,
        access_list,
        max_fee,
        gas_charge,
    })
}

/// The call: the transaction's fields and its signed bytes.
fn rlp_transaction(checked: Checked, hash: EvmHash, raw_tx: &[u8]) -> RlpTransaction {
    RlpTransaction::new(RlpParts {
        tx_type: checked.tx_type,
        chain_id: checked.chain_id,
        nonce: checked.nonce,
        gas_limit: checked.gas_limit,
        max_fee_per_gas: checked.max_fee_per_gas,
        max_priority_fee_per_gas: checked.max_priority_fee_per_gas,
        to: checked.to,
        value: checked.value,
        data: checked.data,
        access_list: checked.access_list,
        hash,
        encoded: raw_tx.to_vec(),
    })
}

/// The length of the signing payload, from alloy's `payload_len_for_signature`: no encoding.
fn signing_payload_len(envelope: &TxEnvelope) -> usize {
    match envelope {
        TxEnvelope::Legacy(tx) => tx.tx().payload_len_for_signature(),
        TxEnvelope::Eip2930(tx) => tx.tx().payload_len_for_signature(),
        TxEnvelope::Eip1559(tx) => tx.tx().payload_len_for_signature(),
        TxEnvelope::Eip4844(tx) => tx.tx().payload_len_for_signature(),
        TxEnvelope::Eip7702(tx) => tx.tx().payload_len_for_signature(),
    }
}

/// The key that signed `prehash` (R5's work): `r ‖ s` through [`EthereumSignature::from_bytes`]
/// (low-S, non-zero, in range), then the recovery with the signature's parity.
fn recover(signature: &Signature, prehash: &[u8; 32]) -> Result<EthereumPublicKey, FatalError> {
    let failed = |error: &dyn core::fmt::Display| {
        FatalError::SigVerificationFailed(format!("Ethereum transaction signature: {error}"))
    };
    let mut bytes = [0u8; 64];
    let (r, s) = bytes.split_at_mut(32);
    r.copy_from_slice(&signature.r().to_be_bytes::<32>());
    s.copy_from_slice(&signature.s().to_be_bytes::<32>());
    let signature_bytes = EthereumSignature::from_bytes(bytes).map_err(|error| failed(&error))?;
    EthereumPublicKey::recover_from_prehash(prehash, &signature_bytes, signature.v())
        .map_err(|error| failed(&error))
}

/// What the block records need of a signed Ethereum transaction (S9, M4): the signer and the
/// fields the receipt's derived values come from.
#[cfg(feature = "native")]
pub(crate) struct RlpFacts {
    /// The recovered signer.
    pub(crate) from: EthereumAddress,
    pub(crate) nonce: u64,
    pub(crate) to: Option<EthereumAddress>,
    pub(crate) max_fee_per_gas: u128,
    pub(crate) max_priority_fee_per_gas: u128,
}

/// The signer and fees of the signed transaction `raw_tx`, with the authenticator's own `decode`,
/// `check` (without a chain ID to compare) and `recover`: the same checks, unmetered. The
/// authenticator accepted these bytes, so an error is unreachable; the caller records what it
/// can. Native only: the end hook's second recovery of a transaction (S9, M4).
#[cfg(feature = "native")]
pub(crate) fn rlp_facts(raw_tx: &[u8]) -> Result<RlpFacts, FatalError> {
    let Decoded { envelope, .. } = decode(raw_tx)?;
    let checked = check(&envelope, None)?;
    let key = recover(envelope.signature(), &envelope.signature_hash().0)?;
    Ok(RlpFacts {
        from: key.ethereum_address(),
        nonce: checked.nonce,
        to: checked.to,
        max_fee_per_gas: checked.max_fee_per_gas,
        max_priority_fee_per_gas: checked.max_priority_fee_per_gas,
    })
}

/// The recorded decision a refusal of R3 is, from the error itself (not from re-testing the
/// transaction: one that breaks several bounds is refused for the first R3 checks).
#[cfg(feature = "test-utils")]
fn refusal_kind(error: &CheckError) -> RlpRefusalKind {
    match error {
        CheckError::Fatal(FatalError::InvalidChainId { got: None, .. }) => {
            RlpRefusalKind::UnprotectedLegacy
        }
        CheckError::Rlp(RlpTxError::GasLimitTooHigh { .. }) => RlpRefusalKind::GasLimitAboveMax,
        CheckError::Rlp(
            RlpTxError::DataTooLong { .. }
            | RlpTxError::AccessListTooLong { .. }
            | RlpTxError::AccessListKeysTooLong { .. },
        ) => RlpRefusalKind::BoundsExceeded,
        CheckError::Rlp(RlpTxError::GasLimitBelowAuthenticationGas { .. }) => {
            RlpRefusalKind::BelowAuthenticationGas
        }
        _ => RlpRefusalKind::Other,
    }
}

/// The authenticator's own stages on `raw_tx`, unmetered, for the conformance runner (Phase 7
/// S10a, M5): `decode`, `check` against `chain_id`, `check_covers_authentication` and `recover`,
/// the same private functions `authenticate_rlp` calls, in its order. The refusal says which
/// recorded decision it is when it is one ([`RlpRefusalKind`]).
#[cfg(feature = "test-utils")]
pub(crate) fn check_unmetered<S: Spec>(
    raw_tx: &[u8],
    chain_id: u64,
) -> Result<RlpTxFacts, RlpRefusal> {
    let refuse = |error: FatalError, kind: RlpRefusalKind| RlpRefusal {
        message: error.to_string(),
        kind,
    };
    let Decoded { envelope, .. } =
        decode(raw_tx).map_err(|error| refuse(error, RlpRefusalKind::Other))?;
    let checked = check_typed(&envelope, Some(chain_id)).map_err(|error| {
        let kind = refusal_kind(&error);
        refuse(error.into(), kind)
    })?;
    let n = u64::try_from(raw_tx.len()).unwrap_or(u64::MAX);
    let m = u64::try_from(signing_payload_len(&envelope)).unwrap_or(u64::MAX);
    check_covers_authentication::<S>(&checked, n, m)
        .map_err(|error| refuse(error, RlpRefusalKind::BelowAuthenticationGas))?;
    let key = recover(envelope.signature(), &envelope.signature_hash().0)
        .map_err(|error| refuse(error, RlpRefusalKind::Other))?;
    Ok(RlpTxFacts {
        sender: key.ethereum_address().into(),
        nonce: checked.nonce,
        to: checked.to.map(Into::into),
        value: alloy_primitives::U256::from(checked.value.get()),
        data: checked.data.as_ref().to_vec().into(),
        gas_limit: checked.gas_limit,
        max_fee_per_gas: checked.max_fee_per_gas,
        max_priority_fee_per_gas: checked.max_priority_fee_per_gas,
        max_fee: checked.max_fee,
        access_list: checked.access_list.iter().cloned().collect(),
    })
}

impl<S: Spec, Call: From<CallMessage>> EthereumAuthenticator<S, Call> for RlpAuthenticator {
    fn authenticate_rlp<A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        raw_tx: &[u8],
        chain_id: u64,
        runtime_version: u32,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, Call>, AuthenticationError> {
        let out_of_gas = |error: TxStateError<S>| AuthenticationError::OutOfGas(error.to_string());
        let fatal = |error: FatalError| AuthenticationError::FatalError(error, tx_hash);
        let schedule = &S::GAS_SCHEDULE;
        let n = u64::try_from(raw_tx.len()).unwrap_or(u64::MAX);

        // R2. The decode and the keccak, both charged first.
        state
            .metered()
            .charge_linear(
                <S::Gas as StateGas>::ZERO,
                schedule.state.decode_per_byte,
                n,
            )
            .map_err(out_of_gas)?;
        state
            .metered()
            .charge_linear(schedule.state.hash_update, schedule.state.hash_per_byte, n)
            .map_err(out_of_gas)?;
        let Decoded { envelope, hash } = decode(raw_tx).map_err(fatal)?;

        // R3. The shape and the bounds, and last the gas limit against the authentication's own
        // gas (constant work: `m` is a length, nothing is encoded).
        let checked = check(&envelope, Some(chain_id)).map_err(fatal)?;
        let m = u64::try_from(signing_payload_len(&envelope)).unwrap_or(u64::MAX);
        check_covers_authentication::<S>(&checked, n, m).map_err(fatal)?;

        // R4. The signing hash: charged by its payload's length, before it is encoded.
        state
            .metered()
            .charge_linear(schedule.state.hash_update, schedule.encode_per_byte, m)
            .map_err(out_of_gas)?;
        state
            .metered()
            .charge_linear(<S::Gas as StateGas>::ZERO, schedule.state.hash_per_byte, m)
            .map_err(out_of_gas)?;
        let signing_hash = envelope.signature_hash();

        // R5. The recovery.
        state
            .metered()
            .charge_linear(
                schedule.sig_verify.secp256k1,
                schedule.pubkey_decode.secp256k1,
                2,
            )
            .map_err(out_of_gas)?;
        let key = recover(envelope.signature(), &signing_hash.0).map_err(fatal)?;

        // The D6 tip: Ethereum's fee fields as basis points of the base fee at the meter's price
        // (constant work, no state read: the price is the pre-execution meter's, which Phase 8
        // must make the block's). An overflowing base fee gives no tip. The reservation then
        // normally refuses the transaction (its gas limit's value overflows too), but not always:
        // when `Σ price × ratio` is just above `u64::MAX` the base fee overflows while the gas
        // limit's value may still fit, the reservation can pass, and execution returns
        // `GasPriceTooHigh`.
        let price: [Amount; selendra_modules_api::GAS_DIMENSIONS] =
            state.gas_info().gas_price.into();
        let max_priority_fee_bips =
            evm_base_fee(price, EVM_GAS_RATIO).map_or(PriorityFeeBips::ZERO, |base_fee| {
                priority_fee_bips(
                    base_fee,
                    checked.max_fee_per_gas,
                    checked.max_priority_fee_per_gas,
                )
            });

        let auth_data = AuthorizationData::new(
            UniquenessData::Nonce(checked.nonce),
            tx_hash,
            HexHash::new(hash.to_bytes()),
            Credential::Secp256k1(key),
            None,
        );
        let details = TxDetails {
            max_priority_fee_bips,
            max_fee: Amount::new(checked.max_fee),
            gas_limit: Some(S::Gas::from(checked.gas_charge)),
            fee_token: None,
            fee_sponsorship: None,
            runtime_version,
        };
        let call = Call::from(CallMessage::Rlp(rlp_transaction(checked, hash, raw_tx)));
        Ok(AuthenticationOutput {
            tx: details.into(),
            auth_data,
            call,
        })
    }

    #[cfg(feature = "native")]
    fn decode_rlp(raw_tx: &[u8]) -> Result<Call, FatalError> {
        let Decoded { envelope, hash } = decode(raw_tx)?;
        let checked = check(&envelope, None)?;
        let n = u64::try_from(raw_tx.len()).unwrap_or(u64::MAX);
        let m = u64::try_from(signing_payload_len(&envelope)).unwrap_or(u64::MAX);
        check_covers_authentication::<S>(&checked, n, m)?;
        Ok(Call::from(CallMessage::Rlp(rlp_transaction(
            checked, hash, raw_tx,
        ))))
    }
}
