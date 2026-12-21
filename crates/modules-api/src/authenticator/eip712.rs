//! The EIP-712 authenticator's types and digest (envelope tag `2`, Phase 7 S7): a transaction
//! signed with `eth_signTypedData_v4` over a fixed typed-data struct that holds any runtime call
//! ([`Eip712Transaction`], [`Eip712Signature`], [`eip712_digest`]).
//!
//! The typed data is fixed, so its encoding is a few keccak-256 calls written out here: the
//! type strings and their hashes are constants, each pinned by a test, and independent
//! implementations (`alloy-sol-types`, `alloy-dyn-abi`) are the tests' cross-check. The stages
//! that charge for it are in [`SelendraAuthenticator`](super::SelendraAuthenticator).
//!
//! # The typed data
//! The domain is `EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)`:
//! `name` is [`EIP712_DOMAIN_NAME`], `version` the transaction's runtime version as a decimal
//! string, `chainId` the chain ID and `salt` the [`RuntimeCommitment`] of that version on that
//! chain (it binds the version's schema hash). The message is [`EIP712_TRANSACTION_TYPE`]: the
//! call's borsh bytes, the uniqueness (a kind and a value), every [`TxDetails`] field (an
//! `Option` is an array: empty for `None`, one element for `Some`, so `None` and `Some(0)` never
//! hash alike) and the runtime version again as a number.

use alloy_primitives::keccak256;
use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::common::HexString;

use super::AuthenticatorInput;
use super::envelope::EncodeTransactionError;
use crate::transaction::{RuntimeCommitment, TransactionCallable, UniquenessData, value_traits};
use crate::{ConsensusType, GAS_DIMENSIONS, Spec, TxDetails};

use selendra_interface::stf::RawTx;

/// The domain's `name`.
pub const EIP712_DOMAIN_NAME: &str = "Selendra";

/// The domain's type string.
pub const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)";

/// The message's type string (the primary type, `Transaction`).
pub const EIP712_TRANSACTION_TYPE: &str = "Transaction(bytes call,uint8 uniquenessKind,\
uint64 uniqueness,uint64 maxPriorityFeeBips,uint128 maxFee,uint64[] gasLimit,bytes32[] feeToken,\
bytes32[] feeSponsorship,uint32 runtimeVersion)";

/// `keccak256(`[`EIP712_DOMAIN_TYPE`]`)`.
pub const EIP712_DOMAIN_TYPE_HASH: [u8; 32] = [
    0xa6, 0x04, 0xff, 0xf5, 0xa2, 0x7d, 0x59, 0x51, 0xf3, 0x34, 0xcc, 0xda, 0x7a, 0xbf, 0xf3, 0x28,
    0x6a, 0x8a, 0xf2, 0x9c, 0xae, 0xeb, 0x19, 0x6a, 0x6f, 0x2b, 0x40, 0xa1, 0xdc, 0xe7, 0x61, 0x2b,
];

/// `keccak256(`[`EIP712_TRANSACTION_TYPE`]`)`.
pub const EIP712_TRANSACTION_TYPE_HASH: [u8; 32] = [
    0x18, 0x83, 0x80, 0x49, 0x96, 0x8e, 0x7c, 0x3d, 0x3b, 0x4b, 0x25, 0x83, 0x29, 0x88, 0x11, 0xc3,
    0x07, 0x38, 0xa3, 0x02, 0x3a, 0x50, 0x3e, 0x52, 0x77, 0x5b, 0x34, 0xf9, 0x8e, 0xdb, 0xb8, 0x82,
];

/// `keccak256(`[`EIP712_DOMAIN_NAME`]`)`: the domain's `name` member, hashed once, here.
pub const EIP712_NAME_HASH: [u8; 32] = [
    0x4b, 0xfd, 0xb9, 0xf6, 0x8b, 0x68, 0xda, 0x08, 0x82, 0x21, 0x81, 0x91, 0xd1, 0x90, 0xcb, 0x50,
    0xd9, 0x38, 0xe6, 0x7b, 0x57, 0xd8, 0x52, 0x1a, 0x71, 0x83, 0x6a, 0x96, 0xab, 0x46, 0xfc, 0x57,
];

/// The most keccak-256 calls [`eip712_digest`] makes (exactly that many, whatever the fields):
/// the version string, the domain, the call, the three arrays, the message and the digest. The
/// authenticator charges `hash_update` for each. A test counts them.
pub const EIP712_DIGEST_HASHES: u64 = 8;

/// The most bytes [`eip712_digest`] hashes besides the call's own: the version string (at most
/// 10), the domain (160), the gas limit (at most 64), a fee token and a sponsorship (at most 32
/// each), the message (320) and the digest (66). The authenticator charges `hash_per_byte` for
/// `call.len() +` this. A test counts them.
pub const EIP712_DIGEST_FIXED_BYTES: u64 = 684;

// The 64 bytes of `gasLimit` above are `GAS_DIMENSIONS` (2) words of 32: a new dimension must
// raise the bound.
const _: () = assert!(
    GAS_DIMENSIONS == 2,
    "EIP712_DIGEST_FIXED_BYTES counts 2 gas dimensions"
);

/// The number of bytes of an [`Eip712Signature`]: `r ‖ s ‖ v`.
pub const EIP712_SIGNATURE_LEN: usize = 65;

/// A signature as `eth_signTypedData_v4` returns it: 65 bytes, `r ‖ s ‖ v` (big-endian scalars
/// and `v` 27 or 28).
///
/// borsh: the 65 bytes, no length. JSON: `0x` and 130 lowercase hex digits. Decoding checks only
/// the length: whether `v` is 27 or 28, `s` low and `r` and `s` in range is checked by the
/// authenticator's stage E5 (`SigVerificationFailed`). A consensus type.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    BorshSerialize,
    BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
    ConsensusType,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(transparent)]
pub struct Eip712Signature(HexString<[u8; EIP712_SIGNATURE_LEN]>);

impl Eip712Signature {
    /// The signature of its 65 bytes.
    pub const fn new(bytes: [u8; EIP712_SIGNATURE_LEN]) -> Self {
        Self(HexString(bytes))
    }

    /// The 65 bytes.
    pub const fn to_bytes(&self) -> [u8; EIP712_SIGNATURE_LEN] {
        self.0.0
    }
}

/// An EIP-712 transaction: what envelope tag `2` holds.
///
/// borsh: `signature`, `runtime_call`, `uniqueness`, `details`, nothing after. JSON: an object
/// with exactly these fields. There is no public key (the signer is recovered from the
/// signature) and no address override: the sender is the recovered key's default address, the
/// account its native and Ethereum transactions use too. A consensus type.
#[derive(BorshSerialize, BorshDeserialize, serde::Serialize, serde::Deserialize, ConsensusType)]
#[serde(bound = "", deny_unknown_fields)]
pub struct Eip712Transaction<R: TransactionCallable, S: Spec> {
    /// The signature over [`eip712_digest`] of the fields below.
    pub signature: Eip712Signature,
    /// The call (its borsh bytes are signed as they are).
    pub runtime_call: R::Call,
    /// How the transaction is kept unique.
    pub uniqueness: UniquenessData,
    /// Fees, gas limit, fee token, sponsorship and the runtime version signed for.
    pub details: TxDetails<S>,
}

value_traits!(
    [R: TransactionCallable, S: Spec]
    Eip712Transaction<R, S> {
        signature,
        runtime_call,
        uniqueness,
        details,
    }
);

impl<R: TransactionCallable, S: Spec> Eip712Transaction<R, S> {
    /// The call's bytes inside `raw_tx`, the borsh encoding this transaction was decoded from:
    /// after the 65 signature bytes, before the uniqueness and the details, whose encoded
    /// lengths are computed from the decoded values (the borsh decoder rejects every other
    /// encoding of them: option tags are 0 or 1, and trailing bytes are an error). So these are
    /// exactly the bytes that decoded to [`runtime_call`](Self::runtime_call), and nothing is
    /// re-encoded or copied. `None` if the range does not fit (unreachable for a transaction
    /// decoded from `raw_tx`).
    pub(super) fn call_bytes<'a>(&self, raw_tx: &'a [u8]) -> Option<&'a [u8]> {
        let uniqueness = borsh::object_length(&self.uniqueness).ok()?;
        let details = borsh::object_length(&self.details).ok()?;
        let after = uniqueness.checked_add(details)?;
        let call_len = raw_tx
            .len()
            .checked_sub(EIP712_SIGNATURE_LEN)?
            .checked_sub(after)?;
        let end = EIP712_SIGNATURE_LEN.checked_add(call_len)?;
        raw_tx.get(EIP712_SIGNATURE_LEN..end)
    }

    /// The transaction in its envelope (tag `2`), as the authenticator receives it.
    ///
    /// # Errors
    /// The transaction is too large for an envelope.
    pub fn to_envelope(&self) -> Result<AuthenticatorInput, EncodeTransactionError> {
        let bytes = borsh::to_vec(self)
            .map_err(|error| EncodeTransactionError::Encoding(error.to_string()))?;
        Ok(AuthenticatorInput::Eip712(RawTx::new(bytes)?))
    }
}

/// `value` as a 32-byte big-endian ABI word.
fn word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    let (_, low) = word.split_at_mut(16);
    low.copy_from_slice(&value.to_be_bytes());
    word
}

/// The hash of an array of words (EIP-712: the keccak-256 of the elements' encodings, joined).
fn array_hash(keccak: &mut impl FnMut(&[u8]) -> [u8; 32], words: &[[u8; 32]]) -> [u8; 32] {
    let joined: Vec<u8> = words.iter().flatten().copied().collect();
    keccak(&joined)
}

/// [`eip712_digest`] with the keccak-256 function passed in, so a test can count its calls and
/// bytes. It calls `keccak` exactly [`EIP712_DIGEST_HASHES`] times, on at most
/// `call.len() + `[`EIP712_DIGEST_FIXED_BYTES`] bytes in all.
pub(super) fn digest_with<S: Spec>(
    keccak: &mut impl FnMut(&[u8]) -> [u8; 32],
    call: &[u8],
    uniqueness: &UniquenessData,
    details: &TxDetails<S>,
    chain_id: u64,
    commitment: &RuntimeCommitment,
) -> [u8; 32] {
    // The domain separator.
    let version = keccak(details.runtime_version.to_string().as_bytes());
    let mut domain = Vec::with_capacity(160);
    domain.extend_from_slice(&EIP712_DOMAIN_TYPE_HASH);
    domain.extend_from_slice(&EIP712_NAME_HASH);
    domain.extend_from_slice(&version);
    domain.extend_from_slice(&word(u128::from(chain_id)));
    domain.extend_from_slice(commitment.as_bytes());
    let domain_separator = keccak(&domain);

    // The message.
    let (kind, value) = match uniqueness {
        UniquenessData::Nonce(value) => (0u8, *value),
        UniquenessData::Generation(value) => (1, *value),
        UniquenessData::Window(value) => (2, *value),
    };
    let call_hash = keccak(call);
    let gas_limit: Vec<[u8; 32]> = details.gas_limit.map_or_else(Vec::new, |gas| {
        let dimensions: [u64; GAS_DIMENSIONS] = gas.into();
        dimensions
            .into_iter()
            .map(|dimension| word(u128::from(dimension)))
            .collect()
    });
    let gas_limit = array_hash(keccak, &gas_limit);
    let fee_token: Vec<[u8; 32]> = details.fee_token.iter().map(|id| *id.as_bytes()).collect();
    let fee_token = array_hash(keccak, &fee_token);
    let fee_sponsorship: Vec<[u8; 32]> = details
        .fee_sponsorship
        .iter()
        .map(|id| *id.as_bytes())
        .collect();
    let fee_sponsorship = array_hash(keccak, &fee_sponsorship);
    let mut message = Vec::with_capacity(320);
    message.extend_from_slice(&EIP712_TRANSACTION_TYPE_HASH);
    message.extend_from_slice(&call_hash);
    message.extend_from_slice(&word(u128::from(kind)));
    message.extend_from_slice(&word(u128::from(value)));
    message.extend_from_slice(&word(u128::from(details.max_priority_fee_bips.0)));
    message.extend_from_slice(&word(details.max_fee.get()));
    message.extend_from_slice(&gas_limit);
    message.extend_from_slice(&fee_token);
    message.extend_from_slice(&fee_sponsorship);
    message.extend_from_slice(&word(u128::from(details.runtime_version)));
    let message = keccak(&message);

    // `0x19 0x01 ‖ domainSeparator ‖ hashStruct(message)`.
    let mut digest = Vec::with_capacity(66);
    digest.extend_from_slice(&[0x19, 0x01]);
    digest.extend_from_slice(&domain_separator);
    digest.extend_from_slice(&message);
    keccak(&digest)
}

/// The digest `eth_signTypedData_v4` signs for a transaction: `keccak256(0x19 ‖ 0x01 ‖
/// domainSeparator ‖ hashStruct(Transaction))` (the module documentation), for the call's borsh
/// bytes `call`, the transaction's `uniqueness` and `details` (whose `runtime_version` is the
/// domain's version), on the chain `chain_id`, with `commitment` the runtime commitment of that
/// version on that chain.
///
/// Pure and unmetered (the authenticator charges `EIP712_DIGEST_HASHES` keccak-256 calls and
/// `call.len() + EIP712_DIGEST_FIXED_BYTES` bytes first, stage E4); SDKs and tests call it
/// too. Every path computes it from the fields: it is never defaulted.
pub fn eip712_digest<S: Spec>(
    call: &[u8],
    uniqueness: &UniquenessData,
    details: &TxDetails<S>,
    chain_id: u64,
    commitment: &RuntimeCommitment,
) -> [u8; 32] {
    digest_with(
        &mut |bytes| keccak256(bytes).0,
        call,
        uniqueness,
        details,
        chain_id,
        commitment,
    )
}
