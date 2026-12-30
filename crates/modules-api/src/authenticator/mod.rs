//! The native authenticator ([`SelendraAuthenticator`]): reads a transaction's envelope
//! ([`Envelope`], [`AuthenticatorInput`]), then authenticates the native transaction in it
//! (ed25519 or secp256k1, single-key or multisig) against the chain ID and the runtime versions
//! accepted ([`RuntimeVersions`]), charging every stage first.
//!
//! # Stages
//! Each stage is charged to the pre-execution meter before its work (the spec's `GasSchedule`
//! costs; `n` is a length in bytes). In the order they run, numbered as in the Phase 5 plan
//! (D17):
//! - (1) the transaction hash, `SHA-256(FullyBakedTx.data)` (it covers the envelope tag):
//!   `hash_per_byte·n`, then `hash_update`. Then the envelope is read in place (5 bytes, no
//!   copy: [`Envelope::parse`]);
//! - (2) the transaction's borsh decode: `decode_per_byte·n`, then `borsh::from_slice` (trailing
//!   bytes rejected);
//! - (4) the public keys stage 2 decoded: `pubkey_decode[scheme]` per key (V0: one; V1: the
//!   signers and the unused keys). The keys are decoded (curve decompression) inside stage 2,
//!   and their number is known only after it, so this is charged right after the work it pays
//!   for, before anything else can reject the transaction: a decode that fails, or a refused
//!   charge, leaves at most 42 key decodes unpaid (the `SafeVec` caps of a V1 transaction;
//!   P5-62). A V0 secp256k1 key's credential id and default address, derived together when
//!   the authorization data is built (both are its Ethereum address: one decompression and one
//!   keccak256 of 64 bytes per transaction), are priced in its `pubkey_decode`;
//! - (3) the runtime version: looked up in the version table at the accessor's rollup height
//!   (uncharged: a search of a small constant table);
//! - (5) the signing payload: for V1 first the multisig's credential, `hash_update +
//!   hash_per_byte·n` over its preimage (`n` from the keys' lengths), the threshold and the
//!   number of keys checked before it (constant time) and the keys after it (copied, sorted,
//!   no duplicate): an invalid multisig is `SigVerificationFailed`, having paid stages 1, 2 and
//!   4, and for a duplicate key the credential's charge too. Then the payload's encoding and
//!   prehash, `encode_per_byte·n + hash_update`, then `hash_per_byte·n`, with `n` the payload's
//!   length computed from the transaction's, the bytes stage 2 paid to decode (V0: minus the
//!   signature; V1: minus the signatures with their keys, the unused keys and the threshold,
//!   plus the credential address; both plus the 32-byte runtime commitment), so the call is
//!   not walked: both are charged before any work proportional to the call. The encoding
//!   stops at the first write past `n` bytes (at most `n` are encoded and hashed): a payload
//!   that does not encode to exactly `n` (a call decoded from bytes other than its own
//!   encoding) is `DeserializationFailed`. The payload borrows the transaction's fields: the
//!   call is never copied;
//! - (6) the non-malleable hash, `SHA-256(signed bytes)`: `hash_per_byte·51`, then `hash_update`;
//! - (7) the signatures: `sig_verify[scheme] + sig_per_byte[scheme]·51` each, all charged before
//!   any is verified.
//!
//! A signed `gas_limit` must cover all of these plus the settlement charge
//! ([`native_authentication_gas`], computed from the transaction's bytes): checked between the
//! payload's length (stage 5) and the encoding's charge, else `FatalError::Other`. A
//! transaction without a gas limit is not checked. The same holds for EIP-712 ones
//! ([`eip712_authentication_gas`], checked before E4).
//!
//! # EIP-712 (tag 2)
//! An envelope with tag `2` holds an [`Eip712Transaction`]: a transaction signed with
//! `eth_signTypedData_v4` over a fixed typed-data struct that holds any runtime call, its
//! uniqueness and every `TxDetails` field (`fee_token` and `fee_sponsorship` included). The
//! signer is recovered, as for an Ethereum transaction: a key's EIP-712, native tag-1 and RLP
//! transactions are one account (`Vm(0x…)`) with one nonce sequence. The typed data and the
//! digest are in [`eip712_digest`]. After stage 1 (the envelope's SHA-256) the stages are, each
//! charged first:
//! - (E2) the borsh decode: `decode_per_byte·n`, then `borsh::from_slice` (trailing bytes
//!   rejected);
//! - (E3) the runtime version, as stage 3 above (`InvalidRuntimeVersion` if it is not accepted
//!   at the accessor's height), and its [`RuntimeCommitment`](crate::transaction::RuntimeCommitment);
//! - (E4) the digest: [`EIP712_DIGEST_HASHES`]`·hash_update + hash_per_byte·(c +
//!   `[`EIP712_DIGEST_FIXED_BYTES`]`)`, with `c` the call's length. The call's bytes are hashed
//!   where they are in the transaction (nothing is re-encoded), so the digest covers exactly the
//!   bytes that decode to the call that runs;
//! - (E5) the recovery: `sig_verify.secp256k1 + 2·pubkey_decode.secp256k1` (as the Ethereum
//!   authenticator's R5: a verification, the decompression of `R` and the address derivation),
//!   then the signature is read (`v` 27 or 28, `s` low, `r` and `s` non-zero and in range) and
//!   the key recovered; any failure is `SigVerificationFailed`.
//!
//! The non-malleable hash is the digest and the credential `Credential::Secp256k1` of the
//! recovered key. A signature for another chain ID, version or field recovers another key, so
//! another account: that is not an error here (as for Ethereum). The unregistered path accepts
//! tag `2` like the native tags.
//!
//! # Ethereum RLP (tag 3)
//! An envelope with tag `3` holds an Ethereum transaction in its EIP-2718 encoding. After stage
//! 1 (the envelope's SHA-256, as above) the dispatcher hands it to the Ethereum authenticator
//! plugged in as the fourth parameter of [`SelendraAuthenticator`] ([`EthereumAuthenticator`];
//! `selendra-evm`'s `RlpAuthenticator`, so this crate needs no alloy). Its stages (decode, shape
//! and bounds, signing hash, recovery), what each charges and its hashes are in that crate's
//! documentation and in `docs/serialization.md` ("Authenticator"). Without one
//! ([`NoEthereumAuthenticator`], the default) tag `3` is `FatalError::UnsupportedAuthenticator`.
//! The unregistered path (a forced registration) refuses tag `3` after stage 1's hash
//! (`InvalidAuthenticationDiscriminant`).
//!
//! A gas failure is `AuthenticationError::OutOfGas` (and poisons the pre-execution phase);
//! anything else is `AuthenticationError::FatalError`. Encodings and the stages are in
//! `docs/serialization.md` ("Authenticator").

mod eip712;
mod envelope;
mod ethereum;
mod native;

#[cfg(test)]
mod eip712_tests;
#[cfg(test)]
mod tests;

pub use eip712::{
    EIP712_DIGEST_FIXED_BYTES, EIP712_DIGEST_HASHES, EIP712_DOMAIN_NAME, EIP712_DOMAIN_TYPE,
    EIP712_DOMAIN_TYPE_HASH, EIP712_NAME_HASH, EIP712_SIGNATURE_LEN, EIP712_TRANSACTION_TYPE,
    EIP712_TRANSACTION_TYPE_HASH, Eip712Signature, Eip712Transaction, eip712_digest,
};
pub use envelope::{
    AuthenticatorInput, AuthenticatorKind, ENVELOPE_HEADER_LEN, EncodeTransactionError, Envelope,
    EnvelopeError,
};
pub use ethereum::{EthereumAuthenticator, NoEthereumAuthenticator};
pub use native::{
    NativeShape, SelendraAuthenticator, eip712_authentication_gas, native_authentication_gas,
};

use crate::transaction::VersionTable;

/// The runtime versions a runtime accepts: its version table, a constant (so an invalid table
/// is a compile error, `VersionTable::new_or_panic`).
///
/// Phase 8's runtime implements it; tests and tools implement it on marker types.
pub trait RuntimeVersions {
    /// The version table.
    const VERSIONS: VersionTable<'static>;
}
