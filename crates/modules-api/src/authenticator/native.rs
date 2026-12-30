//! [`SelendraAuthenticator`]: the native authenticator (ed25519 and secp256k1 transactions).

use core::marker::PhantomData;

use selendra_interface::TxHash;
use selendra_interface::common::HexHash;
use selendra_interface::stf::{FullyBakedTx, RawTx};
use selendra_primitives::crypto::{
    Ed25519CryptoSpec, EthereumPublicKey, EthereumSignature, EvmCryptoSpec,
};
use selendra_state::metered::StateGas;

use super::eip712::digest_with;
use super::{
    AuthenticatorInput, AuthenticatorKind, EIP712_DIGEST_FIXED_BYTES, EIP712_DIGEST_HASHES,
    ENVELOPE_HEADER_LEN, Eip712Transaction, Envelope, EnvelopeError, EthereumAuthenticator,
    NoEthereumAuthenticator, RuntimeVersions,
};
use crate::capabilities::authentication::AuthenticatorState;
use crate::capabilities::{
    AuthenticationError, AuthenticationOutput, BatchFromUnregisteredSequencer, FatalError,
    TransactionAuthenticator, UnregisteredAuthenticationError, calculate_hash_metered,
};
use crate::transaction::{
    AuthorizationData, Multisig, SignatureScheme, Transaction, TransactionCallable,
    TransactionError, TxCryptoSpec,
};
use crate::{
    AccountAddress, Credential, GasArray, MeteredBorshDeserialize, MeteredBorshDeserializeError,
    MeteredHasher, Spec, TxStateError,
};

/// The native authenticator of a runtime whose calls are `R::Call`
/// ([`TransactionCallable`]: every runtime), on the spec `S`, accepting the runtime versions of
/// `V`.
///
/// It reads the envelope ([`Envelope`]: tag `0` an ed25519 transaction, `1` a secp256k1 one, `2`
/// an EIP-712 one, `3` an Ethereum transaction, authenticated by `E`; `3` with the default
/// [`NoEthereumAuthenticator`] is `FatalError::UnsupportedAuthenticator`), then authenticates the
/// [`Transaction`] in it: the runtime version it names must be accepted at the accessor's rollup
/// height (`V::VERSIONS`), and its signatures must cover the signed bytes for the chain ID and
/// that version's schema hash. Each stage is charged first (the [module docs](super)).
///
/// - tx hash: `SHA-256(FullyBakedTx.data)`, so the envelope tag is covered (upstream hashed the
///   inner bytes only: the same bytes under another tag had the same hash, P5-38);
/// - non-malleable hash: `SHA-256(signed bytes)` for every version, so another encoding of the
///   same signed transaction (signatures listed in another order, a key or signature encoded
///   differently) cannot replay it (upstream used the raw hash for V0, P5-35);
/// - the authorization data's default address is the credential's
///   ([`AccountAddress::default_for`]: an EVM key's account is its `0x…` address, P5-08).
pub struct SelendraAuthenticator<S, R, V, E = NoEthereumAuthenticator>(
    PhantomData<Marker<S, R, V, E>>,
);

/// The authenticator holds no value of its parameters.
type Marker<S, R, V, E> = fn() -> (S, R, V, E);

impl<S, R, V, E> core::fmt::Debug for SelendraAuthenticator<S, R, V, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SelendraAuthenticator")
    }
}

impl<S, R, V, E> Default for SelendraAuthenticator<S, R, V, E> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<S, R, V, E> Clone for SelendraAuthenticator<S, R, V, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S, R, V, E> Copy for SelendraAuthenticator<S, R, V, E> {}

/// The length of the signed bytes: the signing header and the payload's 32-byte prehash.
const SIGNING_BYTES_LEN: usize = selendra_primitives::signing::HEADER_LEN + 32;

/// What a native transaction's authentication gas depends on ([`native_authentication_gas`]):
/// all of it read from the transaction's bytes, so a sequencer can compute it before including
/// the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeShape {
    /// The signature scheme (the envelope's tag).
    pub scheme: SignatureScheme,
    /// The transaction's length, without the envelope's header.
    pub raw_len: usize,
    /// The public keys it carries (V0: one; V1: the signers' and the unused ones).
    pub keys: usize,
    /// The signatures it carries.
    pub signatures: usize,
    /// V1: the length of the multisig credential's preimage
    /// (`Multisig::credential_preimage_len`); `None` for V0.
    pub preimage_len: Option<usize>,
    /// The length of the signing payload.
    pub payload_len: usize,
}

/// The gas the authentication of a native transaction uses (stages 1 to 7 of the
/// [module docs](super)), computed statically from the schedule. It equals what a fresh
/// pre-execution meter used after a successful authentication. `None` on an overflow.
pub fn native_authentication_gas<S: Spec>(shape: &NativeShape) -> Option<S::Gas> {
    let schedule = &S::GAS_SCHEDULE;
    let costs = &schedule.state;
    let len = |len: usize| u64::try_from(len).ok();
    let n = len(shape.raw_len)?;
    let payload = len(shape.payload_len)?;
    let keys = len(shape.keys)?;
    let signatures = len(shape.signatures)?;
    let signed = len(SIGNING_BYTES_LEN)?;
    let hash = |len: u64| {
        costs
            .hash_update
            .checked_combine(costs.hash_per_byte.checked_scalar_product(len)?)
    };
    let stage_1 = hash(n.checked_add(len(ENVELOPE_HEADER_LEN)?)?)?;
    let decode = costs.decode_per_byte.checked_scalar_product(n)?;
    let key_decode = shape
        .scheme
        .cost(&schedule.pubkey_decode)
        .checked_scalar_product(keys)?;
    let credential = match shape.preimage_len {
        Some(preimage) => hash(len(preimage)?)?,
        None => <S::Gas as GasArray>::ZEROED,
    };
    let encode = schedule.encode_per_byte.checked_scalar_product(payload)?;
    let signature = shape.scheme.cost(&schedule.sig_verify).checked_combine(
        shape
            .scheme
            .cost(&schedule.sig_per_byte)
            .checked_scalar_product(signed)?,
    )?;
    stage_1
        .checked_combine(decode)?
        .checked_combine(key_decode)?
        .checked_combine(credential)?
        .checked_combine(encode)?
        .checked_combine(hash(payload)?)?
        .checked_combine(hash(signed)?)?
        .checked_combine(signature.checked_scalar_product(signatures)?)
}

/// The gas the authentication of an EIP-712 transaction of `raw_len` bytes (without the
/// envelope's header) holding a call of `call_len` bytes uses (stages 1 and E2 to E5),
/// computed statically from the schedule. It equals what a fresh pre-execution meter used after
/// a successful authentication. `None` on an overflow.
pub fn eip712_authentication_gas<S: Spec>(raw_len: usize, call_len: usize) -> Option<S::Gas> {
    let schedule = &S::GAS_SCHEDULE;
    let costs = &schedule.state;
    let n = u64::try_from(raw_len).ok()?;
    let digested = u64::try_from(call_len)
        .ok()?
        .checked_add(EIP712_DIGEST_FIXED_BYTES)?;
    let header = u64::try_from(ENVELOPE_HEADER_LEN).ok()?;
    let stage_1 = costs.hash_update.checked_combine(
        costs
            .hash_per_byte
            .checked_scalar_product(n.checked_add(header)?)?,
    )?;
    let decode = costs.decode_per_byte.checked_scalar_product(n)?;
    let digest = costs
        .hash_update
        .checked_scalar_product(EIP712_DIGEST_HASHES)?
        .checked_combine(costs.hash_per_byte.checked_scalar_product(digested)?)?;
    let recovery = schedule
        .sig_verify
        .secp256k1
        .checked_combine(schedule.pubkey_decode.secp256k1.checked_scalar_product(2)?)?;
    stage_1
        .checked_combine(decode)?
        .checked_combine(digest)?
        .checked_combine(recovery)
}

/// Refuses a signed gas limit below, in any dimension, the authentication's gas plus the
/// settlement charge (Phase 8 D7, P7-53): the transaction could never pay for itself. A
/// transaction with no gas limit is not checked (the state transition function handles its
/// pre-execution charge).
fn check_gas_limit<S: Spec>(
    gas_limit: Option<S::Gas>,
    authentication: Option<S::Gas>,
) -> Result<(), FatalError> {
    let Some(gas_limit) = gas_limit else {
        return Ok(());
    };
    let needed = authentication
        .and_then(|gas| gas.checked_combine(S::GAS_SCHEDULE.settlement))
        .unwrap_or(<S::Gas as GasArray>::MAX);
    if gas_limit.checked_sub(needed).is_none() {
        return Err(FatalError::Other(format!(
            "the gas limit {gas_limit} is below the gas the authentication needs, {needed}"
        )));
    }
    Ok(())
}

/// Why the envelope stage failed: the transaction hash's charge, or the envelope.
pub(super) enum EnvelopeFailure {
    Auth(AuthenticationError),
    Envelope(EnvelopeError, TxHash),
}

fn fatal(error: FatalError, tx_hash: TxHash) -> AuthenticationError {
    AuthenticationError::FatalError(error, tx_hash)
}

fn signature_failed(error: impl ToString, tx_hash: TxHash) -> AuthenticationError {
    fatal(
        FatalError::SigVerificationFailed(error.to_string()),
        tx_hash,
    )
}

impl<S: Spec, R: TransactionCallable, V: RuntimeVersions, E: EthereumAuthenticator<S, R::Call>>
    SelendraAuthenticator<S, R, V, E>
{
    /// Stage 1 and the envelope: the transaction hash (charged), then the envelope read in
    /// place: the envelope borrows `tx`'s bytes, nothing is copied (P5-37). Both entry points
    /// go through it.
    pub(super) fn hash_and_parse<'a, A: AuthenticatorState<S>>(
        tx: &'a FullyBakedTx,
        state: &mut A,
    ) -> Result<(TxHash, Envelope<'a>), EnvelopeFailure> {
        let tx_hash = calculate_hash_metered(tx.data(), state)
            .map_err(|error| EnvelopeFailure::Auth(AuthenticationError::out_of_gas(&error)))?;
        let envelope = Envelope::parse(tx.data())
            .map_err(|error| EnvelopeFailure::Envelope(error, tx_hash))?;
        Ok((tx_hash, envelope))
    }

    fn envelope_error(error: EnvelopeError, tx_hash: TxHash) -> AuthenticationError {
        fatal(
            FatalError::DeserializationFailed(error.to_string()),
            tx_hash,
        )
    }

    fn authenticate_envelope<A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        envelope: Envelope<'_>,
        chain_id: u64,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, R::Call>, AuthenticationError> {
        match envelope.kind() {
            AuthenticatorKind::Ed25519 => Self::authenticate_native::<Ed25519CryptoSpec, A>(
                tx_hash,
                envelope.raw_tx(),
                chain_id,
                state,
            ),
            AuthenticatorKind::Secp256k1 => Self::authenticate_native::<EvmCryptoSpec, A>(
                tx_hash,
                envelope.raw_tx(),
                chain_id,
                state,
            ),
            AuthenticatorKind::Eip712 => {
                Self::authenticate_eip712(tx_hash, envelope.raw_tx(), chain_id, state)
            }
            AuthenticatorKind::EthereumRlp => E::authenticate_rlp(
                tx_hash,
                envelope.raw_tx(),
                chain_id,
                V::VERSIONS
                    .primary_at(state.rollup_height_to_access())
                    .spec_version,
                state,
            ),
        }
    }

    /// Stages E2 to E5 for an EIP-712 transaction (the [module docs](super)).
    fn authenticate_eip712<A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        raw_tx: &[u8],
        chain_id: u64,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, R::Call>, AuthenticationError> {
        let out_of_gas = |error: TxStateError<S>| AuthenticationError::out_of_gas(&error);
        let schedule = &S::GAS_SCHEDULE;

        // E2. The decode, per byte (`from_slice`: trailing bytes rejected).
        let tx = match Eip712Transaction::<R, S>::metered_from_slice(raw_tx, state) {
            Ok(tx) => tx,
            Err(MeteredBorshDeserializeError::Gas(error)) => return Err(out_of_gas(error)),
            Err(MeteredBorshDeserializeError::Decode(error)) => {
                return Err(fatal(
                    FatalError::DeserializationFailed(error.to_string()),
                    tx_hash,
                ));
            }
        };

        // E3. The runtime version, at the accessor's height.
        let height = state.rollup_height_to_access();
        let got = tx.details.runtime_version;
        let Some(window) = V::VERSIONS.resolve(height, got) else {
            return Err(fatal(
                FatalError::InvalidRuntimeVersion {
                    expected: V::VERSIONS.primary_at(height).spec_version,
                    got,
                },
                tx_hash,
            ));
        };
        let commitment = window.commitment(chain_id);

        // E4. The digest, charged by the call's length before it is hashed. The call is hashed
        // where it is in the transaction's bytes.
        let call = tx.call_bytes(raw_tx).ok_or_else(|| {
            fatal(
                FatalError::DeserializationFailed(
                    "EIP-712 transaction: the call's bytes are not where they should be".to_owned(),
                ),
                tx_hash,
            )
        })?;
        // The signed gas limit must cover the whole authentication and the settlement charge,
        // checked before the signature work is charged.
        check_gas_limit::<S>(
            tx.details.gas_limit,
            eip712_authentication_gas::<S>(raw_tx.len(), call.len()),
        )
        .map_err(|error| fatal(error, tx_hash))?;
        let units = u64::try_from(call.len())
            .unwrap_or(u64::MAX)
            .saturating_add(EIP712_DIGEST_FIXED_BYTES);
        let fixed = schedule
            .state
            .hash_update
            .checked_scalar_product(EIP712_DIGEST_HASHES)
            .unwrap_or(<S::Gas as GasArray>::MAX);
        state
            .metered()
            .charge_linear(fixed, schedule.state.hash_per_byte, units)
            .map_err(out_of_gas)?;
        let digest = digest_with(
            &mut |bytes| alloy_primitives::keccak256(bytes).0,
            call,
            &tx.uniqueness,
            &tx.details,
            chain_id,
            &commitment,
        );

        // E5. The recovery: charged first, then `v`, the signature and the key.
        state
            .metered()
            .charge_linear(
                schedule.sig_verify.secp256k1,
                schedule.pubkey_decode.secp256k1,
                2,
            )
            .map_err(out_of_gas)?;
        let key = recover(&tx.signature.to_bytes(), &digest)
            .map_err(|error| signature_failed(error, tx_hash))?;

        let auth_data = AuthorizationData::new(
            tx.uniqueness,
            tx_hash,
            HexHash::new(digest),
            Credential::Secp256k1(key),
            None,
        );
        Ok(AuthenticationOutput {
            tx: tx.details.into(),
            auth_data,
            call: tx.runtime_call,
        })
    }

    /// Stages 2 to 7 for a native transaction signed with `C` (the [module docs](super)).
    fn authenticate_native<C: TxCryptoSpec, A: AuthenticatorState<S>>(
        tx_hash: TxHash,
        raw_tx: &[u8],
        chain_id: u64,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, R::Call>, AuthenticationError> {
        let out_of_gas = |error: TxStateError<S>| AuthenticationError::out_of_gas(&error);

        // 2. The decode, per byte (`from_slice`: trailing bytes rejected).
        let tx = match Transaction::<R, S, C>::metered_from_slice(raw_tx, state) {
            Ok(tx) => tx,
            Err(MeteredBorshDeserializeError::Gas(error)) => return Err(out_of_gas(error)),
            Err(MeteredBorshDeserializeError::Decode(error)) => {
                return Err(fatal(
                    FatalError::DeserializationFailed(error.to_string()),
                    tx_hash,
                ));
            }
        };

        // 4. The keys the decode decoded, charged right after it (their number is known only
        // now), before anything can reject the transaction.
        tx.charge_gas_for_key_decode(state).map_err(out_of_gas)?;

        // 3. The runtime version, at the accessor's height.
        let height = state.rollup_height_to_access();
        let got = tx.details().runtime_version;
        let Some(window) = V::VERSIONS.resolve(height, got) else {
            return Err(fatal(
                FatalError::InvalidRuntimeVersion {
                    expected: V::VERSIONS.primary_at(height).spec_version,
                    got,
                },
                tx_hash,
            ));
        };
        let commitment = window.commitment(chain_id);

        // 5. The credential (V1: the multisig's hash, charged first) and the signing payload,
        // borrowing the transaction's fields: its encoding and prehash, charged first.
        let (credential, multisig) = match &tx {
            Transaction::V0(v0) => (C::credential(&v0.pub_key), None),
            Transaction::V1(v1) => {
                // The checks that read no key (constant time), the credential's charge (by its
                // preimage's length: the keys' lengths, nothing copied or compared), then the
                // multisig built (the keys copied, sorted and checked for duplicates, which the
                // charge pays for: the credential hashes the same keys).
                Multisig::<C>::check_shape(v1.min_signers, tx.key_count())
                    .map_err(|error| signature_failed(error, tx_hash))?;
                let keys = v1
                    .signatures
                    .iter()
                    .map(|signature| &signature.pub_key)
                    .chain(v1.unused_pub_keys.iter());
                let preimage_len = Multisig::<C>::credential_preimage_len(keys);
                let costs = &S::GAS_SCHEDULE.state;
                state
                    .metered()
                    .charge_linear(
                        costs.hash_update,
                        costs.hash_per_byte,
                        u64::try_from(preimage_len).unwrap_or(u64::MAX),
                    )
                    .map_err(out_of_gas)?;
                let multisig = v1
                    .multisig()
                    .map_err(|error| signature_failed(error, tx_hash))?;
                (
                    Credential::Multisig(multisig.credential_id()),
                    Some(multisig),
                )
            }
        };
        // The payload's length from the transaction's (the bytes stage 2 decoded and paid
        // for), not by walking the call: the encode-and-hash charge comes before any work
        // proportional to the call. The encoding then stops at that length.
        let (payload, len) = match &tx {
            Transaction::V0(v0) => (
                v0.signing_payload_ref(commitment),
                v0.signing_payload_len(raw_tx.len()),
            ),
            Transaction::V1(v1) => {
                let address = S::Address::default_for(&credential);
                let len = v1.signing_payload_len(raw_tx.len(), &address);
                (v1.signing_payload_ref(address, commitment), len)
            }
        };
        let encoding = |error: TransactionError| match error {
            TransactionError::NonCanonicalEncoding => fatal(
                FatalError::DeserializationFailed(error.to_string()),
                tx_hash,
            ),
            other => fatal(FatalError::Other(other.to_string()), tx_hash),
        };
        let len = len.ok_or_else(|| encoding(TransactionError::NonCanonicalEncoding))?;
        let units = u64::try_from(len).unwrap_or(u64::MAX);
        // The signed gas limit must cover the whole authentication and the settlement charge,
        // checked before the signature work is charged.
        let preimage_len = match &tx {
            Transaction::V0(_) => None,
            Transaction::V1(v1) => Some(Multisig::<C>::credential_preimage_len(
                v1.signatures
                    .iter()
                    .map(|signature| &signature.pub_key)
                    .chain(v1.unused_pub_keys.iter()),
            )),
        };
        check_gas_limit::<S>(
            tx.details().gas_limit,
            native_authentication_gas::<S>(&NativeShape {
                scheme: C::SCHEME,
                raw_len: raw_tx.len(),
                keys: tx.key_count(),
                signatures: tx.signature_count(),
                preimage_len,
                payload_len: len,
            }),
        )
        .map_err(|error| fatal(error, tx_hash))?;
        let schedule = &S::GAS_SCHEDULE;
        state
            .metered()
            .charge_linear(schedule.state.hash_update, schedule.encode_per_byte, units)
            .map_err(out_of_gas)?;
        state
            .metered()
            .charge_linear(
                <S::Gas as StateGas>::ZERO,
                schedule.state.hash_per_byte,
                units,
            )
            .map_err(out_of_gas)?;
        let bytes = payload
            .signing_bytes_of_len(chain_id, len)
            .map_err(encoding)?;

        // 6. The non-malleable hash: of the signed bytes, for every version.
        let non_malleable_hash = MeteredHasher::<S, A>::digest(bytes.as_bytes(), state)
            .map(HexHash::new)
            .map_err(out_of_gas)?;

        // 7. The signatures: all charged, then verified.
        tx.charge_gas_for_signature(bytes.len(), state)
            .map_err(out_of_gas)?;
        let verified = match (&tx, &multisig) {
            (Transaction::V1(v1), Some(multisig)) => multisig
                .verify(&bytes, &v1.signatures)
                .map_err(TransactionError::from),
            _ => tx.verify_signature(&bytes),
        };
        verified.map_err(|error| signature_failed(error, tx_hash))?;

        let auth_data = AuthorizationData::new(
            tx.uniqueness(),
            tx_hash,
            non_malleable_hash,
            credential,
            tx.address_override().copied(),
        );
        let details = tx.details().clone();
        Ok(AuthenticationOutput {
            tx: details.into(),
            auth_data,
            call: tx.into_runtime_call(),
        })
    }
}

/// E5's work: the key that signed `digest` with the 65-byte signature `r ‖ s ‖ v`. `v` must be
/// 27 or 28 (what `eth_signTypedData_v4` returns); `r ‖ s` goes through
/// [`EthereumSignature::from_bytes`] (low-S, non-zero, in range), then the recovery.
fn recover(signature: &[u8; 65], digest: &[u8; 32]) -> Result<EthereumPublicKey, String> {
    let failed = |error: &dyn core::fmt::Display| format!("EIP-712 signature: {error}");
    let (rs, v) = signature
        .split_first_chunk::<64>()
        .ok_or_else(|| failed(&"not 65 bytes"))?;
    let y_odd = match v {
        [27] => false,
        [28] => true,
        [other] => return Err(failed(&format!("v is {other}, not 27 or 28"))),
        _ => return Err(failed(&"not 65 bytes")),
    };
    let signature = EthereumSignature::from_bytes(*rs).map_err(|error| failed(&error))?;
    EthereumPublicKey::recover_from_prehash(digest, &signature, y_odd)
        .map_err(|error| failed(&error))
}

impl<S: Spec, R: TransactionCallable, V: RuntimeVersions, E: EthereumAuthenticator<S, R::Call>>
    TransactionAuthenticator<S> for SelendraAuthenticator<S, R, V, E>
{
    type Decodable = R::Call;
    type Input = AuthenticatorInput;

    fn authenticate<A: AuthenticatorState<S>>(
        tx: &FullyBakedTx,
        chain_id: u64,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, R::Call>, AuthenticationError> {
        let (tx_hash, envelope) =
            Self::hash_and_parse(tx, state).map_err(|failure| match failure {
                EnvelopeFailure::Auth(error) => error,
                EnvelopeFailure::Envelope(error, tx_hash) => Self::envelope_error(error, tx_hash),
            })?;
        Self::authenticate_envelope(tx_hash, envelope, chain_id, state)
    }

    fn authenticate_unregistered<A: AuthenticatorState<S>>(
        batch: &BatchFromUnregisteredSequencer,
        chain_id: u64,
        state: &mut A,
    ) -> Result<AuthenticationOutput<S, R::Call>, UnregisteredAuthenticationError> {
        let (tx_hash, envelope) =
            Self::hash_and_parse(&batch.tx, state).map_err(|failure| match failure {
                EnvelopeFailure::Auth(error) => error.into(),
                EnvelopeFailure::Envelope(..) => {
                    UnregisteredAuthenticationError::InvalidAuthenticationDiscriminant
                }
            })?;
        // An Ethereum transaction carries only an EVM call, never a sequencer registration, and
        // this path must stay cheap (nobody pays for it): refused after stage 1's hash.
        if envelope.kind() == AuthenticatorKind::EthereumRlp {
            return Err(UnregisteredAuthenticationError::InvalidAuthenticationDiscriminant);
        }
        Ok(Self::authenticate_envelope(
            tx_hash, envelope, chain_id, state,
        )?)
    }

    #[cfg(feature = "native")]
    fn compute_tx_hash(tx: &FullyBakedTx) -> TxHash {
        crate::capabilities::calculate_hash(tx.data())
    }

    #[cfg(feature = "native")]
    fn decode_serialized_tx(tx: &FullyBakedTx) -> Result<R::Call, FatalError> {
        let envelope = Envelope::parse(tx.data())
            .map_err(|error| FatalError::DeserializationFailed(error.to_string()))?;
        let decode = |error: borsh::io::Error| FatalError::DeserializationFailed(error.to_string());
        match envelope.kind() {
            AuthenticatorKind::Ed25519 => {
                borsh::from_slice::<Transaction<R, S, Ed25519CryptoSpec>>(envelope.raw_tx())
                    .map(Transaction::into_runtime_call)
                    .map_err(decode)
            }
            AuthenticatorKind::Secp256k1 => {
                borsh::from_slice::<Transaction<R, S, EvmCryptoSpec>>(envelope.raw_tx())
                    .map(Transaction::into_runtime_call)
                    .map_err(decode)
            }
            AuthenticatorKind::Eip712 => {
                borsh::from_slice::<Eip712Transaction<R, S>>(envelope.raw_tx())
                    .map(|tx| tx.runtime_call)
                    .map_err(decode)
            }
            AuthenticatorKind::EthereumRlp => E::decode_rlp(envelope.raw_tx()),
        }
    }

    fn add_standard_auth(tx: RawTx) -> AuthenticatorInput {
        AuthenticatorInput::Ed25519(tx)
    }

    fn encode_authenticator_input(input: &AuthenticatorInput) -> FullyBakedTx {
        input.to_fully_baked_tx()
    }
}
