//! The Ethereum RLP authenticator (Phase 7 S5, envelope tag 3): the signing vectors, every
//! rejection with its exact error, the gas of every stage as exact known answers
//! (`DistinctCostSpec`: every cost is a different prime, so a charge that reads the wrong cost
//! gives another amount), the independent recovery cross-check, the round trip, and the
//! authenticator through `SelendraAuthenticator`.
//!
//! The vector tests run in the guest configuration too (no signing); the tests that sign use
//! `k256` as a dev-dependency.

mod common;
#[path = "common/eth.rs"]
mod eth;
mod rlp_vectors;

use alloy_consensus::{SignableTransaction, Transaction as _, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{B256, Signature, U256, keccak256};
use eth::*;
use proptest::prelude::*;
use selendra_evm::{
    CallMessage, EVM_GAS_RATIO, EthereumTxType, MAX_ACCESS_LIST_ADDRESSES, MAX_ACCESS_LIST_KEYS,
    MAX_CALL_DATA_BYTES, MAX_EVM_TX_GAS, RlpTxError, authentication_gas,
};
use selendra_interface::common::HexHash;
use selendra_modules_api::authenticator::{
    AuthenticatorInput, AuthenticatorKind, EthereumAuthenticator, NoEthereumAuthenticator,
};
use selendra_modules_api::capabilities::{
    AuthenticationError, BatchFromUnregisteredSequencer, FatalError, TransactionAuthenticator,
    UnregisteredAuthenticationError, calculate_hash,
};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{
    AccountAddress, Amount, Credential, GasArray, GasUnit, PriorityFeeBips, Spec,
};
use selendra_primitives::EthereumAddress;

/// The order of the curve, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

fn n() -> U256 {
    U256::from_be_bytes(N)
}

fn hex(hex: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(hex).unwrap()
}

// -------------------------------------------------------------------------------------------
// The vectors

/// One vector: its constants.
struct Vector {
    name: &'static str,
    key: u8,
    p: P,
    signed: &'static str,
    hash: &'static str,
    signing_hash: &'static str,
    r: &'static str,
    s: &'static str,
    y_parity: &'static str,
    sender: &'static str,
}

macro_rules! vector {
    ($module:ident, $p:expr) => {{
        use rlp_vectors::$module as v;
        let (name, key, p) = $p;
        assert_eq!(name, stringify!($module));
        Vector {
            name,
            key,
            p,
            signed: v::SIGNED,
            hash: v::HASH,
            signing_hash: v::SIGNING_HASH,
            r: v::R,
            s: v::S,
            y_parity: v::Y_PARITY,
            sender: v::SENDER,
        }
    }};
}

fn vectors() -> Vec<Vector> {
    let mut params = vector_params().into_iter();
    let mut next = || params.next().unwrap();
    vec![
        vector!(legacy_transfer, next()),
        vector!(eip2930_transfer, next()),
        vector!(eip1559_transfer, next()),
        vector!(legacy_call, next()),
        vector!(eip2930_call, next()),
        vector!(eip1559_call, next()),
        vector!(eip1559_creation, next()),
        vector!(legacy_creation, next()),
        vector!(eip1559_edges, next()),
        vector!(legacy_edges, next()),
    ]
}

impl Vector {
    fn raw(&self) -> Vec<u8> {
        hex(self.signed)
    }

    fn tx_type(&self) -> EthereumTxType {
        match self.p.kind {
            Kind::Legacy => EthereumTxType::Legacy,
            Kind::Eip2930 => EthereumTxType::Eip2930,
            Kind::Eip1559 => EthereumTxType::Eip1559,
        }
    }
}

// -------------------------------------------------------------------------------------------
// The charges, from the schedule

type Gas = GasUnit<2>;

fn gas(a: Gas, b: Gas) -> Gas {
    a.checked_combine(b).unwrap()
}

fn times(a: Gas, n: usize) -> Gas {
    a.checked_scalar_product(u64::try_from(n).unwrap()).unwrap()
}

fn arr(gas: Gas) -> [u64; 2] {
    *gas.as_ref()
}

/// Stage 1: the envelope's SHA-256, `hash_per_byte·(n + 5)`, then `hash_update`.
fn stage_1(n: usize) -> Gas {
    let costs = &S::GAS_SCHEDULE;
    gas(
        times(costs.state.hash_per_byte, n + 5),
        costs.state.hash_update,
    )
}

/// R2's two charges.
fn r2_decode(n: usize) -> Gas {
    times(S::GAS_SCHEDULE.state.decode_per_byte, n)
}

fn r2_hash(n: usize) -> Gas {
    let costs = &S::GAS_SCHEDULE.state;
    gas(costs.hash_update, times(costs.hash_per_byte, n))
}

/// R4's two charges, for a signing payload of `m` bytes.
fn r4_encode(m: usize) -> Gas {
    let costs = &S::GAS_SCHEDULE;
    gas(costs.state.hash_update, times(costs.encode_per_byte, m))
}

fn r4_hash(m: usize) -> Gas {
    times(S::GAS_SCHEDULE.state.hash_per_byte, m)
}

/// R5: `sig_verify + 2·pubkey_decode`, secp256k1.
fn r5() -> Gas {
    let costs = &S::GAS_SCHEDULE;
    gas(
        costs.sig_verify.secp256k1,
        times(costs.pubkey_decode.secp256k1, 2),
    )
}

fn through_r2(n: usize) -> Gas {
    gas(stage_1(n), gas(r2_decode(n), r2_hash(n)))
}

fn through_r4(n: usize, m: usize) -> Gas {
    gas(through_r2(n), gas(r4_encode(m), r4_hash(m)))
}

fn through_r5(n: usize, m: usize) -> Gas {
    gas(through_r4(n, m), r5())
}

// -------------------------------------------------------------------------------------------
// Running the authenticator

struct Run {
    result: Result<Output, AuthenticationError>,
    used: [u64; 2],
    poisoned: bool,
}

fn run_with(raw: &[u8], budget: [u64; 2]) -> Run {
    let mut state = state_with(budget);
    let result = Auth::authenticate(&baked(raw), CHAIN_ID, &mut state);
    Run {
        result,
        used: gas_used(&state),
        poisoned: poisoned(&state),
    }
}

fn run(raw: &[u8]) -> Run {
    run_with(raw, [u64::MAX; 2])
}

impl Run {
    #[track_caller]
    fn ok(self) -> Output {
        match self.result {
            Ok(output) => output,
            Err(error) => panic!("not authenticated: {error:?}"),
        }
    }

    #[track_caller]
    fn fatal(&self) -> FatalError {
        match &self.result {
            Err(AuthenticationError::FatalError(error, _)) => error.clone(),
            other => panic!("not a fatal error: {other:?}"),
        }
    }
}

fn other(error: RlpTxError) -> FatalError {
    FatalError::Other(error.to_string())
}

// -------------------------------------------------------------------------------------------
// 1. The vectors

/// Every vector: reproduced by alloy (its own encoding of the parameters and the script's
/// signature gives the same bytes, signing hash and hash), and the Ethereum hash is the keccak
/// of the input.
#[test]
fn the_vectors_are_what_alloy_encodes() {
    for v in vectors() {
        let signature = Signature::new(
            U256::from_be_slice(&hex(v.r)),
            U256::from_be_slice(&hex(v.s)),
            hex(v.y_parity) == [1],
        );
        let built = build_with(&v.p, CHAIN_ID, signature);
        assert_eq!(built.raw, v.raw(), "{}", v.name);
        assert_eq!(
            built.signing_hash.0.to_vec(),
            hex(v.signing_hash),
            "{}",
            v.name
        );
        assert_eq!(keccak256(&built.raw).0.to_vec(), hex(v.hash), "{}", v.name);
        assert_eq!(
            *decode(&built.raw).tx_hash(),
            keccak256(&built.raw),
            "{}",
            v.name
        );
        // The script's signature is the one a signing with the key gives (RFC 6979 low-S).
        assert_eq!(
            build(&v.p, CHAIN_ID, secret(v.key)).raw,
            built.raw,
            "{}",
            v.name
        );
        assert_eq!(
            address_of(secret(v.key)).to_vec(),
            hex(v.sender),
            "{}",
            v.name
        );
    }
}

/// Every vector authenticates, and its output is pinned: the auth data, the details and the
/// call with all its fields; the gas is the exact sum of the stages.
#[test]
fn every_vector_authenticates() {
    for v in vectors() {
        let raw = v.raw();
        let n = raw.len();
        let m = decode_len(&raw);
        let run = run(&raw);
        assert_eq!(arr(through_r5(n, m)), run.used, "{}", v.name);
        let output = run.ok();

        // The authorization data.
        let auth = &output.auth_data;
        assert_eq!(
            auth.uniqueness(),
            UniquenessData::Nonce(v.p.nonce),
            "{}",
            v.name
        );
        assert_eq!(
            *auth.tx_hash(),
            HexHash::new(calculate_hash(baked(&raw).data()).0),
            "{}",
            v.name
        );
        assert_eq!(
            auth.non_malleable_hash().0.to_vec(),
            hex(v.hash),
            "{}",
            v.name
        );
        let Credential::Secp256k1(key) = auth.credential() else {
            panic!("not a secp256k1 credential");
        };
        assert_eq!(
            key.ethereum_address().as_bytes().to_vec(),
            hex(v.sender),
            "{}",
            v.name
        );
        // The credential id and the default address are those of a native tag-1 transaction.
        let sender = EthereumAddress::new(hex(v.sender).try_into().unwrap());
        assert_eq!(
            *auth.credential_id(),
            sender.as_credential_id(),
            "{}",
            v.name
        );
        assert_eq!(
            *auth.default_address(),
            <S as Spec>::Address::from_ethereum_address(sender),
            "{}",
            v.name
        );
        assert_eq!(auth.address_override(), None);

        // The details (M12).
        let details = &output.tx.0;
        assert_eq!(details.max_priority_fee_bips, PriorityFeeBips::ZERO);
        assert_eq!(
            details.max_fee,
            Amount::new(u128::from(v.p.gas_limit) * v.p.price),
            "{}",
            v.name
        );
        assert_eq!(
            details.gas_limit,
            Some(GasUnit::from([
                v.p.gas_limit * EVM_GAS_RATIO[0],
                v.p.gas_limit * EVM_GAS_RATIO[1]
            ])),
            "{}",
            v.name
        );
        assert_eq!((details.fee_token, details.fee_sponsorship), (None, None));
        assert_eq!(details.runtime_version, VERSION);

        // The call.
        let TestCall::Evm(CallMessage::Rlp(tx)) = &output.call else {
            panic!("not an Rlp call");
        };
        assert_eq!(tx.tx_type(), v.tx_type(), "{}", v.name);
        assert_eq!(tx.chain_id(), CHAIN_ID);
        assert_eq!(tx.nonce(), v.p.nonce);
        assert_eq!(tx.gas_limit(), v.p.gas_limit);
        assert_eq!(tx.max_fee_per_gas(), v.p.price);
        assert_eq!(tx.max_priority_fee_per_gas(), v.p.priority);
        assert_eq!(tx.to().map(|to| *to.as_bytes()), v.p.to, "{}", v.name);
        assert_eq!(tx.value().get(), v.p.value);
        assert_eq!(tx.data().as_bytes(), v.p.data.as_slice());
        assert_eq!(
            tx.access_list().len(),
            if v.p.kind == Kind::Legacy {
                0
            } else {
                v.p.access.len()
            }
        );
        for (item, (address, keys)) in tx.access_list().iter().zip(&v.p.access) {
            assert_eq!(item.address.as_bytes(), address);
            let got: Vec<[u8; 32]> = item
                .storage_keys
                .iter()
                .map(|key| key.to_be_bytes())
                .collect();
            assert_eq!(&got, keys);
        }
        assert_eq!(tx.hash().to_bytes().to_vec(), hex(v.hash));
        assert_eq!(tx.encoded(), raw.as_slice());
        // The type byte of a typed transaction.
        assert_eq!(
            tx.tx_type().type_byte(),
            raw.first().copied().filter(|b| *b <= 0x7f),
            "{}",
            v.name
        );
    }
}

/// The length of the signing payload, alloy's encoding of it.
fn decode_len(raw: &[u8]) -> usize {
    match decode(raw) {
        TxEnvelope::Legacy(tx) => tx.tx().encoded_for_signing().len(),
        TxEnvelope::Eip2930(tx) => tx.tx().encoded_for_signing().len(),
        TxEnvelope::Eip1559(tx) => tx.tx().encoded_for_signing().len(),
        _ => unreachable!(),
    }
}

/// A known answer for the gas of the first vector, written out: 111 bytes, a signing payload of
/// 46.
#[test]
fn gas_known_answer() {
    let v = &vectors()[0];
    let raw = v.raw();
    assert_eq!(raw.len(), 111);
    assert_eq!(decode_len(&raw), 46);
    // Stage 1: 11·116 + 5 and 13·116 + 7. R2: 47·111, then 5 + 11·111. R4: 5 + 83·46, then
    // 11·46. R5: 127 + 2·103. (Dimension 1 likewise with 53, 7 + 13·111, 7 + 89·46, 13·46,
    // 131 + 2·107.)
    let d0 = (11 * 116 + 5) + 47 * 111 + (5 + 11 * 111) + (5 + 83 * 46) + 11 * 46 + (127 + 2 * 103);
    let d1 = (13 * 116 + 7) + 53 * 111 + (7 + 13 * 111) + (7 + 89 * 46) + 13 * 46 + (131 + 2 * 107);
    assert_eq!(run(&raw).used, [d0, d1]);
}

/// The gas the authentication of a transaction of `n` bytes with a signing payload of `m` uses at
/// `DistinctCostSpec`'s primes, written out per dimension (the same sum as `gas_used_is_stage_1_r2_r4_r5`).
fn distinct_authentication_gas(n: u64, m: u64) -> [u64; 2] {
    [
        (11 * (n + 5) + 5) + 47 * n + (5 + 11 * n) + (5 + 83 * m) + 11 * m + (127 + 2 * 103),
        (13 * (n + 5) + 7) + 53 * n + (7 + 13 * n) + (7 + 89 * m) + 13 * m + (131 + 2 * 107),
    ]
}

/// What R3 asks a gas limit to cover: the authentication's gas and the settlement charge
/// (`DistinctCostSpec`'s `[211, 223]`, Phase 8 D7).
fn distinct_needed_gas(n: u64, m: u64) -> [u64; 2] {
    let [d0, d1] = distinct_authentication_gas(n, m);
    [d0 + 211, d1 + 223]
}

// -------------------------------------------------------------------------------------------
// 2. Independent recovery, and the round trip

fn arb_p() -> impl Strategy<Value = P> {
    arb_p_sized(200, 3, 3)
}

/// Random parameters with up to `data` bytes of data and `addresses` access-list entries of up
/// to `keys` keys each. The gas limit is drawn from 2,000,000 up: a gas limit below the gas the
/// authentication itself uses is refused at R3 (P7-53), and the largest transaction drawn needs
/// under a million at this schedule.
fn arb_p_sized(data: usize, addresses: usize, keys: usize) -> impl Strategy<Value = P> {
    (
        0..3usize,
        0..u64::MAX,
        2_000_000..=MAX_EVM_TX_GAS,
        1..u128::from(u64::MAX),
        0..=100u8,
        proptest::option::of(proptest::array::uniform20(any::<u8>())),
        any::<u128>(),
        proptest::collection::vec(any::<u8>(), 0..data),
        proptest::collection::vec(
            (
                proptest::array::uniform20(any::<u8>()),
                proptest::collection::vec(proptest::array::uniform32(any::<u8>()), 0..keys),
            ),
            0..addresses,
        ),
    )
        .prop_map(
            |(kind, nonce, gas_limit, price, priority, to, value, data, access)| {
                let kind = [Kind::Legacy, Kind::Eip2930, Kind::Eip1559][kind];
                P {
                    kind,
                    nonce,
                    gas_limit,
                    price,
                    priority: if kind == Kind::Eip1559 {
                        price * u128::from(priority) / 100
                    } else {
                        price
                    },
                    to,
                    value,
                    data,
                    access: if kind == Kind::Legacy { vec![] } else { access },
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// The recovered sender agrees with alloy's own recovery (k256 0.13, normalising `s`), and
    /// with the key's address, for random keys and transactions built with alloy; every
    /// accepted input round-trips (`encode_2718(decode(b)) == b`) and is the call's `encoded`.
    #[test]
    fn recovery_agrees_with_alloy_and_the_input_round_trips(
        p in arb_p(),
        secret in proptest::array::uniform32(any::<u8>()),
    ) {
        prop_assume!(k256::ecdsa::SigningKey::from_bytes(&secret.into()).is_ok());
        let built = build(&p, CHAIN_ID, secret);
        let envelope = TxEnvelope::decode_2718_exact(&built.raw).unwrap();
        prop_assert_eq!(envelope.encoded_2718(), built.raw.clone());
        let output = run(&built.raw).ok();
        let alloy_sender = built.signature.recover_address_from_prehash(&built.signing_hash).unwrap();
        let Credential::Secp256k1(key) = output.auth_data.credential() else {
            panic!("not a secp256k1 credential");
        };
        let recovered = key.ethereum_address();
        prop_assert_eq!(recovered.as_bytes().as_slice(), alloy_sender.as_slice());
        let own = address_of(secret);
        prop_assert_eq!(alloy_sender.as_slice(), own.as_slice());
        let TestCall::Evm(CallMessage::Rlp(tx)) = &output.call else { panic!("not an Rlp call") };
        prop_assert_eq!(tx.encoded(), built.raw.as_slice());
        prop_assert_eq!(tx.hash().to_bytes(), keccak256(&built.raw).0);
        prop_assert_eq!(output.auth_data.non_malleable_hash().0, keccak256(&built.raw).0);
        prop_assert_eq!(tx.nonce(), p.nonce);
        prop_assert_eq!(tx.value().get(), p.value);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// P7-50: the gas used by an accepted transaction is stage 1, R2 for its length `n`, R4 for
    /// the signing payload `m` and R5, with `m` taken from alloy's own `encoded_for_signing()`
    /// (so it does not depend on the authenticator's `payload_len_for_signature`), written out
    /// with the `DistinctCostSpec` primes: for dimension 0, `hash_per_byte` 11, `hash_update` 5,
    /// `decode_per_byte` 47, `encode_per_byte` 83, `sig_verify` 127, `pubkey_decode` 103
    /// (dimension 1: 13, 7, 53, 89, 131, 107).
    #[test]
    fn gas_used_is_stage_1_r2_r4_r5(
        p in arb_p_sized(3000, 6, 6),
        secret in proptest::array::uniform32(any::<u8>()),
    ) {
        prop_assume!(k256::ecdsa::SigningKey::from_bytes(&secret.into()).is_ok());
        let built = build(&p, CHAIN_ID, secret);
        let n = u64::try_from(built.raw.len()).unwrap();
        let m = u64::try_from(built.payload_len).unwrap();
        let outcome = run(&built.raw);
        let used = outcome.used;
        prop_assert!(outcome.result.is_ok());
        let d0 = (11 * (n + 5) + 5) + 47 * n + (5 + 11 * n) + (5 + 83 * m) + 11 * m + (127 + 2 * 103);
        let d1 = (13 * (n + 5) + 7) + 53 * n + (7 + 13 * n) + (7 + 89 * m) + 13 * m + (131 + 2 * 107);
        prop_assert_eq!(used, [d0, d1]);
    }
}

// -------------------------------------------------------------------------------------------
// 3. Rejections, with their exact errors and charges

fn base() -> P {
    P::new(Kind::Eip1559)
}

fn key_1() -> [u8; 32] {
    secret(1)
}

/// The error a transaction is refused with after R2 (and R3: no work is charged to R3), with
/// the gas of R2 exactly: stage 1, the decode and the keccak.
#[track_caller]
fn refused_at_r3(raw: &[u8], expected: FatalError) {
    let run = run(raw);
    assert_eq!(run.fatal(), expected);
    assert_eq!(run.used, arr(through_r2(raw.len())));
}

#[track_caller]
fn refused_at_r2(raw: &[u8], expected_prefix: &str) {
    let run = run(raw);
    let FatalError::DeserializationFailed(message) = run.fatal() else {
        panic!("not a decode failure: {:?}", run.result);
    };
    assert!(message.starts_with(expected_prefix), "{message}");
    assert_eq!(run.used, arr(through_r2(raw.len())));
}

/// EIP-4844 and EIP-7702 transactions, validly signed, are refused at R3.
#[test]
fn eip4844_and_eip7702_are_refused() {
    let p = base();
    let raw = eip4844(&p, CHAIN_ID).finish(Some(key_1()), None).raw;
    refused_at_r3(
        &raw,
        FatalError::DeserializationFailed("Ethereum transaction type 3 is not accepted".into()),
    );
    let raw = eip7702(&p, CHAIN_ID).finish(Some(key_1()), None).raw;
    refused_at_r3(
        &raw,
        FatalError::DeserializationFailed("Ethereum transaction type 4 is not accepted".into()),
    );
}

/// An unknown type byte (`0x53`, the Selendra type, included), the empty input, truncated input
/// and trailing bytes end at R2.
#[test]
fn undecodable_inputs_end_at_r2() {
    for byte in [0x53u8, 0x05, 0x7f] {
        refused_at_r2(&[byte, 0xc0], "Ethereum transaction: ");
        let run = run(&[byte, 0xc0]);
        assert!(matches!(run.fatal(), FatalError::DeserializationFailed(_)));
    }
    refused_at_r2(&[], "Ethereum transaction: ");
    let raw = build(&base(), CHAIN_ID, key_1()).raw;
    let mut trailing = raw.clone();
    trailing.push(0);
    refused_at_r2(&trailing, "Ethereum transaction: ");
    refused_at_r2(&raw[..raw.len() - 1], "Ethereum transaction: ");
    refused_at_r2(&raw[..1], "Ethereum transaction: ");
    let mut legacy = build(&P::new(Kind::Legacy), CHAIN_ID, key_1()).raw;
    legacy.push(0xc0);
    refused_at_r2(&legacy, "Ethereum transaction: ");
}

/// A pinned decode error of alloy 2.1.1 (the messages are alloy's, shown in the failure).
#[test]
fn decode_error_messages_are_alloys() {
    let message = |raw: &[u8]| match run(raw).fatal() {
        FatalError::DeserializationFailed(message) => message,
        other => panic!("{other:?}"),
    };
    // An unknown first byte, with the types of Ethereum and of Selendra (`0x53`), `0x00` and an
    // RLP string's header: refused before any decode.
    for byte in [0x53u8, 0x05, 0x7f, 0x00, 0x80, 0xbf] {
        assert_eq!(
            message(&[byte, 0xc0]),
            format!("Ethereum transaction: unknown first byte {byte:#04x}")
        );
    }
    assert_eq!(message(&[]), "Ethereum transaction: empty input");
    assert_eq!(message(&[0x02]), "Ethereum transaction: input too short");
}

/// RLP written out for the non-canonical cases.
fn rlp_string(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [byte] if *byte < 0x80 => vec![*byte],
        _ if bytes.len() < 56 => [
            vec![0x80 + u8::try_from(bytes.len()).unwrap()],
            bytes.to_vec(),
        ]
        .concat(),
        _ => panic!("short strings only"),
    }
}

fn rlp_uint(value: u128) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    rlp_string(&bytes[first..])
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload = items.concat();
    let len = payload.len();
    let header = if len < 56 {
        vec![0xc0 + u8::try_from(len).unwrap()]
    } else if len < 256 {
        vec![0xf8, u8::try_from(len).unwrap()]
    } else {
        let len = u16::try_from(len).unwrap().to_be_bytes();
        vec![0xf9, len[0], len[1]]
    };
    [header, payload].concat()
}

/// An EIP-1559 transaction from its encoded fields (`nonce` and `gas_limit` chosen by the
/// caller), signed by nobody: only the decode is exercised.
fn typed_with(nonce: Vec<u8>) -> Vec<u8> {
    let fields = [
        rlp_uint(1961),
        nonce,
        rlp_uint(1),
        rlp_uint(1),
        rlp_uint(21_000),
        rlp_string(&[0x22; 20]),
        rlp_uint(1),
        rlp_string(&[]),
        rlp_list(&[]),
        rlp_uint(0),
        rlp_uint(1),
        rlp_uint(1),
    ];
    let mut raw = vec![2];
    raw.extend(rlp_list(&[fields.concat()]));
    raw
}

/// Non-canonical RLP is refused at R2: an integer with a leading zero, a non-minimal length
/// prefix, a single byte written as a string, a list header in long form for a short list.
#[test]
fn non_canonical_rlp_is_refused() {
    // The canonical form decodes (and is refused later, at recovery: the signature is junk).
    let good = typed_with(rlp_uint(5));
    assert!(!matches!(
        run(&good).result,
        Err(AuthenticationError::FatalError(
            FatalError::DeserializationFailed(_),
            _
        ))
    ));
    let cases = [
        typed_with(vec![0x81, 0x00]),
        typed_with(vec![0x82, 0x00, 0x05]),
        typed_with(vec![0x81, 0x05]),
        typed_with(vec![0xb8, 0x01, 0x05]),
        typed_with(vec![0x00]),
    ];
    for raw in cases {
        refused_at_r2(&raw, "Ethereum transaction: ");
    }
    // A list header with a long length for a payload under 56 bytes.
    let short = [rlp_uint(1)].concat();
    let mut raw = vec![2, 0xf8, u8::try_from(short.len()).unwrap()];
    raw.extend(short);
    refused_at_r2(&raw, "Ethereum transaction: ");
}

/// A bare RLP list that fits a typed transaction, and a legacy transaction under the type byte
/// `0x00`: alloy's envelope decoder takes both (its fallback decoder and its typed decoder do
/// not check what the bytes should be), but they are not the canonical encodings. The
/// authenticator dispatches on the first byte, so a list is a legacy transaction (the typed
/// fields do not fit) and `0x00` is no type: both end at R2.
#[test]
fn a_second_encoding_of_a_transaction_is_refused() {
    let typed = build(&base(), CHAIN_ID, key_1()).raw;
    // Without its type byte: alloy's fallback decoder reads it as an EIP-1559 transaction.
    let bare = typed[1..].to_vec();
    assert!(
        TxEnvelope::decode_2718_exact(&bare).is_ok(),
        "alloy decodes a typeless list"
    );
    refused_at_r2(&bare, "Ethereum transaction: ");
    // A legacy transaction behind `0x00`.
    let legacy = build(&P::new(Kind::Legacy), CHAIN_ID, key_1()).raw;
    let zero = [vec![0u8], legacy.clone()].concat();
    assert!(
        TxEnvelope::decode_2718_exact(&zero).is_ok(),
        "alloy decodes a 0x00 prefix"
    );
    refused_at_r2(&zero, "Ethereum transaction: unknown first byte 0x00");
    // The canonical ones are accepted.
    assert!(run(&typed).result.is_ok() && run(&legacy).result.is_ok());
}

/// A y-parity of 2 in a typed transaction does not decode (alloy: "invalid bool value, must be
/// 0 or 1").
#[test]
fn a_y_parity_of_2_does_not_decode() {
    let mut raw = build(&base(), CHAIN_ID, key_1()).raw;
    // The parity is the byte before the two 33-byte scalars `a0 …`.
    let at = raw.len() - 66 - 1;
    assert!(raw[at] == 0x80 || raw[at] == 0x01, "{:#x}", raw[at]);
    raw[at] = 2;
    refused_at_r2(
        &raw,
        "Ethereum transaction: invalid bool value, must be 0 or 1",
    );
}

/// Legacy `v`: 27 and 28 are pre-EIP-155 (`InvalidChainId { got: None }`); `v` below 35 and not
/// 27 or 28, or whose chain ID overflows a `u64`, does not decode (alloy's legacy decoder rejects the `v`);
/// `35 + 2·id + parity` is the chain `id` (`id` 0 included). Every legacy transaction that decodes has one of these.
#[test]
fn legacy_v_edges() {
    let legacy = |v: Vec<u8>| -> Vec<u8> {
        let fields = [
            rlp_uint(3),
            rlp_uint(1),
            rlp_uint(21_000),
            rlp_string(&[0x22; 20]),
            rlp_uint(1),
            rlp_string(&[]),
            v,
            rlp_uint(1),
            rlp_uint(1),
        ];
        rlp_list(&fields)
    };
    let pre_155 = FatalError::InvalidChainId {
        expected: CHAIN_ID,
        got: None,
    };
    for v in [27u128, 28] {
        refused_at_r3(&legacy(rlp_uint(v)), pre_155.clone());
    }
    for v in [0u128, 1, 2, 26, 29, 30, 34] {
        refused_at_r2(
            &legacy(rlp_uint(v)),
            "Ethereum transaction: invalid parity value",
        );
    }
    let wrong = |id: u64| FatalError::InvalidChainId {
        expected: CHAIN_ID,
        got: Some(id),
    };
    refused_at_r3(&legacy(rlp_uint(35)), wrong(0));
    refused_at_r3(&legacy(rlp_uint(36)), wrong(0));
    refused_at_r3(&legacy(rlp_uint(37)), wrong(1));
    refused_at_r3(&legacy(rlp_uint(38)), wrong(1));
    let v = |id: u128, parity: u128| rlp_uint(35 + 2 * id + parity);
    refused_at_r3(&legacy(v(u128::from(u64::MAX), 1)), wrong(u64::MAX));
    refused_at_r2(
        &legacy(v(u128::from(u64::MAX) + 1, 0)),
        "Ethereum transaction: invalid parity value",
    );
    refused_at_r2(
        &legacy(rlp_uint(u128::MAX)),
        "Ethereum transaction: invalid parity value",
    );
    // The chain ID of the chain, with either parity: accepted through R3 (the junk signature
    // `r = s = 1` recovers some key, which is all R5 needs).
    for parity in [0, 1] {
        let output = run(&legacy(v(u128::from(CHAIN_ID), parity))).ok();
        let TestCall::Evm(CallMessage::Rlp(tx)) = output.call else {
            panic!("not an Rlp call");
        };
        assert_eq!(tx.chain_id(), CHAIN_ID);
    }
}

/// A pre-EIP-155 legacy transaction built and signed with alloy (no chain ID).
#[test]
fn pre_eip155_legacy_is_refused() {
    let raw = legacy(&P::new(Kind::Legacy), None)
        .finish(Some(key_1()), None)
        .raw;
    let v = decode(&raw);
    assert_eq!(v.chain_id(), None);
    refused_at_r3(
        &raw,
        FatalError::InvalidChainId {
            expected: CHAIN_ID,
            got: None,
        },
    );
}

/// A transaction for another chain: legacy (EIP-155) and typed.
#[test]
fn another_chain_id_is_refused() {
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        for id in [1, CHAIN_ID + 1, 0] {
            let raw = build(&P::new(kind), id, key_1()).raw;
            refused_at_r3(
                &raw,
                FatalError::InvalidChainId {
                    expected: CHAIN_ID,
                    got: Some(id),
                },
            );
        }
    }
}

/// Each of Selendra's bounds at its limit plus one is refused with its own error (and the
/// gas of R2); the limit itself is accepted. The order is the documented one.
#[test]
fn selendra_bounds() {
    let accepts = |p: &P| {
        let built = build(p, CHAIN_ID, key_1());
        assert!(run(&built.raw).result.is_ok(), "{p:?}");
    };
    let refuses = |p: &P, error: RlpTxError| {
        let built = build(p, CHAIN_ID, key_1());
        refused_at_r3(&built.raw, other(error));
    };
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        let p = P::new(kind);
        // The gas limit.
        accepts(&P {
            gas_limit: MAX_EVM_TX_GAS,
            ..p.clone()
        });
        refuses(
            &P {
                gas_limit: MAX_EVM_TX_GAS + 1,
                ..p.clone()
            },
            RlpTxError::GasLimitTooHigh {
                gas_limit: MAX_EVM_TX_GAS + 1,
                max: MAX_EVM_TX_GAS,
            },
        );
        // The nonce.
        accepts(&P {
            nonce: u64::MAX - 1,
            ..p.clone()
        });
        refuses(
            &P {
                nonce: u64::MAX,
                ..p.clone()
            },
            RlpTxError::NonceTooHigh {
                nonce: u64::MAX,
                max: u64::MAX - 1,
            },
        );
        // The data: exactly the maximum is not refused for its length. (At this schedule, whose
        // per-byte costs are large primes, even the largest gas limit cannot pay for its
        // authentication, so the refusal is P7-53's; the real schedule accepts it, see
        // `tests/fees.rs`.)
        let at_max = P {
            data: vec![1; MAX_CALL_DATA_BYTES],
            gas_limit: MAX_EVM_TX_GAS,
            ..p.clone()
        };
        let built = build(&at_max, CHAIN_ID, key_1());
        let (n, m) = (
            u64::try_from(built.raw.len()).unwrap(),
            u64::try_from(built.payload_len).unwrap(),
        );
        refused_at_r3(
            &built.raw,
            other(RlpTxError::GasLimitBelowAuthenticationGas {
                gas_limit: MAX_EVM_TX_GAS,
                needed: distinct_needed_gas(n, m),
            }),
        );
        refuses(
            &P {
                data: vec![1; MAX_CALL_DATA_BYTES + 1],
                ..p.clone()
            },
            RlpTxError::DataTooLong {
                len: u64::try_from(MAX_CALL_DATA_BYTES + 1).unwrap(),
                max: u64::try_from(MAX_CALL_DATA_BYTES).unwrap(),
            },
        );
        // The price against the gas limit: `gas_limit × max_fee_per_gas` fits a `u128`.
        let fits = u128::MAX / u128::from(MAX_EVM_TX_GAS);
        accepts(&P {
            gas_limit: MAX_EVM_TX_GAS,
            price: fits,
            priority: fits,
            ..p.clone()
        });
        refuses(
            &P {
                gas_limit: MAX_EVM_TX_GAS,
                price: fits + 1,
                priority: fits + 1,
                ..p.clone()
            },
            RlpTxError::MaxFeeOverflow {
                gas_limit: MAX_EVM_TX_GAS,
                max_fee_per_gas: fits + 1,
            },
        );
        if kind == Kind::Legacy {
            continue;
        }
        // The access list.
        let entry = |n: u8| ([n; 20], Vec::<[u8; 32]>::new());
        let list = |len: usize| {
            (0..len)
                .map(|n| entry(u8::try_from(n % 250).unwrap()))
                .collect::<Vec<_>>()
        };
        accepts(&P {
            access: list(MAX_ACCESS_LIST_ADDRESSES),
            gas_limit: MAX_EVM_TX_GAS,
            ..p.clone()
        });
        refuses(
            &P {
                access: list(MAX_ACCESS_LIST_ADDRESSES + 1),
                ..p.clone()
            },
            RlpTxError::AccessListTooLong {
                len: u64::try_from(MAX_ACCESS_LIST_ADDRESSES + 1).unwrap(),
                max: u64::try_from(MAX_ACCESS_LIST_ADDRESSES).unwrap(),
            },
        );
        let keys = |len: usize| vec![([9; 20], vec![word(1); len])];
        accepts(&P {
            access: keys(MAX_ACCESS_LIST_KEYS),
            gas_limit: MAX_EVM_TX_GAS,
            ..p.clone()
        });
        refuses(
            &P {
                access: keys(MAX_ACCESS_LIST_KEYS + 1),
                ..p.clone()
            },
            RlpTxError::AccessListKeysTooLong {
                index: 0,
                len: u64::try_from(MAX_ACCESS_LIST_KEYS + 1).unwrap(),
                max: u64::try_from(MAX_ACCESS_LIST_KEYS).unwrap(),
            },
        );
        // The second entry is the one with too many keys.
        let second = vec![entry(1), ([9; 20], vec![word(1); MAX_ACCESS_LIST_KEYS + 1])];
        refuses(
            &P {
                access: second,
                ..p.clone()
            },
            RlpTxError::AccessListKeysTooLong {
                index: 1,
                len: u64::try_from(MAX_ACCESS_LIST_KEYS + 1).unwrap(),
                max: u64::try_from(MAX_ACCESS_LIST_KEYS).unwrap(),
            },
        );
    }
    // The value: a `u128` is accepted; above it the value does not fit (a `U256` built by hand).
    let p = base();
    accepts(&P {
        value: u128::MAX,
        ..p.clone()
    });
    let mut tx = eip1559(&p, CHAIN_ID);
    tx.value = U256::from(u128::MAX) + U256::from(1);
    let raw = tx.finish(Some(key_1()), None).raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::ValueTooHigh {
            value: (U256::from(u128::MAX) + U256::from(1)).to_string(),
            max: u128::MAX,
        }),
    );
    // EIP-1559: the priority fee above the max fee.
    accepts(&P {
        price: 10,
        priority: 10,
        ..p.clone()
    });
    refuses_priority(&P {
        price: 10,
        priority: 11,
        ..p
    });
}

fn refuses_priority(p: &P) {
    let raw = build(p, CHAIN_ID, key_1()).raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::PriorityFeeAboveMaxFee {
            max_priority_fee_per_gas: p.priority,
            max_fee_per_gas: p.price,
        }),
    );
}

/// The bounds are checked in the documented order: type, chain ID, gas limit, value, data,
/// access list, keys, nonce, priority fee, the product.
#[test]
fn the_bounds_are_checked_in_order() {
    let mut p = base();
    // Everything wrong at once: the chain ID first, then the gas limit, ...
    p.gas_limit = MAX_EVM_TX_GAS + 1;
    p.nonce = u64::MAX;
    p.price = 1;
    p.priority = 2;
    let raw = build(&p, 5, key_1()).raw;
    refused_at_r3(
        &raw,
        FatalError::InvalidChainId {
            expected: CHAIN_ID,
            got: Some(5),
        },
    );
    let raw = build(&p, CHAIN_ID, key_1()).raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::GasLimitTooHigh {
            gas_limit: MAX_EVM_TX_GAS + 1,
            max: MAX_EVM_TX_GAS,
        }),
    );
    p.gas_limit = 21_000;
    let raw = build(&p, CHAIN_ID, key_1()).raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::NonceTooHigh {
            nonce: u64::MAX,
            max: u64::MAX - 1,
        }),
    );
    p.nonce = 0;
    refuses_priority(&p);
}

/// High `s` (the vector's `s` flipped to `n - s` with the parity flipped, which recovers the
/// same key in alloy and Ethereum's `ecrecover`) is refused at R5 as a signature failure, with
/// the gas of R2, R4 and R5 charged; so are `r = 0`, `s = 0` and `s ≥ n`.
#[test]
fn bad_signatures_are_refused_at_r5() {
    for v in vectors() {
        let r = U256::from_be_slice(&hex(v.r));
        let s = U256::from_be_slice(&hex(v.s));
        let odd = hex(v.y_parity) == [1];
        // The flipped signature recovers the signer in alloy (it normalises `s`).
        let flipped = Signature::new(r, n() - s, !odd);
        let built = build_with(&v.p, CHAIN_ID, flipped);
        assert_eq!(
            flipped
                .recover_address_from_prehash(&built.signing_hash)
                .unwrap()
                .as_slice(),
            hex(v.sender).as_slice()
        );
        let outcome = run(&built.raw);
        let FatalError::SigVerificationFailed(message) = outcome.fatal() else {
            panic!("{:?}", outcome.result);
        };
        assert!(message.contains("high-S"), "{message}");
        let (len, m) = (built.raw.len(), built.payload_len);
        assert_eq!(outcome.used, arr(through_r5(len, m)), "{}", v.name);
        assert!(outcome.poisoned || outcome.used != [0, 0]);
        let bad = [
            Signature::new(U256::ZERO, s, odd),
            Signature::new(r, U256::ZERO, odd),
            Signature::new(n(), s, odd),
            Signature::new(r, n(), odd),
            Signature::new(r, n() + U256::from(1), odd),
            Signature::new(U256::MAX, s, odd),
        ];
        for signature in bad {
            let built = build_with(&v.p, CHAIN_ID, signature);
            let outcome = run(&built.raw);
            assert!(
                matches!(outcome.fatal(), FatalError::SigVerificationFailed(_)),
                "{:?}",
                outcome.result
            );
            assert_eq!(
                outcome.used,
                arr(through_r5(built.raw.len(), built.payload_len))
            );
        }
        // The wrong parity recovers another key, or none: authentication succeeds with another
        // credential, never the signer's (a transaction is its signer's by what it recovers).
        let wrong = build_with(&v.p, CHAIN_ID, Signature::new(r, s, !odd));
        if let Ok(output) = self::run(&wrong.raw).result {
            let Credential::Secp256k1(key) = output.auth_data.credential() else {
                panic!()
            };
            assert_ne!(key.ethereum_address().as_bytes().to_vec(), hex(v.sender));
        }
    }
}

// -------------------------------------------------------------------------------------------
// 4. Gas at each stage

/// A budget one unit short of a charge is `OutOfGas` with nothing after it done: the charges
/// before it kept, the phase poisoned. At each charge of R2, R4 and R5.
#[test]
fn out_of_gas_at_each_stage() {
    for v in vectors() {
        let raw = v.raw();
        let (n, m) = (raw.len(), decode_len(&raw));
        let charges = [
            (gas(stage_1(n), r2_decode(n)), "R2 decode"),
            (through_r2(n), "R2 keccak"),
            (gas(through_r2(n), r4_encode(m)), "R4 encode"),
            (through_r4(n, m), "R4 hash"),
            (through_r5(n, m), "R5"),
        ];
        let mut before = stage_1(n);
        for (through, stage) in charges {
            let mut budget = arr(through);
            budget[0] -= 1;
            let run = run_with(&raw, budget);
            assert!(
                matches!(run.result, Err(AuthenticationError::OutOfGas(_))),
                "{} {stage}: {:?}",
                v.name,
                run.result
            );
            assert_eq!(run.used, arr(before), "{} {stage}", v.name);
            assert!(run.poisoned);
            // Exactly the amount is enough for the charge: it is taken in full, and the next
            // charge (if any) is the one refused.
            let exact = run_with(&raw, arr(through));
            if stage == "R5" {
                assert!(
                    exact.result.is_ok(),
                    "{} {stage}: {:?}",
                    v.name,
                    exact.result
                );
            } else {
                assert!(
                    matches!(exact.result, Err(AuthenticationError::OutOfGas(_))),
                    "{} {stage}: {:?}",
                    v.name,
                    exact.result
                );
                assert!(exact.poisoned);
            }
            assert_eq!(exact.used, arr(through), "{} {stage}", v.name);
            before = through;
        }
        // The whole is exactly affordable.
        let run = run_with(&raw, arr(through_r5(n, m)));
        assert!(run.result.is_ok(), "{}: {:?}", v.name, run.result);
        assert_eq!(run.used, arr(through_r5(n, m)));
        // Dimension 1 binds too.
        let mut budget = arr(through_r5(n, m));
        budget[1] -= 1;
        assert!(matches!(
            run_with(&raw, budget).result,
            Err(AuthenticationError::OutOfGas(_))
        ));
    }
}

/// A transaction too large to afford is refused before decode work: a budget of stage 1 alone
/// refuses at R2's first charge and nothing is decoded.
#[test]
fn no_decode_before_the_charge() {
    let raw = build(&base(), CHAIN_ID, key_1()).raw;
    let budget = arr(stage_1(raw.len()));
    let run = run_with(&raw, budget);
    assert!(matches!(run.result, Err(AuthenticationError::OutOfGas(_))));
    assert_eq!(run.used, budget);
    // Garbage the decoder would refuse is `OutOfGas` too, if the budget is short.
    let run = run_with(&[0xff; 64], arr(stage_1(64)));
    assert!(matches!(run.result, Err(AuthenticationError::OutOfGas(_))));
}

// -------------------------------------------------------------------------------------------
// 5. Through `SelendraAuthenticator`

/// The call is write-only: borsh is tag 0 and the signed bytes (a `u32` length, then the
/// bytes), JSON `{"rlp": "0x…"}`; neither decodes.
#[test]
fn the_rlp_call_is_write_only() {
    let v = &vectors()[2];
    let raw = v.raw();
    let output = run(&raw).ok();
    let TestCall::Evm(call) = &output.call else {
        panic!()
    };
    let expected = [
        vec![0u8],
        u32::try_from(raw.len()).unwrap().to_le_bytes().to_vec(),
        raw.clone(),
    ]
    .concat();
    assert_eq!(borsh::to_vec(call).unwrap(), expected);
    // Tag 0 is the `Rlp` call's (pinned with the other tags in `layout.rs`).
    selendra_modules_api::test_utils::assert_call_tags(&[(0, call.clone())]);
    let json = serde_json::to_value(call).unwrap();
    assert_eq!(json, serde_json::json!({"rlp": format!("0x{}", v.signed)}));
    // Neither decodes: not the call, not the runtime's.
    assert!(borsh::from_slice::<CallMessage>(&expected).is_err());
    let error = borsh::from_slice::<CallMessage>(&expected).unwrap_err();
    assert!(error.to_string().contains("no wire form"), "{error}");
    assert!(serde_json::from_value::<CallMessage>(json.clone()).is_err());
    assert!(serde_json::from_value::<TestCall>(serde_json::json!({"evm": json})).is_err());
    assert!(borsh::from_slice::<TestCall>(&[[0u8].to_vec(), expected].concat()).is_err());
}

/// A native transaction (tag 0 or 1) cannot carry an `Rlp` call: its call does not decode
/// (`DeserializationFailed`, at the decode: nothing after it is charged).
#[cfg(feature = "native")]
mod native {
    use eth::native::{native_tx, unsigned, user};
    use selendra_modules_api::test_utils::TestUser;

    use super::*;

    #[test]
    fn a_native_transaction_cannot_carry_an_rlp_call() {
        let rlp_call = run(&vectors()[0].raw()).ok().call;
        let tx = user(1)
            .sign(unsigned(rlp_call, 0), CHAIN_ID, &SCHEMA)
            .unwrap();
        // It signs and encodes (the encoding is write-only) ...
        let baked = TestUser::bake(&tx).unwrap();
        // ... and does not decode: stage 2 fails after its charge, before anything else.
        let mut state = state_with([u64::MAX; 2]);
        let result = Auth::authenticate(&baked, CHAIN_ID, &mut state);
        let Err(AuthenticationError::FatalError(FatalError::DeserializationFailed(message), _)) =
            result
        else {
            panic!("{result:?}");
        };
        assert!(message.contains("no wire form"), "{message}");
        let decoded = Auth::decode_serialized_tx(&baked);
        assert!(
            matches!(decoded, Err(FatalError::DeserializationFailed(_))),
            "{decoded:?}"
        );
        // A native transaction with a call of its own authenticates as before.
        let mut state = state_with([u64::MAX; 2]);
        let output =
            Auth::authenticate(&native_tx(1, TestCall::Ping(7), 0), CHAIN_ID, &mut state).unwrap();
        assert_eq!(output.call, TestCall::Ping(7));
        assert_eq!(output.auth_data.uniqueness(), UniquenessData::Nonce(0));
    }

    /// The same for an EIP-712 transaction (tag 2, Phase 7 S7): it signs any runtime call, but
    /// an `Rlp` call has no wire form, so it does not decode (`DeserializationFailed` at E2,
    /// after the decode's charge and before the version, the digest and the recovery). A call of
    /// its own authenticates.
    #[test]
    fn an_eip712_transaction_cannot_carry_an_rlp_call() {
        use eth::native::{details, eip712_tx_with};

        let rlp_call = run(&vectors()[0].raw()).ok().call;
        // It signs and encodes (the encoding is write-only) ...
        let baked = eip712_tx_with(1, rlp_call, 0, details());
        assert_eq!(baked.data()[0], 2);
        // ... and does not decode: stage E2 fails after its charge, before anything else.
        let mut state = state_with([u64::MAX; 2]);
        let result = Auth::authenticate(&baked, CHAIN_ID, &mut state);
        let Err(AuthenticationError::FatalError(FatalError::DeserializationFailed(message), _)) =
            result
        else {
            panic!("{result:?}");
        };
        assert!(message.contains("no wire form"), "{message}");
        let n = u64::try_from(baked.data().len() - 5).unwrap();
        let schedule = <S as Spec>::GAS_SCHEDULE;
        let stage_1 = schedule
            .state
            .hash_per_byte
            .checked_scalar_product(n + 5)
            .and_then(|gas| gas.checked_combine(schedule.state.hash_update))
            .unwrap();
        let decode = schedule
            .state
            .decode_per_byte
            .checked_scalar_product(n)
            .unwrap();
        assert_eq!(
            gas_used(&state),
            *stage_1.checked_combine(decode).unwrap().as_ref()
        );
        let decoded = Auth::decode_serialized_tx(&baked);
        assert!(
            matches!(decoded, Err(FatalError::DeserializationFailed(_))),
            "{decoded:?}"
        );
        // An EIP-712 transaction with a call of its own authenticates.
        let mut state = state_with([u64::MAX; 2]);
        let output = Auth::authenticate(
            &eip712_tx_with(1, TestCall::Ping(7), 0, details()),
            CHAIN_ID,
            &mut state,
        )
        .unwrap();
        assert_eq!(output.call, TestCall::Ping(7));
        assert_eq!(output.auth_data.uniqueness(), UniquenessData::Nonce(0));
    }

    /// `decode_serialized_tx` (node only) on tag 3: the call, uncharged, no recovery (so a
    /// signature that does not verify still decodes) and no chain-ID comparison; a legacy
    /// transaction without EIP-155 and anything undecodable is refused.
    #[test]
    fn decode_serialized_tx_reads_tag_3() {
        let v = &vectors()[2];
        let expected = run(&v.raw()).ok().call;
        assert_eq!(Auth::decode_serialized_tx(&baked(&v.raw())), Ok(expected));
        // High-S: no recovery, so it decodes.
        let r = U256::from_be_slice(&hex(v.r));
        let s = U256::from_be_slice(&hex(v.s));
        let flipped = build_with(&v.p, CHAIN_ID, Signature::new(r, n() - s, true));
        assert!(Auth::decode_serialized_tx(&baked(&flipped.raw)).is_ok());
        // Another chain ID: no comparison.
        let other_chain = build(&v.p, 5, key_1());
        assert!(Auth::decode_serialized_tx(&baked(&other_chain.raw)).is_ok());
        // Refused: pre-EIP-155, EIP-4844, undecodable, a bound.
        let raw = legacy(&P::new(Kind::Legacy), None)
            .finish(Some(key_1()), None)
            .raw;
        assert!(matches!(
            Auth::decode_serialized_tx(&baked(&raw)),
            Err(FatalError::DeserializationFailed(_))
        ));
        let raw = eip4844(&base(), CHAIN_ID).finish(Some(key_1()), None).raw;
        assert!(matches!(
            Auth::decode_serialized_tx(&baked(&raw)),
            Err(FatalError::DeserializationFailed(_))
        ));
        assert!(matches!(
            Auth::decode_serialized_tx(&baked(&[0x53, 0xc0])),
            Err(FatalError::DeserializationFailed(_))
        ));
        let raw = build(
            &P {
                nonce: u64::MAX,
                ..base()
            },
            CHAIN_ID,
            key_1(),
        )
        .raw;
        assert_eq!(
            Auth::decode_serialized_tx(&baked(&raw)),
            Err(other(RlpTxError::NonceTooHigh {
                nonce: u64::MAX,
                max: u64::MAX - 1
            }))
        );
    }

    /// The native vectors are unaffected by the plug: signed by key 1 with each scheme.
    #[test]
    fn native_transactions_are_unaffected() {
        for n in [1u8, 2] {
            let mut state = state_with([u64::MAX; 2]);
            let output = Auth::authenticate(
                &native_tx(n, TestCall::Ping(u64::from(n)), 3),
                CHAIN_ID,
                &mut state,
            )
            .unwrap();
            assert_eq!(output.call, TestCall::Ping(u64::from(n)));
            let Credential::Secp256k1(key) = output.auth_data.credential() else {
                panic!()
            };
            assert_eq!(key.ethereum_address().as_bytes(), &address_of(secret(n)));
        }
    }
}

/// The unregistered path (a forced registration) refuses tag 3 after stage 1's hash and nothing
/// else, with the RLP authenticator plugged in.
#[test]
fn the_unregistered_path_refuses_tag_3() {
    let raw = vectors()[0].raw();
    let tx = baked(&raw);
    let mut state = state_with([u64::MAX; 2]);
    let result = Auth::authenticate_unregistered(
        &BatchFromUnregisteredSequencer {
            tx: tx.clone(),
            id: [9; 32],
        },
        CHAIN_ID,
        &mut state,
    );
    assert_eq!(
        result,
        Err(UnregisteredAuthenticationError::InvalidAuthenticationDiscriminant)
    );
    assert_eq!(gas_used(&state), arr(stage_1(raw.len())));
    // And the envelope is the one `AuthenticatorInput` writes.
    assert_eq!(
        AuthenticatorInput::EthereumRlp(selendra_interface::stf::RawTx::new(raw).unwrap()).kind(),
        AuthenticatorKind::EthereumRlp
    );
}

/// Without the plug, tag 3 is unsupported (the default parameter).
#[test]
fn no_plug_no_tag_3() {
    type Unplugged =
        selendra_modules_api::authenticator::SelendraAuthenticator<S, TestRuntime, Versions>;
    let raw = vectors()[0].raw();
    let mut state = state_with([u64::MAX; 2]);
    let result = Unplugged::authenticate(&baked(&raw), CHAIN_ID, &mut state);
    assert!(matches!(
        result,
        Err(AuthenticationError::FatalError(
            FatalError::UnsupportedAuthenticator { tag: 3 },
            _
        ))
    ));
    assert_eq!(gas_used(&state), arr(stage_1(raw.len())));
    let _ = <NoEthereumAuthenticator as EthereumAuthenticator<S, TestCall>>::authenticate_rlp::<
        selendra_modules_api::PreExecWorkingSet<S>,
    >;
}

/// The `Hash` of the signing hash used here is the one `Signed` computes (a sanity check of
/// the helper the other tests rely on).
#[test]
fn signing_hash_helper() {
    let built = build(&base(), CHAIN_ID, key_1());
    let envelope = decode(&built.raw);
    assert_eq!(envelope.signature_hash(), built.signing_hash);
    let _: B256 = built.signing_hash;
}

// -------------------------------------------------------------------------------------------
// 6. Known answers for the gas of a refusal, and the dispatch by the first byte (S5 review)

/// P7-50: the gas of a refusal as hand-computed numbers, with the `DistinctCostSpec` primes
/// (dimension 0: `hash_per_byte` 11, `hash_update` 5, `decode_per_byte` 47, `encode_per_byte`
/// 83, `sig_verify` 127, `pubkey_decode` 103; dimension 1: 13, 7, 53, 89, 131, 107), not
/// from the helper sums of this file.
#[test]
fn refusal_gas_known_answers() {
    // R2, a decode error: `[0x53, 0xc0]`, n = 2. Stage 1: 11·(2+5)+5 = 82 (13·7+7 = 98). R2:
    // 47·2 = 94 (53·2 = 106), then 5 + 11·2 = 27 (7 + 13·2 = 33). 82+94+27 = 203; 98+106+33 = 237.
    let run = self::run(&[0x53, 0xc0]);
    assert!(matches!(run.fatal(), FatalError::DeserializationFailed(_)));
    assert_eq!(run.used, [203, 237]);

    // R3, the wrong chain ID: an EIP-1559 transaction signed for chain 1, n = 109. Stage 1:
    // 11·114+5 = 1259 (13·114+7 = 1489). R2: 47·109 = 5123 (53·109 = 5777), then
    // 5 + 11·109 = 1204 (7 + 13·109 = 1424). 1259+5123+1204 = 7586; 1489+5777+1424 = 8690.
    let raw = build(&base(), 1, key_1()).raw;
    assert_eq!(raw.len(), 109);
    let run = self::run(&raw);
    assert_eq!(
        run.fatal(),
        FatalError::InvalidChainId {
            expected: CHAIN_ID,
            got: Some(1)
        }
    );
    assert_eq!(run.used, [7586, 8690]);

    // Vector 0 (legacy, n = 111, signing payload m = 46): through R2 it is 7724 (8848); R4's
    // encode is 5 + 83·46 = 3823 (7 + 89·46 = 4101), its hash 11·46 = 506 (13·46 = 598);
    // R5 is 127 + 2·103 = 333 (131 + 2·107 = 345).
    let v = &vectors()[0];
    let raw = v.raw();
    assert_eq!((raw.len(), decode_len(&raw)), (111, 46));
    // An out-of-gas at R4's encode: a budget one short of 7724 + 3823 = 11547 in dimension 0.
    let run = run_with(&raw, [11_546, u64::MAX]);
    assert!(matches!(run.result, Err(AuthenticationError::OutOfGas(_))));
    assert_eq!(run.used, [7724, 8848]);
    assert!(run.poisoned);
    // Exactly 11547 pays R4's encode; R4's hash (506) is then the refused charge.
    let run = run_with(&raw, [11_547, u64::MAX]);
    assert!(matches!(run.result, Err(AuthenticationError::OutOfGas(_))));
    assert_eq!(run.used, [11_547, 8848 + 4101]);

    // R5, a high-S signature: 7724 + 3823 + 506 + 333 = 12386; 8848 + 4101 + 598 + 345 = 13892.
    let signature = *decode(&raw).signature();
    let flipped = Signature::new(signature.r(), n() - signature.s(), !signature.v());
    let built = build_with(&v.p, CHAIN_ID, flipped);
    assert_eq!((built.raw.len(), built.payload_len), (111, 46));
    let run = self::run(&built.raw);
    let FatalError::SigVerificationFailed(message) = run.fatal() else {
        panic!("{:?}", run.result);
    };
    assert!(message.contains("high-S"), "{message}");
    assert_eq!(run.used, [12_386, 13_892]);
}

/// P7-44: the first byte picks the decoder before anything is decoded. `0x03` and `0x04` are
/// refused as not accepted whatever follows (garbage included: nothing is decoded), `0x00`,
/// `0x05..=0x7f` and `0x80..=0xbf` are unknown first bytes; each ends at R2 with stage 1 and
/// R2 charged.
#[test]
fn the_first_byte_picks_the_decoder() {
    let first_byte_refused = |raw: &[u8], expected: &str| {
        let run = run(raw);
        assert_eq!(
            run.fatal(),
            FatalError::DeserializationFailed(expected.to_string()),
            "{raw:?}"
        );
        assert_eq!(run.used, arr(through_r2(raw.len())));
    };
    for tail in [&[][..], &[0xff, 0xff][..], &[0xc0][..]] {
        for ty in [3u8, 4] {
            first_byte_refused(
                &[&[ty], tail].concat(),
                &format!("Ethereum transaction type {ty} is not accepted"),
            );
        }
    }
    for byte in (0u8..=0xbf).filter(|byte| !(1..=4).contains(byte)) {
        for tail in [&[0xc0][..], &[][..]] {
            first_byte_refused(
                &[&[byte], tail].concat(),
                &format!("Ethereum transaction: unknown first byte {byte:#04x}"),
            );
        }
    }
    first_byte_refused(&[], "Ethereum transaction: empty input");
    // A type byte alone (nothing to decode) is a decode error, not "unknown".
    for ty in [1u8, 2] {
        refused_at_r2(&[ty], "Ethereum transaction: ");
    }
}

/// An RLP header for a payload of `len` bytes (`base` is `0x80` for a string, `0xc0` for a list).
fn rlp_header(base: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![base + u8::try_from(len).unwrap()]
    } else {
        let be = len.to_be_bytes();
        let first = be.iter().position(|b| *b != 0).unwrap();
        let mut header = vec![base + 55 + u8::try_from(be.len() - first).unwrap()];
        header.extend_from_slice(&be[first..]);
        header
    }
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    [rlp_header(0x80, bytes.len()), bytes.to_vec()].concat()
}

fn rlp_payload_list(payload: Vec<u8>) -> Vec<u8> {
    [rlp_header(0xc0, payload.len()), payload].concat()
}

/// P7-44: an EIP-4844 transaction with a 7-blob sidecar (the network form, 917 KiB: the blob
/// decoder is never run) is refused with stage 1 and R2 charged, as is an EIP-7702 one.
#[test]
fn a_blob_sidecar_is_refused_undecoded() {
    let signed = eip4844(&base(), CHAIN_ID).finish(Some(key_1()), None).raw;
    let blobs: Vec<u8> = (0..7)
        .flat_map(|_| rlp_bytes(&vec![0u8; 131_072]))
        .collect();
    let commitments: Vec<u8> = (0..7).flat_map(|_| rlp_bytes(&[0u8; 48])).collect();
    let raw = [
        vec![3u8],
        rlp_payload_list(
            [
                signed[1..].to_vec(),
                rlp_payload_list(blobs),
                rlp_payload_list(commitments.clone()),
                rlp_payload_list(commitments),
            ]
            .concat(),
        ),
    ]
    .concat();
    assert!(raw.len() > 7 * 131_072 && raw.len() < selendra_interface::stf::MAX_RAW_TX_SIZE);
    let run = run(&raw);
    assert_eq!(
        run.fatal(),
        FatalError::DeserializationFailed("Ethereum transaction type 3 is not accepted".into())
    );
    assert_eq!(run.used, arr(through_r2(raw.len())));
    let raw = eip7702(&base(), CHAIN_ID).finish(Some(key_1()), None).raw;
    refused_at_r3(
        &raw,
        FatalError::DeserializationFailed("Ethereum transaction type 4 is not accepted".into()),
    );
}

/// P7-44: bytes after the transaction are refused, for each of the three types.
#[test]
fn trailing_bytes_are_refused_for_each_type() {
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        let raw = build(&P::new(kind), CHAIN_ID, key_1()).raw;
        assert!(run(&raw).result.is_ok());
        for tail in [&[0u8][..], &[0xc0][..], &[0x80, 0x80][..]] {
            let with_tail = [raw.clone(), tail.to_vec()].concat();
            refused_at_r2(
                &with_tail,
                "Ethereum transaction: trailing bytes after the transaction",
            );
        }
    }
}

/// An EIP-1559 transaction and a legacy one with the given encoded signature items (unsigned
/// otherwise: only the decode is exercised).
fn typed_with_signature(parity: Vec<u8>, r: Vec<u8>, s: Vec<u8>) -> Vec<u8> {
    let fields = [
        rlp_uint(1961),
        rlp_uint(5),
        rlp_uint(1),
        rlp_uint(1),
        rlp_uint(21_000),
        rlp_string(&[0x22; 20]),
        rlp_uint(1),
        rlp_string(&[]),
        rlp_list(&[]),
        parity,
        r,
        s,
    ];
    [vec![2], rlp_list(&[fields.concat()])].concat()
}

fn legacy_with_signature(r: Vec<u8>, s: Vec<u8>) -> Vec<u8> {
    rlp_list(&[
        rlp_uint(3),
        rlp_uint(1),
        rlp_uint(21_000),
        rlp_string(&[0x22; 20]),
        rlp_uint(1),
        rlp_string(&[]),
        rlp_uint(u128::from(CHAIN_ID) * 2 + 35),
        r,
        s,
    ])
}

/// P7-50: `r` or `s` with a leading zero byte, and a y-parity written `0x00` instead of `0x80`,
/// are non-canonical RLP: refused at R2 with alloy's errors (pinned). The canonical forms of
/// the same fields decode.
#[test]
fn a_non_canonical_signature_encoding_is_refused() {
    let one = rlp_uint(1);
    // The canonical forms decode (and are refused at R5 or accepted: not a decode failure).
    for raw in [
        typed_with_signature(rlp_uint(0), one.clone(), one.clone()),
        legacy_with_signature(one.clone(), one.clone()),
    ] {
        assert!(!matches!(
            run(&raw).result,
            Err(AuthenticationError::FatalError(
                FatalError::DeserializationFailed(_),
                _
            ))
        ));
    }
    let message = |raw: &[u8]| {
        let run = run(raw);
        let FatalError::DeserializationFailed(message) = run.fatal() else {
            panic!("not a decode failure: {:?}", run.result);
        };
        assert_eq!(run.used, arr(through_r2(raw.len())));
        message
    };
    // A leading zero in `r` (two bytes `00 01` for 1), in `s`, in a 32-byte `r`.
    let padded = rlp_string(&[0x00, 0x01]);
    let mut wide = vec![0u8; 32];
    wide[31] = 7;
    let wide = rlp_string(&wide);
    for (r, s) in [
        (padded.clone(), one.clone()),
        (one.clone(), padded.clone()),
        (wide.clone(), one.clone()),
        (one.clone(), wide.clone()),
    ] {
        assert_eq!(
            message(&typed_with_signature(rlp_uint(0), r.clone(), s.clone())),
            "Ethereum transaction: leading zero"
        );
        assert_eq!(
            message(&legacy_with_signature(r, s)),
            "Ethereum transaction: leading zero"
        );
    }
    // A y-parity of `0x00` (the byte) instead of `0x80` (the empty string, zero).
    assert_eq!(
        message(&typed_with_signature(vec![0x00], one.clone(), one.clone())),
        "Ethereum transaction: leading zero"
    );
}

// -------------------------------------------------------------------------------------------
// The D6 tip and the payer (Phase 7 S6)

/// The details an authenticated transaction `p` gets at the gas price `price` (the meter's).
fn details_at(p: &P, price: [u128; 2]) -> selendra_modules_api::TxDetails<S> {
    let raw = build(p, CHAIN_ID, secret(1)).raw;
    let mut state = state_priced(
        [u64::MAX; 2],
        selendra_modules_api::GasPrice::from(price.map(Amount::new)),
    );
    Auth::authenticate(&baked(&raw), CHAIN_ID, &mut state)
        .unwrap()
        .tx
        .0
}

/// The tip is `priority_fee_bips` of the base fee at the meter's price (`price[0] + price[1]` with
/// the ratio `[1, 1]`), computed by hand:
/// - base 7, EIP-1559 max 100, priority 3: `⌊3 × 10,000 / 7⌋ = 4,285`;
/// - base 7, legacy at 100: both fields are the price, `t = min(100, 93) = 93`,
///   `⌊930,000 / 7⌋ = 132,857`;
/// - EIP-2930 at exactly the base fee 7: no room, `0`;
/// - below the base fee, 6: `0`, and the transaction is still authenticated (the reservation
///   refuses it, not the sequencer's slashing);
/// - a zero price: `0`; a price whose base fee overflows a `u64` (2^63 + 2^63): `0` (the reservation refuses).
///
/// Whatever the price: no fee token, no sponsorship (D7: an Ethereum transaction pays for
/// itself), `max_fee = gas_limit × max_fee_per_gas`, the gas limit `gas_limit × ratio`.
#[test]
fn the_tip_follows_the_meters_price_and_no_sponsorship_is_ever_named() {
    let at = |kind, price: u128, priority: u128| P {
        price,
        priority,
        ..P::new(kind)
    };
    let cases = [
        (at(Kind::Eip1559, 100, 3), [3, 4], 4_285),
        (at(Kind::Legacy, 100, 100), [3, 4], 132_857),
        (at(Kind::Eip2930, 7, 7), [3, 4], 0),
        (at(Kind::Eip2930, 6, 6), [3, 4], 0),
        (at(Kind::Eip1559, 6, 6), [3, 4], 0),
        // A priority fee above the room under the max fee is capped by it: min(8, 10 − 7) = 3.
        (at(Kind::Eip1559, 10, 8), [3, 4], 4_285),
        (at(Kind::Eip1559, 100, 3), [0, 0], 0),
        (at(Kind::Eip1559, 100, 3), [1 << 63, 1 << 63], 0),
        // The two dimensions add up: 1 + 6 = 7 again.
        (at(Kind::Eip1559, 100, 3), [1, 6], 4_285),
    ];
    for (p, price, bips) in cases {
        let details = details_at(&p, price);
        assert_eq!(
            details.max_priority_fee_bips,
            PriorityFeeBips(bips),
            "{:?} {price:?}",
            p.kind
        );
        assert_eq!(details.max_fee, Amount::new(21_000 * p.price));
        assert_eq!(
            details.gas_limit,
            Some(GasUnit::from([
                21_000 * EVM_GAS_RATIO[0],
                21_000 * EVM_GAS_RATIO[1]
            ]))
        );
        assert_eq!((details.fee_token, details.fee_sponsorship), (None, None));
    }
}

// -------------------------------------------------------------------------------------------
// P7-53: the gas limit must cover the authentication's own gas

/// A transaction of `kind` with `data` bytes of data and gas limit `gas_limit` (in the three-byte
/// range 65,536 to 2^24 − 1, so the gas limit's RLP length, and so `n`, does not depend on it).
fn sized(kind: Kind, data: usize, gas_limit: u64) -> (Built, u64, u64) {
    let p = P {
        gas_limit,
        data: vec![1; data],
        ..P::new(kind)
    };
    let built = build(&p, CHAIN_ID, key_1());
    let (n, m) = (
        u64::try_from(built.raw.len()).unwrap(),
        u64::try_from(built.payload_len).unwrap(),
    );
    (built, n, m)
}

/// `authentication_gas` (a static function of `n`, `m` and the schedule) is what a fresh
/// pre-execution meter used after a successful authentication, for each type and several sizes,
/// and is the hand sum of the primes (`distinct_authentication_gas`).
///
/// **Fails on the old code:** `authentication_gas` does not exist there.
#[test]
fn the_static_authentication_gas_is_what_a_meter_used() {
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        for data in [0, 1, 31, 500, 3_000] {
            let (built, n, m) = sized(kind, data, 10_000_000);
            let used = run(&built.raw).used;
            let by_hand = distinct_authentication_gas(n, m);
            assert_eq!(used, by_hand, "{kind:?} {data}");
            let static_gas = authentication_gas::<S>(n, m).unwrap();
            assert_eq!(arr(static_gas), used, "{kind:?} {data}");
        }
    }
}

/// A gas limit (times the ratio `[1, 1]`) one below the authentication's gas in one dimension is
/// refused at R3 with `GasLimitBelowAuthenticationGas` (a `FatalError::Other` with the error's
/// `Display`), and exactly at it, it is accepted. The dimensions differ (`DistinctCostSpec`), so
/// the larger one decides, and a limit between them is refused too. R4 and R5 are not charged.
///
/// **Fails on the old code:** the transaction is authenticated there.
#[test]
fn a_gas_limit_below_the_authentication_gas_is_refused_at_r3() {
    assert_eq!(EVM_GAS_RATIO, [1, 1]);
    for kind in [Kind::Legacy, Kind::Eip2930, Kind::Eip1559] {
        // Data makes the needed gas fall in the three-byte range of gas limits.
        let (_, n, m) = sized(kind, 500, 100_000);
        let needed = distinct_needed_gas(n, m);
        assert!(needed[0] < needed[1]);
        assert!(
            needed[0] >= 65_536,
            "the needed gas is in the gas limit's 3-byte range"
        );
        for (gas_limit, accepted) in [
            (needed[0] - 1, false),
            (needed[1] - 1, false),
            (needed[1], true),
            (needed[1] + 1, true),
        ] {
            let (built, same_n, same_m) = sized(kind, 500, gas_limit);
            assert_eq!(
                (same_n, same_m),
                (n, m),
                "the lengths do not depend on the limit"
            );
            if accepted {
                assert!(run(&built.raw).result.is_ok(), "{kind:?} {gas_limit}");
            } else {
                refused_at_r3(
                    &built.raw,
                    other(RlpTxError::GasLimitBelowAuthenticationGas { gas_limit, needed }),
                );
            }
        }
    }
}

/// The error's `Display`, as the sequencer sees it.
#[test]
fn the_authentication_gas_error_displays_its_numbers() {
    let error = RlpTxError::GasLimitBelowAuthenticationGas {
        gas_limit: 70_000,
        needed: [90_001, 99_002],
    };
    assert_eq!(
        error.to_string(),
        "the gas limit 70000 is below the gas the authentication needs, [90001, 99002] per \
         dimension at the EVM gas ratio"
    );
}

/// The check is the last of R3: every other bound is refused first, even when the gas limit is
/// also too low. Here the product overflows (`gas_limit × max_fee_per_gas`), the priority fee is
/// above the max fee, and the nonce is too high, each with a tiny gas limit; each is refused with
/// its own error.
///
/// **Fails on the old code:** it has no such check to order (the gas-only case below fails there).
#[test]
fn the_authentication_gas_check_is_the_last_of_r3() {
    let tiny = P {
        gas_limit: 21_000,
        data: vec![1; 500],
        ..P::new(Kind::Eip1559)
    };
    // The nonce.
    let raw = build(
        &P {
            nonce: u64::MAX,
            ..tiny.clone()
        },
        CHAIN_ID,
        key_1(),
    )
    .raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::NonceTooHigh {
            nonce: u64::MAX,
            max: u64::MAX - 1,
        }),
    );
    // The priority fee above the max fee.
    refuses_priority(&P {
        price: 10,
        priority: 11,
        ..tiny.clone()
    });
    // The product.
    let fits = u128::MAX / 21_000;
    let raw = build(
        &P {
            price: fits + 1,
            priority: fits + 1,
            ..tiny.clone()
        },
        CHAIN_ID,
        key_1(),
    )
    .raw;
    refused_at_r3(
        &raw,
        other(RlpTxError::MaxFeeOverflow {
            gas_limit: 21_000,
            max_fee_per_gas: fits + 1,
        }),
    );
    // Only the gas limit is too low.
    let built = build(&tiny, CHAIN_ID, key_1());
    let (n, m) = (
        u64::try_from(built.raw.len()).unwrap(),
        u64::try_from(built.payload_len).unwrap(),
    );
    refused_at_r3(
        &built.raw,
        other(RlpTxError::GasLimitBelowAuthenticationGas {
            gas_limit: 21_000,
            needed: distinct_needed_gas(n, m),
        }),
    );
}

/// `decode_rlp` (the node's stateless decode, which the sequencer runs) refuses it too.
#[cfg(feature = "native")]
#[test]
fn decode_rlp_refuses_a_gas_limit_below_the_authentication_gas() {
    type Rlp = selendra_evm::RlpAuthenticator;
    let (built, n, m) = sized(Kind::Eip1559, 500, 10_000_000);
    let needed = distinct_needed_gas(n, m);
    assert!(<Rlp as EthereumAuthenticator<S, TestCall>>::decode_rlp(&built.raw).is_ok());
    let (low, ..) = sized(Kind::Eip1559, 500, needed[1] - 1);
    assert_eq!(
        <Rlp as EthereumAuthenticator<S, TestCall>>::decode_rlp(&low.raw).unwrap_err(),
        other(RlpTxError::GasLimitBelowAuthenticationGas {
            gas_limit: needed[1] - 1,
            needed
        })
    );
}
