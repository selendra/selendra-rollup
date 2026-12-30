//! Native transactions: the signing known-answer vectors, the payload's commitments, multisig
//! transactions, encodings.

pub(crate) mod vectors;

/// ed25519 keys of known seeds (the multisig tests' `ED25519_KEYS`), for the authenticator's
/// tests.
pub(crate) use super::multisig::tests::ed25519_key;

use selendra_interface::crypto::PublicKey;
use selendra_interface::zk::CryptoSpec;
use selendra_primitives::crypto::{
    Ed25519CryptoSpec, Ed25519PublicKey, EthereumPublicKey, EvmCryptoSpec,
};
use selendra_primitives::signing::{HEADER_LEN, SigningDomain, signing_bytes};
use selendra_primitives::{Address, EthereumAddress, MultiAddressEvm};

use super::*;
use crate::test_utils::TestSpec;
use crate::{AccountAddress, Amount, Credential, GasUnit, SponsorshipId, TokenId};

type S = TestSpec;

const CHAIN_ID: u64 = 1961;
const SCHEMA_1: SchemaHash = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const SCHEMA_2: SchemaHash = [0x22; 32];

/// The call type of the vectors.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
    crate::ConsensusType,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum VectorCall {
    Ping(u64),
    Data(Vec<u8>),
}

/// A runtime whose calls are [`VectorCall`]s.
pub(crate) struct VectorRuntime;

impl TransactionCallable for VectorRuntime {
    type Call = VectorCall;
}

type Ed<R = VectorRuntime> = Transaction<R, S, Ed25519CryptoSpec>;
type Secp<R = VectorRuntime> = Transaction<R, S, EvmCryptoSpec>;

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

fn parse<T: core::str::FromStr<Err = anyhow::Error>>(hex: &str) -> T {
    format!("0x{hex}").parse().unwrap()
}

fn details(
    fee_bips: u64,
    max_fee: u128,
    gas_limit: Option<[u64; 2]>,
    version: u32,
) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(fee_bips),
        max_fee: Amount::new(max_fee),
        gas_limit: gas_limit.map(GasUnit::from),
        fee_token: None,
        fee_sponsorship: None,
        runtime_version: version,
    }
}

/// The fee token and sponsorship of the V1 vectors.
fn vector_fee_token() -> TokenId {
    TokenId::new([0x11; 32])
}

fn vector_fee_sponsorship() -> SponsorshipId {
    SponsorshipId::new([0x22; 32])
}

/// [`details`] with the V1 vectors' fee token and sponsorship.
fn details_with_fees(
    fee_bips: u64,
    max_fee: u128,
    gas_limit: Option<[u64; 2]>,
    version: u32,
) -> TxDetails<S> {
    TxDetails {
        fee_token: Some(vector_fee_token()),
        fee_sponsorship: Some(vector_fee_sponsorship()),
        ..details(fee_bips, max_fee, gas_limit, version)
    }
}

fn v0_ed25519_unsigned() -> UnsignedTransaction<VectorRuntime, S> {
    UnsignedTransaction::new(
        VectorCall::Data(b"selendra".to_vec()),
        UniquenessData::Nonce(5),
        details(100, 1_000_000, Some([100_000, 200_000]), 1),
        None,
    )
}

fn v0_secp256k1_unsigned() -> UnsignedTransaction<VectorRuntime, S> {
    let vm: [u8; 20] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap());
    UnsignedTransaction::new(
        VectorCall::Ping(42),
        UniquenessData::Generation(3),
        details(0, 5000, None, 1),
        Some(MultiAddressEvm::Vm(EthereumAddress::new(vm))),
    )
}

fn v1_ed25519_unsigned() -> UnsignedTransaction<VectorRuntime, S> {
    UnsignedTransaction::new(
        VectorCall::Data(Vec::new()),
        UniquenessData::Window(9),
        details_with_fees(250, 77, None, 2),
        Some(MultiAddressEvm::Standard(Address::new([0xab; 28]))),
    )
}

fn v1_secp256k1_unsigned() -> UnsignedTransaction<VectorRuntime, S> {
    UnsignedTransaction::new(
        VectorCall::Ping(7),
        UniquenessData::Nonce(0),
        details_with_fees(1, 1, Some([100_000, 200_000]), 2),
        None,
    )
}

/// The vector's V1 ed25519 transaction: signed by key 2 then key 1, key 3 unused.
fn v1_ed25519_tx() -> Ed {
    v1_ed25519_tx_of(v1_ed25519_unsigned())
}

/// The vector's V1 ed25519 signatures on `unsigned` (which need not be what they signed).
fn v1_ed25519_tx_of(unsigned: UnsignedTransaction<VectorRuntime, S>) -> Ed {
    use vectors::v1_ed25519 as v;
    let [k1, k2, k3] = v::KEYS.map(parse::<Ed25519PublicKey>);
    let mut tx = unsigned.to_multisig_tx(
        Multisig::<Ed25519CryptoSpec>::new(2, vec![k1.clone(), k2.clone(), k3]).unwrap(),
    );
    tx.add_signature(parse(v::SIGNATURE_2), k2).unwrap();
    tx.add_signature(parse(v::SIGNATURE_1), k1).unwrap();
    Transaction::V1(tx)
}

fn v1_secp256k1_tx() -> Secp {
    use vectors::v1_secp256k1 as v;
    let [a, b] = v::KEYS.map(parse::<EthereumPublicKey>);
    let mut tx = v1_secp256k1_unsigned()
        .to_multisig_tx(Multisig::<EvmCryptoSpec>::new(1, vec![a, b]).unwrap());
    tx.add_signature(parse(v::SIGNATURE), b).unwrap();
    Transaction::V1(tx)
}

/// Checks a transaction against its vector: the commitment, the payload's encoding, its
/// prehash, the signed bytes, the transaction's encoding (both ways), and that its signatures
/// verify.
fn check_vector<C: TxCryptoSpec>(
    tx: &Transaction<VectorRuntime, S, C>,
    schema_hash: &SchemaHash,
    commitment: &str,
    payload: &str,
    prehash: &str,
    signed: &str,
    encoded: &str,
) {
    assert_eq!(
        hex::encode(tx.runtime_commitment(CHAIN_ID, schema_hash).as_bytes()),
        commitment
    );
    let signing_payload = tx.signing_payload(CHAIN_ID, schema_hash).unwrap();
    assert_eq!(
        hex::encode(borsh::to_vec(&signing_payload).unwrap()),
        payload
    );
    assert_eq!(signing_payload.encoded_len().unwrap(), payload.len() / 2);
    assert_eq!(
        borsh::from_slice::<TransactionSigningPayload<VectorRuntime, S, C>>(&bytes(payload))
            .unwrap(),
        signing_payload
    );
    assert_eq!(hex::encode(signing_payload.prehash().unwrap()), prehash);
    let signing = tx.signing_bytes(CHAIN_ID, schema_hash).unwrap();
    assert_eq!(hex::encode(signing.as_bytes()), signed);
    assert_eq!(signing.len(), HEADER_LEN + 32);
    assert_eq!(hex::encode(borsh::to_vec(tx).unwrap()), encoded);
    assert_eq!(
        &borsh::from_slice::<Transaction<VectorRuntime, S, C>>(&bytes(encoded)).unwrap(),
        tx
    );
    tx.verify_signature(&signing).unwrap();
}

#[test]
fn signing_vector_v0_ed25519() {
    use vectors::v0_ed25519 as v;
    let tx: Ed = v0_ed25519_unsigned().to_signed_tx(parse(v::PUB_KEY), parse(v::SIGNATURE));
    check_vector(
        &tx,
        &SCHEMA_1,
        v::COMMITMENT,
        v::PAYLOAD,
        v::PREHASH,
        v::SIGNING_BYTES,
        v::TX,
    );
    assert_eq!(
        tx.credential().unwrap(),
        Credential::Ed25519(parse(v::PUB_KEY))
    );
}

#[test]
fn signing_vector_v0_secp256k1() {
    use vectors::v0_secp256k1 as v;
    let tx: Secp = v0_secp256k1_unsigned().to_signed_tx(parse(v::PUB_KEY), parse(v::SIGNATURE));
    check_vector(
        &tx,
        &SCHEMA_1,
        v::COMMITMENT,
        v::PAYLOAD,
        v::PREHASH,
        v::SIGNING_BYTES,
        v::TX,
    );
    let key: EthereumPublicKey = parse(v::PUB_KEY);
    assert_eq!(hex::encode(key.ethereum_address().as_ref()), v::ETH_ADDRESS);
    // P5-08: an EVM key's transaction runs as its `0x…` account.
    assert_eq!(
        <S as crate::Spec>::Address::default_for(&tx.credential().unwrap()),
        MultiAddressEvm::Vm(key.ethereum_address())
    );
}

#[test]
fn signing_vector_v1_ed25519() {
    use vectors::v1_ed25519 as v;
    let tx = v1_ed25519_tx();
    check_vector(
        &tx,
        &SCHEMA_2,
        v::COMMITMENT,
        v::PAYLOAD,
        v::PREHASH,
        v::SIGNING_BYTES,
        v::TX,
    );
    let credential = tx.credential().unwrap();
    assert_eq!(
        hex::encode(credential.credential_id().as_bytes()),
        v::CREDENTIAL
    );
    let mut first_28 = [0; 28];
    first_28.copy_from_slice(&bytes(v::CREDENTIAL)[..28]);
    assert_eq!(
        tx.signing_payload(CHAIN_ID, &SCHEMA_2)
            .unwrap()
            .credential_address(),
        Some(&MultiAddressEvm::Standard(Address::new(first_28)))
    );
}

#[test]
fn signing_vector_v1_secp256k1() {
    use vectors::v1_secp256k1 as v;
    let tx = v1_secp256k1_tx();
    check_vector(
        &tx,
        &SCHEMA_2,
        v::COMMITMENT,
        v::PAYLOAD,
        v::PREHASH,
        v::SIGNING_BYTES,
        v::TX,
    );
    assert_eq!(
        hex::encode(tx.credential().unwrap().credential_id().as_bytes()),
        v::CREDENTIAL
    );
}

/// The fee token and the fee sponsorship are signed: changing either after signing (`None` to
/// `Some`, `Some` to `None`, `Some` to another `Some`) changes the signed bytes, so the
/// signatures no longer verify (V0 and V1; the unchanged transactions verify).
#[test]
fn tx_details_fee_fields_are_signed() {
    use vectors::v0_ed25519;
    let other_token = TokenId::new([0x33; 32]);
    let other_sponsorship = SponsorshipId::new([0x44; 32]);

    fn assert_signed<C: TxCryptoSpec>(
        original: &Transaction<VectorRuntime, S, C>,
        changed: &Transaction<VectorRuntime, S, C>,
        schema: &SchemaHash,
        what: &str,
    ) {
        let signing = original.signing_bytes(CHAIN_ID, schema).unwrap();
        let changed_signing = changed.signing_bytes(CHAIN_ID, schema).unwrap();
        assert_ne!(signing.as_bytes(), changed_signing.as_bytes(), "{what}");
        assert!(
            changed.verify_signature(&changed_signing).is_err(),
            "{what}"
        );
    }

    // V0: no fee token and no sponsorship, signed; then each set.
    let v0 = |details: TxDetails<S>| -> Ed {
        UnsignedTransaction::new(
            v0_ed25519_unsigned().runtime_call,
            UniquenessData::Nonce(5),
            details,
            None,
        )
        .to_signed_tx(parse(v0_ed25519::PUB_KEY), parse(v0_ed25519::SIGNATURE))
    };
    let base = v0_ed25519_unsigned().details;
    let original = v0(base.clone());
    for (what, details) in [
        (
            "v0 fee_token None to Some",
            TxDetails {
                fee_token: Some(other_token),
                ..base.clone()
            },
        ),
        (
            "v0 fee_sponsorship None to Some",
            TxDetails {
                fee_sponsorship: Some(other_sponsorship),
                ..base.clone()
            },
        ),
    ] {
        assert_signed(&original, &v0(details), &SCHEMA_1, what);
    }

    // V1: both set, signed; then each removed or replaced.
    let original = v1_ed25519_tx();
    let base = v1_ed25519_unsigned();
    let v1 = |details: TxDetails<S>| {
        v1_ed25519_tx_of(UnsignedTransaction::new(
            base.runtime_call.clone(),
            base.uniqueness,
            details,
            base.address_override,
        ))
    };
    for (what, details) in [
        (
            "v1 fee_token Some to None",
            TxDetails {
                fee_token: None,
                ..base.details.clone()
            },
        ),
        (
            "v1 fee_token Some to another Some",
            TxDetails {
                fee_token: Some(other_token),
                ..base.details.clone()
            },
        ),
        (
            "v1 fee_sponsorship Some to None",
            TxDetails {
                fee_sponsorship: None,
                ..base.details.clone()
            },
        ),
        (
            "v1 fee_sponsorship Some to another Some",
            TxDetails {
                fee_sponsorship: Some(other_sponsorship),
                ..base.details.clone()
            },
        ),
    ] {
        assert_signed(&original, &v1(details), &SCHEMA_2, what);
    }
    // The fixtures are what the V1 vectors sign.
    assert_eq!(base.details.fee_token, Some(vector_fee_token()));
    assert_eq!(base.details.fee_sponsorship, Some(vector_fee_sponsorship()));
}

/// The unsigned transaction builds the same signed bytes as the signed one.
#[test]
fn unsigned_and_signed_transactions_sign_the_same_bytes() {
    use vectors::{v0_ed25519, v1_ed25519};
    let signer: Ed25519PublicKey = parse(v0_ed25519::PUB_KEY);
    let signed = v0_ed25519_unsigned()
        .signing_bytes_v0::<Ed25519CryptoSpec>(&signer, CHAIN_ID, &SCHEMA_1)
        .unwrap();
    assert_eq!(hex::encode(signed.as_bytes()), v0_ed25519::SIGNING_BYTES);
    let multisig = Multisig::<Ed25519CryptoSpec>::new(
        2,
        v1_ed25519::KEYS.map(parse::<Ed25519PublicKey>).to_vec(),
    )
    .unwrap();
    let signed = v1_ed25519_unsigned()
        .signing_bytes_v1(&multisig, CHAIN_ID, &SCHEMA_2)
        .unwrap();
    assert_eq!(hex::encode(signed.as_bytes()), v1_ed25519::SIGNING_BYTES);
    assert_eq!(
        v1_ed25519_tx().to_unsigned_transaction(),
        v1_ed25519_unsigned()
    );
}

/// The signed bytes are the header, then the payload's SHA-256 (O2: native transactions sign
/// the prehash), checked here against the payload's encoding hashed independently of the
/// payload type (`sha2` directly).
#[test]
fn signed_bytes_are_the_header_and_the_prehash() {
    use sha2::Digest as _;
    let tx = v1_secp256k1_tx();
    let payload = borsh::to_vec(&tx.signing_payload(CHAIN_ID, &SCHEMA_2).unwrap()).unwrap();
    let prehash = sha2::Sha256::digest(&payload);
    let mut expected = b"\xb5SELENDRA\x01\x01".to_vec();
    expected.extend(CHAIN_ID.to_le_bytes());
    expected.extend(prehash);
    assert_eq!(
        tx.signing_bytes(CHAIN_ID, &SCHEMA_2).unwrap().as_bytes(),
        expected
    );
}

/// The payload a transaction's signed bytes are computed from borrows the transaction's fields
/// (the call is not copied before the authenticator charges for encoding it): it encodes
/// exactly like the owned payload, for both versions and both schemes, and gives the same
/// length, prehash and signed bytes.
#[test]
fn borrowed_payload_encodes_like_the_owned_one() {
    fn check<C: TxCryptoSpec>(tx: &Transaction<VectorRuntime, S, C>, schema: &SchemaHash) {
        let owned = tx.signing_payload(CHAIN_ID, schema).unwrap();
        let borrowed = owned.as_ref();
        let encoded = borsh::to_vec(&owned).unwrap();
        assert_eq!(borsh::to_vec(&borrowed).unwrap(), encoded);
        assert_eq!(borrowed.encoded_len().unwrap(), encoded.len());
        assert_eq!(borrowed.prehash().unwrap(), owned.prehash().unwrap());
        assert_eq!(
            borrowed.signing_bytes(CHAIN_ID).unwrap(),
            tx.signing_bytes(CHAIN_ID, schema).unwrap()
        );
        let direct = match tx {
            Transaction::V0(v0) => v0.signing_payload_ref(tx.runtime_commitment(CHAIN_ID, schema)),
            Transaction::V1(v1) => v1.signing_payload_ref(
                <S as crate::Spec>::Address::default_for(&v1.credential().unwrap()),
                tx.runtime_commitment(CHAIN_ID, schema),
            ),
        };
        assert_eq!(borsh::to_vec(&direct).unwrap(), encoded);
    }
    use vectors::{v0_ed25519, v0_secp256k1};
    let v0_ed: Ed = v0_ed25519_unsigned()
        .to_signed_tx(parse(v0_ed25519::PUB_KEY), parse(v0_ed25519::SIGNATURE));
    let v0_secp: Secp = v0_secp256k1_unsigned()
        .to_signed_tx(parse(v0_secp256k1::PUB_KEY), parse(v0_secp256k1::SIGNATURE));
    check(&v0_ed, &SCHEMA_1);
    check(&v0_secp, &SCHEMA_1);
    check(&v1_ed25519_tx(), &SCHEMA_2);
    check(&v1_secp256k1_tx(), &SCHEMA_2);
}

/// The signing payload's length computed from the transaction's encoded length (what the
/// authenticator charges for, without walking the call: `signing_payload_len`) is the
/// payload's encoded length, for both versions and both schemes, calls of any size, no address
/// override or one of either kind, and V1 transactions with 0 to 21 signers and 0 to 21 unused
/// keys (placeholder signatures and repeated keys: only the lengths matter here).
#[test]
fn signing_payload_len_from_the_transaction_len() {
    fn check<C: TxCryptoSpec>(tx: &Transaction<VectorRuntime, S, C>) {
        let encoded = borsh::to_vec(tx).unwrap().len();
        let commitment = tx.runtime_commitment(CHAIN_ID, &SCHEMA_1);
        let (computed, actual) = match tx {
            Transaction::V0(v0) => (
                v0.signing_payload_len(encoded),
                borsh::object_length(&v0.signing_payload_ref(commitment)).unwrap(),
            ),
            Transaction::V1(v1) => {
                let address = <S as crate::Spec>::Address::default_for(&Credential::Multisig(
                    selendra_interface::crypto::CredentialId::from_bytes([3; 32]),
                ));
                (
                    v1.signing_payload_len(encoded, &address),
                    borsh::object_length(&v1.signing_payload_ref(address, commitment)).unwrap(),
                )
            }
        };
        assert_eq!(computed, Some(actual), "{tx:?}");
    }
    fn variants<C: TxCryptoSpec>(base: &Transaction<VectorRuntime, S, C>) {
        let calls = [
            VectorCall::Ping(1),
            VectorCall::Data(Vec::new()),
            VectorCall::Data(vec![7; 1000]),
        ];
        let overrides = [
            None,
            Some(MultiAddressEvm::Standard(Address::new([1; 28]))),
            Some(MultiAddressEvm::Vm(EthereumAddress::new([2; 20]))),
        ];
        for call in &calls {
            for address_override in overrides {
                let mut tx = base.clone();
                match &mut tx {
                    Transaction::V0(v0) => {
                        v0.runtime_call = call.clone();
                        v0.address_override = address_override;
                    }
                    Transaction::V1(v1) => {
                        v1.runtime_call = call.clone();
                        v1.address_override = address_override;
                    }
                }
                check(&tx);
            }
        }
        if let Transaction::V1(v1) = base {
            let signed = v1.signatures[0].clone();
            for (signers, unused) in [(0, 0), (0, 21), (21, 0), (21, 21), (1, 2), (5, 3)] {
                let mut v1 = v1.clone();
                v1.signatures = vec![signed.clone(); signers].try_into().unwrap();
                v1.unused_pub_keys = vec![signed.pub_key.clone(); unused].try_into().unwrap();
                check(&Transaction::V1(v1));
            }
        }
    }
    use vectors::{v0_ed25519, v0_secp256k1};
    let v0_ed: Ed = v0_ed25519_unsigned()
        .to_signed_tx(parse(v0_ed25519::PUB_KEY), parse(v0_ed25519::SIGNATURE));
    let v0_secp: Secp = v0_secp256k1_unsigned()
        .to_signed_tx(parse(v0_secp256k1::PUB_KEY), parse(v0_secp256k1::SIGNATURE));
    variants(&v0_ed);
    variants(&v0_secp);
    variants(&v1_ed25519_tx());
    variants(&v1_secp256k1_tx());
    // Too short to hold the fields the payload drops.
    let Transaction::V0(v0) = &v0_ed else {
        unreachable!()
    };
    assert_eq!(v0.signing_payload_len(63), None);
    assert_eq!(v0.signing_payload_len(64), Some(32));
}

// Regressions of upstream's signing payload bugs

/// P5-36 (regression): upstream's V0 payload did not contain the signing key. An ECDSA
/// signature verifies under more than one key (here the vector's signature and a second key
/// recovered from it with the other `R` parity, computed independently in Python), so the
/// same signed bytes and signature made a valid transaction from another key: another sender.
/// The payload commits to the key, so the substitute key's transaction signs other bytes.
#[test]
fn v0_payload_commits_to_signer() {
    use vectors::v0_secp256k1 as v;
    const SUBSTITUTE: &str = "021c53033ad803b2a2a00b60b386521b8393ece016b5b7ea7a07dff339c6f032dd";
    let real: EthereumPublicKey = parse(v::PUB_KEY);
    let substitute: EthereumPublicKey = parse(SUBSTITUTE);
    let signature: <EvmCryptoSpec as CryptoSpec>::Signature = parse(v::SIGNATURE);
    // The substitute key verifies the signature over the very bytes the real key signed.
    selendra_interface::crypto::Signature::verify(
        &signature,
        &substitute,
        &bytes(v::SIGNING_BYTES),
    )
    .unwrap();
    assert_ne!(real.credential_id(), substitute.credential_id());

    let tx: Secp = v0_secp256k1_unsigned().to_signed_tx(real, signature);
    tx.verify_signature(&tx.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap())
        .unwrap();
    let forged: Secp = v0_secp256k1_unsigned().to_signed_tx(substitute, signature);
    let forged_bytes = forged.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap();
    assert_ne!(hex::encode(forged_bytes.as_bytes()), v::SIGNING_BYTES);
    assert!(matches!(
        forged.verify_signature(&forged_bytes),
        Err(TransactionError::BadSignature { .. })
    ));
}

/// The signed bytes commit to the chain ID, the runtime version and its schema hash, and V0
/// and V1 payloads never coincide.
#[test]
fn signed_bytes_commit_to_the_runtime() {
    use vectors::v0_ed25519 as v;
    let tx: Ed = v0_ed25519_unsigned().to_signed_tx(parse(v::PUB_KEY), parse(v::SIGNATURE));
    let reference = tx.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap();
    let mut other_schema = SCHEMA_1;
    other_schema[31] ^= 1;
    let mut other_version = tx.clone();
    if let Transaction::V0(inner) = &mut other_version {
        inner.details.runtime_version = 2;
    }
    for other in [
        tx.signing_bytes(CHAIN_ID + 1, &SCHEMA_1).unwrap(),
        tx.signing_bytes(CHAIN_ID, &other_schema).unwrap(),
        other_version.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap(),
    ] {
        assert_ne!(other, reference);
        assert!(tx.verify_signature(&other).is_err());
    }
    tx.verify_signature(&reference).unwrap();
    // The header's chain ID and domain are the signing module's.
    assert_eq!(
        reference,
        signing_bytes(
            SigningDomain::Transaction,
            CHAIN_ID,
            &tx.signing_payload(CHAIN_ID, &SCHEMA_1)
                .unwrap()
                .prehash()
                .unwrap()
        )
    );
}

/// The signatures by the V0 ed25519 vector's key that are not transaction signatures, each with
/// the message it signs: the bare payload; its SHA-256 without the header; the header and
/// prehash in the `OffchainMessage` domain. The messages are built from the vector's hex and the
/// header's layout (`0xB5 "SELENDRA" 0x01 domain chain_id`), not from the crate's signing code.
/// Each signature is checked to verify over its message (raw ed25519), so a format change that
/// makes the vector stale fails here instead of letting a test pass vacuously.
pub(crate) fn wrong_ed25519_signatures() -> [(Vec<u8>, Vec<u8>); 3] {
    use selendra_interface::crypto::Signature as _;
    use vectors::v0_ed25519 as v;
    let mut domain = b"\xb5SELENDRA\x01\x03".to_vec();
    domain.extend_from_slice(&CHAIN_ID.to_le_bytes());
    domain.extend_from_slice(&bytes(v::PREHASH));
    let key: Ed25519PublicKey = parse(v::PUB_KEY);
    let wrong = [
        (bytes(v::WRONG_BARE), bytes(v::PAYLOAD)),
        (bytes(v::WRONG_PREHASH), bytes(v::PREHASH)),
        (bytes(v::WRONG_DOMAIN), domain),
    ];
    for (signature, message) in &wrong {
        let signature: <Ed25519CryptoSpec as CryptoSpec>::Signature =
            parse(&hex::encode(signature));
        signature
            .verify(&key, message)
            .expect("the wrong signature signs its wrong message");
    }
    wrong
}

/// P5-07 (regression, the transaction part): a signature over the bare payload, over the
/// prehash without the header, or over the payload in another domain is not a transaction
/// signature (upstream signed and verified the bare borsh payload). The signatures are the
/// vector key's over each wrong message, computed independently in Python (RFC 8032, in
/// `scripts/signing-vectors.py`); each first verifies over its wrong message
/// ([`wrong_ed25519_signatures`]), then the transaction verifier rejects it.
#[test]
fn bare_payload_signature_does_not_verify() {
    use vectors::v0_ed25519 as v;
    let tx: Ed = v0_ed25519_unsigned().to_signed_tx(parse(v::PUB_KEY), parse(v::SIGNATURE));
    let signed = tx.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap();
    tx.verify_signature(&signed).unwrap();
    for (wrong, _message) in wrong_ed25519_signatures() {
        let forged: Ed =
            v0_ed25519_unsigned().to_signed_tx(parse(v::PUB_KEY), parse(&hex::encode(wrong)));
        assert!(matches!(
            forged.verify_signature(&signed),
            Err(TransactionError::BadSignature { .. })
        ));
    }
}

/// Different subsets and orders of a multisig's signers sign the same bytes (the credential
/// covers every key and the threshold, not who signed).
#[test]
fn different_signature_subsets_give_same_signing_bytes() {
    use vectors::v1_ed25519 as v;
    let keys = v::KEYS.map(parse::<Ed25519PublicKey>);
    let placeholder: <Ed25519CryptoSpec as CryptoSpec>::Signature = parse(v::SIGNATURE_1);
    let reference = v1_ed25519_tx().signing_bytes(CHAIN_ID, &SCHEMA_2).unwrap();
    for (signers, unused) in [
        (vec![0, 1], vec![2]),
        (vec![1, 0], vec![2]),
        (vec![2], vec![0, 1]),
        (vec![], vec![2, 1, 0]),
        (vec![2, 1, 0], vec![]),
    ] {
        let tx = Version1::<VectorRuntime, S, Ed25519CryptoSpec> {
            signatures: signers
                .iter()
                .map(|&i: &usize| PubKeyAndSignature {
                    signature: placeholder.clone(),
                    pub_key: keys[i].clone(),
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            unused_pub_keys: unused
                .iter()
                .map(|&i: &usize| keys[i].clone())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ..match v1_ed25519_tx() {
                Transaction::V1(tx) => tx,
                Transaction::V0(_) => unreachable!(),
            }
        };
        assert_eq!(
            Transaction::V1(tx)
                .signing_bytes(CHAIN_ID, &SCHEMA_2)
                .unwrap(),
            reference,
            "{signers:?} {unused:?}"
        );
    }
    // Another threshold, another key set: other bytes.
    let mut other = match v1_ed25519_tx() {
        Transaction::V1(tx) => tx,
        Transaction::V0(_) => unreachable!(),
    };
    other.min_signers = 1;
    assert_ne!(
        Transaction::V1(other.clone())
            .signing_bytes(CHAIN_ID, &SCHEMA_2)
            .unwrap(),
        reference
    );
    other.min_signers = 2;
    other.unused_pub_keys = SafeVecOf::try_from(vec![]).unwrap();
    assert_ne!(
        Transaction::V1(other)
            .signing_bytes(CHAIN_ID, &SCHEMA_2)
            .unwrap(),
        reference
    );
}

type SafeVecOf<T> = selendra_interface::common::SafeVec<T, MAX_SIGNERS>;

/// P5-34 (regression, the transaction side): a V1 transaction whose keys and threshold are not
/// a valid multisig has no credential and never verifies. Upstream accepted a 0-of-N
/// transaction with no signature, and up to 21 signers plus 21 unused keys.
#[test]
fn invalid_multisig_transactions_do_not_verify() {
    let base = match v1_ed25519_tx() {
        Transaction::V1(tx) => tx,
        Transaction::V0(_) => unreachable!(),
    };
    let signed = Transaction::V1(base.clone())
        .signing_bytes(CHAIN_ID, &SCHEMA_2)
        .unwrap();

    // 0 of N, no signature.
    let mut zero = base.clone();
    zero.signatures = SafeVecOf::default();
    zero.unused_pub_keys = base.multisig().unwrap().keys_vec();
    zero.min_signers = 0;
    let zero = Transaction::V1(zero);
    assert_eq!(zero.credential(), Err(MultisigError::ZeroThreshold));
    assert_eq!(
        zero.verify_signature(&signed),
        Err(TransactionError::Multisig(MultisigError::ZeroThreshold))
    );
    assert!(zero.signing_bytes(CHAIN_ID, &SCHEMA_2).is_err());

    // 11 signers and 11 unused keys: each list fits its cap, the total does not.
    let placeholder: <Ed25519CryptoSpec as CryptoSpec>::Signature =
        parse(vectors::v1_ed25519::SIGNATURE_1);
    let keys: Vec<Ed25519PublicKey> = (0..22).map(multisig::tests::ed25519_key).collect();
    let mut many = base.clone();
    many.signatures = keys[..11]
        .iter()
        .map(|key| PubKeyAndSignature {
            signature: placeholder.clone(),
            pub_key: key.clone(),
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    many.unused_pub_keys = keys[11..].to_vec().try_into().unwrap();
    many.min_signers = 11;
    let many = Transaction::V1(many);
    let encoded = borsh::to_vec(&many).unwrap();
    assert_eq!(borsh::from_slice::<Ed>(&encoded).unwrap(), many);
    assert_eq!(
        many.verify_signature(&signed),
        Err(TransactionError::Multisig(MultisigError::TooManyKeys {
            keys: 22
        }))
    );
    assert_eq!(many.key_count(), 22);
    assert_eq!(many.signature_count(), 11);

    // A signer's key among the unused keys too.
    let mut duplicate = base.clone();
    duplicate.unused_pub_keys = vec![base.signatures[0].pub_key.clone()].try_into().unwrap();
    assert_eq!(
        Transaction::V1(duplicate).verify_signature(&signed),
        Err(TransactionError::Multisig(MultisigError::DuplicateKey))
    );

    // Too few signatures for the threshold.
    let mut short = base.clone();
    let removed = short.signatures.pop().unwrap();
    short.unused_pub_keys.try_push(removed.pub_key).unwrap();
    assert!(!short.is_fully_signed());
    assert_eq!(
        Transaction::V1(short).verify_signature(&signed),
        Err(TransactionError::Multisig(
            MultisigError::NotEnoughSignatures {
                required: 2,
                got: 1
            }
        ))
    );
    assert!(base.is_fully_signed());
}

/// `add_signature` moves an unused key to the signers, and changes nothing when it fails.
#[test]
fn add_signature_rules() {
    use vectors::v1_ed25519 as v;
    let [k1, k2, k3] = v::KEYS.map(parse::<Ed25519PublicKey>);
    let multisig =
        Multisig::<Ed25519CryptoSpec>::new(2, vec![k1.clone(), k2.clone(), k3.clone()]).unwrap();
    let mut tx = v1_ed25519_unsigned().to_multisig_tx(multisig);
    assert_eq!(tx.unused_pub_keys.len(), 3);
    assert!(tx.signatures.is_empty());
    tx.add_signature(parse(v::SIGNATURE_1), k1.clone()).unwrap();
    let before = tx.clone();
    assert_eq!(
        tx.add_signature(parse(v::SIGNATURE_1), k1),
        Err(MultisigError::DuplicateSigner)
    );
    assert_eq!(
        tx.add_signature(parse(v::SIGNATURE_1), multisig::tests::ed25519_key(0)),
        Err(MultisigError::OutsiderSigner)
    );
    assert_eq!(tx, before);
    assert!(!tx.is_fully_signed());
    tx.add_signature(parse(v::SIGNATURE_2), k2).unwrap();
    assert!(tx.is_fully_signed());
    assert_eq!(tx.unused_pub_keys.as_ref(), [k3]);
}

/// JSON: externally tagged by version, fields in declaration order, lowercase hex; round trips
/// in JSON, borsh and postcard; trailing bytes and unknown tags rejected.
#[test]
fn transaction_encodings() {
    let tx = v1_secp256k1_tx();
    let json = serde_json::to_value(&tx).unwrap();
    let object = json["v1"].as_object().unwrap();
    assert_eq!(
        object.keys().map(String::as_str).collect::<Vec<_>>(),
        // Sorted (`serde_json::Map`).
        [
            "address_override",
            "details",
            "min_signers",
            "runtime_call",
            "signatures",
            "uniqueness",
            "unused_pub_keys",
        ]
    );
    // In declaration order in the text.
    assert!(
        serde_json::to_string(&tx)
            .unwrap()
            .starts_with(r#"{"v1":{"signatures":[{"signature":"0x"#)
    );
    assert_eq!(object["address_override"], serde_json::Value::Null);
    assert_eq!(
        object["signatures"][0]["pub_key"],
        format!("0x{}", vectors::v1_secp256k1::KEYS[1])
    );
    assert_eq!(serde_json::from_value::<Secp>(json.clone()).unwrap(), tx);
    // Missing and unknown fields: `transaction_json_is_strict`. Hex is lowercase.
    let mut upper = json;
    upper["v1"]["signatures"][0]["pub_key"] =
        format!("0x{}", vectors::v1_secp256k1::KEYS[1].to_uppercase()).into();
    assert!(serde_json::from_value::<Secp>(upper).is_err());

    for encoded in [
        borsh::to_vec(&tx).unwrap(),
        borsh::to_vec(&Secp::from(
            match v0_secp256k1_unsigned().to_signed_tx::<EvmCryptoSpec>(
                parse(vectors::v0_secp256k1::PUB_KEY),
                parse(vectors::v0_secp256k1::SIGNATURE),
            ) {
                Transaction::V0(inner) => inner,
                Transaction::V1(_) => unreachable!(),
            },
        ))
        .unwrap(),
    ] {
        let decoded = borsh::from_slice::<Secp>(&encoded).unwrap();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(borsh::from_slice::<Secp>(&trailing).is_err());
        let mut bad_tag = encoded.clone();
        bad_tag[0] = 2;
        assert!(borsh::from_slice::<Secp>(&bad_tag).is_err());
        let binary = postcard::to_allocvec(&decoded).unwrap();
        assert_eq!(postcard::from_bytes::<Secp>(&binary).unwrap(), decoded);
        let json = serde_json::to_string(&decoded).unwrap();
        assert_eq!(serde_json::from_str::<Secp>(&json).unwrap(), decoded);
    }

    // The unsigned transaction and the payload have JSON forms too.
    let unsigned = v1_ed25519_unsigned();
    let json = serde_json::to_string(&unsigned).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"runtime_call":{{"data":[]}},"uniqueness":{{"window":9}},"details":{{"max_priority_fee_bips":250,"max_fee":"77","gas_limit":null,"fee_token":"{}","fee_sponsorship":"{}","runtime_version":2}},"address_override":"{}"}}"#,
            vector_fee_token(),
            vector_fee_sponsorship(),
            Address::new([0xab; 28])
        )
    );
    assert_eq!(
        serde_json::from_str::<UnsignedTransaction<VectorRuntime, S>>(&json).unwrap(),
        unsigned
    );
    let payload = v1_ed25519_tx()
        .signing_payload(CHAIN_ID, &SCHEMA_2)
        .unwrap();
    let json = serde_json::to_string(&payload).unwrap();
    assert!(json.starts_with(r#"{"v1":{"runtime_call""#));
    assert_eq!(
        serde_json::from_str::<TransactionSigningPayload<VectorRuntime, S, Ed25519CryptoSpec>>(
            &json
        )
        .unwrap(),
        payload
    );
}

/// Checks that `value`'s JSON is strict: it round trips (the accepting twin), and with any field
/// of the object at `pointer` removed (`address_override` included: `null` for none, never
/// missing) or an unknown field added, it does not decode. For a version enum (`pointer` is its
/// tag), an unknown tag does not decode either.
fn check_strict_json<T>(value: &T, pointer: &str, fields: &[&str])
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
{
    let json = serde_json::to_value(value).unwrap();
    assert_eq!(&serde_json::from_value::<T>(json.clone()).unwrap(), value);
    let object = json.pointer(pointer).unwrap().as_object().unwrap();
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = fields.to_vec();
    expected.sort_unstable();
    assert_eq!(keys, expected, "{json}");
    for field in fields {
        let mut missing = json.clone();
        missing
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(*field);
        assert!(
            serde_json::from_value::<T>(missing).is_err(),
            "decoded without `{field}`: {json}"
        );
    }
    let mut unknown = json.clone();
    unknown.pointer_mut(pointer).unwrap()["extra"] = 0.into();
    assert!(
        serde_json::from_value::<T>(unknown).is_err(),
        "decoded with an unknown field: {json}"
    );
    if let Some(tag) = pointer.strip_prefix('/') {
        let inner = json[tag].clone();
        for bad_tag in ["v2", &tag.to_uppercase()] {
            let renamed = serde_json::json!({ bad_tag: inner.clone() });
            assert!(
                serde_json::from_value::<T>(renamed).is_err(),
                "decoded with the tag `{bad_tag}`"
            );
        }
    }
}

/// Every strict JSON form (`Version0`, `Version1`, `UnsignedTransaction`, both signing payloads,
/// `PubKeyAndSignature`) rejects a missing field, a missing `address_override` included, and an
/// unknown field; the unmodified value decodes.
#[test]
fn transaction_json_is_strict() {
    const TX_V0: &[&str] = &[
        "address_override",
        "details",
        "pub_key",
        "runtime_call",
        "signature",
        "uniqueness",
    ];
    const TX_V1: &[&str] = &[
        "address_override",
        "details",
        "min_signers",
        "runtime_call",
        "signatures",
        "uniqueness",
        "unused_pub_keys",
    ];
    const UNSIGNED: &[&str] = &["address_override", "details", "runtime_call", "uniqueness"];
    const PAYLOAD_V0: &[&str] = &[
        "address_override",
        "details",
        "runtime_call",
        "runtime_commitment",
        "signer",
        "uniqueness",
    ];
    const PAYLOAD_V1: &[&str] = &[
        "address_override",
        "credential_address",
        "details",
        "runtime_call",
        "runtime_commitment",
        "uniqueness",
    ];

    let v0_ed = v0_ed25519_unsigned().to_signed_tx::<Ed25519CryptoSpec>(
        parse(vectors::v0_ed25519::PUB_KEY),
        parse(vectors::v0_ed25519::SIGNATURE),
    );
    let v0_secp = v0_secp256k1_unsigned().to_signed_tx::<EvmCryptoSpec>(
        parse(vectors::v0_secp256k1::PUB_KEY),
        parse(vectors::v0_secp256k1::SIGNATURE),
    );
    check_strict_json(&v0_ed, "/v0", TX_V0);
    check_strict_json(&v0_secp, "/v0", TX_V0);
    check_strict_json(&v1_ed25519_tx(), "/v1", TX_V1);
    check_strict_json(&v1_secp256k1_tx(), "/v1", TX_V1);

    for unsigned in [
        v0_ed25519_unsigned(),
        v0_secp256k1_unsigned(),
        v1_ed25519_unsigned(),
    ] {
        check_strict_json(&unsigned, "", UNSIGNED);
    }

    check_strict_json(
        &v0_ed.signing_payload(CHAIN_ID, &SCHEMA_1).unwrap(),
        "/v0",
        PAYLOAD_V0,
    );
    check_strict_json(
        &v0_secp.signing_payload(CHAIN_ID, &SCHEMA_1).unwrap(),
        "/v0",
        PAYLOAD_V0,
    );
    check_strict_json(
        &v1_ed25519_tx()
            .signing_payload(CHAIN_ID, &SCHEMA_2)
            .unwrap(),
        "/v1",
        PAYLOAD_V1,
    );

    let Transaction::V1(multisig) = v1_secp256k1_tx() else {
        unreachable!()
    };
    check_strict_json(&multisig.signatures[0], "", &["pub_key", "signature"]);
    let Transaction::V1(multisig) = v1_ed25519_tx() else {
        unreachable!()
    };
    check_strict_json(&multisig.signatures[0], "", &["pub_key", "signature"]);
}

/// Every transaction type is a consensus type, and the runtime's call type is what a
/// transaction of the runtime calls.
#[test]
fn transaction_types_are_consensus_types() {
    fn consensus<T: crate::ConsensusType>() {}
    consensus::<Transaction<VectorRuntime, S>>();
    consensus::<Transaction<VectorRuntime, S, EvmCryptoSpec>>();
    consensus::<Version0<VectorRuntime, S, EvmCryptoSpec>>();
    consensus::<Version1<VectorRuntime, S, Ed25519CryptoSpec>>();
    consensus::<PubKeyAndSignature<EvmCryptoSpec>>();
    consensus::<UnsignedTransaction<VectorRuntime, S>>();
    consensus::<TransactionSigningPayload<VectorRuntime, S, Ed25519CryptoSpec>>();
    consensus::<TransactionSigningPayloadV0<VectorRuntime, S, EvmCryptoSpec>>();
    consensus::<TransactionSigningPayloadV1<VectorRuntime, S>>();
    consensus::<UniquenessData>();
    consensus::<RuntimeCommitment>();
}

#[cfg(feature = "native")]
mod native {
    use selendra_interface::crypto::PrivateKey;
    use selendra_primitives::crypto::{Ed25519PrivateKey, EthereumPrivateKey};

    use super::*;

    fn rfc8032_1() -> Ed25519PrivateKey {
        Ed25519PrivateKey::from_bytes(
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    fn rfc8032_2() -> Ed25519PrivateKey {
        Ed25519PrivateKey::from_bytes(
            hex::decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    fn secp_a() -> EthereumPrivateKey {
        EthereumPrivateKey::from_bytes(
            hex::decode("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap()
    }

    fn secp_1() -> EthereumPrivateKey {
        let mut one = [0; 32];
        one[31] = 1;
        EthereumPrivateKey::from_bytes(one).unwrap()
    }

    /// Signing produces exactly the vectors (both schemes sign deterministically).
    #[test]
    fn signing_produces_the_vectors() {
        let tx = v0_ed25519_unsigned()
            .sign::<Ed25519CryptoSpec>(&rfc8032_1(), CHAIN_ID, &SCHEMA_1)
            .unwrap();
        assert_eq!(
            hex::encode(borsh::to_vec(&tx).unwrap()),
            vectors::v0_ed25519::TX
        );

        let tx = v0_secp256k1_unsigned()
            .sign::<EvmCryptoSpec>(&secp_a(), CHAIN_ID, &SCHEMA_1)
            .unwrap();
        assert_eq!(
            hex::encode(borsh::to_vec(&tx).unwrap()),
            vectors::v0_secp256k1::TX
        );

        let keys = [
            rfc8032_1().pub_key(),
            rfc8032_2().pub_key(),
            parse(vectors::v1_ed25519::KEYS[2]),
        ];
        let mut tx = v1_ed25519_unsigned()
            .to_multisig_tx(Multisig::<Ed25519CryptoSpec>::new(2, keys.to_vec()).unwrap());
        tx.sign(&rfc8032_2(), CHAIN_ID, &SCHEMA_2).unwrap();
        tx.sign(&rfc8032_1(), CHAIN_ID, &SCHEMA_2).unwrap();
        assert_eq!(
            hex::encode(borsh::to_vec(&Ed::from(tx)).unwrap()),
            vectors::v1_ed25519::TX
        );

        let mut tx = v1_secp256k1_unsigned().to_multisig_tx(
            Multisig::<EvmCryptoSpec>::new(1, vec![secp_a().pub_key(), secp_1().pub_key()])
                .unwrap(),
        );
        tx.sign(&secp_1(), CHAIN_ID, &SCHEMA_2).unwrap();
        assert_eq!(
            hex::encode(borsh::to_vec(&Secp::from(tx)).unwrap()),
            vectors::v1_secp256k1::TX
        );
    }

    /// Upstream: `failed_first_signature_does_not_change_chain_hash_fragment` (no fragment
    /// here): a key outside the multisig cannot sign, and nothing changes.
    #[test]
    fn failed_signature_leaves_the_transaction_unchanged() {
        let member = Ed25519PrivateKey::generate();
        let non_member = Ed25519PrivateKey::generate();
        let mut tx = v1_ed25519_unsigned()
            .to_multisig_tx(Multisig::<Ed25519CryptoSpec>::new(1, vec![member.pub_key()]).unwrap());
        let before = tx.clone();
        assert_eq!(
            tx.sign(&non_member, CHAIN_ID, &SCHEMA_2),
            Err(TransactionError::Multisig(MultisigError::OutsiderSigner))
        );
        assert_eq!(tx, before);
        tx.sign(&member, CHAIN_ID, &SCHEMA_2).unwrap();
        let tx = Ed::from(tx);
        tx.verify_signature(&tx.signing_bytes(CHAIN_ID, &SCHEMA_2).unwrap())
            .unwrap();
    }

    /// Any sufficient subset of signers verifies, in any order.
    #[test]
    fn multisig_transactions_verify_for_any_sufficient_subset() {
        let keys: Vec<EthereumPrivateKey> =
            (0..4).map(|_| EthereumPrivateKey::generate()).collect();
        let multisig =
            Multisig::<EvmCryptoSpec>::new(2, keys.iter().map(PrivateKey::pub_key).collect())
                .unwrap();
        for signers in [[0, 1], [3, 1], [2, 0]] {
            let mut tx = v1_secp256k1_unsigned().to_multisig_tx(multisig.clone());
            for i in signers {
                tx.sign(&keys[i], CHAIN_ID, &SCHEMA_2).unwrap();
            }
            let tx = Secp::from(tx);
            tx.verify_signature(&tx.signing_bytes(CHAIN_ID, &SCHEMA_2).unwrap())
                .unwrap();
            // Not for another chain or schema.
            assert!(
                tx.verify_signature(&tx.signing_bytes(CHAIN_ID + 1, &SCHEMA_2).unwrap())
                    .is_err()
            );
            assert!(
                tx.verify_signature(&tx.signing_bytes(CHAIN_ID, &SCHEMA_1).unwrap())
                    .is_err()
            );
        }
    }
}
