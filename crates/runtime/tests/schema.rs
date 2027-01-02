//! The schema hash (D10): its golden value, the hand-written `BorshSchema` impls read back
//! against real encodings, the grace-period rule and the table the authenticator enforces.

mod common;

use borsh::BorshSchema;
use borsh::schema::{BorshSchemaContainer, Definition, Fields};
use common::*;
use selendra_interface::common::{RollupHeight, SlotNumber};
use selendra_interface::common::{SafeVec, SizedSafeString, VisibleSlotNumber};
use selendra_mock_da::MockAddress;
use selendra_modules_api::authenticator::RuntimeVersions;
use selendra_modules_api::capabilities::{
    AuthenticationError, FatalError, TransactionAuthenticator,
};
use selendra_modules_api::test_utils::{MockKernel, TestStorage};
use selendra_modules_api::transaction::{
    Multisig, PubKeyAndSignature, RuntimeCommitment, Transaction, TransactionSigningPayload,
    TransactionSigningPayloadV0, TransactionSigningPayloadV1, TxDetails, UniquenessData,
    UnsignedTransaction, Version0, Version1, VersionWindow,
};
use selendra_modules_api::{
    BasicGasMeter, DispatchCall, EncodeCall, GasPrice, GasUnit, PreExecWorkingSet, Runtime,
    SponsorshipId, TokenId,
};
use selendra_price_oracle::FeedId;
use selendra_primitives::crypto::{
    Ed25519CryptoSpec, Ed25519PublicKey, EthereumPublicKey, EvmCryptoSpec,
};
use selendra_runtime::{SCHEMA_HASH, SelendraRuntimeCall};
use selendra_state::{ArrayWitness, CheckpointVersions, TxScratchpad};
use sha2::Digest;

/// Every type a signature commits to: the signing payload and the envelope of each scheme (they
/// hold the runtime call and the transaction details).
type Root = (
    TransactionSigningPayload<Rt, S, Ed25519CryptoSpec>,
    TransactionSigningPayload<Rt, S, EvmCryptoSpec>,
    Transaction<Rt, S, Ed25519CryptoSpec>,
    Transaction<Rt, S, EvmCryptoSpec>,
);

#[test]
fn schema_hash_is_the_hash_of_the_transaction_types() {
    let container = BorshSchemaContainer::for_type::<Root>();
    let bytes = borsh::to_vec(&container).unwrap();
    let hash: [u8; 32] = sha2::Sha256::digest(bytes).into();
    assert_eq!(
        hash,
        SCHEMA_HASH,
        "the transaction types changed: SCHEMA_HASH would be 0x{}",
        hex::encode(hash)
    );
}

/// Consumes one value of `declaration` from `bytes`, following the schema.
fn consume(schema: &BorshSchemaContainer, declaration: &str, bytes: &mut &[u8]) {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> &'a [u8] {
        let (head, tail) = bytes.split_at(len);
        *bytes = tail;
        head
    }
    let definition = schema
        .get_definition(declaration)
        .unwrap_or_else(|| panic!("no definition of {declaration}"));
    match definition {
        Definition::Primitive(size) => {
            take(bytes, usize::from(*size));
        }
        Definition::Sequence {
            length_width,
            length_range,
            elements,
        } => {
            let len = match length_width {
                0 => *length_range.start(),
                4 => u64::from(u32::from_le_bytes(take(bytes, 4).try_into().unwrap())),
                other => panic!("a {other}-byte length"),
            };
            assert!(length_range.contains(&len), "{declaration}: {len}");
            for _ in 0..len {
                consume(schema, elements, bytes);
            }
        }
        Definition::Tuple { elements } => {
            for element in elements {
                consume(schema, element, bytes);
            }
        }
        Definition::Enum { variants, .. } => {
            let tag = i64::from(take(bytes, 1)[0]);
            let (_, _, variant) = variants
                .iter()
                .find(|(discriminant, ..)| *discriminant == tag)
                .unwrap_or_else(|| panic!("{declaration}: no variant {tag}"));
            consume(schema, variant, bytes);
        }
        Definition::Struct { fields } => match fields {
            Fields::NamedFields(fields) => {
                for (_, field) in fields {
                    consume(schema, field, bytes);
                }
            }
            Fields::UnnamedFields(fields) => {
                for field in fields {
                    consume(schema, field, bytes);
                }
            }
            Fields::Empty => {}
        },
    }
}

/// The schema of `T` reads exactly `value`'s encoding.
#[track_caller]
fn matches_its_encoding<T: BorshSchema + borsh::BorshSerialize>(value: &T) {
    let schema = BorshSchemaContainer::for_type::<T>();
    let encoded = borsh::to_vec(value).unwrap();
    let mut bytes = encoded.as_slice();
    consume(&schema, schema.declaration(), &mut bytes);
    assert!(
        bytes.is_empty(),
        "{}: {} of {} bytes left",
        schema.declaration(),
        bytes.len(),
        encoded.len()
    );
}

fn ed_key() -> Ed25519PublicKey {
    Ed25519PublicKey::from_bytes(
        ed25519_consensus::SigningKey::from([1; 32])
            .verification_key()
            .to_bytes(),
    )
    .unwrap()
}

fn evm_key() -> EthereumPublicKey {
    let key = k256::ecdsa::SigningKey::from_bytes(&[1; 32].into()).unwrap();
    let point = key.verifying_key().to_sec1_point(true);
    EthereumPublicKey::from_sec1_bytes(point.as_bytes()).unwrap()
}

#[test]
fn hand_written_schemas_read_their_encodings() {
    matches_its_encoding(&SafeVec::<u64, 4>::try_from(vec![1, 2, 3]).unwrap());
    matches_its_encoding(&SizedSafeString::<8>::try_from("SEL".to_string()).unwrap());
    matches_its_encoding(&ed_key());
    matches_its_encoding(&evm_key());
    matches_its_encoding(&TokenId::new([1; 32]));
    matches_its_encoding(&SponsorshipId::new([2; 32]));
    matches_its_encoding(&FeedId::new([3; 32]));
    matches_its_encoding(&MockAddress::new([4; 32]));
    matches_its_encoding(&RuntimeCommitment::new(CHAIN_ID, 1, &SCHEMA_HASH));
}

fn transfer_call() -> Call {
    <Rt as EncodeCall<selendra_bank::Bank<S>>>::to_decodable(selendra_bank::CallMessage::Transfer {
        to: team(),
        coins: selendra_bank::Coins {
            amount: selendra_modules_api::Amount::new(5),
            token_id: selendra_bank::GAS_TOKEN_ID,
        },
    })
}

#[test]
fn transaction_schemas_read_their_encodings() {
    let unsigned = UnsignedTransaction::<Rt, S>::new(
        transfer_call(),
        UniquenessData::Generation(3),
        TxDetails {
            gas_limit: Some(GasUnit::from([1, 2])),
            fee_token: Some(TokenId::new([5; 32])),
            fee_sponsorship: Some(SponsorshipId::new([6; 32])),
            ..details()
        },
        Some(team()),
    );
    let commitment = unsigned.runtime_commitment(CHAIN_ID, &SCHEMA_HASH);
    matches_its_encoding(&unsigned.signing_payload_v0::<Ed25519CryptoSpec>(&ed_key(), commitment));
    matches_its_encoding(&unsigned.signing_payload_v0::<EvmCryptoSpec>(&evm_key(), commitment));
    let multisig = Multisig::<Ed25519CryptoSpec>::new(1, vec![ed_key()]).unwrap();
    matches_its_encoding(&unsigned.signing_payload_v1(&multisig, commitment));

    let signature = selendra_primitives::crypto::Ed25519Signature::from_bytes([0; 64]).unwrap();
    matches_its_encoding(
        &unsigned
            .clone()
            .to_signed_tx::<Ed25519CryptoSpec>(ed_key(), signature),
    );
    matches_its_encoding(&Transaction::<Rt, S, Ed25519CryptoSpec>::V1(
        unsigned.to_multisig_tx(multisig),
    ));
}

fn encoded<T: borsh::BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).unwrap()
}

/// The schema of `T` declares exactly the named `fields`, and `value` encodes as their
/// encodings concatenated in the schema's order.
#[track_caller]
fn encodes_in_schema_order<T: BorshSchema + borsh::BorshSerialize>(
    value: &T,
    fields: &[(&str, Vec<u8>)],
) {
    let schema = BorshSchemaContainer::for_type::<T>();
    let name = schema.declaration();
    let Some(Definition::Struct {
        fields: Fields::NamedFields(declared),
    }) = schema.get_definition(name)
    else {
        panic!("{name} is a struct");
    };
    assert_eq!(declared.len(), fields.len(), "{name}: field count");
    let expected: Vec<u8> = declared
        .iter()
        .flat_map(|(declared, _)| {
            let (_, bytes) = fields
                .iter()
                .find(|(field, _)| field == declared)
                .unwrap_or_else(|| panic!("{name}: unknown field {declared}"));
            bytes.clone()
        })
        .collect();
    assert_eq!(encoded(value), expected, "{name}: field order");
}

/// The schema of `T` is an enum of `V0` (tag 0, of type `A`) and `V1` (tag 1, of type `B`), and
/// `value` encodes as `tag` and then `inner`.
#[track_caller]
fn encodes_as_version<T, A, B>(value: &T, tag: u8, inner: &[u8])
where
    T: BorshSchema + borsh::BorshSerialize,
    A: BorshSchema,
    B: BorshSchema,
{
    let schema = BorshSchemaContainer::for_type::<T>();
    let name = schema.declaration();
    let Some(Definition::Enum { variants, .. }) = schema.get_definition(name) else {
        panic!("{name} is an enum");
    };
    assert_eq!(
        variants,
        &[
            (0, "V0".to_string(), A::declaration()),
            (1, "V1".to_string(), B::declaration()),
        ],
        "{name}"
    );
    assert_eq!(
        encoded(value),
        [&[tag], inner].concat(),
        "{name}: tag {tag}"
    );
}

/// P8-95: the hand-written schemas of the transaction types list the fields and variants in the
/// order the types encode them, so a change of a type's encoding cannot leave `SCHEMA_HASH` as
/// it was.
#[test]
fn transaction_schemas_declare_fields_in_encoding_order() {
    type V0 = Version0<Rt, S, Ed25519CryptoSpec>;
    type V1 = Version1<Rt, S, Ed25519CryptoSpec>;
    type Tx = Transaction<Rt, S, Ed25519CryptoSpec>;
    type PayloadV0 = TransactionSigningPayloadV0<Rt, S, Ed25519CryptoSpec>;
    type PayloadV1 = TransactionSigningPayloadV1<Rt, S>;
    type Payload = TransactionSigningPayload<Rt, S, Ed25519CryptoSpec>;

    // Values that all encode differently, so that swapping two fields shows.
    let unsigned = UnsignedTransaction::<Rt, S>::new(
        transfer_call(),
        UniquenessData::Generation(3),
        details(),
        Some(team()),
    );
    let signature = selendra_primitives::crypto::Ed25519Signature::from_bytes([0; 64]).unwrap();
    let other_key = Ed25519PublicKey::from_bytes(
        ed25519_consensus::SigningKey::from([2; 32])
            .verification_key()
            .to_bytes(),
    )
    .unwrap();

    let tx = unsigned
        .clone()
        .to_signed_tx::<Ed25519CryptoSpec>(ed_key(), signature.clone());
    let Transaction::V0(v0) = &tx else {
        panic!("a V0 transaction");
    };
    // Exhaustive: a new field stops this from compiling.
    let Version0 {
        signature: v0_signature,
        pub_key,
        runtime_call,
        uniqueness,
        details,
        address_override,
    } = v0;
    encodes_in_schema_order::<V0>(
        v0,
        &[
            ("signature", encoded(v0_signature)),
            ("pub_key", encoded(pub_key)),
            ("runtime_call", encoded(runtime_call)),
            ("uniqueness", encoded(uniqueness)),
            ("details", encoded(details)),
            ("address_override", encoded(address_override)),
        ],
    );
    encodes_as_version::<Tx, V0, V1>(&tx, 0, &encoded(v0));

    let multisig =
        Multisig::<Ed25519CryptoSpec>::new(1, vec![ed_key(), other_key.clone()]).unwrap();
    let mut v1 = unsigned.clone().to_multisig_tx(multisig.clone());
    v1.signatures = vec![PubKeyAndSignature {
        signature,
        pub_key: ed_key(),
    }]
    .try_into()
    .unwrap();
    v1.unused_pub_keys = vec![other_key].try_into().unwrap();
    let Version1 {
        signatures,
        unused_pub_keys,
        min_signers,
        runtime_call,
        uniqueness,
        details,
        address_override,
    } = &v1;
    encodes_in_schema_order::<V1>(
        &v1,
        &[
            ("signatures", encoded(signatures)),
            ("unused_pub_keys", encoded(unused_pub_keys)),
            ("min_signers", encoded(min_signers)),
            ("runtime_call", encoded(runtime_call)),
            ("uniqueness", encoded(uniqueness)),
            ("details", encoded(details)),
            ("address_override", encoded(address_override)),
        ],
    );
    let inner = encoded(&v1);
    encodes_as_version::<Tx, V0, V1>(&Tx::V1(v1), 1, &inner);

    // The payloads' fields are private: a new one shows as bytes the list does not have.
    let commitment = unsigned.runtime_commitment(CHAIN_ID, &SCHEMA_HASH);
    let payload = unsigned.signing_payload_v0::<Ed25519CryptoSpec>(&ed_key(), commitment);
    let TransactionSigningPayload::V0(inner) = &payload else {
        panic!("a V0 payload");
    };
    encodes_in_schema_order::<PayloadV0>(
        inner,
        &[
            ("runtime_call", encoded(payload.runtime_call())),
            ("uniqueness", encoded(&payload.uniqueness())),
            ("details", encoded(payload.details())),
            ("signer", encoded(payload.signer().unwrap())),
            ("address_override", encoded(&payload.address_override())),
            ("runtime_commitment", encoded(payload.runtime_commitment())),
        ],
    );
    encodes_as_version::<Payload, PayloadV0, PayloadV1>(&payload, 0, &encoded(inner));

    let payload: Payload = unsigned.signing_payload_v1(&multisig, commitment);
    let TransactionSigningPayload::V1(inner) = &payload else {
        panic!("a V1 payload");
    };
    encodes_in_schema_order::<PayloadV1>(
        inner,
        &[
            ("runtime_call", encoded(payload.runtime_call())),
            ("uniqueness", encoded(&payload.uniqueness())),
            ("details", encoded(payload.details())),
            (
                "credential_address",
                encoded(payload.credential_address().unwrap()),
            ),
            ("address_override", encoded(&payload.address_override())),
            ("runtime_commitment", encoded(payload.runtime_commitment())),
        ],
    );
    encodes_as_version::<Payload, PayloadV0, PayloadV1>(&payload, 1, &encoded(inner));
}

/// The call schema against every module's real encodings, over random messages.
#[cfg(feature = "arbitrary")]
#[test]
fn the_call_schema_reads_every_modules_calls() {
    use arbitrary::{Arbitrary, Unstructured};

    let schema = BorshSchemaContainer::for_type::<SelendraRuntimeCall<S>>();
    let mut state: [u8; 32] = [0; 32];
    let mut bytes = Vec::new();
    while bytes.len() < 1 << 20 {
        state = sha2::Sha256::digest(state).into();
        bytes.extend_from_slice(&state);
    }
    fn check<'a, M>(schema: &BorshSchemaContainer, random: &mut Unstructured<'a>)
    where
        M: Arbitrary<'a> + Into<Call>,
    {
        for _ in 0..100 {
            let call: Call = M::arbitrary(random).unwrap().into();
            let encoded = borsh::to_vec(&call).unwrap();
            let mut bytes = encoded.as_slice();
            consume(schema, schema.declaration(), &mut bytes);
            assert!(bytes.is_empty(), "{call:?}");
        }
    }
    let random = &mut Unstructured::new(&bytes);
    check::<selendra_governance::CallMessage<S>>(&schema, random);
    check::<selendra_bank::CallMessage<S>>(&schema, random);
    check::<selendra_accounts::CallMessage<S>>(&schema, random);
    check::<selendra_fee_params::CallMessage<S>>(&schema, random);
    check::<selendra_sequencer_registry::CallMessage<S>>(&schema, random);
    check::<selendra_prover_incentives::CallMessage>(&schema, random);
    check::<selendra_operating_mode::CallMessage>(&schema, random);
    check::<selendra_operator_incentives::CallMessage<S>>(&schema, random);
    check::<selendra_price_oracle::CallMessage<S>>(&schema, random);
    check::<selendra_fee_tokens::CallMessage<S>>(&schema, random);
    check::<selendra_fee_sponsor::CallMessage<S>>(&schema, random);
    check::<selendra_evm::CallMessage>(&schema, random);
}

/// Every module of the runtime is in the call schema, with its discriminant and name.
#[test]
fn the_call_schema_has_every_module() {
    let schema = BorshSchemaContainer::for_type::<SelendraRuntimeCall<S>>();
    let Some(Definition::Enum { variants, .. }) = schema.get_definition(schema.declaration())
    else {
        panic!("the call is an enum");
    };
    let variants: Vec<(i64, &str)> = variants
        .iter()
        .map(|(discriminant, name, _)| (*discriminant, name.as_str()))
        .collect();
    let modules: Vec<(i64, &str)> = <Rt as DispatchCall>::MODULES
        .iter()
        .map(|module| (i64::from(module.key().discriminant), module.key().name))
        .collect();
    assert_eq!(variants, modules);
}

/// The versions that have a test that the calls of the version before decode to the same calls:
/// every window but the last needs one, for the grace period it shares with its successor.
const GRACE_PERIOD_TESTS: &[u32] = &[];

#[test]
fn every_grace_period_has_a_compatibility_test() {
    let windows: &[VersionWindow] = Rt::VERSIONS.windows();
    for window in windows.iter().take(windows.len() - 1) {
        assert!(
            GRACE_PERIOD_TESTS.contains(&window.spec_version),
            "spec version {} has a grace period and no compatibility test",
            window.spec_version
        );
    }
}

#[test]
fn the_runtime_has_one_open_window() {
    assert_eq!(
        Rt::VERSIONS.windows(),
        [VersionWindow::open(1, SCHEMA_HASH, 0)]
    );
}

fn authenticate(tx: &selendra_interface::stf::FullyBakedTx) -> Result<(), AuthenticationError> {
    let storage = TestStorage::default().commit_with(|state| {
        MockKernel::write_versions(
            state,
            CheckpointVersions {
                true_slot_number: SlotNumber::new(5),
                visible_slot_number: VisibleSlotNumber::new_dangerous(5),
                rollup_height: RollupHeight::new(5),
            },
        );
    });
    let checkpoint = MockKernel::checkpoint(storage, ArrayWitness::default());
    let mut state = PreExecWorkingSet::<S>::new(
        TxScratchpad::new(checkpoint),
        BasicGasMeter::new_with_gas(
            GasUnit::from([u64::MAX; 2]),
            GasPrice::from([selendra_modules_api::Amount::new(1); 2]),
        ),
    );
    <Rt as Runtime<S>>::Auth::authenticate(tx, CHAIN_ID, &mut state).map(|_| ())
}

/// The authenticator enforces the runtime's own table: the same transaction is accepted signed
/// for the runtime's schema hash and refused for another, as is another spec version.
#[test]
fn the_authenticator_enforces_the_runtimes_versions() {
    let sender = user(7);
    authenticate(&sender.tx(transfer_call())).unwrap();

    let error = authenticate(&sender.tx_for(transfer_call(), details(), &[1; 32])).unwrap_err();
    assert!(
        matches!(
            &error,
            AuthenticationError::FatalError(FatalError::SigVerificationFailed(_), _)
        ),
        "{error:?}"
    );

    let details = TxDetails {
        runtime_version: 2,
        ..details()
    };
    let error = authenticate(&sender.tx_for(transfer_call(), details, &SCHEMA_HASH)).unwrap_err();
    assert!(
        matches!(
            &error,
            AuthenticationError::FatalError(
                FatalError::InvalidRuntimeVersion {
                    expected: 1,
                    got: 2
                },
                _
            )
        ),
        "{error:?}"
    );
}
