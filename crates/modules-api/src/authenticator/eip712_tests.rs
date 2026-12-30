//! The EIP-712 authenticator (tag 2): the digest against two independent implementations
//! (`alloy-sol-types`' `sol!` and `alloy-dyn-abi`'s JSON typed data, the document an SDK passes
//! to `eth_signTypedData_v4`), a pinned MetaMask-format vector, the output, the gas of every
//! stage, the refusals and the paths.
//!
//! The digest tests also run in the guest configuration; the tests that sign need `native`.

use alloy_primitives::{B256, U256, keccak256};
use alloy_sol_types::SolStruct;
use test_strategy::proptest;

use super::*;
use crate::test_utils::TestSpec;
use crate::transaction::tests::{VectorCall, VectorRuntime};
use crate::transaction::{RuntimeCommitment, UniquenessData};
use crate::{Amount, GasUnit, PriorityFeeBips, SponsorshipId, TokenId, TxDetails};

use super::eip712::digest_with;
use super::tests::{CHAIN_ID, SCHEMA_1};

type Tx = Eip712Transaction<VectorRuntime, TestSpec>;

/// `Transaction` as `sol!` sees it: the message type, written out again here (not read from the
/// authenticator's constants), so a mistake in the type string is caught by another encoder.
mod sol_types {
    alloy_sol_types::sol! {
        struct Transaction {
            bytes call;
            uint8 uniquenessKind;
            uint64 uniqueness;
            uint64 maxPriorityFeeBips;
            uint128 maxFee;
            uint64[] gasLimit;
            bytes32[] feeToken;
            bytes32[] feeSponsorship;
            uint32 runtimeVersion;
        }
    }
}

/// The digest by `alloy-sol-types`: the domain with name, version, chain ID and salt, and the
/// message struct.
fn sol_digest(
    call: &[u8],
    uniqueness: UniquenessData,
    details: &TxDetails<TestSpec>,
    chain_id: u64,
    commitment: &RuntimeCommitment,
) -> [u8; 32] {
    let (kind, value) = match uniqueness {
        UniquenessData::Nonce(value) => (0, value),
        UniquenessData::Generation(value) => (1, value),
        UniquenessData::Window(value) => (2, value),
    };
    let message = sol_types::Transaction {
        call: call.to_vec().into(),
        uniquenessKind: kind,
        uniqueness: value,
        maxPriorityFeeBips: details.max_priority_fee_bips.0,
        maxFee: details.max_fee.get(),
        gasLimit: details
            .gas_limit
            .map_or_else(Vec::new, |gas| gas.as_ref().to_vec()),
        feeToken: details
            .fee_token
            .iter()
            .map(|id| B256::from(*id.as_bytes()))
            .collect(),
        feeSponsorship: details
            .fee_sponsorship
            .iter()
            .map(|id| B256::from(*id.as_bytes()))
            .collect(),
        runtimeVersion: details.runtime_version,
    };
    let domain = alloy_sol_types::Eip712Domain::new(
        Some("Selendra".into()),
        Some(details.runtime_version.to_string().into()),
        Some(U256::from(chain_id)),
        None,
        Some(B256::from(*commitment.as_bytes())),
    );
    message.eip712_signing_hash(&domain).0
}

/// The fixed fixture: every field set.
fn details() -> TxDetails<TestSpec> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(250),
        max_fee: Amount::new((1u128 << 100) + 7),
        gas_limit: Some(GasUnit::from([500_000, 1 << 40])),
        fee_token: Some(TokenId::new([0x11; 32])),
        fee_sponsorship: Some(SponsorshipId::new([0x22; 32])),
        runtime_version: 1,
    }
}

/// [`details`] with every `Option` `None`.
fn bare_details() -> TxDetails<TestSpec> {
    TxDetails {
        gas_limit: None,
        fee_token: None,
        fee_sponsorship: None,
        ..details()
    }
}

/// The fixture's call and its borsh bytes (a `Data` variant: tag, `u32` LE length, the bytes).
fn call() -> VectorCall {
    VectorCall::Data(b"selendra EIP-712".to_vec())
}

const CALL_HEX: &str = "011000000073656c656e647261204549502d373132";

fn call_bytes() -> Vec<u8> {
    borsh::to_vec(&call()).unwrap()
}

fn commitment() -> RuntimeCommitment {
    RuntimeCommitment::new(CHAIN_ID, 1, &SCHEMA_1)
}

/// The commitment of version 1 on chain 1961 with the schema hash `00 01 … 1f` (the domain's
/// salt): `SHA-256("SELENDRA/runtime/v1" ‖ 1961u64 LE ‖ 1u32 LE ‖ schema_hash)`
/// (`python3 -I -c 'import hashlib …'`).
const SALT: &str = "898b8a52faf3f07978fb7a4aed043add96ab4678ee2c021e1abe29b0b4898346";

/// The digest of the fixture (all fields set, `Generation(7)`): known answer, equal to both
/// independent implementations'.
const DIGEST: &str = "0875c244370c66f5c99c88576c3440e01af1f426a486805a9839948763ad9ef6";

// -------------------------------------------------------------------------------------------
// The type hashes and the digest

/// Each type hash is `keccak256` of its string, and `alloy-sol-types` builds the same strings.
#[test]
fn type_hashes_are_keccak_of_their_strings() {
    assert_eq!(EIP712_DOMAIN_TYPE_HASH, keccak256(EIP712_DOMAIN_TYPE).0);
    assert_eq!(
        EIP712_TRANSACTION_TYPE_HASH,
        keccak256(EIP712_TRANSACTION_TYPE).0
    );
    assert_eq!(EIP712_NAME_HASH, keccak256(EIP712_DOMAIN_NAME).0);
    assert_eq!(EIP712_DOMAIN_NAME, "Selendra");
    // The strings themselves: what `sol!` derives from its struct, and the domain's.
    assert_eq!(
        sol_types::Transaction::eip712_encode_type(),
        EIP712_TRANSACTION_TYPE
    );
    assert_eq!(
        EIP712_TRANSACTION_TYPE_HASH,
        sol_types::Transaction::eip712_type_hash(&sol_types::Transaction {
            call: Default::default(),
            uniquenessKind: 0,
            uniqueness: 0,
            maxPriorityFeeBips: 0,
            maxFee: 0,
            gasLimit: Vec::new(),
            feeToken: Vec::new(),
            feeSponsorship: Vec::new(),
            runtimeVersion: 0,
        })
        .0
    );
    assert_eq!(
        EIP712_DOMAIN_TYPE,
        "EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)"
    );
    // Written out: the strings are protocol.
    assert_eq!(
        EIP712_TRANSACTION_TYPE,
        "Transaction(bytes call,uint8 uniquenessKind,uint64 uniqueness,uint64 maxPriorityFeeBips,\
         uint128 maxFee,uint64[] gasLimit,bytes32[] feeToken,bytes32[] feeSponsorship,\
         uint32 runtimeVersion)"
    );
}

/// The salt is the runtime commitment, `SHA-256` of its preimage (computed independently).
#[test]
fn salt_is_the_runtime_commitment() {
    assert_eq!(hex::encode(commitment().as_bytes()), SALT);
}

/// The digest of the fixture, all fields set and then every `Option` `None`, is the one
/// `alloy-sol-types` computes; the first is pinned as a known answer.
#[test]
fn digest_matches_alloy_sol_types() {
    let commitment = commitment();
    let uniqueness = UniquenessData::Generation(7);
    let digest = eip712_digest(
        &call_bytes(),
        &uniqueness,
        &details(),
        CHAIN_ID,
        &commitment,
    );
    assert_eq!(
        digest,
        sol_digest(&call_bytes(), uniqueness, &details(), CHAIN_ID, &commitment)
    );
    assert_eq!(hex::encode(digest), DIGEST);
    assert_eq!(hex::encode(call_bytes()), CALL_HEX);

    for uniqueness in [
        UniquenessData::Nonce(0),
        UniquenessData::Generation(u64::MAX),
        UniquenessData::Window(3),
    ] {
        for details in [details(), bare_details()] {
            assert_eq!(
                eip712_digest(&call_bytes(), &uniqueness, &details, CHAIN_ID, &commitment),
                sol_digest(&call_bytes(), uniqueness, &details, CHAIN_ID, &commitment)
            );
        }
    }
}

/// The JSON document an SDK passes to `eth_signTypedData_v4`, written out by hand: the digest is
/// `alloy-dyn-abi`'s signing hash of it (numbers as decimal strings, `call` as `0x…`).
fn typed_data_json(chain_id: &str, salt: &str, message: &str) -> alloy_dyn_abi::eip712::TypedData {
    let json = format!(
        r#"{{
  "types": {{
    "EIP712Domain": [
      {{"name": "name", "type": "string"}},
      {{"name": "version", "type": "string"}},
      {{"name": "chainId", "type": "uint256"}},
      {{"name": "salt", "type": "bytes32"}}
    ],
    "Transaction": [
      {{"name": "call", "type": "bytes"}},
      {{"name": "uniquenessKind", "type": "uint8"}},
      {{"name": "uniqueness", "type": "uint64"}},
      {{"name": "maxPriorityFeeBips", "type": "uint64"}},
      {{"name": "maxFee", "type": "uint128"}},
      {{"name": "gasLimit", "type": "uint64[]"}},
      {{"name": "feeToken", "type": "bytes32[]"}},
      {{"name": "feeSponsorship", "type": "bytes32[]"}},
      {{"name": "runtimeVersion", "type": "uint32"}}
    ]
  }},
  "primaryType": "Transaction",
  "domain": {{"name": "Selendra", "version": "1", "chainId": "{chain_id}", "salt": "0x{salt}"}},
  "message": {message}
}}"#
    );
    serde_json::from_str(&json).unwrap()
}

#[test]
fn digest_matches_alloy_dyn_abi_json() {
    let commitment = commitment();
    // Every field set: `maxFee` is `2^100 + 7`, the gas limit `[500000, 2^40]`.
    let typed = typed_data_json(
        "1961",
        SALT,
        &format!(
            r#"{{
  "call": "0x{CALL_HEX}",
  "uniquenessKind": 1,
  "uniqueness": "7",
  "maxPriorityFeeBips": "250",
  "maxFee": "1267650600228229401496703205383",
  "gasLimit": ["500000", "1099511627776"],
  "feeToken": ["0x{}"],
  "feeSponsorship": ["0x{}"],
  "runtimeVersion": 1
}}"#,
            "11".repeat(32),
            "22".repeat(32)
        ),
    );
    assert_eq!(hex::encode(typed.eip712_signing_hash().unwrap().0), DIGEST);
    let uniqueness = UniquenessData::Generation(7);
    assert_eq!(
        typed.eip712_signing_hash().unwrap().0,
        eip712_digest(
            &call_bytes(),
            &uniqueness,
            &details(),
            CHAIN_ID,
            &commitment
        )
    );

    // Every `Option` `None`: empty arrays.
    let typed = typed_data_json(
        "1961",
        SALT,
        &format!(
            r#"{{
  "call": "0x{CALL_HEX}",
  "uniquenessKind": 0,
  "uniqueness": "0",
  "maxPriorityFeeBips": "250",
  "maxFee": "1267650600228229401496703205383",
  "gasLimit": [],
  "feeToken": [],
  "feeSponsorship": [],
  "runtimeVersion": 1
}}"#
        ),
    );
    assert_eq!(
        typed.eip712_signing_hash().unwrap().0,
        eip712_digest(
            &call_bytes(),
            &UniquenessData::Nonce(0),
            &bare_details(),
            CHAIN_ID,
            &commitment
        )
    );
}

/// Whatever the fields, the digest is `alloy-sol-types`'.
#[proptest]
fn digest_equals_alloy_sol_types_for_any_fields(
    call: Vec<u8>,
    kind: u8,
    value: u64,
    bips: u64,
    max_fee: u128,
    gas_limit: Option<[u64; 2]>,
    fee_token: Option<[u8; 32]>,
    fee_sponsorship: Option<[u8; 32]>,
    runtime_version: u32,
    chain_id: u64,
    schema: [u8; 32],
) {
    let uniqueness = match kind % 3 {
        0 => UniquenessData::Nonce(value),
        1 => UniquenessData::Generation(value),
        _ => UniquenessData::Window(value),
    };
    let details = TxDetails::<TestSpec> {
        max_priority_fee_bips: PriorityFeeBips(bips),
        max_fee: Amount::new(max_fee),
        gas_limit: gas_limit.map(GasUnit::from),
        fee_token: fee_token.map(TokenId::new),
        fee_sponsorship: fee_sponsorship.map(SponsorshipId::new),
        runtime_version,
    };
    let commitment = RuntimeCommitment::new(chain_id, runtime_version, &schema);
    assert_eq!(
        eip712_digest(&call, &uniqueness, &details, chain_id, &commitment),
        sol_digest(&call, uniqueness, &details, chain_id, &commitment)
    );
}

/// `None` and `Some` of zero never hash alike (an option is an array), nor do the uniqueness
/// kinds with the same value, nor does any single field change leave the digest unchanged.
#[test]
fn every_field_changes_the_digest() {
    let commitment = commitment();
    let base = eip712_digest(
        &call_bytes(),
        &UniquenessData::Nonce(0),
        &bare_details(),
        CHAIN_ID,
        &commitment,
    );
    let digest = |details: TxDetails<TestSpec>| {
        eip712_digest(
            &call_bytes(),
            &UniquenessData::Nonce(0),
            &details,
            CHAIN_ID,
            &commitment,
        )
    };
    let variants = [
        TxDetails {
            gas_limit: Some(GasUnit::from([0, 0])),
            ..bare_details()
        },
        TxDetails {
            fee_token: Some(TokenId::new([0; 32])),
            ..bare_details()
        },
        TxDetails {
            fee_sponsorship: Some(SponsorshipId::new([0; 32])),
            ..bare_details()
        },
        TxDetails {
            max_priority_fee_bips: PriorityFeeBips(1),
            ..bare_details()
        },
        TxDetails {
            max_fee: Amount::new(details().max_fee.get() + 1),
            ..bare_details()
        },
        TxDetails {
            runtime_version: 2,
            ..bare_details()
        },
    ];
    let mut digests = vec![base];
    digests.extend(variants.map(digest));
    // Another token or sponsorship, another gas dimension.
    digests.push(digest(TxDetails {
        gas_limit: Some(GasUnit::from([0, 1])),
        ..bare_details()
    }));
    digests.push(digest(TxDetails {
        fee_token: Some(TokenId::new([1; 32])),
        ..bare_details()
    }));
    // The uniqueness kind and value, the call, the chain ID and the commitment.
    for uniqueness in [
        UniquenessData::Generation(0),
        UniquenessData::Window(0),
        UniquenessData::Nonce(1),
    ] {
        digests.push(eip712_digest(
            &call_bytes(),
            &uniqueness,
            &bare_details(),
            CHAIN_ID,
            &commitment,
        ));
    }
    digests.push(eip712_digest(
        &[],
        &UniquenessData::Nonce(0),
        &bare_details(),
        CHAIN_ID,
        &commitment,
    ));
    digests.push(eip712_digest(
        &call_bytes(),
        &UniquenessData::Nonce(0),
        &bare_details(),
        CHAIN_ID + 1,
        &commitment,
    ));
    digests.push(eip712_digest(
        &call_bytes(),
        &UniquenessData::Nonce(0),
        &bare_details(),
        CHAIN_ID,
        &RuntimeCommitment::new(CHAIN_ID, 1, &[0x33; 32]),
    ));
    let mut sorted = digests.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), digests.len());
}

/// E4's constants bound the work: the digest makes exactly `EIP712_DIGEST_HASHES` keccak-256
/// calls, over at most `call.len() + EIP712_DIGEST_FIXED_BYTES` bytes, and exactly that many
/// when every `Option` is set and the version has ten digits.
#[test]
fn digest_work_is_bounded_by_the_constants() {
    let commitment = commitment();
    let max = TxDetails::<TestSpec> {
        runtime_version: u32::MAX,
        ..details()
    };
    for (details, tight) in [
        (max, true),
        (details(), false),
        (bare_details(), false),
        (
            TxDetails {
                gas_limit: Some(GasUnit::from([1, 2])),
                ..bare_details()
            },
            false,
        ),
    ] {
        for len in [0usize, 1, 31, 32, 33, 1000] {
            let call = vec![0xab; len];
            let (mut calls, mut bytes) = (0u64, 0u64);
            let counted = digest_with(
                &mut |input: &[u8]| {
                    calls += 1;
                    bytes += u64::try_from(input.len()).unwrap();
                    keccak256(input).0
                },
                &call,
                &UniquenessData::Window(5),
                &details,
                CHAIN_ID,
                &commitment,
            );
            assert_eq!(
                counted,
                eip712_digest(
                    &call,
                    &UniquenessData::Window(5),
                    &details,
                    CHAIN_ID,
                    &commitment
                )
            );
            assert_eq!(calls, EIP712_DIGEST_HASHES);
            let bound = u64::try_from(len).unwrap() + EIP712_DIGEST_FIXED_BYTES;
            assert!(bytes <= bound, "{bytes} > {bound}");
            if tight {
                assert_eq!(bytes, bound);
            }
        }
    }
    assert_eq!(EIP712_DIGEST_HASHES, 8);
    assert_eq!(EIP712_DIGEST_FIXED_BYTES, 684);
}

// -------------------------------------------------------------------------------------------
// The wire form

/// The signature is 65 bytes in borsh (no length) and `0x` + 130 hex digits in JSON; the
/// transaction is its fields in order, nothing after; unknown JSON fields are rejected.
#[test]
fn wire_forms() {
    let mut bytes = [0u8; 65];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from(i).unwrap();
    }
    let signature = Eip712Signature::new(bytes);
    assert_eq!(borsh::to_vec(&signature).unwrap(), bytes);
    assert_eq!(
        borsh::from_slice::<Eip712Signature>(&bytes).unwrap(),
        signature
    );
    assert!(borsh::from_slice::<Eip712Signature>(&bytes[..64]).is_err());
    let json = serde_json::to_string(&signature).unwrap();
    assert_eq!(json, format!("\"0x{}\"", hex::encode(bytes)));
    assert_eq!(json.len(), 2 + 2 + 130);
    assert_eq!(
        serde_json::from_str::<Eip712Signature>(&json).unwrap(),
        signature
    );
    assert!(
        serde_json::from_str::<Eip712Signature>(&format!("\"0x{}\"", "00".repeat(64))).is_err()
    );
    assert_eq!(signature.to_bytes(), bytes);

    let tx = Tx {
        signature,
        runtime_call: call(),
        uniqueness: UniquenessData::Generation(7),
        details: details(),
    };
    let encoded = borsh::to_vec(&tx).unwrap();
    let mut expected = bytes.to_vec();
    expected.extend(borsh::to_vec(&call()).unwrap());
    expected.extend(borsh::to_vec(&UniquenessData::Generation(7)).unwrap());
    expected.extend(borsh::to_vec(&details()).unwrap());
    assert_eq!(encoded, expected);
    assert_eq!(borsh::from_slice::<Tx>(&encoded).unwrap(), tx);
    // The call's bytes are where `call_bytes` says, in the encoding the transaction came from.
    assert_eq!(tx.call_bytes(&encoded), Some(&call_bytes()[..]));
    assert_eq!(tx.call_bytes(&encoded[..10]), None);
    let json = serde_json::to_value(&tx).unwrap();
    assert_eq!(serde_json::from_value::<Tx>(json.clone()).unwrap(), tx);
    let mut extra = json;
    extra["address_override"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Tx>(extra).is_err());
    // The envelope: tag 2 and the encoding.
    let input = tx.to_envelope().unwrap();
    assert_eq!(input.kind(), AuthenticatorKind::Eip712);
    assert_eq!(input.raw_tx().as_bytes(), encoded);
    assert_eq!(input.to_bytes()[0], 2);
}

// -------------------------------------------------------------------------------------------
// The authenticator (signing needs `native`)

#[cfg(feature = "native")]
mod authenticating {
    use selendra_interface::Bytes;
    use selendra_interface::common::HexHash;
    use selendra_interface::crypto::PublicKey as _;
    use selendra_interface::stf::FullyBakedTx;
    use selendra_primitives::crypto::{
        EthereumPrivateKey, EvmCryptoSpec, count_ethereum_address_derivations,
    };
    use selendra_primitives::{EthereumAddress, MultiAddressEvm};
    use sha2::Digest;

    use super::super::tests::{Auth, GRACE, Versions, baked, fatal, gas_used, state, state_with};
    use super::*;
    use crate::capabilities::{
        AuthenticationError, AuthenticationOutput, BatchFromUnregisteredSequencer, FatalError,
        TransactionAuthenticator, UnregisteredAuthenticationError,
    };
    use crate::test_utils::{DistinctCostSpec, TestStorage, TestUser};
    use crate::transaction::UnsignedTransaction;
    use crate::{AccountAddress, Credential, GasArray, Spec};
    use selendra_state::metered::Metered;

    /// The key of the web3.js documentation's examples: its address is
    /// `0x2c7536E3605D9C16a7a3D7b1898e529396a65c23`.
    const KEY: [u8; 32] = [
        0x4c, 0x08, 0x83, 0xa6, 0x91, 0x02, 0x93, 0x7d, 0x62, 0x31, 0x47, 0x1b, 0x5d, 0xbb, 0x62,
        0x04, 0xfe, 0x51, 0x29, 0x61, 0x70, 0x82, 0x79, 0x2a, 0xe4, 0x68, 0xd0, 0x1a, 0x3f, 0x36,
        0x23, 0x18,
    ];

    /// The fixture signed with [`KEY`] on chain 1961 for version 1 (`Generation(7)`, all fields
    /// set): the 65 bytes `eth_signTypedData_v4` returns for [`DIGEST`] (RFC 6979, low-S, `v`
    /// 27 or 28), computed independently with a pure-Python RFC 6979 and secp256k1 signer
    /// (`python3 -I`: HMAC-SHA-256 nonce, `r ‖ s ‖ 27 + parity` after the low-S flip).
    const SIGNATURE: &str = "a91fff75142879cae773df58a3751d2002f005814973028249c3d895f532abbc2ae0af077abd2cad83e0a8269b3f745123da4620d0d438330a099a5b78c751e21b";

    fn user() -> TestUser<EvmCryptoSpec> {
        TestUser::new(EthereumPrivateKey::from_bytes(KEY).unwrap())
    }

    fn sign_with(
        call: VectorCall,
        uniqueness: UniquenessData,
        details: TxDetails<TestSpec>,
        chain_id: u64,
        schema: &[u8; 32],
    ) -> Tx {
        user()
            .sign_eip712(call, uniqueness, details, chain_id, schema)
            .unwrap()
    }

    /// The fixture, signed.
    fn tx() -> Tx {
        sign_with(
            call(),
            UniquenessData::Generation(7),
            details(),
            CHAIN_ID,
            &SCHEMA_1,
        )
    }

    fn raw(tx: &Tx) -> Vec<u8> {
        borsh::to_vec(tx).unwrap()
    }

    fn authenticate<Sp: Spec<Storage = TestStorage, Gas = crate::GasUnit<2>>>(
        tx: &FullyBakedTx,
        state: &mut crate::PreExecWorkingSet<Sp>,
    ) -> Result<AuthenticationOutput<Sp, VectorCall>, AuthenticationError> {
        SelendraAuthenticator::<Sp, VectorRuntime, Versions>::authenticate(tx, CHAIN_ID, state)
    }

    fn eth_address() -> EthereumAddress {
        "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"
            .parse()
            .unwrap()
    }

    /// The vector: the key signs the pinned digest, the signature is what MetaMask returns for
    /// it, and the transaction authenticates to the key's credential and its `0x…` account, the
    /// one a native tag-1 transaction of the same key has.
    #[test]
    fn metamask_vector() {
        let tx = tx();
        let signature = tx.signature.to_bytes();
        assert_eq!(hex::encode(signature), SIGNATURE);
        assert!(matches!(signature[64], 27 | 28));
        // Deterministic: signing again gives the same bytes.
        assert_eq!(self::tx().signature, tx.signature);
        // The digest signed is the independent one.
        assert_eq!(
            user()
                .sign_eip712_digest(&hex::decode(DIGEST).unwrap().try_into().unwrap())
                .unwrap(),
            tx.signature
        );

        let envelope = TestUser::<EvmCryptoSpec>::bake_eip712(&tx).unwrap();
        assert_eq!(envelope.data()[0], 2);
        let mut state = state(GRACE);
        let output = authenticate::<TestSpec>(&envelope, &mut state).unwrap();
        assert_eq!(
            output.auth_data.credential(),
            &Credential::Secp256k1(user().pub_key())
        );
        assert_eq!(
            output.auth_data.credential_id(),
            &user().pub_key().credential_id()
        );
        let account = MultiAddressEvm::Vm(eth_address());
        assert_eq!(output.auth_data.default_address(), &account);
        assert_eq!(user().address::<TestSpec>(), account);
        assert_eq!(output.auth_data.address_override(), None);

        // The native tag-1 transaction of the same key is the same account.
        let unsigned = UnsignedTransaction::<VectorRuntime, TestSpec>::new(
            call(),
            UniquenessData::Nonce(0),
            details(),
            None,
        );
        let native = user().sign(unsigned, CHAIN_ID, &SCHEMA_1).unwrap();
        let native = TestUser::<EvmCryptoSpec>::bake(&native).unwrap();
        let native = Auth::authenticate(&native, CHAIN_ID, &mut self::state(GRACE)).unwrap();
        assert_eq!(native.auth_data.default_address(), &account);
        assert_eq!(native.auth_data.credential(), output.auth_data.credential());
        assert_eq!(
            <TestSpec as Spec>::Address::default_for(output.auth_data.credential()),
            account
        );
    }

    /// The output: the envelope's SHA-256 is the transaction hash, the digest is the
    /// non-malleable hash, and the uniqueness, details (the fee token and sponsorship included)
    /// and call are as signed. The signer's address is derived once, and nothing is poisoned.
    #[test]
    fn output() {
        let tx = tx();
        let envelope = TestUser::<EvmCryptoSpec>::bake_eip712(&tx).unwrap();
        let mut state = state(GRACE);
        let (derivations, output) = count_ethereum_address_derivations(|| {
            authenticate::<TestSpec>(&envelope, &mut state).unwrap()
        });
        assert_eq!(derivations, 1);
        let sha: [u8; 32] = sha2::Sha256::digest(envelope.data()).into();
        assert_eq!(output.auth_data.tx_hash(), &HexHash::new(sha));
        assert_eq!(
            output.auth_data.non_malleable_hash(),
            &HexHash::new(hex::decode(DIGEST).unwrap().try_into().unwrap())
        );
        assert_eq!(output.auth_data.uniqueness(), UniquenessData::Generation(7));
        assert_eq!(output.tx.0, details());
        assert_eq!(output.call, call());
        assert!(!state.metered_view().is_poisoned());
        // The node's own paths agree.
        assert_eq!(Auth::compute_tx_hash(&envelope), HexHash::new(sha));
        assert_eq!(Auth::decode_serialized_tx(&envelope).unwrap(), call());
        // Another version's accepted at height 15 and the commitment is its own: version 2 is
        // signed with its schema hash and authenticates to the same key.
        let v2 = sign_with(
            call(),
            UniquenessData::Nonce(1),
            TxDetails {
                runtime_version: 2,
                ..bare_details()
            },
            CHAIN_ID,
            &super::super::tests::SCHEMA_2,
        );
        let output = authenticate::<TestSpec>(
            &TestUser::<EvmCryptoSpec>::bake_eip712(&v2).unwrap(),
            &mut self::state(GRACE),
        )
        .unwrap();
        assert_eq!(
            output.auth_data.credential(),
            &Credential::Secp256k1(user().pub_key())
        );
        assert_eq!(output.tx.0.fee_token, None);
        assert_eq!(output.tx.0.gas_limit, None);
    }

    /// Each stage's charge under `DistinctCostSpec` (every cost a distinct prime per dimension),
    /// computed independently from the formulas and the lengths (`python3 -I`): the envelope's
    /// SHA-256 of 211 bytes (`hash_per_byte·211`, then `hash_update`), E2 (`decode_per_byte·206`),
    /// E4 (`8·hash_update + hash_per_byte·(21 + 684)`: the call is 21 bytes) and E5
    /// (`sig_verify.secp256k1 + 2·pubkey_decode.secp256k1`).
    const CHARGES: [[u64; 2]; 5] = [
        [2321, 2743],
        [5, 7],
        [9682, 10918],
        [7795, 9221],
        [333, 345],
    ];

    fn sum(charges: &[[u64; 2]]) -> [u64; 2] {
        charges.iter().fold([0, 0], |total, charge| {
            [total[0] + charge[0], total[1] + charge[1]]
        })
    }

    fn envelope() -> FullyBakedTx {
        TestUser::<EvmCryptoSpec>::bake_eip712(&tx()).unwrap()
    }

    /// The known answer of every stage, and a budget of exactly that succeeds.
    #[test]
    fn gas_known_answer() {
        assert_eq!(raw(&tx()).len(), 206);
        assert_eq!(envelope().data().len(), 211);
        let total = sum(&CHARGES);
        let mut state = state_with::<DistinctCostSpec>(GRACE, total);
        authenticate::<DistinctCostSpec>(&envelope(), &mut state).unwrap();
        assert_eq!(gas_used(&state), total);
        assert!(!state.metered_view().is_poisoned());
        // The constants are the schedule's: E4's fixed part is 8 hash updates.
        let schedule = DistinctCostSpec::GAS_SCHEDULE;
        assert_eq!(
            *schedule
                .state
                .hash_update
                .checked_scalar_product(EIP712_DIGEST_HASHES)
                .unwrap()
                .as_ref(),
            [40, 56]
        );
    }

    /// Out of gas at each charge is `OutOfGas`: the gas used is exactly the charges before it, the
    /// phase is poisoned and no key was derived. (That E4's digest is not computed when its charge
    /// is refused follows from the order in `authenticate_eip712`; this test does not count it.)
    #[test]
    fn out_of_gas_at_every_stage() {
        for refused in 0..CHARGES.len() {
            let before = sum(&CHARGES[..refused]);
            let charge = CHARGES[refused];
            let budget = [before[0] + charge[0] - 1, before[1] + charge[1] - 1];
            let mut state = state_with::<DistinctCostSpec>(GRACE, budget);
            let (derivations, result) = count_ethereum_address_derivations(|| {
                authenticate::<DistinctCostSpec>(&envelope(), &mut state)
            });
            assert!(
                matches!(result, Err(AuthenticationError::OutOfGas(_))),
                "charge {refused}: {result:?}"
            );
            assert_eq!(gas_used(&state), before, "charge {refused}");
            assert!(state.metered_view().is_poisoned());
            assert_eq!(derivations, 0);
        }
    }

    /// Whatever the call's length, E4's charge is `8·hash_update + hash_per_byte·(c + 684)`:
    /// a longer call is charged more, before the digest.
    #[test]
    fn digest_charge_grows_with_the_call() {
        for len in [0usize, 100, 5_000] {
            let tx = sign_with(
                VectorCall::Data(vec![7; len]),
                UniquenessData::Nonce(0),
                bare_details(),
                CHAIN_ID,
                &SCHEMA_1,
            );
            let c = u64::try_from(call_len(&tx)).unwrap();
            let n = u64::try_from(raw(&tx).len()).unwrap();
            let envelope = TestUser::<EvmCryptoSpec>::bake_eip712(&tx).unwrap();
            let mut state = state_with::<DistinctCostSpec>(GRACE, [u64::MAX; 2]);
            authenticate::<DistinctCostSpec>(&envelope, &mut state).unwrap();
            let expected = sum(&[
                [11 * (n + 5), 13 * (n + 5)],
                [5, 7],
                [47 * n, 53 * n],
                [40 + 11 * (c + 684), 56 + 13 * (c + 684)],
                [333, 345],
            ]);
            assert_eq!(gas_used(&state), expected, "{len}");
        }
    }

    /// The call's encoded length.
    fn call_len(tx: &Tx) -> usize {
        borsh::to_vec(&tx.runtime_call).unwrap().len()
    }

    #[test]
    fn trailing_bytes_and_truncation_are_refused() {
        let raw = raw(&tx());
        let mut longer = raw.clone();
        longer.push(0);
        for bad in [
            longer,
            raw[..raw.len() - 1].to_vec(),
            raw[..10].to_vec(),
            Vec::new(),
        ] {
            let mut state = state(GRACE);
            let result = authenticate::<TestSpec>(&baked(2, &bad), &mut state);
            assert!(
                matches!(fatal(result), FatalError::DeserializationFailed(_)),
                "{}",
                bad.len()
            );
        }
    }

    /// A version the table does not know, or accepts at another height, is
    /// `InvalidRuntimeVersion`, after the hash and the decode and before E4's charge.
    #[test]
    fn runtime_version_is_checked_before_the_digest_is_charged() {
        let unknown = sign_with(
            call(),
            UniquenessData::Nonce(0),
            TxDetails {
                runtime_version: 3,
                ..details()
            },
            CHAIN_ID,
            &SCHEMA_1,
        );
        // Version 1 is accepted until height 20, version 2 from 10.
        let tx = tx();
        for (tx, height, expected, got) in [(&unknown, GRACE, 2, 3), (&tx, 25, 2, 1)] {
            let envelope = TestUser::<EvmCryptoSpec>::bake_eip712(tx).unwrap();
            let mut state = state_with::<DistinctCostSpec>(height, [u64::MAX; 2]);
            let result = authenticate::<DistinctCostSpec>(&envelope, &mut state);
            let Err(AuthenticationError::FatalError(error, _)) = result else {
                panic!("{result:?}");
            };
            assert_eq!(error, FatalError::InvalidRuntimeVersion { expected, got });
            assert_eq!(gas_used(&state), sum(&CHARGES[..3]));
            assert!(!state.metered_view().is_poisoned());
        }
    }

    /// secp256k1's group order, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    /// `N - s`, big-endian.
    fn negate(s: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = i16::from(N[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(d < 0);
            if d < 0 {
                d += 256;
            }
            out[i] = u8::try_from(d).unwrap();
        }
        out
    }

    /// A bad `v` (not 27 or 28), a high `s` (the other valid signature of the same message), a
    /// zero `r` and a zero `s` are `SigVerificationFailed`, after E5's charge. The same signature
    /// with `v` 27 or 28 instead of the right one authenticates (to another key).
    #[test]
    fn bad_signatures_are_refused() {
        let good = raw(&tx());
        assert!(matches!(good[64], 27 | 28));
        let high_s = negate(&good[32..64]);
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        for v in [0u8, 1, 26, 29, 255] {
            let mut bad = good.clone();
            bad[64] = v;
            cases.push(("v", bad));
        }
        let mut bad = good.clone();
        bad[32..64].copy_from_slice(&high_s);
        cases.push(("high s", bad));
        let mut bad = good.clone();
        bad[0..32].fill(0);
        cases.push(("r = 0", bad));
        let mut bad = good.clone();
        bad[32..64].fill(0);
        cases.push(("s = 0", bad));
        let mut bad = good.clone();
        bad[0..32].copy_from_slice(&N);
        cases.push(("r = n", bad));
        let mut bad = good.clone();
        bad[32..64].copy_from_slice(&[0xff; 32]);
        cases.push(("s out of range", bad));
        for (what, bad) in cases {
            let mut state = state_with::<DistinctCostSpec>(GRACE, [u64::MAX; 2]);
            let result = authenticate::<DistinctCostSpec>(&baked(2, &bad), &mut state);
            let Err(AuthenticationError::FatalError(error, _)) = result else {
                panic!("{what}: {result:?}");
            };
            assert!(
                matches!(error, FatalError::SigVerificationFailed(_)),
                "{what}: {error:?}"
            );
            assert_eq!(gas_used(&state), sum(&CHARGES), "{what}");
        }
        // The other parity is a valid signature of another key (Ethereum's semantics).
        let mut other = good.clone();
        other[64] = 55 - good[64];
        let output = authenticate::<TestSpec>(&baked(2, &other), &mut state(GRACE));
        match output {
            Ok(output) => assert_ne!(
                output.auth_data.credential(),
                &Credential::Secp256k1(user().pub_key())
            ),
            Err(AuthenticationError::FatalError(FatalError::SigVerificationFailed(_), _)) => {}
            other => panic!("{other:?}"),
        }
    }

    /// M7: a signature made for another domain or over other fields is not an error: it
    /// recovers another key, so another account, which then fails for its own reasons.
    #[test]
    fn another_domain_recovers_another_key() {
        let signer = Credential::Secp256k1(user().pub_key());
        let good = tx();
        let mut others: Vec<Tx> = Vec::new();
        // Signed for another chain ID.
        others.push(sign_with(
            call(),
            UniquenessData::Generation(7),
            details(),
            CHAIN_ID + 1,
            &SCHEMA_1,
        ));
        // Signed for another schema hash (another commitment) of the same version.
        others.push(sign_with(
            call(),
            UniquenessData::Generation(7),
            details(),
            CHAIN_ID,
            &[0x44; 32],
        ));
        // Signed for version 2 (its schema hash) but naming version 1.
        let mut tx = sign_with(
            call(),
            UniquenessData::Generation(7),
            TxDetails {
                runtime_version: 2,
                ..details()
            },
            CHAIN_ID,
            &super::super::tests::SCHEMA_2,
        );
        tx.details.runtime_version = 1;
        others.push(tx);
        // A field changed after signing.
        let mut tx = good.clone();
        tx.details.max_fee = Amount::new(1);
        others.push(tx);
        let mut tx = good.clone();
        tx.details.fee_sponsorship = None;
        others.push(tx);
        let mut tx = good.clone();
        tx.details.fee_token = Some(TokenId::new([0x12; 32]));
        others.push(tx);
        let mut tx = good.clone();
        tx.uniqueness = UniquenessData::Window(7);
        others.push(tx);
        let mut tx = good.clone();
        tx.runtime_call = VectorCall::Ping(1);
        others.push(tx);

        let mut recovered = Vec::new();
        for other in &others {
            let envelope = TestUser::<EvmCryptoSpec>::bake_eip712(other).unwrap();
            let output = authenticate::<TestSpec>(&envelope, &mut state(GRACE)).unwrap();
            assert_ne!(output.auth_data.credential(), &signer);
            assert_ne!(
                output.auth_data.default_address(),
                &MultiAddressEvm::Vm(eth_address())
            );
            recovered.push(output.auth_data.credential().clone());
        }
        // Each is its own key.
        recovered.sort_by_key(|credential| format!("{credential:?}"));
        recovered.dedup();
        assert_eq!(recovered.len(), others.len());
        // And the unchanged one is the signer.
        let output = authenticate::<TestSpec>(
            &TestUser::<EvmCryptoSpec>::bake_eip712(&good).unwrap(),
            &mut state(GRACE),
        )
        .unwrap();
        assert_eq!(output.auth_data.credential(), &signer);
    }

    /// The unregistered path (a forced registration) accepts tag 2 like the native tags, with
    /// the same output; `decode_serialized_tx` returns the call; the envelope reader and the
    /// borsh decoder both accept tag 2.
    #[test]
    fn paths() {
        let envelope = envelope();
        let direct = authenticate::<TestSpec>(&envelope, &mut state(GRACE)).unwrap();
        let batch = BatchFromUnregisteredSequencer {
            tx: envelope.clone(),
            id: [0; 32],
        };
        let mut unregistered_state = state(GRACE);
        let unregistered =
            Auth::authenticate_unregistered(&batch, CHAIN_ID, &mut unregistered_state).unwrap();
        assert_eq!(unregistered, direct);
        assert!(matches!(
            Auth::authenticate_unregistered(
                &BatchFromUnregisteredSequencer {
                    tx: FullyBakedTx::new(Bytes::from(vec![3, 0, 0, 0, 0])).unwrap(),
                    id: [0; 32]
                },
                CHAIN_ID,
                &mut state(GRACE)
            ),
            Err(UnregisteredAuthenticationError::InvalidAuthenticationDiscriminant)
        ));
        assert_eq!(Auth::decode_serialized_tx(&envelope).unwrap(), call());
        let parsed = Envelope::parse(envelope.data()).unwrap();
        assert_eq!(parsed.kind(), AuthenticatorKind::Eip712);
        let input = borsh::from_slice::<AuthenticatorInput>(envelope.data()).unwrap();
        assert_eq!(input.kind(), AuthenticatorKind::Eip712);
        assert_eq!(input.raw_tx().as_bytes(), parsed.raw_tx());
        assert_eq!(input.to_fully_baked_tx(), envelope);
        // The same bytes under another tag are another transaction: not an EIP-712 one.
        for tag in [0u8, 1] {
            let result = authenticate::<TestSpec>(&baked(tag, parsed.raw_tx()), &mut state(GRACE));
            assert!(matches!(result, Err(AuthenticationError::FatalError(..))));
        }
        assert_ne!(
            Auth::compute_tx_hash(&baked(0, parsed.raw_tx())),
            Auth::compute_tx_hash(&envelope)
        );
    }
}
