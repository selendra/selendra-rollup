//! revm runs in every configuration Selendra checks (native, the guest configuration
//! `--no-default-features`, 32-bit): a contract is deployed and called, every precompile of the
//! Prague fork answers a known vector, and `Osaka` maps to a spec revm accepts. The point is that
//! each backend exists in both builds and gives the right answer: the KZG point evaluation
//! (`0x0a`) in particular must run, not behave like an empty account.

use alloy_primitives::{Address, Bytes, TxKind, U256, address, hex};
use revm::context::{BlockEnv, CfgEnv, Context, ContextTr, Journal, TxEnv};
use revm::context_interface::result::{ExecutionResult, Output};
use revm::database::{CacheDB, EmptyDB, InMemoryDB};
use revm::primitives::hardfork::SpecId;
use revm::{ExecuteCommitEvm, MainBuilder, MainContext, MainnetEvm};
use selendra_evm::EvmFork;

type Ctx = Context<BlockEnv, TxEnv, CfgEnv, InMemoryDB, Journal<InMemoryDB>, ()>;

const CALLER: Address = address!("0x1000000000000000000000000000000000000001");

/// An EVM at `spec` over an empty in-memory database (revm's `CacheDB<EmptyDB>`, which builds
/// without `std`).
fn evm(spec: SpecId) -> MainnetEvm<Ctx> {
    Context::mainnet()
        .with_db(CacheDB::new(EmptyDB::new()))
        .modify_cfg_chained(|cfg| cfg.set_spec_and_mainnet_gas_params(spec))
        .build_mainnet()
}

fn tx(kind: TxKind, data: Bytes, nonce: u64) -> TxEnv {
    TxEnv::builder()
        .caller(CALLER)
        .kind(kind)
        .data(data)
        .nonce(nonce)
        .gas_price(0)
        .gas_limit(5_000_000)
        .build_fill()
}

/// Runs a call and returns its output, asserting it succeeded. The caller's nonce is the
/// number of transactions the EVM has run before, which the database says.
fn run(evm: &mut MainnetEvm<Ctx>, to: Address, input: &[u8]) -> Bytes {
    let nonce = evm
        .ctx
        .db_mut()
        .cache
        .accounts
        .get(&CALLER)
        .map_or(0, |account| account.info.nonce);
    let result = evm
        .transact_commit(tx(TxKind::Call(to), Bytes::copy_from_slice(input), nonce))
        .expect("the transaction is valid");
    assert!(result.is_success(), "{to}: {result:?}");
    result.into_output().expect("a success has an output")
}

/// The runtime code of the test contract: stores 42 in slot 0, returns 42 as a word.
/// `PUSH1 42 PUSH1 0 SSTORE PUSH1 42 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`.
const RUNTIME: [u8; 15] = hex!("602a600055602a60005260206000f3");

/// The init code that returns [`RUNTIME`]: `PUSH1 15 PUSH1 12 PUSH1 0 CODECOPY PUSH1 15
/// PUSH1 0 RETURN`, then the runtime.
fn init_code() -> Vec<u8> {
    let mut code = hex!("600f600c600039600f6000f3").to_vec();
    code.extend_from_slice(&RUNTIME);
    code
}

fn word(value: u64) -> [u8; 32] {
    U256::from(value).to_be_bytes::<32>()
}

/// Deploys the test contract at `spec`, calls it and checks the state it changes.
fn deploy_and_call(spec: SpecId) {
    let mut evm = evm(spec);
    let result = evm
        .transact_commit(tx(TxKind::Create, init_code().into(), 0))
        .expect("the deployment is valid");
    let ExecutionResult::Success {
        output: Output::Create(code, Some(created)),
        ..
    } = result
    else {
        panic!("deployment failed: {result:?}");
    };
    assert_eq!(created, CALLER.create(0));
    assert_eq!(code.as_ref(), RUNTIME);

    let output = evm
        .transact_commit(tx(TxKind::Call(created), Bytes::new(), 1))
        .expect("the call is valid");
    assert_eq!(output.output().map(|b| b.as_ref()), Some(&word(42)[..]));
    let stored = evm
        .ctx
        .db_mut()
        .cache
        .accounts
        .get(&created)
        .and_then(|account| account.storage.get(&U256::ZERO).copied());
    assert_eq!(stored, Some(U256::from(42)));
}

#[test]
fn a_contract_is_deployed_called_and_changes_state() {
    deploy_and_call(SpecId::PRAGUE);
}

#[test]
fn the_precompiles_answer_known_vectors() {
    let mut evm = evm(SpecId::PRAGUE);
    let at = |n: u8| {
        let mut bytes = [0u8; 20];
        bytes[19] = n;
        Address::new(bytes)
    };

    // 0x01 ecrecover: the vector of go-ethereum's precompile tests (hash, v = 28, r, s).
    let input = hex!(
        "18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c"
        "000000000000000000000000000000000000000000000000000000000000001c"
        "73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f"
        "eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549"
    );
    assert_eq!(
        run(&mut evm, at(1), &input).as_ref(),
        hex!("000000000000000000000000a94f5374fce5edbc8e2a8697c15331677e6ebf0b")
    );

    // 0x02 sha256("abc"): FIPS 180-2 appendix B.1.
    assert_eq!(
        run(&mut evm, at(2), b"abc").as_ref(),
        hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );

    // 0x03 ripemd160("abc"), left-padded to a word: the RIPEMD-160 paper's test vector.
    assert_eq!(
        run(&mut evm, at(3), b"abc").as_ref(),
        hex!("0000000000000000000000008eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
    );

    // 0x04 identity.
    assert_eq!(run(&mut evm, at(4), b"selendra").as_ref(), b"selendra");

    // 0x05 modexp: EIP-198's example (3^(p - 1) mod p = 1, p the secp256k1 field prime).
    let input = hex!(
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000020"
        "0000000000000000000000000000000000000000000000000000000000000020"
        "03"
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    );
    assert_eq!(run(&mut evm, at(5), &input).as_ref(), word(1));

    // 0x06 bn254 add, 0x07 mul, 0x08 pairing: vectors of revm's own tests (`bn254.rs`), which
    // are go-ethereum's and EIP-196's and EIP-197's.
    let input = hex!(
        "18b18acfb4c2c30276db5411368e7185b311dd124691610c5d3b74034e093dc9"
        "063c909c4720840cb5134cb9f59fa749755796819658d32efc0d288198f37266"
        "07c2b7f58a84bd6145f00c9c2bc0bb1a187f20ff2c92963a88019e7c6a014eed"
        "06614e20c147e940f2d70da3f74c9a17df361706a4485c742bd6788478fa17d7"
    );
    assert_eq!(
        run(&mut evm, at(6), &input).as_ref(),
        hex!(
            "2243525c5efd4b9c3d3c45ac0ca3fe4dd85e830a4ce6b65fa1eeaee202839703"
            "301d1d33be6da8e509df21cc35964723180eed7532537db9ae5e7d48f195c915"
        )
    );
    let input = hex!(
        "2bd3e6d0f3b142924f5ca7b49ce5b9d54c4703d7ae5648e61d02268b1a0a9fb7"
        "21611ce0a6af85915e2f1d70300909ce2e49dfad4a4619c8390cae66cefdb204"
        "00000000000000000000000000000000000000000000000011138ce750fa15c2"
    );
    assert_eq!(
        run(&mut evm, at(7), &input).as_ref(),
        hex!(
            "070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c"
            "031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc"
        )
    );
    let input = hex!(
        "1c76476f4def4bb94541d57ebba1193381ffa7aa76ada664dd31c16024c43f59"
        "3034dd2920f673e204fee2811c678745fc819b55d3e9d294e45c9b03a76aef41"
        "209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7"
        "04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678"
        "2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d"
        "120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550"
        "111e129f1cf1097710d41c4ac70fcdfa5ba2023c6ff1cbeac322de49d1b6df7c"
        "2032c61a830e3c17286de9462bf242fca2883585b93870a73853face6a6bf411"
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
    );
    assert_eq!(run(&mut evm, at(8), &input).as_ref(), word(1));

    // 0x09 blake2f: EIP-152 test vector 5 (12 rounds, "abc"; the output is BLAKE2b-512("abc")).
    let input = hex!(
        "0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f"
        "3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e13"
        "19cde05b61626300000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "000000000300000000000000000000000000000001"
    );
    assert_eq!(
        run(&mut evm, at(9), &input).as_ref(),
        hex!(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );

    // 0x0a KZG point evaluation (EIP-4844): the vector of revm's `kzg_point_evaluation.rs`,
    // from c-kzg-4844's `verify_kzg_proof_case_correct_proof_4_4`. The input starts with the
    // versioned hash, `0x01 ‖ sha256(commitment)[1..]`; the output is FIELD_ELEMENTS_PER_BLOB
    // and BLS_MODULUS, so 64 bytes, never an empty account's empty output.
    let commitment = hex!(
        "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca2"
        "5f26936857bc3a7c2539ea8ec3a952b7"
    );
    // The sha256 precompile, just checked, computes the hash.
    let mut versioned_hash = run(&mut evm, at(2), &commitment).to_vec();
    versioned_hash[0] = 0x01;
    let mut input = versioned_hash;
    input.extend_from_slice(&hex!(
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"
        "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9"
    ));
    input.extend_from_slice(&commitment);
    input.extend_from_slice(&hex!(
        "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc216074"
        "4faf0070725e00b60ad9a026a15b1a8c"
    ));
    assert_eq!(
        run(&mut evm, at(0x0a), &input).as_ref(),
        hex!(
            "0000000000000000000000000000000000000000000000000000000000001000"
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
        )
    );

    // 0x0b BLS12-381 G1ADD (EIP-2537): the generator plus the point at infinity is the
    // generator. The generator is the EIP's (as in revm's `bench/eip2537.rs`, `spec_g1`), each
    // coordinate padded to 64 bytes.
    let generator = hex!(
        "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f"
        "c3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        "0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4"
        "fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
    );
    let mut input = generator.to_vec();
    input.extend_from_slice(&[0; 128]);
    assert_eq!(run(&mut evm, at(0x0b), &input).as_ref(), generator);
}

#[test]
fn osaka_maps_to_a_spec_revm_accepts() {
    assert_eq!(EvmFork::Prague.spec_id(), SpecId::PRAGUE);
    assert_eq!(EvmFork::Osaka.spec_id(), SpecId::OSAKA);
    // An EVM at Osaka runs a contract (P7-04) and a precompile.
    deploy_and_call(EvmFork::Osaka.spec_id());
    let mut evm = evm(EvmFork::Osaka.spec_id());
    assert_eq!(
        run(
            &mut evm,
            address!("0x0000000000000000000000000000000000000004"),
            b"ok"
        )
        .as_ref(),
        b"ok"
    );
}
