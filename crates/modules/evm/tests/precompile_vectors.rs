//! Ethereum's precompiles through the EVM's provider (Phase 7 S8, M6, M7): the BLS12-381 set of
//! EIP-2537 (Prague and Osaka), P256VERIFY of EIP-7951 (Osaka), and modexp's change between the
//! two forks (EIP-7883, EIP-7823).
//!
//! The vectors are from the EIPs repository at one pinned commit (CC0): see
//! `tests/data/precompiles/SOURCE.md` and `scripts/fetch-precompile-vectors.py`. They run through
//! [`run_precompile`], the provider a transaction runs with, so the gas and the halts are the ones
//! a contract sees.
//!
//! `mul_G1` and `mul_G2` are EIP-2537's old scalar-multiplication precompiles, folded into the
//! multi-scalar ones: their vectors are one-pair `MSM` calls at `0x0c` and `0x0e` (the price is
//! the same: a one-pair discount is 1,000 of 1,000).

use selendra_evm::test_utils::{PrecompileRunStatus, run_precompile};
use selendra_evm::{EvmFork, PrecompileSet};
use selendra_primitives::EthereumAddress;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Input")]
    input: String,
    #[serde(rename = "Expected")]
    expected: Option<String>,
    #[serde(rename = "ExpectedError")]
    expected_error: Option<String>,
    #[serde(rename = "Gas")]
    gas: Option<u64>,
}

fn low(n: u16) -> EthereumAddress {
    let mut bytes = [0u8; 20];
    bytes[18..].copy_from_slice(&n.to_be_bytes());
    EthereumAddress::new(bytes)
}

fn vectors(json: &str) -> Vec<Vector> {
    serde_json::from_str(json).unwrap()
}

fn bytes(hex: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(hex).unwrap()
}

/// The addresses of EIP-2537.
const G1_ADD: u16 = 0x0b;
const G1_MSM: u16 = 0x0c;
const G2_ADD: u16 = 0x0d;
const G2_MSM: u16 = 0x0e;
const PAIRING: u16 = 0x0f;
const MAP_FP_TO_G1: u16 = 0x10;
const MAP_FP2_TO_G2: u16 = 0x11;

macro_rules! eip2537 {
    ($file:literal) => {
        vectors(include_str!(concat!(
            "data/precompiles/eip-2537/",
            $file,
            ".json"
        )))
    };
}

/// The number of vectors kept from each file: the "Kept" column of
/// `tests/data/precompiles/SOURCE.md`. A truncated or regenerated data file fails here, by name.
const KEPT: &[(&str, usize)] = &[
    ("add_G1", 9),
    ("fail-add_G1", 7),
    ("add_G2", 9),
    ("fail-add_G2", 7),
    ("msm_G1", 16),
    ("fail-msm_G1", 8),
    ("msm_G2", 16),
    ("fail-msm_G2", 8),
    ("mul_G1", 11),
    ("fail-mul_G1", 8),
    ("mul_G2", 11),
    ("fail-mul_G2", 8),
    ("pairing_check", 15),
    ("fail-pairing_check", 16),
    ("map_fp_to_G1", 5),
    ("fail-map_fp_to_G1", 5),
    ("map_fp2_to_G2", 5),
    ("fail-map_fp2_to_G2", 5),
];

fn kept(file: &str) -> usize {
    KEPT.iter()
        .find(|(name, _)| *name == file)
        .unwrap_or_else(|| panic!("{file}: no expected vector count"))
        .1
}

/// A file of success vectors: output and gas exactly; one gas less is out of gas.
fn check_success(fork: EvmFork, address: u16, file: &str, vectors: Vec<Vector>) {
    assert_eq!(vectors.len(), kept(file), "{file}: vector count");
    for vector in vectors {
        let name = &vector.name;
        let gas = vector.gas.unwrap();
        let input = bytes(&vector.input);
        let run = run_precompile(fork, PrecompileSet::EMPTY, low(address), &input, gas, &[])
            .unwrap_or_else(|| panic!("{file} {name}: {fork:?} has no precompile at {address:#x}"));
        assert_eq!(run.status, PrecompileRunStatus::Success, "{file} {name}");
        assert_eq!(run.gas_used, gas, "{file} {name}");
        assert_eq!(
            run.output,
            bytes(vector.expected.as_deref().unwrap()),
            "{file} {name}"
        );
        // One gas less: out of gas, nothing returned.
        let run = run_precompile(
            fork,
            PrecompileSet::EMPTY,
            low(address),
            &input,
            gas - 1,
            &[],
        )
        .unwrap();
        assert_eq!(run.status, PrecompileRunStatus::OutOfGas, "{file} {name}");
        assert!(run.output.is_empty());
    }
}

/// A file of failure vectors: a halt that spends all the gas and returns nothing.
fn check_failure(fork: EvmFork, address: u16, file: &str, vectors: Vec<Vector>) {
    assert_eq!(vectors.len(), kept(file), "{file}: vector count");
    const LIMIT: u64 = 10_000_000;
    for vector in vectors {
        let name = &vector.name;
        assert!(vector.expected_error.is_some(), "{file} {name}");
        let run = run_precompile(
            fork,
            PrecompileSet::EMPTY,
            low(address),
            &bytes(&vector.input),
            LIMIT,
            &[],
        )
        .unwrap_or_else(|| panic!("{file} {name}: {fork:?} has no precompile at {address:#x}"));
        assert!(
            matches!(
                run.status,
                PrecompileRunStatus::Halt | PrecompileRunStatus::OutOfGas
            ),
            "{file} {name}: {:?}",
            run.status
        );
        assert_eq!(run.gas_used, LIMIT, "{file} {name}");
        assert!(run.output.is_empty(), "{file} {name}");
    }
}

#[test]
fn eip_2537_success_vectors() {
    for fork in [EvmFork::Prague, EvmFork::Osaka] {
        check_success(fork, G1_ADD, "add_G1", eip2537!("add_G1_bls"));
        check_success(fork, G2_ADD, "add_G2", eip2537!("add_G2_bls"));
        check_success(fork, G1_MSM, "msm_G1", eip2537!("msm_G1_bls"));
        check_success(fork, G2_MSM, "msm_G2", eip2537!("msm_G2_bls"));
        check_success(fork, G1_MSM, "mul_G1", eip2537!("mul_G1_bls"));
        check_success(fork, G2_MSM, "mul_G2", eip2537!("mul_G2_bls"));
        check_success(
            fork,
            PAIRING,
            "pairing_check",
            eip2537!("pairing_check_bls"),
        );
        check_success(
            fork,
            MAP_FP_TO_G1,
            "map_fp_to_G1",
            eip2537!("map_fp_to_G1_bls"),
        );
        check_success(
            fork,
            MAP_FP2_TO_G2,
            "map_fp2_to_G2",
            eip2537!("map_fp2_to_G2_bls"),
        );
    }
}

#[test]
fn eip_2537_failure_vectors() {
    for fork in [EvmFork::Prague, EvmFork::Osaka] {
        check_failure(fork, G1_ADD, "fail-add_G1", eip2537!("fail-add_G1_bls"));
        check_failure(fork, G2_ADD, "fail-add_G2", eip2537!("fail-add_G2_bls"));
        check_failure(fork, G1_MSM, "fail-msm_G1", eip2537!("fail-msm_G1_bls"));
        check_failure(fork, G2_MSM, "fail-msm_G2", eip2537!("fail-msm_G2_bls"));
        check_failure(fork, G1_MSM, "fail-mul_G1", eip2537!("fail-mul_G1_bls"));
        check_failure(fork, G2_MSM, "fail-mul_G2", eip2537!("fail-mul_G2_bls"));
        check_failure(
            fork,
            PAIRING,
            "fail-pairing_check",
            eip2537!("fail-pairing_check_bls"),
        );
        check_failure(
            fork,
            MAP_FP_TO_G1,
            "fail-map_fp_to_G1",
            eip2537!("fail-map_fp_to_G1_bls"),
        );
        check_failure(
            fork,
            MAP_FP2_TO_G2,
            "fail-map_fp2_to_G2",
            eip2537!("fail-map_fp2_to_G2_bls"),
        );
    }
}

/// EIP-7951: `P256VERIFY` at `0x100` from Osaka, 6,900 gas. The vectors' own `Gas` is 3,450
/// (EIP-7212's price, kept in the file as fetched): the EIP's text and revm say 6,900. A valid
/// signature returns the word 1; an invalid one returns nothing, **succeeds** and costs the
/// same.
#[test]
fn eip_7951_vectors_in_osaka() {
    const GAS: u64 = 6_900;
    let all = vectors(include_str!("data/precompiles/eip-7951.json"));
    let valid = all
        .iter()
        .filter(|v| v.expected.as_deref() != Some(""))
        .count();
    let invalid = all.len() - valid;
    assert_eq!((valid, invalid), (16, 16));
    for vector in &all {
        let name = &vector.name;
        let input = bytes(&vector.input);
        let run = run_precompile(
            EvmFork::Osaka,
            PrecompileSet::EMPTY,
            low(0x100),
            &input,
            GAS,
            &[],
        )
        .unwrap_or_else(|| panic!("{name}: Osaka has no precompile at 0x100"));
        assert_eq!(run.status, PrecompileRunStatus::Success, "{name}");
        assert_eq!(run.gas_used, GAS, "{name}");
        assert_eq!(
            run.output,
            bytes(vector.expected.as_deref().unwrap()),
            "{name}"
        );
        let short = run_precompile(
            EvmFork::Osaka,
            PrecompileSet::EMPTY,
            low(0x100),
            &input,
            GAS - 1,
            &[],
        )
        .unwrap();
        assert_eq!(short.status, PrecompileRunStatus::OutOfGas, "{name}");
    }
}

/// In Prague `0x100` is not a precompile: a call reaches an empty account.
#[test]
fn p256_verify_is_not_in_prague() {
    let all = vectors(include_str!("data/precompiles/eip-7951.json"));
    let input = bytes(&all[0].input);
    assert!(
        run_precompile(
            EvmFork::Prague,
            PrecompileSet::EMPTY,
            low(0x100),
            &input,
            100_000,
            &[]
        )
        .is_none()
    );
}

/// The modexp input: the three lengths as 32-byte words, then `base ‖ exponent ‖ modulus`.
fn modexp_input(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut input = Vec::new();
    for part in [base, exponent, modulus] {
        let mut length = [0u8; 32];
        length[24..].copy_from_slice(&u64::try_from(part.len()).unwrap().to_be_bytes());
        input.extend(length);
    }
    for part in [base, exponent, modulus] {
        input.extend(part);
    }
    input
}

/// Modexp at `0x05`, Prague against Osaka.
///
/// Prague (EIP-2565): `gas = max(200, ⌊words² × iterations / 3⌋)`, `words = ⌈max(Bsize, Msize) /
/// 8⌉`. For a one-byte base, exponent and modulus: `words = 1`; the exponent `3` has bit length
/// 2, so `iterations = 1` (bit length minus one); `1 × 1 / 3 = 0`, so the minimum, 200.
/// Osaka (EIP-7883): the minimum is 500, and the multiplication complexity of a base and
/// modulus of at most 32 bytes is `16` (not `words²`): `max(500, 16 × 1) = 500`.
/// EIP-7823 (Osaka): each length is at most 1,024 bytes, else the call fails. A base length of
/// 1,025 is a halt in Osaka. In Prague it works, and costs `⌊129² × 1 / 3⌋ = 5,547` (`words =
/// ⌈1025 / 8⌉ = 129`; the exponent, one zero byte past the zero-padded base, has no set bit,
/// and the iteration count is at least 1).
#[test]
fn modexp_prague_against_osaka() {
    let input = modexp_input(&[2], &[3], &[5]);
    // 2^3 mod 5 = 3.
    for (fork, gas) in [(EvmFork::Prague, 200), (EvmFork::Osaka, 500)] {
        let run = run_precompile(fork, PrecompileSet::EMPTY, low(5), &input, gas, &[]).unwrap();
        assert_eq!(run.status, PrecompileRunStatus::Success, "{fork:?}");
        assert_eq!(run.gas_used, gas, "{fork:?}");
        assert_eq!(run.output, vec![3], "{fork:?}");
        let run = run_precompile(fork, PrecompileSet::EMPTY, low(5), &input, gas - 1, &[]).unwrap();
        assert_eq!(run.status, PrecompileRunStatus::OutOfGas, "{fork:?}");
    }

    // A base length of 1,025: the lengths only (the rest reads as zeros).
    let mut long = Vec::new();
    for length in [1_025u64, 1, 1] {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&length.to_be_bytes());
        long.extend(word);
    }
    let run = run_precompile(
        EvmFork::Prague,
        PrecompileSet::EMPTY,
        low(5),
        &long,
        1_000_000,
        &[],
    )
    .unwrap();
    assert_eq!(run.status, PrecompileRunStatus::Success);
    assert_eq!(run.gas_used, 5_547);
    assert_eq!(run.output, vec![0]);
    let run = run_precompile(
        EvmFork::Osaka,
        PrecompileSet::EMPTY,
        low(5),
        &long,
        1_000_000,
        &[],
    )
    .unwrap();
    assert_eq!(run.status, PrecompileRunStatus::Halt);
    assert_eq!(run.gas_used, 1_000_000);
    assert!(run.output.is_empty());
    // 1,024 is still allowed in Osaka.
    let ok = modexp_input(&vec![0; 1_024], &[1], &[1]);
    let run = run_precompile(
        EvmFork::Osaka,
        PrecompileSet::EMPTY,
        low(5),
        &ok,
        10_000_000,
        &[],
    )
    .unwrap();
    assert_eq!(run.status, PrecompileRunStatus::Success);
}
