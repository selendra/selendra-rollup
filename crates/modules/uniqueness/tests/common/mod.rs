//! Shared by the test files: the test runtime (`uniqueness` only) and helpers that check and
//! mark through the runner.
#![allow(dead_code)]

use selendra_interface::TxHash;
use selendra_interface::common::HexHash;
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::test_utils::{TestRunner, TestSpec};
use selendra_modules_api::transaction::UniquenessData;
use selendra_modules_api::{DispatchCall, ExecutionContext, Genesis, Hooks, MessageCodec, Spec};
use selendra_uniqueness::{Uniqueness, UniquenessError, Window};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

pub type S = TestSpec;

#[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
pub struct Rt<S: Spec> {
    pub uniqueness: Uniqueness<S>,
}

pub type Runner = TestRunner<S, Rt<S>>;

pub fn runner() -> Runner {
    TestRunner::new(Rt::default(), &RtGenesisConfig { uniqueness: () }).unwrap()
}

/// The credential id of 32 `byte`s.
pub fn cred(byte: u8) -> CredentialId {
    CredentialId::from_bytes([byte; 32])
}

/// A transaction hash whose first 8 bytes are `n` (little endian), the rest zero.
pub fn hash(n: u64) -> TxHash {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    HexHash::new(bytes)
}

/// The check, on a node, without writing.
pub fn check(
    runner: &mut Runner,
    credential: &CredentialId,
    data: UniquenessData,
    hash: &TxHash,
) -> Result<(), UniquenessError> {
    check_in(runner, credential, data, hash, ExecutionContext::Node)
}

pub fn check_in(
    runner: &mut Runner,
    credential: &CredentialId,
    data: UniquenessData,
    hash: &TxHash,
    context: ExecutionContext,
) -> Result<(), UniquenessError> {
    runner.query(|rt, state| {
        rt.uniqueness
            .check_uniqueness(credential, data, hash, &context, state)
    })
}

/// The mark, keeping its writes if it succeeds.
pub fn mark(
    runner: &mut Runner,
    credential: &CredentialId,
    data: UniquenessData,
    hash: &TxHash,
) -> Result<(), UniquenessError> {
    runner.transact(|rt, state| {
        rt.uniqueness
            .mark_tx_attempted(credential, data, hash, state)
    })
}

/// The check, then (if it passes) the mark, which must pass too: what the authorizer does with
/// a transaction that is included.
pub fn submit(
    runner: &mut Runner,
    credential: &CredentialId,
    data: UniquenessData,
    hash: &TxHash,
) -> Result<(), UniquenessError> {
    check(runner, credential, data, hash)?;
    mark(runner, credential, data, hash).expect("a check that passes means mark passes");
    Ok(())
}

pub fn next_nonce(runner: &mut Runner, credential: &CredentialId) -> u64 {
    runner
        .query(|rt, state| rt.uniqueness.next_nonce(credential, state))
        .unwrap()
}

pub fn window(runner: &mut Runner, credential: &CredentialId) -> Option<Window> {
    runner
        .query(|rt, state| rt.uniqueness.window(credential, state))
        .unwrap()
}

pub fn generations(
    runner: &mut Runner,
    credential: &CredentialId,
) -> BTreeMap<u64, BTreeSet<TxHash>> {
    runner
        .query(|rt, state| rt.uniqueness.generations(credential, state))
        .unwrap()
}

/// The error a failed generation or window check reports, for the credential `credential`.
pub fn id(credential: &CredentialId) -> String {
    credential.to_string()
}
