//! Selendra's EVM module (revm; discriminant 15, reserved in `docs/serialization.md`).
//!
//! Phase 7 step S1 holds the **base types** only, with their canonical encodings, so the steps
//! that store EVM state can use them: a 256-bit [`Word`], a keccak-256 [`EvmHash`], the
//! [`StorageKey`] of a contract's storage slot, deployed [`Code`] and the [`EvmFork`]s Selendra
//! can schedule. The module itself (`Module`, `ModuleInfo`, state items and calls) comes in
//! Phase 7 S3; the log, receipt, header, block environment and account record types are defined
//! by the steps that store them, from these types.
//!
//! The crate also pins that revm builds and runs in every configuration Selendra checks (native,
//! the zk guest configuration `--no-default-features`, and 32-bit): `tests/revm_smoke.rs` runs
//! a contract and every precompile of the Prague fork. revm is built without default features,
//! so there are no C backends and no `std`: native nodes and the guest run the same code.
//!
//! Encodings are in `docs/serialization.md`, "EVM types (Phase 7)".

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod types;

pub use types::{Code, CodeError, EvmFork, EvmHash, MAX_CODE_BYTES, StorageKey, Word};
