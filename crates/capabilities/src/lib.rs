//! Selendra's capabilities: the runtime-level services the state transition function asks of
//! its modules, implemented over them.
//!
//! - [`AccountsAuthorizer`]: the [`TransactionAuthorizer`](selendra_modules_api::capabilities::TransactionAuthorizer)
//!   over `selendra-accounts` (who a transaction runs as) and `selendra-uniqueness` (that it
//!   runs once).
//!
//! - [`FeeEnforcer`]: the [`GasEnforcer`](selendra_modules_api::capabilities::GasEnforcer) over
//!   the bank, the fee tokens, the sponsorships, the fee parameters, the operator and prover
//!   incentives and the sequencer registry: it reserves a transaction's maximum fee in SEL or a
//!   fee token and settles it (the refund, the burn, the operator's or provers' share, the
//!   treasury, the tip).
//!
//! - [`SelendraCapabilities`]: every capability of a runtime over its modules: the two above, the
//!   sequencer registry's preferred sequencer, and proof processing by the prover incentives
//!   (accepted in Zk mode only).
//!
//! This is a consensus library like the module crates, but not a module: it has no state and no
//! discriminant.
//!
//! Ported from upstream `sov-capabilities` (c7046e2): `docs/provenance.md` lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod authorizer;
mod fees;
mod standard;

pub use authorizer::AccountsAuthorizer;
pub use fees::{FeeEnforcer, FeeEnforcerError};
pub use standard::SelendraCapabilities;
