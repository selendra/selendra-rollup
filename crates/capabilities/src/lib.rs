//! Selendra's capabilities: the runtime-level services the state transition function asks of
//! its modules, implemented over them.
//!
//! - [`AccountsAuthorizer`]: the [`TransactionAuthorizer`](selendra_modules_api::capabilities::TransactionAuthorizer)
//!   over `selendra-accounts` (who a transaction runs as) and `selendra-uniqueness` (that it
//!   runs once).
//!
//! The fee enforcer joins them in Phase 6 step S13. This is a consensus library like the module
//! crates, but not a module: it has no state and no discriminant.
//!
//! Ported from upstream `sov-capabilities` (c7046e2): `docs/provenance.md` lists what changed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod authorizer;

pub use authorizer::AccountsAuthorizer;
