# Writing a module

The runtime's modules live here, one crate per module: `crates/modules/<name>`, package
`selendra-<name>`. Each is consensus code: native nodes and the zk guest must compute the same
state from the same calls, and every rule below exists because breaking it can fork the chain,
halt it, or let a call write where it should not.

The rules come from the Phase 6 plan (`docs/plans/phase6-plan.md`, D16 and D17) and the module
system's own (`docs/serialization.md`, "Module system types").

## A new crate

1. **Discriminant and name.** Take the module's row from the table in `docs/serialization.md`
   ("Module discriminants"). Add a row for a new module. Never reuse or renumber one.
2. **Cargo.toml**, from this template:

   ```toml
   [package]
   name = "selendra-<name>"
   description = "…"
   version.workspace = true
   edition.workspace = true
   rust-version.workspace = true
   authors.workspace = true
   publish.workspace = true

   [dependencies]
   anyhow = { workspace = true }
   arbitrary = { workspace = true, optional = true }
   borsh = { workspace = true }
   schemars = { workspace = true }
   selendra-modules-api = { workspace = true }
   serde = { workspace = true }
   thiserror = { workspace = true }

   # The self dev-dependency turns on `test-utils` only, never `native`: the tests also build
   # and run in the guest configuration (`make guest`).
   [dev-dependencies]
   selendra-<name> = { path = ".", features = ["test-utils"] }

   [features]
   default = []
   # Node-only code (never in the zk guest); it also keeps emitted events.
   native = ["selendra-modules-api/native"]
   # `arbitrary::Arbitrary` for this crate's types (the round-trip tests).
   arbitrary = ["dep:arbitrary", "selendra-modules-api/arbitrary"]
   # Test support (test runtimes, helpers). Never in a node or guest build.
   test-utils = ["selendra-modules-api/test-utils"]

   [lints]
   workspace = true
   ```

   A module that holds another depends on its crate with the same features forwarded
   (`native = [..., "selendra-bank/native"]`, likewise `arbitrary` and `test-utils`).
3. **Crate root:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and
   `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]`.
4. **Wiring**, in the same commit:
   - add the crate to `members` and `[workspace.dependencies]` in the root `Cargo.toml`;
   - add the crate to `MODULE_CRATES` in the `Makefile`, so `make guest`, `make test32` and
     `make doctest-codes` check it;
   - add a row to `docs/provenance.md` for every file copied from upstream.

   `crates/modules/clippy.toml` covers every crate here (clippy reads the nearest
   `clippy.toml` up the tree): `HashMap` and `HashSet` are banned.

## Rules

- **Identity and layout.** `#[derive(ModuleInfo)]` with `#[module_info(discriminant = N,
  name = "…")]` from the table, and an explicit `#[state(item = N)]` on every state item. A
  removed item leaves its id unused: never renumber. A held module (`#[module]`) must be the
  runtime's module of that discriminant and name, which the runtime's layout check enforces.
- **Consensus types.** Every call message, event, state key and value, and genesis-written
  type derives `ConsensusType` (no `usize`, `isize`, floats or hash collections, at any depth).
  A variable-length field is a `SafeVec` or a `SizedSafeString` with a documented cap, never a
  bare `Vec` or `String`. Each type gets a round-trip proptest (below), which `make test32`
  runs with a 32-bit `usize`, like the guest.
- **Call tags.** Call messages are enums with `#[borsh(use_discriminant = true)]`, `#[repr(u8)]`
  and an explicit discriminant on every variant. The derived tags would follow declaration
  order, so a reordering would renumber calls.
- **Keys and signatures.** A call, event or state value that carries public keys or
  signatures caps them with a small `SafeVec` N, or charges `GAS_SCHEDULE.pubkey_decode` per
  key it decodes. Decoding is otherwise priced per byte only.
- **No panics.** No `unwrap`, `expect`, `panic!`, `assert!`, unchecked arithmetic or indexing
  that can fail. A value missing that genesis must have set is a typed error that reverts the
  transaction, not a panic: a panic halts the chain, or makes the block unprovable.
- **Gas.** State accesses are charged by the accessor. Charge any other work (hashing,
  computation that grows with the input) through the metered utilities before doing it. Block
  hooks are unmetered: their work must be O(1) per block, never proportional to state.
  Uncharged state access (`MeteredRef::uncharged`) is for the EVM only: under D1-B revm prices
  its accesses with Ethereum gas, and `make guest` fails if the marker names appear outside
  `selendra-state` and the EVM crate (and bans a bare-`pub` re-export of them or a
  `#[macro_export]` inside it). Every module function the EVM hands an uncharged accessor to
  must be priced by EVM gas: User state is every module's. Today those are `Bank::balance_of`
  (a read per touched account, priced by the EVM's account-access gas) and
  `Bank::apply_balance_changes` (the writes of a transaction's balance changes, priced by the
  gas of the value transfers and the self-destructs that caused them). Per-block cache puts are charged
  (the cache outlives the transaction), keys are at most 256 bytes, and nothing derived from
  native-only data may be cached: a cache hit changes later gas and, under D8, the header, so
  the cache must be the same natively and in the zk guest and is reverted with the state
  (including a discard of the checkpoint's revertable part). Cached values have no interior
  mutability. **Native-only code reads no User or Kernel state and puts nothing in the cache:**
  a read only the native build makes changes the witness, which the zk guest would not replay,
  and a cache put would change later gas. Its inputs are what the shared code already read, and
  its only state access is an Accessory writer (a `StateWriter<Accessory>` bound, which `BlockState`
  satisfies), so it cannot read state at all (S9's block records are written so).
- **No logging.** No `tracing` in module code: events are the on-chain record.
- **Governance.** A call only the admin may make checks `governance.ensure_admin(...)`, through
  a held `governance` module. A module never keeps its own admin.

## Tests

`selendra_modules_api::test_utils` (the `test-utils` feature) has what each crate runs:

- `assert_module_layout::<M>(discriminant, name, state_layout, dependencies)` pins the
  module's row and state items;
- `assert_call_tags(&[(tag, message), …])` pins the call tags (one message per variant);
- `consensus_roundtrip_tests! { name: Type, … }` (with the `arbitrary` feature) adds one
  round-trip proptest per consensus type, under `#[cfg(feature = "arbitrary")]`. Values are
  built from random bytes by `arbitrary::Arbitrary`, which every address type implements, so
  each type derives it: `#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]`,
  with `arbitrary(bound = "S: Spec")` on a spec-generic type. `assert_consensus_roundtrip(&value)`
  checks a single value;
- `standard_address::<S>(byte)` and `evm_address::<S>(byte)` build `sel1…` and `0x…` test
  addresses;
- `TestRunner` runs a test runtime: genesis, then calls (`call_module::<M>(message,
  &context(sender))`) with the runtime's transaction hooks, blocks (`next_block`, with the block
  hooks and a new height), and reads (`query`). It reports each call's outcome (committed, or
  reverted by the module or by a failed access, out of gas included), its events and its gas.
  It is not the STF: no batches or authentication (Phase 8 tests those). A runtime with a gas
  enforcer (`HasGasEnforcer`) runs `call_with_fees`: reserve, call, settle.

Events are kept only with `native` (the guest charges and drops them), so a test that reads
them is `#[cfg(feature = "native")]`. Ported upstream tests that need the full STF (batches,
the sequencer, proofs) are marked for Phase 8 instead of being forced onto the runner.
