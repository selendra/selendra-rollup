# Kernel state in transactions

The review of plan D11 (TODO "`TxState` Kernel least privilege"; P5-51, P8-15). A transaction's
accessor (`TxState`, rights `TxRights`) may read and write Kernel state, the half of state the
kernel and blob selection also use. This lists who does, and why. The test
`crates/runtime/tests/kernel_access.rs` pins the modules that keep Kernel state: a new one fails
it until this file is updated.

## Modules that keep Kernel state

| Module | Kernel state | Used by transactions |
|---|---|---|
| `fee_params` (5) | `params` (scheduled) | `SetFeeParams` reads and writes it (a change scheduled at a later height) |
| `sequencer_registry` (6) | `known_sequencers`, `preferred_sequencer`, `escrow`, `owed_burn`, `slashed`, the burn queue | the registry's calls (`Register`, `Deposit`, `InitiateWithdrawal`, `Withdraw`) read `known_sequencers` and `slashed` and write `known_sequencers` |
| `chain_state` (13) | the chain's bookkeeping | none: it has no calls; the kernel writes it |
| `blob_storage` (14) | deferred blobs, sequence numbers | none: it has no calls; blob selection writes it |

Every other module keeps none, and its calls touch none. The EVM's block hooks read
chain-state's block time (`ChainInfo`); its calls read the block environment the hook put in User
state.

## The capabilities

The pre-execution accessor grants no Kernel access (`PreExecRights`), so authentication cannot
touch it. The gas enforcer, the sequencer's authorization and pay, and proof processing read and
write Kernel state from the state transition function's own accessors, not from a transaction.

## Decision

- `TxRights` keeps Kernel reads and writes: `SetFeeParams` and the registry's calls need them.
  Which module writes what is a matter of review, not of types: a module's code could build a
  Kernel container under another module's prefix.
- `VersionedStateValue` (no module uses it yet) is closed by its API: its map is private, reads
  from a `TxState` stop at the visible slot, and both true-slot methods take a
  `PrivilegedKernelAccessor`, which a `TxState` is not (`compile_fail` doctests and
  `state::tests::kernel`). Reading the raw map under the same prefix stays possible; that is what
  this review rules out.
