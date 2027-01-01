//! Selendra's EVM module (revm; discriminant 15, `evm`).
//!
//! Phase 7 step S3 is the module's **skeleton**: its provable state, a validated genesis with
//! predeployed contracts, the governance admin's configuration calls, and block hooks that keep
//! an Ethereum-shaped header chain, the 256-block hash window and the block environment. Step
//! S4a adds the `Execute` call (tag `1`): a transaction running on revm. S4b adds the EVM block's
//! transactions, receipts and logs. S5 adds the `Rlp` call (tag `0`) and the Ethereum RLP
//! authenticator (envelope tag `3`, [`RlpAuthenticator`]). S6 adds the fees of Ethereum
//! transactions (below). S8 adds the precompiles (below). S9 adds the block records and the read
//! functions (below).
//!
//! # Execution (S4a)
//! - **Gas** (D1-B): revm counts Ethereum gas; the call charges `gas_used × EVM_GAS_RATIO[d]`
//!   per dimension before it writes anything, and state accesses made for the EVM are not
//!   charged on their own (`UnchargedRef`, private to this crate). The gas limit the EVM runs
//!   with is the least of the call's, the block's, [`MAX_EVM_TX_GAS`] (EIP-7825) and what the
//!   meter can pay for ([`affordable_evm_gas`]: P5-46), less the reserve for the `Executed`
//!   event ([`executed_event_reserve`]) and the pending entries ([`pending_cost`]), so a
//!   transaction that uses all its gas can still emit the event and be recorded. revm's own fee handling is off (a custom handler): the meter is the fee. An `Rlp` call
//!   that signs more than the per-transaction cap does not run
//!   ([`EvmError::GasLimitAboveTxCap`]).
//! - **Nonces** (D4): the caller's nonce is the transaction's uniqueness data (a context
//!   [`Context::uniqueness`](selendra_modules_api::Context::uniqueness)); a creation needs a
//!   nonce and **must be signed by the address's own Ethereum key** (several credentials can act
//!   as one `Vm(a)` account, and the creation nonce follows the credential), and a contract's own
//!   nonce is stored in its account record. The caller's record, if it has one, keeps its
//!   stored nonce.
//! - **Balances** (D5): every balance is the bank's SEL for the `Vm` holder. The database reads
//!   them, and the net changes are applied at once by `Bank::apply_balance_changes`; value a
//!   self-destructed contract held, or received after it self-destructed, is burned.
//! - **Status** (D10): a revert or a halt is `Ok` with the status in the `Executed` event, the
//!   gas charged and nothing else committed; what the EVM cannot run (a native sender, a
//!   creation by a non-creator, a transaction revm refuses) is an error.
//! - **Limits**: call data at most [`MAX_CALL_DATA_BYTES`], an access list at most 256
//!   addresses of 256 keys, gas at most [`MAX_EVM_TX_GAS`].
//! - **Determinism** (D13): every revm map is sorted before it is iterated.
//! - **State** (all User state, all provable; ids are explicit and never reused): the chain ID
//!   (`0`), the fork schedule (`1`, a [`Scheduled`] fork), the configuration ([`EvmConfig`], `2`),
//!   the creators list (`3`), the contracts' accounts (`4`, [`EvmAccount`]), storage (`5`) and
//!   code (`6`, keyed by its keccak-256 hash), the last 256 block hashes (`7`), the head
//!   [`EvmHeader`] (`8`) and the block environment ([`EvmBlockEnv`], `9`). Externally owned
//!   accounts have no record (their nonce is the uniqueness module's, D4) and no balance is
//!   stored (the bank's, D5).
//! - **Genesis** ([`EvmGenesisConfig`]): validated whole before the first write (upstream wrote
//!   the admin first, U17), the code hash computed from the code (U18), forks a [`Scheduled`]
//!   value (U19), the creators a map and a policy (U20). It reads Kernel state (the chain info's
//!   time and base fee, the fee parameters' gas limit) for block 0's header.
//! - **Calls** ([`CallMessage`]): the governance admin's only (`governance.ensure_admin`, D9):
//!   scheduling and cancelling a fork, the creation policy, the creators list, the code size
//!   limit, the coinbase and the precompile switches. Each validates before it writes; changes
//!   apply from the next block, except the creators list, which is live: `UpdateCreators` applies
//!   immediately (a map cannot be snapshotted in O(1)), the one exception.
//! - **Hooks**: the begin hook seals the parent's header (state root, hash, the 256-block
//!   window) and writes the block's environment; the end hook writes the head header. See
//!   [`hooks`] for the fallbacks: corrupt state stops the EVM, never the chain.
//! - **[`ChainInfo`]** (D2): the module is generic over where the block's base fee and time come
//!   from (`Evm<S, C>`): chain-state in a runtime, `test_utils::TestChainInfo` in unit tests.
//!
//! # The EVM block (S4b)
//! Every `Execute` that runs (a success, a revert or a halt) is one transaction of the EVM block:
//! an unsigned EIP-2718 transaction of the Selendra-only type [`SELENDRA_TX_TYPE`] (`0x53`; see
//! [`SelendraTransaction`]) carrying the sender, the uniqueness, `to`, value, input, gas limit,
//! access list and the rollup transaction hash, with a normal typed receipt and its logs
//! (execution order, a reverted frame's logs dropped). The end hook fills the header's
//! transactions root, receipts root, logs bloom and `gas_used` from the block's pending set, which
//! lives in the per-block cache (not in state): each transaction puts its two encoded leaves, in
//! chunks of at most [`CHUNK_BYTES`], and pays the cache's own charge for them when it runs
//! ([`pending_cost`]), reserved before the run ([`max_leaves_len`]), so the unmetered end hook only
//! does prepaid work bounded by the block's gas limit. A validation failure is not in the block.
//! The block's gas limit is enforced per block: a transaction whose gas limit exceeds the block's
//! remaining gas is refused ([`EvmError::BlockGasExceeded`]), not capped, and charged nothing.
//! The effective gas limit is the largest one that fits the meter with its own reserve (a
//! binary search, [`largest_fitting`]).
//!
//! The native overhead (the pending entries and the `Executed` event) is outside EVM gas for an
//! `Execute`; an `Rlp` call absorbs it into its intrinsic gas and its logs' storage (S6, below).
//!
//! # Ethereum transactions (S5)
//! [`RlpAuthenticator`] plugs into `SelendraAuthenticator` as the tag-3 authenticator. It charges
//! each stage before its work (the envelope hash, the decode and the keccak of the bytes, the
//! signing hash, the signature check and the key recovery), decodes the EIP-2718 transaction
//! exactly (legacy with EIP-155, EIP-2930, EIP-1559; EIP-4844, EIP-7702 and unknown types are
//! refused), checks the chain ID and the bounds of `RlpTxError`, and recovers the signer into
//! `Credential::Secp256k1`, so a key's native and RLP transactions share one account (`Vm(0x…)`)
//! and one nonce sequence (D4). The call it makes is `CallMessage::Rlp`, which has no wire form
//! (the authenticator is the only way to make one). It runs through the `Execute` path: the
//! EVM block's transaction leaf is the signed bytes and the receipt has the transaction's type.
//!
//! # Fees for Ethereum transactions (S6)
//! An Ethereum transaction is **always paid by its sender**, in SEL (`fee_sponsorship` and
//! `fee_token` are `None`: no automatic sponsorship matching, D7). The authenticator sets the tip,
//! `max_priority_fee_bips`, from the transaction's fee fields and the meter's price
//! ([`priority_fee_bips`], D6), and `max_fee = gas_limit × max_fee_per_gas`. A `max_fee_per_gas`
//! below the base fee is refused when the gas is reserved (the fee enforcer's gas limit check),
//! and, as defence in depth, by [`EvmError::MaxFeePerGasBelowBaseFee`]. `GASPRICE` is the
//! effective price ([`effective_gas_price`], Ethereum's `base + min(prio, max − base)`) for an
//! `Rlp` call; for an `Execute` it is the base fee plus the tip per gas ([`tip_per_gas`] of the
//! transaction's `max_priority_fee_bips`, which the context carries), so the two agree. An
//! `Execute`'s recorded `effectiveGasPrice` is that `GASPRICE`; its `0x53` leaf's `gas_price` keeps
//! the base fee.
//!
//! **D1's promise: an Ethereum transaction pays its EVM gas, and its native overhead is absorbed
//! only into its intrinsic gas and its logs' storage.** `I` is revm's initial gas for the
//! transaction (not the EIP-7623 floor), computed before the run with revm's own validation
//! function, and `L = m × (receipt_len − 280)⁺` the storage of the logs in its receipt
//! ([`log_storage_gas`]; `m = min(cache_put_per_byte, 8 × ratio)` per dimension). After the run (and after the commit, the pending puts and the
//! event) the meter's total becomes `g_used × ratio + (used − (I × ratio + L))⁺` per dimension
//! ([`rlp_target_total`]): a 21,000-gas transfer with gas limit 21,000 succeeds and pays `21,000 ×
//! price`; a transaction whose native overhead (the authentication of its call data, the pending
//! entries) exceeds its intrinsic gas pays its EVM gas plus the excess. **Lemma (`L`):**
//! `receipt_len − 280` is at most the logs' RLP, at most the `LOG` gas over 8, so `L` is at most
//! the `LOG` gas times the ratio, for every schedule (Phase 12 calibration keeps
//! `cache_put_per_byte[d] ≤ 8 × EVM_GAS_RATIO[d]`, so that `L` is the whole storage cost). Every exit after the run is charged the same way with `L = 0`; a
//! failure before it (validation) pays `max(min(effective, 21,000) × ratio, used)`, as no EVM work
//! ran. The effective gas limit is the largest `g` whose worst case `W(g) = g × ratio + (u0 + R(g)
//! − I × ratio − m × ⌊g / 8⌋)⁺` fits the meter ([`rlp_effective_gas_limit`]; `u0`
//! the gas used at entry, `R(g)` the reserve for the event and the pending entries). **Lemma:** if
//! `u0 + R(0) ≤ I × ratio` (ignoring the chunk step) the limit is the signed `gl`; otherwise the EVM
//! runs with less gas than signed (Phase 12 calibrates the schedule so that the overhead is at most
//! the intrinsic gas times the ratio). The tip needs no reserve: the settlement caps it by the
//! funds left. The authenticator refuses a gas limit below the authentication's own gas plus the
//! settlement charge ([`authentication_gas`], [`RlpTxError::GasLimitBelowAuthenticationGas`]). An
//! `Execute` is
//! unchanged: it charges its gas before any write and its overhead is on top.
//!
//! [`CallMessage::call_target`] is what a sponsorship must list to pay for an explicit call: the
//! contract's address (`CallTarget::Contract`) for a call to an address, `Module(15)` for a
//! creation or an administration call. **`Module(15)` is any EVM work, not a limit:** through a
//! creation's init code it pays for any contract's code (list only `Contract(..)` targets to limit
//! a sponsorship to contracts).
//!
//! # Precompiles (S8)
//! The EVM's precompile provider (`precompiles`, crate-private) is Ethereum's set of the block's
//! fork, unchanged (revm's `EthPrecompiles`: Prague `0x01`-`0x11`, so `ecrecover`, SHA-256,
//! RIPEMD-160, identity, modexp, the BN254 trio, Blake2f, the KZG point evaluation and EIP-2537's
//! BLS12-381 set; Osaka adds P256VERIFY at `0x100` (EIP-7951) and modexp's EIP-7883 pricing and
//! EIP-7823 size limits), plus Selendra's own, **read only**, each behind a switch
//! ([`PrecompileSet`], a bit set the governance admin changes with `SetPrecompile`, snapshotted
//! in the block environment: a change applies from the next block). Ethereum's precompiles keep
//! their gas (M6; their proving cost is Phase 12's to measure).
//!
//! - **Bank balance** ([`SelendraPrecompile::BankBalance`], [`BANK_BALANCE_PRECOMPILE`]
//!   `0x…010000`): the bank balance of an account in a token that is not SEL. Input exactly 52
//!   bytes, `account (20) ‖ token_id (32)`; output the amount as a 32-byte big-endian word (zero
//!   for no balance); gas a fixed [`BANK_BALANCE_GAS`] (2,100, the cold `SLOAD`: the read goes
//!   through the uncharged accessor, so the EVM gas prices it). Any other length, SEL's token ID
//!   (M2: SEL balances move in revm's journal during a transaction and reach the bank at the
//!   commit, so a bank read of SEL would disagree with `BALANCE`; use `BALANCE`) and too little
//!   gas are halts that spend all the call's gas. It reads one key, and only after the gas,
//!   length and token checks. No logs, no writes. A failed state read is a database error
//!   (M5: `RunError::Database`, the transaction fails as any failed read does), never a halt.
//!   For a fee token other than SEL the fee enforcer reserves the maximum fee before the run and
//!   refunds at settlement, so the payer's balance read here is net of that reserved fee
//!   (deterministic, not a divergence).
//! - **Warm precompile accounts (P7-59)**: an enabled precompile's address is warm (EIP-2929), so
//!   the first call to it in a transaction loads its account through `EvmDb::basic` (two
//!   uncharged reads: the SEL balance and the EVM account record) for 100 gas, not 2,600.
//!   Bounded: once per address per transaction, about 20 addresses; Ethereum's too. Phase 12.
//! - **The switch**: a disabled Selendra precompile is not a precompile (not warm; a call
//!   reaches an ordinary, empty account). Genesis sets the initial set (`precompiles`, required;
//!   the devnet and the testnet enable `bank_balance`). Selendra's precompiles live in
//!   `0x01_0000`-`0xff_ffff`; genesis refuses a predeployed contract in `0x…000000`-`0x…ffffff`.
//! - **No `Err`**: the provider never returns `Err` (that aborts the whole transaction as
//!   `EVMError::Custom`); revm 43's precompiles produce no `Fatal` error.
//! - **Not ported**: upstream's `sequencing_timestamp` (block `TIMESTAMP` is the chain's time),
//!   and write precompiles (later, each its own review: D11).
//!
//! `test_utils::run_precompile` runs one call through the provider (the vectors' tests use it).
//! Every other builder of an EVM over the state (the RPC's `eth_call`, Phase 13) must build the
//! same provider from the block environment.
//!
//! # Block records (S9)
//! Every EVM block is recorded **natively, in accessory state** (never in the state root or the
//! zk guest): its sealed header, each transaction with its receipt (the same chunks the pending
//! set holds), the indexes by block hash and by transaction hash, and the range of blocks kept
//! ([`BlockRange`]; the last [`BLOCK_RECORDS_KEPT`] = 10,000, at most
//! [`MAX_PRUNED_PER_FINALIZE`] pruned per block). Nothing is written inside a call. The **end
//! hook** writes the transaction records and the **unsealed** block from the leaves it already
//! read, through an Accessory writer only, so it reads no User or Kernel state and puts nothing in
//! the cache (a read only the node makes would change the witness); the **finalize hook** seals
//! the block with the user root it is given (the STF runs it just before the next block's begin
//! hook, with the root that hook gets, so the hash is `BLOCKHASH`'s), writes the block record and
//! the indexes and prunes.
//! Block 0 is recorded by block 1's begin hook (natively), which writes it from the header it
//! seals (genesis writes no record: a native-only write there would charge native-only gas). An `Rlp` transaction's sender is recovered again in the end hook (the
//! signature is checked as the authenticator did). The receipt's `effectiveGasPrice` is Ethereum's
//! formula for an `Rlp` call and the call's `GASPRICE` (base fee plus tip) for an `Execute`; the
//! SEL a settlement charged is not recorded.
//!
//! The **read functions** are methods of [`Evm`] (native only) over a reader of Accessory state,
//! returning Selendra's records and never RPC types: `block_range`, `latest_block_number`,
//! `block_by_number`, `block_by_hash`, `transaction_at`, `transaction_by_hash`,
//! `block_transactions`, `logs` (a [`LogFilter`], at most [`MAX_LOG_BLOCK_RANGE`] blocks and
//! [`MAX_LOG_RESULTS`] logs and [`MAX_LOG_RESULT_BYTES`] bytes of logs, an error and not a
//! truncation) and `fee_history` (at most
//! [`MAX_FEE_HISTORY_BLOCKS`] blocks and [`MAX_FEE_HISTORY_PERCENTILES`] percentiles in basis
//! points; rewards as geth computes them, [`block_rewards`]). [`suggested_gas_price`] is the next
//! base fee plus a zero tip ([`SUGGESTED_PRIORITY_FEE_PER_GAS`]): there is no tip auction.
//! Absent and pruned read as `None`.
//!
//! # Differences from Ethereum (S10)
//! The Ethereum state tests (S10a, `tests/state_tests.rs`) and the differential tests (S10b:
//! `tests/differential.rs`, an `Execute` against plain revm on the same state, and
//! `tests/rlp_differential.rs`, signed transactions through the fee enforcer against plain revm)
//! found no difference in what a transaction does beyond the ones below, in the cases they cover:
//! the same status, logs, EVM gas and state. These are the ones there are, each with its decision
//! and the test that pins it:
//! - **Fees are outside the EVM** (D5, D6): no coinbase reward, and the EVM deducts no fee
//!   itself. The fee enforcer reserves `max_fee` from the payer before the call, so during the run
//!   of a sender-paid `Execute` the sender's balance (`BALANCE`, `SELFBALANCE`) is net of it; a
//!   sponsored sender keeps its whole balance (the differential test runs without a fee
//!   enforcer). For an EIP-1559 `Rlp` call the sender's balance during the
//!   run is lower than Ethereum's by `gas_limit × (max_fee_per_gas − effective price)`, which
//!   the fee enforcer reserved. `tests/fees.rs`; the differential test corrects the plain side
//!   by revm's fee deduction and nothing else (`tests/common/plain.rs`), and the signed
//!   transactions' test compares everything but the sender's and the coinbase's SEL
//!   (`tests/rlp_differential.rs`).
//! - **The 2^24 gas cap applies on Prague** (D12, [`MAX_EVM_TX_GAS`]; Ethereum has it from
//!   Osaka). `tests/execute.rs` (`a_transaction_never_runs_with_more_than_the_gas_cap`).
//! - **S5's bounds, and no unprotected legacy transactions**: a gas limit above 2^24, call data
//!   above [`MAX_CALL_DATA_BYTES`], an access list above 256 × 256 and a legacy transaction with
//!   no chain ID (pre-EIP-155) are refused at authentication. `tests/rlp_auth.rs`.
//! - **The authentication costs gas** (R3, Phase 12): a gas limit below
//!   [`authentication_gas`] plus the settlement charge is refused, and the EVM gas of a transaction is not all it pays when
//!   its native overhead exceeds its intrinsic gas. `tests/rlp_auth.rs`
//!   (`refusal_gas_known_answers`), `tests/fees.rs`. Accepted until Phase 12 (user, 2026-12-23).
//! - **An `Rlp` call may run with less EVM gas than it signed** (the affordability clamp, D1):
//!   the call runs with the largest gas limit whose worst case the meter can pay
//!   ([`rlp_effective_gas_limit`]), and when the native overhead of the transaction (the
//!   authentication of its call data, the pending entries, the event) exceeds its intrinsic gas
//!   the EVM gets less than the signed limit, where Ethereum runs with all of it. The same
//!   Phase 12 calibration as the R3 bullet removes it (the overhead at most the intrinsic gas
//!   times the ratio). `tests/fees.rs`
//!   (`the_effective_gas_limit_is_below_the_signed_one_when_the_overhead_does_not_fit`).
//!   Accepted until Phase 12 (user, 2026-12-23).
//! - **No blobs and no EIP-7702** (D3): type-3 and type-4 transactions are refused, and the
//!   excess blob gas is 0. `tests/rlp_auth.rs` (`eip4844_and_eip7702_are_refused`).
//! - **`PREVRANDAO` is predictable** (the block's user root) **and `COINBASE` is set by
//!   governance** (D13). `tests/solidity.rs` (`a_contract_sees_the_environment_of_the_module`).
//! - **An externally owned account's nonce is the uniqueness module's** (D4, S10b): the database
//!   reports nonce 0 for every such account but the caller, so an account that has sent
//!   transactions and holds no SEL does not exist for revm. A value `CALL` to it, or a
//!   `SELFDESTRUCT` that sends it value (revm's selfdestruct uses the same emptiness check),
//!   costs `G_newaccount` (25,000 gas) more than in Ethereum, and `EXTCODEHASH` of it is `0`
//!   instead of `keccak256("")`. Pinned with exact values by `tests/differential.rs`
//!   (`an_eoa_with_a_nonce_and_no_sel_does_not_exist`). **Accepted for Phase 7** (user,
//!   2026-12-23); revisit before launch (`TODO.md` Phase 0).
//! - **An `Rlp` call above the transaction cap is refused**
//!   ([`EvmError::GasLimitAboveTxCap`], a validation failure): a signed gas limit above the
//!   per-transaction cap `min(max_tx_gas / ratio, 2^24)`, where Ethereum has no cap below 2^24.
//!   The fee parameters require `max_tx_gas ≤ block_gas_limit`, so with valid parameters the cap
//!   is the binding limit and a transaction above the block's gas limit is refused with it, as
//!   Ethereum refuses it. An `Rlp` call may sign up to 2^24 gas (R3), so the cap differs from
//!   Ethereum only when governance sets `max_tx_gas` below `2^24 × ratio` (it may be as low as
//!   10,000,000, `MIN_MAX_TX_GAS`); transactions already pending are then refused.
//!   `tests/rlp_differential.rs` (`an_rlp_call_above_the_per_transaction_cap_is_refused`,
//!   `an_rlp_call_at_the_per_transaction_cap_runs_and_one_above_is_refused`) and
//!   `tests/differential.rs` (`an_rlp_call_above_the_block_gas_limit_is_refused`).
//! - **An `Execute` above the transaction cap is clamped, not refused**: it may ask for more than
//!   2^24 and runs with the cap. `tests/differential.rs`
//!   (`an_execute_above_the_transaction_cap_is_clamped`).
//!
//! What an `Execute` does not show is its output and a revert's data (the receipt and the event
//! have neither); a node reads them with an `eth_call` (Phase 13), so the differential test
//! compares the output of plain revm only with what the Solidity tests expect.
//!
//! # The networks
//! The chain ID is 1961 on every network, devnets included: the user accepts the replay overlap
//! with the old Selendra mainnet (Phase 7 plan, §8). It is still a genesis value, not a
//! constant. The devnet's creation policy is `everyone`; the testnet's is `allowlist` until
//! Phase 12 measures proving cost per EVM gas. Both enable the `bank_balance` precompile.
//!
//! # Base types and revm
//! The base types ([`Word`], [`EvmHash`], [`StorageKey`], [`Code`], [`EvmFork`]) come from step
//! S1. The crate also pins that revm builds and runs in every configuration Selendra checks
//! (native, the zk guest configuration `--no-default-features`, and 32-bit):
//! `tests/revm_smoke.rs` runs a contract and every precompile of the Prague fork. revm is built
//! without default features, so there are no C backends and no `std`: native nodes and the guest
//! run the same code.
//!
//! Encodings are in `docs/serialization.md`, "EVM types (Phase 7)" and "EVM module (Phase 7
//! S3)", "`Execute` (Phase 7 S4a)", "EVM block: transactions and receipts (Phase 7 S4b)", "Fees for
//! EVM transactions (Phase 7 S6)", "Precompiles (Phase 7 S8)" and "EVM block records (Phase 7
//! S9)".

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod authenticate;
mod call;
mod commit;
mod db;
mod error;
mod event;
mod execute;
mod executor;
mod fees;
mod gas;
mod genesis;
mod handler;
pub mod hooks;
mod pending;
mod precompiles;
mod read;
#[cfg(feature = "native")]
mod records;
#[cfg(feature = "test-utils")]
pub mod test_utils;
#[cfg(test)]
mod tests;
mod types;

pub use authenticate::{ENVELOPE_HEADER_BYTES, RlpAuthenticator, RlpTxError, authentication_gas};
pub use call::{CallMessage, MAX_CREATOR_UPDATES};
pub use error::EvmError;
pub use event::Event;
pub use execute::{EXECUTED_EVENT_UNITS, VALIDATION_FAILURE_GAS, executed_event_reserve};
pub use fees::{effective_gas_price, priority_fee_bips, tip_per_gas};
pub use gas::{
    RECEIPT_BASE_BYTES, RlpLimit, affordable_evm_gas, evm_gas_charge, largest_fitting,
    log_storage_gas, max_leaves_len, pending_cost, rlp_effective_gas_limit, rlp_target_total,
};
pub use genesis::{
    EvmGenesisConfig, GenesisAccount, GenesisStorage, MAX_CHAIN_ID, MAX_GENESIS_ACCOUNTS,
    MAX_GENESIS_CREATORS, MAX_GENESIS_STORAGE_SLOTS,
};
pub use hooks::{EVM_GAS_RATIO, evm_base_fee, evm_gas_limit};
pub use pending::{CHUNK_BYTES, PENDING_CACHE_ITEM};
pub use read::{
    EvmFeeHistory, EvmLog, EvmReceipt, EvmTransaction, FeeHistoryError, LogFilter, LogQueryError,
    MAX_FEE_HISTORY_BLOCKS, MAX_FEE_HISTORY_PERCENTILES, MAX_LOG_BLOCK_RANGE,
    MAX_LOG_FILTER_ADDRESSES, MAX_LOG_FILTER_TOPICS, MAX_LOG_RESULT_BYTES, MAX_LOG_RESULTS,
    SUGGESTED_PRIORITY_FEE_PER_GAS, block_rewards, suggested_gas_price,
};
use selendra_bank::Bank;
use selendra_fee_params::FeeParamsModule;
use selendra_governance::{Activation, Governance, Scheduled};
use selendra_interface::common::RollupHeight;
use selendra_interface::da::DaSpec;
use selendra_modules_api::{
    CallTarget, ChainInfo, Context, GenesisState, Module, ModuleId, ModuleInfo, Spec, TxState,
};
use selendra_primitives::EthereumAddress;
use selendra_state::{
    AccessoryStateMap, AccessoryStateReaderAndWriter, AccessoryStateValue, StateMap, StateReader,
    StateValue, Storage, User,
};
pub use types::{
    AccessListItem, BANK_BALANCE_GAS, BANK_BALANCE_INPUT_BYTES, BANK_BALANCE_PRECOMPILE, CallData,
    CallDataTooLong, Code, CodeError, CreationPolicy, EMPTY_REQUESTS_HASH, EMPTY_TRIE_ROOT,
    EvmAccount, EvmBlockEnv, EvmConfig, EvmFork, EvmHash, EvmHeader, ExecutionStatus, KECCAK_EMPTY,
    LOGS_BLOOM_BYTES, MAX_ACCESS_LIST_ADDRESSES, MAX_ACCESS_LIST_KEYS, MAX_CALL_DATA_BYTES,
    MAX_CODE_BYTES, MAX_EVM_TX_GAS, PrecompileSet, SELENDRA_TX_TYPE, SelendraPrecompile,
    SelendraTransaction, StorageKey, Word,
};
pub use types::{
    BlockRange, ChunkPosition, EvmBlockRecord, EvmTxRecord, OwnedSelendraTransaction,
    SelendraTransactionError, TxPosition,
};
pub use types::{EthereumTxType, RlpTransaction};

/// How many blocks ahead of the current one a fork must be scheduled: about an hour at one
/// second a block (like the operating mode's switch, D3). Time to cancel a mistaken schedule.
pub const MIN_FORK_LEAD: u64 = 3600;

/// The smallest code size limit: EIP-170's 24,576 bytes.
pub const MIN_CODE_SIZE_LIMIT: u32 = 24_576;

/// The largest code size limit: 131,072 bytes, [`MAX_CODE_BYTES`] (the cap of the stored
/// [`Code`], plan D12). The init code limit is twice the limit in force (EIP-3860).
///
/// Raising the limit above 24,576 makes code loading underpriced until Phase 12 prices it (e.g.
/// an EIP-7907-style per-word charge as visible EVM gas): a cold account load is 2,600 gas
/// whatever the code size, so at 131,072 bytes (and the 2^24 gas cap) reading and analysing
/// code is about 3.4 times Ethereum's worst case.
pub const MAX_CODE_SIZE_LIMIT: u32 = 131_072;

// The two constants and `Code`'s cap say the same thing.
const _: () = assert!(MAX_CODE_SIZE_LIMIT as usize == MAX_CODE_BYTES);

/// How many block hashes are kept: `BLOCKHASH` reaches the 256 blocks before the current one.
pub const BLOCK_HASH_WINDOW: u64 = 256;

/// How many sealed blocks' records the finalize hook keeps (D8): the last 10,000. Older blocks'
/// records are pruned (a block's record, its transactions, their chunks and the index entries).
/// Phase 10 TODO: the node's setting (archive nodes keep everything).
pub const BLOCK_RECORDS_KEPT: u64 = 10_000;

/// The most blocks one finalize hook prunes: one in steady state; the bound keeps the hook
/// bounded if the newest block jumps or Phase 10 lowers the setting.
pub const MAX_PRUNED_PER_FINALIZE: u64 = 16;

/// The EVM module's discriminant (`15`, the `module_info` attribute of [`Evm`], which needs a
/// literal): the module's [`CallTarget`] for a call that is not a
/// call to an address. A test pins that the two agree.
pub const EVM_MODULE_DISCRIMINANT: u8 = 15;

/// The EVM module: the chain ID, the fork schedule, the configuration and creators, the
/// contracts' accounts, storage and code, the block hashes, the head header and the block
/// environment. `C` is where the block's base fee and time come from ([`ChainInfo`]).
#[derive(Clone, ModuleInfo)]
#[module_info(discriminant = 15, name = "evm")]
pub struct Evm<S: Spec, C: ChainInfo<S>> {
    #[id]
    id: ModuleId,
    /// The configuration calls are the admin's (`ensure_admin`).
    #[module]
    governance: Governance<S>,
    /// The block gas limit (Phase 7, D1-B).
    #[module]
    fee_params: FeeParamsModule<S>,
    /// The block's base fee and time (D2).
    #[module]
    chain_info: C,
    /// Every EVM balance is a SEL balance in the bank (D5).
    #[module]
    bank: Bank<S>,
    /// The chain ID: genesis sets it, nothing changes it (D14).
    #[state(item = 0)]
    chain_id: StateValue<u64>,
    /// The fork schedule: the fork in effect and at most one pending.
    #[state(item = 1)]
    forks: StateValue<Scheduled<EvmFork>>,
    /// The settings the begin-block hook copies into the block environment.
    #[state(item = 2)]
    config: StateValue<EvmConfig>,
    /// The addresses allowed to deploy contracts under the `Allowlist` policy.
    #[state(item = 3)]
    creators: StateMap<EthereumAddress, ()>,
    /// The contracts' nonces and code hashes.
    #[state(item = 4)]
    accounts: StateMap<EthereumAddress, EvmAccount>,
    /// The contracts' storage; no zero values are stored.
    #[state(item = 5)]
    storage: StateMap<StorageKey, Word>,
    /// Contract code, by the keccak-256 hash of the code.
    #[state(item = 6)]
    code: StateMap<EvmHash, Code>,
    /// The hashes of the last 256 sealed blocks, by block number.
    #[state(item = 7)]
    block_hashes: StateMap<u64, EvmHash>,
    /// The last block's header.
    #[state(item = 8)]
    head: StateValue<EvmHeader>,
    /// The environment the current block executes against.
    #[state(item = 9)]
    block_env: StateValue<EvmBlockEnv>,
    /// Block `h`'s record from the end hook until the finalize hook seals it (S9, accessory).
    #[state(item = 10)]
    unsealed_block: AccessoryStateValue<EvmBlockRecord>,
    /// The sealed blocks kept, by number (S9, accessory).
    #[state(item = 11)]
    blocks: AccessoryStateMap<u64, EvmBlockRecord>,
    /// The number of a sealed block, by its hash (S9, accessory).
    #[state(item = 12)]
    block_numbers: AccessoryStateMap<EvmHash, u64>,
    /// The range of sealed blocks kept (S9, accessory).
    #[state(item = 13)]
    block_range: AccessoryStateValue<BlockRange>,
    /// The transactions' records, by position (S9, accessory).
    #[state(item = 14)]
    transactions: AccessoryStateMap<TxPosition, EvmTxRecord>,
    /// The chunks of each transaction's two leaves, by position (S9, accessory).
    #[state(item = 15)]
    tx_chunks: AccessoryStateMap<ChunkPosition, Vec<u8>>,
    /// The position of a transaction, by its hash (S9, accessory).
    #[state(item = 16)]
    tx_positions: AccessoryStateMap<EvmHash, TxPosition>,
}

impl<S: Spec, C: ChainInfo<S>> Module for Evm<S, C> {
    type Config = EvmGenesisConfig;
    type CallMessage = CallMessage;
    type Event = Event;
    type Error = EvmError;

    fn genesis(
        &mut self,
        _genesis_rollup_header: &<S::Da as DaSpec>::BlockHeader,
        config: &EvmGenesisConfig,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        self.init_module(config, state)
    }

    fn call_target(message: &CallMessage) -> CallTarget {
        message.call_target()
    }

    fn call(
        &mut self,
        message: CallMessage,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), EvmError> {
        match message {
            CallMessage::Rlp(tx) => self.execute_rlp(tx, context, state),
            CallMessage::Execute {
                to,
                value,
                data,
                gas_limit,
                access_list,
            } => self.execute(
                execute::ExecuteCall {
                    to,
                    value,
                    data,
                    gas_limit,
                    access_list,
                },
                execute::Origin::Execute,
                context,
                state,
            ),
            CallMessage::ScheduleFork { fork, activate_at } => {
                self.schedule_fork(fork, activate_at, context, state)
            }
            CallMessage::CancelFork => self.cancel_fork(context, state),
            CallMessage::SetCreationPolicy { policy } => {
                self.set_creation_policy(policy, context, state)
            }
            CallMessage::UpdateCreators { add, remove } => {
                self.update_creators(add, remove, context, state)
            }
            CallMessage::SetMaxCodeSize { bytes } => self.set_max_code_size(bytes, context, state),
            CallMessage::SetCoinbase { coinbase } => self.set_coinbase(coinbase, context, state),
            CallMessage::SetPrecompile {
                precompile,
                enabled,
            } => self.set_precompile(precompile, enabled, context, state),
        }
    }

    fn begin_rollup_block_hook(
        &mut self,
        visible_hash: &<<S as Spec>::Storage as selendra_state::Storage>::Root,
        state: &mut selendra_modules_api::BlockState<'_, S>,
    ) {
        self.begin_block(visible_hash, state);
    }

    fn end_rollup_block_hook(&mut self, state: &mut selendra_modules_api::BlockState<'_, S>) {
        self.end_block(state);
    }

    fn finalize_hook(
        &mut self,
        root_hash: &<S::Storage as Storage>::Root,
        state: &mut impl AccessoryStateReaderAndWriter,
    ) {
        self.finalize_records(root_hash, BLOCK_RECORDS_KEPT, state);
    }
}

/// The reads. They fail only on a failed state access, or a value genesis sets missing (corrupt
/// state); none panics. S4, S9 and the tests use them.
impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// The chain ID.
    ///
    /// # Errors
    /// It is not set ([`EvmError::ChainIdUnset`]), or the read failed.
    pub fn chain_id<A: StateReader<User>>(&self, state: &mut A) -> Result<u64, EvmError> {
        self.chain_id
            .get(state)
            .map_err(EvmError::state)?
            .ok_or(EvmError::ChainIdUnset)
    }

    /// The fork in effect at `height`.
    ///
    /// # Errors
    /// The schedule is not set ([`EvmError::ForksUnset`]), or the read failed.
    pub fn fork_at<A: StateReader<User>>(
        &self,
        height: RollupHeight,
        state: &mut A,
    ) -> Result<EvmFork, EvmError> {
        Ok(*self.scheduled_forks(state)?.get_at(height))
    }

    /// The fork scheduled after `height` (not yet in effect at `height`), if any.
    ///
    /// # Errors
    /// As [`fork_at`](Self::fork_at).
    pub fn pending_fork<A: StateReader<User>>(
        &self,
        height: RollupHeight,
        state: &mut A,
    ) -> Result<Option<Activation<EvmFork>>, EvmError> {
        Ok(self.scheduled_forks(state)?.pending_at(height).cloned())
    }

    /// The configuration in force for the next block.
    ///
    /// # Errors
    /// It is not set ([`EvmError::ConfigUnset`]), or the read failed.
    pub fn config<A: StateReader<User>>(&self, state: &mut A) -> Result<EvmConfig, EvmError> {
        self.read_config(state)
    }

    /// Whether `address` is on the creators list.
    ///
    /// # Errors
    /// The read failed.
    pub fn is_creator<A: StateReader<User>>(
        &self,
        address: &EthereumAddress,
        state: &mut A,
    ) -> Result<bool, EvmError> {
        Ok(self
            .creators
            .get(address, state)
            .map_err(EvmError::state)?
            .is_some())
    }

    /// The record of the contract at `address`, if there is one.
    ///
    /// # Errors
    /// The read failed.
    pub fn account<A: StateReader<User>>(
        &self,
        address: &EthereumAddress,
        state: &mut A,
    ) -> Result<Option<EvmAccount>, EvmError> {
        self.accounts.get(address, state).map_err(EvmError::state)
    }

    /// The value of a storage slot: [`Word::ZERO`] if none is stored.
    ///
    /// # Errors
    /// The read failed.
    pub fn storage_at<A: StateReader<User>>(
        &self,
        address: &EthereumAddress,
        slot: &Word,
        state: &mut A,
    ) -> Result<Word, EvmError> {
        Ok(self
            .storage
            .get(&StorageKey::new(*address, *slot), state)
            .map_err(EvmError::state)?
            .unwrap_or(Word::ZERO))
    }

    /// The code with this hash, if stored.
    ///
    /// # Errors
    /// The read failed.
    pub fn code<A: StateReader<User>>(
        &self,
        hash: &EvmHash,
        state: &mut A,
    ) -> Result<Option<Code>, EvmError> {
        self.code.get(hash, state).map_err(EvmError::state)
    }

    /// The hash of block `number`, if it is one of the last 256 sealed.
    ///
    /// # Errors
    /// The read failed.
    pub fn block_hash<A: StateReader<User>>(
        &self,
        number: u64,
        state: &mut A,
    ) -> Result<Option<EvmHash>, EvmError> {
        self.block_hashes
            .get(&number, state)
            .map_err(EvmError::state)
    }

    /// The last block's header.
    ///
    /// # Errors
    /// It is not set ([`EvmError::HeadUnset`]), or the read failed.
    pub fn head<A: StateReader<User>>(&self, state: &mut A) -> Result<EvmHeader, EvmError> {
        self.head
            .get(state)
            .map_err(EvmError::state)?
            .ok_or(EvmError::HeadUnset)
    }

    /// The environment of the current block.
    ///
    /// # Errors
    /// It is not set ([`EvmError::BlockEnvUnset`]), or the read failed.
    pub fn block_env<A: StateReader<User>>(&self, state: &mut A) -> Result<EvmBlockEnv, EvmError> {
        self.block_env
            .get(state)
            .map_err(EvmError::state)?
            .ok_or(EvmError::BlockEnvUnset)
    }

    fn scheduled_forks<A: StateReader<User>>(
        &self,
        state: &mut A,
    ) -> Result<Scheduled<EvmFork>, EvmError> {
        self.forks
            .get(state)
            .map_err(EvmError::state)?
            .ok_or(EvmError::ForksUnset)
    }

    fn read_config<A: StateReader<User>>(&self, state: &mut A) -> Result<EvmConfig, EvmError> {
        self.config
            .get(state)
            .map_err(EvmError::state)?
            .ok_or(EvmError::ConfigUnset)
    }
}
