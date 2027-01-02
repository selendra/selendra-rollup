# Genesis

The genesis of `SelendraRuntime` is one JSON object, the derived `SelendraRuntimeGenesisConfig`:
one field per module, none missing, none unknown (strict at every level). The state transition
function's `GenesisParams` wraps it with `genesis_slot_number`. `crates/runtime/genesis/
devnet.json` is the devnet's, for the mock DA (Phase 9 adds Avail's). Strict JSON has no
comments, so every value is explained here.

"Locked" values are the project's decisions (`TODO.md`, Phase 0). "Devnet" values are
placeholders: **change them before any public network**.

| Field | Value | Source | Before a public network |
|---|---|---|---|
| `governance.admin` | the team's `sel1…` account | locked (testing) | a multisig or timelock |
| `bank.gas_token_balances` | 150,000,000 SEL each to the team's `sel1…` and `0x…` accounts | locked | real allocation and addresses |
| `bank.tokens` | none | devnet | |
| `accounts.accounts` | none: a key's default address needs no entry | devnet | |
| `accounts.enable_custom_account_mappings` | `true` | devnet (upstream's default) | decide |
| `uniqueness`, `operating_mode`, `fee_sponsor`, `blob_storage` | `null` | no configuration; the chain starts in Operator mode (locked) | |
| `fee_params.initial_base_fee_per_gas` | 1 gwei per dimension | locked | |
| `fee_params.params.min_base_fee_per_gas` | 0.1 gwei per dimension | locked | |
| `fee_params.params.base_fee_max_change_denominator` | 48 | locked | |
| `fee_params.params.elasticity_multiplier` | 2 | locked | |
| `fee_params.params.percent_base_fee_to_burn` | 10 | locked | |
| `fee_params.params.block_gas_limit` | 1e11 per dimension | locked, devnet only | set from the SP1 benchmark |
| `fee_params.params.max_tx_gas`, `max_forced_tx_gas` | 1e9, 5e5 | locked | |
| `sequencer_registry.seq_rollup_address` | the team's `sel1…` account | devnet | the operator's |
| `sequencer_registry.seq_da_address` | 32 zero bytes, the mock DA's sequencer address | devnet (mock DA) | the Avail account |
| `sequencer_registry.seq_bond`, `minimum_bond` | 1,000 SEL | devnet placeholder | size against the cost of a bad batch |
| `sequencer_registry.is_preferred_sequencer` | `true` | locked (preferred sequencer) | |
| `prover_incentives.minimum_bond`, `initial_provers` | 1,000 SEL; the team's `sel1…` account with 1,000 SEL | devnet placeholder | size, and the real provers |
| `prover_incentives.proving_penalty` | 100 SEL (at most the minimum bond) | devnet placeholder | size |
| `operator_incentives.reward_address` | the team's `sel1…` account | devnet | the operator's |
| `price_oracle.feeds` | none | devnet | the fee tokens' feeds |
| `fee_tokens.tokens`, `treasury` | none; the team's `sel1…` account | devnet | real tokens and treasury |
| `chain_state.chain_id`, `evm.chain_id` | 1961, equal (genesis refuses a mismatch) | locked | decide the old mainnet's replay (`TODO.md`, Phase 0) |
| `chain_state.inner_code_commitment`, `outer_code_commitment` | 32 zero bytes, the mock zkVM's | mock zkVM | the SP1 programs' commitments |
| `evm.fork` | `prague` | devnet (`EvmGenesisConfig`'s networks use Prague) | |
| `evm.creation_policy` | `everyone` | devnet | `allowlist` on the testnet until Phase 12 |
| `evm.precompiles` | `["bank_balance"]` | devnet and testnet enable it | |
| `evm.coinbase` | zero | devnet (value sent to it is stuck) | decide |
| `evm.max_code_size` | 24,576 (EIP-170) | devnet | |
| `evm.creators`, `evm.accounts` | none | devnet | predeploys, if any |

The two bonds are moved out of the `sel1…` account's balance into the registry's and the prover
module's accounts at genesis; the total supply stays 300,000,000 SEL (3 × 10²⁶ base units).

The maximum batch size (`max_batch_size_bytes`, Avail's per-extrinsic limit) has no genesis field
yet: the per-slot data cap is a constant until Phase 11's sequencing parameters (Phase 9 sets the
Avail value).

The locked sequencing values (`block_time_ms` 1000, `max_txs` 1000, `max_age_secs` 3600,
`skip_if_empty`, `deferred_slots_count` 240) likewise have no genesis field until Phase 11, so
`devnet.json` does not have them; today 240 is the constant `DEFERRED_SLOTS_COUNT`
(`crates/modules/sequencer-registry/src/lib.rs`).
