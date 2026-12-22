# Solidity fixtures of the EVM module's tests (Phase 7 S10b)

Sources (`*.sol`) are Selendra's own, short and written for the tests: no inheritance trees, no
libraries, an exact `pragma solidity 0.8.39;` and `SPDX-License-Identifier: UNLICENSED` (the
repository declares no license). `out/` holds the checked-in artifacts the tests read with
`include_str!`; no test needs the compiler or the network.

## The compiler

| | |
|--|--|
| version | solc 0.8.39+commit.ce47f2c8 (linux-amd64) |
| URL | `https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.39+commit.ce47f2c8` |
| SHA-256 | `b8b0642d46838575d3177628b685564b52f51f2aee546cb4dce781951d23c666` (from the official `list.json`) |
| flags | `--evm-version prague --optimize --optimize-runs 200 --metadata-hash none --bin --bin-runtime --abi` |

The default EVM version of solc 0.8.39 is `osaka` (it emits `CLZ`, which the genesis fork,
Prague, does not have), so `--evm-version prague` is always given. The script downloads the
compiler to a temporary file, checks the digest, and only then makes it executable
(`target/solc-0.8.39/solc`).

## Artifacts

One set per contract the tests deploy, named after the contract: `X.bin` (the creation code, hex),
`X.bin-runtime` (the code of the deployed contract, hex) and `X.abi` (solc's JSON ABI). They have
no absolute paths and no metadata hash, so they are the same on every machine. Interfaces have no
code and leave nothing in `out/` (the script drops their empty files). `Token`, `Pair` and
`Router` have immutables, so their `.bin-runtime` is not what is stored (the immutables are zero
in it); the others are, and a test checks it.

## The contracts

| contract | what it is for |
|----------|----------------|
| `Token` | An ERC-20. The constructor mints the supply to the deployer; only the deployer mints more. Reverts with reason strings. |
| `Pair` | A constant-product pair of two tokens (Uniswap V2's rule and 0.3% fee), `uint112` reserves with a checked bound, `mint`, `swap`, `Sync` and `Swap` events. |
| `Router` | The router of one pair: `addLiquidity`, `getAmountOut`, `swapExactTokensForTokens` for a two-token path. The swap of the Phase 12 fixtures. |
| `Create2Factory` | `deploy(salt, initCode)` (payable: the call's value endows the new contract) with `CREATE2` (an event with the address; the zero address on a collision), and a view computing the address. |
| `Reverts` | One failure per function: `Error(string)`, a custom error with arguments, `Panic(0x12)`, `Panic(0x01)`, a storage write followed by a revert, a loop that runs out of gas, and a nested call that does. |
| `Events` | Logs of zero to four topics (an anonymous event with four indexed fields), data only, indexed fields only. |
| `BlockValues` | Stores `blockhash(block.number - 1)`, `basefee`, `chainid`, `timestamp`, `gasprice`, `number`, `coinbase`, `gaslimit` and `prevrandao`, one per slot (0 to 8), and returns them. |

The tests: `tests/solidity.rs` (each contract's behaviour, with plain revm as the reference of the
gas), `tests/differential.rs` (random sequences against plain revm) and `tests/bench_fixtures.rs`
(the Phase 12 scenarios).

## Rebuilding and checking

```sh
make evm-contracts        # scripts/build-evm-contracts.sh: rebuilds out/
make evm-contracts-check  # compiles into a temporary directory and fails on any difference
```

Both need the network once (to fetch the compiler) and are not part of `make ci`. Change a source,
run `make evm-contracts`, and commit the sources and the artifacts together.
