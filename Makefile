# Mirrors .github/workflows/ci.yml so the same checks run locally (`doctest-codes`, `udeps` and
# `fuzz` need nightly).
.PHONY: ci fmt clippy guest test test32 doctest-codes deny audit udeps fuzz upstream-diff state-tests state-tests32 evm-contracts evm-contracts-check

ci: fmt clippy guest test test32 doctest-codes deny audit udeps fuzz state-tests state-tests32 evm-contracts-check

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# `$(call tree_lacks,<cargo tree arguments>,<extended regex>)`: fails if `cargo tree` fails or its
# output matches the regex (a bare `! cargo tree ... | grep ...` passes when `cargo tree` fails).
tree_lacks = tree="$$(cargo tree $(1))" && ! printf '%s\n' "$$tree" | grep -E '$(2)'

# The runtime's module crates (`crates/modules/*`, Phase 6), `selendra-capabilities`,
# `selendra-kernels`, `selendra-stf` and `selendra-runtime`, checked like `selendra-modules-api`:
# lint and tests in the guest configuration (`guest`), 32-bit tests in both configurations
# (`test32`), doctests without default features (`doctest-codes`). Each has `native`,
# `arbitrary` and `test-utils` features and a self dev-dependency turning on `test-utils` only.
# Add each crate here when it is written (`crates/modules/README.md`).
MODULE_CRATES := selendra-governance selendra-bank selendra-evm selendra-accounts selendra-uniqueness selendra-fee-params selendra-sequencer-registry selendra-operator-incentives selendra-prover-incentives selendra-operating-mode selendra-price-oracle selendra-fee-tokens selendra-fee-sponsor selendra-capabilities selendra-chain-state selendra-blob-storage selendra-kernels selendra-stf selendra-runtime
comma := ,
empty :=
space := $(empty) $(empty)
# One recipe line per crate: `$(call each_module,<name of a per-crate command below>)`.
define each_module
$(foreach crate,$(MODULE_CRATES),$(call $(1),$(crate))
)
endef

# The zk guest configuration (no `native`): lint it, and fail if OS randomness reaches it.
# `selendra-state` and the mock adapters have no self dev-dependency turning `native` on, and
# `selendra-modules-api`'s turns on only `test-utils`, so their tests (witness replay,
# checkpoint, cache, the known-answer vectors of the state hasher; the mock types, proofs and
# hints; gas, specs, ids; the derives' state layouts and module ids) also build and run in the
# guest configuration (`selendra-macros`, proc macros, runs on the host only). One line per
# crate: a shared invocation would unify dev-dependency features across the crates. State is
# hashed with SHA-256 only (`StateHasher`): fail if another hash crate reaches the state crate
# (on any target), or if nomt-core's built-in hashers get enabled anywhere (under any workspace
# feature, on any target).
guest:
	cargo clippy -p selendra-interface --no-default-features --locked -- -D warnings
	cargo clippy -p selendra-primitives --no-default-features --locked -- -D warnings
	cargo clippy -p selendra-state --no-default-features --all-targets --locked -- -D warnings
	cargo test -p selendra-state --no-default-features --locked
	cargo clippy -p selendra-mock-da --no-default-features --all-targets --locked -- -D warnings
	cargo test -p selendra-mock-da --no-default-features --locked
	cargo clippy -p selendra-mock-zkvm --no-default-features --all-targets --locked -- -D warnings
	cargo test -p selendra-mock-zkvm --no-default-features --locked
	cargo clippy -p selendra-modules-api --no-default-features --all-targets --locked -- -D warnings
	cargo test -p selendra-modules-api --no-default-features --locked
	$(call each_module,guest_module)
	$(call tree_lacks,-p selendra-interface -p selendra-primitives -p selendra-state -p selendra-mock-da -p selendra-mock-zkvm -p selendra-modules-api $(addprefix -p ,$(MODULE_CRATES)) --no-default-features -e normal --locked,getrandom)
	$(call tree_lacks,-p selendra-state --no-default-features -e normal --target all --locked,(blake3|sha3) v)
	$(call tree_lacks,-e features -i nomt-core --all-features --target all --locked,sha2-hasher|blake3-hasher)
	# revm and revm-precompile take no features: a native-only backend would split nodes and guest (D11).
	$(call tree_lacks,-e features -i revm-precompile -i revm --all-features --target all --locked,revm(-precompile)? feature)
	# `install_crypto` is a process-global crypto override: never call it.
	! grep -rn --include='*.rs' install_crypto crates/
	# The uncharged state accessor charges no state gas (D1-B: the EVM prices its accesses with
	# Ethereum gas): its names appear only in `selendra-state` and the EVM crate. Without one of
	# them the type parameter of `MeteredRef::uncharged` cannot be given or inferred.
	! grep -rnwE --include='*.rs' 'UnchargedRef|UnchargedUse|PricedByEvmGas' crates/ fuzz/ | grep -vE '^crates/(state|modules/evm)/'
	# Inside the EVM crate the names must not leave it either (P7-11): a bare-`pub` `use` or `type`
	# line that mentions one would re-export the accessor to every crate (`pub(crate)`,
	# `pub(super)` and `pub(in ...)` are fine), and a `#[macro_export]` macro is callable from any
	# crate without naming it.
	! grep -rnE --include='*.rs' '^[[:space:]]*pub[[:space:]]+(use|type)[[:space:]].*(UnchargedRef|UnchargedUse|PricedByEvmGas)' crates/modules/evm/
	! grep -rn --include='*.rs' '#\[macro_export' crates/modules/evm/

test:
	cargo test --workspace --all-features --locked

# Tests with a 32-bit `usize`, like the SP1 guest (musl: no 32-bit system libraries needed).
# Every feature except the node's storage stack (RocksDB and NOMT are not built for 32-bit
# targets): the `rockbound` and `selendra-db` crates and `selendra-state/rockbound` are left out.
# `selendra-interface/native` makes each crate's `native` mandatory (its `__if_native!` guard).
# Cargo builds proc-macro crates for the host, so `selendra-macros`' tests build and run on the
# host here; what its derives generate is tested 32-bit by `selendra-modules-api`'s tests.
# `foreach` joins its results with spaces: strip them, or the shell splits the value.
TEST32_FEATURES := $(subst $(space),,selendra-interface/native,selendra-interface/arbitrary,selendra-primitives/native,selendra-state/native,selendra-state/arbitrary,selendra-mock-da/native,selendra-mock-zkvm/native,selendra-modules-api/native,selendra-modules-api/arbitrary$(foreach crate,$(MODULE_CRATES),$(comma)$(crate)/native$(comma)$(crate)/arbitrary))
test32:
	rustup target add i686-unknown-linux-musl
	cargo test --workspace --exclude rockbound --exclude selendra-db --features $(TEST32_FEATURES) --locked --target i686-unknown-linux-musl
	cargo test -p selendra-state --no-default-features --locked --target i686-unknown-linux-musl
	cargo test -p selendra-mock-da --no-default-features --locked --target i686-unknown-linux-musl
	cargo test -p selendra-mock-zkvm --no-default-features --locked --target i686-unknown-linux-musl
	cargo test -p selendra-modules-api --no-default-features --locked --target i686-unknown-linux-musl
	$(call each_module,test32_module)

# `compile_fail` doctests pin the error they fail with (```compile_fail,E0277). Stable rustdoc
# only checks that compilation fails, so a doctest broken by a typo or a missing import would
# still pass; nightly rustdoc also checks the code. Every `compile_fail` doctest must name one
# (the grep: `compile_fail` anywhere in a fence's info string, e.g. ```rust,compile_fail, must
# be followed in it by an `E####` code), and every doctest runs on nightly in both
# configurations `make test` and `make guest` run doctests in (all features; `selendra-state`,
# the mock adapters and `selendra-modules-api` without default features, one line per crate as
# in `make guest`).
# `RUSTFLAGS=""`: nightly may add warnings unrelated to the doctests.
doctest-codes:
	! grep -rnE --include='*.rs' '```[^`]*compile_fail' crates | grep -vE '```[^`]*compile_fail[^`]*E[0-9]{4}'
	RUSTFLAGS="" cargo +nightly test --doc --workspace --all-features --locked --no-fail-fast
	RUSTFLAGS="" cargo +nightly test --doc -p selendra-state --no-default-features --locked
	RUSTFLAGS="" cargo +nightly test --doc -p selendra-mock-da --no-default-features --locked
	RUSTFLAGS="" cargo +nightly test --doc -p selendra-mock-zkvm --no-default-features --locked
	RUSTFLAGS="" cargo +nightly test --doc -p selendra-modules-api --no-default-features --locked
	$(call each_module,doctest_module)

deny:
	cargo deny check advisories bans licenses sources

audit:
	cargo audit --deny warnings

udeps:
	RUSTFLAGS="" cargo +nightly udeps --workspace --all-targets --all-features --locked

# Fuzz every target for FUZZ_SECS seconds (needs nightly + cargo-fuzz).
FUZZ_SECS ?= 60
fuzz:
	cd fuzz && export RUSTFLAGS="" && for t in $$(cargo +nightly fuzz list); do cargo +nightly fuzz run $$t -- -max_total_time=$(FUZZ_SECS) || exit 1; done

upstream-diff:
	scripts/upstream-diff.sh

# The Ethereum state tests (EEST v5.4.0, Prague) through Selendra's EVM configuration (Phase 7
# S10a). The fixtures are a 257 MB download (`scripts/fetch-state-tests.sh`, into
# `target/fixtures`). `state-tests32` runs the same fixtures with a 32-bit `usize`; both must report
# the same buckets.
state-tests:
	dir="$$(scripts/fetch-state-tests.sh)" && SELENDRA_STATE_TESTS="$$dir" cargo test --release -p selendra-evm --test state_tests --locked -- --ignored --nocapture

state-tests32:
	rustup target add i686-unknown-linux-musl
	dir="$$(scripts/fetch-state-tests.sh)" && SELENDRA_STATE_TESTS="$$dir" cargo test --release -p selendra-evm --test state_tests --locked --target i686-unknown-linux-musl -- --ignored --nocapture

# The Solidity fixtures of the EVM module's tests (Phase 7 S10b): `evm-contracts` rebuilds the
# checked-in artifacts with the pinned solc 0.8.39 (`scripts/build-evm-contracts.sh` downloads it
# into `target/solc-0.8.39`); `evm-contracts-check` fails if they differ from their sources.
evm-contracts:
	scripts/build-evm-contracts.sh

evm-contracts-check:
	scripts/build-evm-contracts.sh --check

# The per-crate commands of `MODULE_CRATES` (for `each_module`).
guest_module = cargo clippy -p $(1) --no-default-features --all-targets --locked -- -D warnings && cargo test -p $(1) --no-default-features --locked
test32_module = cargo test -p $(1) --no-default-features --locked --target i686-unknown-linux-musl
doctest_module = RUSTFLAGS="" cargo +nightly test --doc -p $(1) --no-default-features --locked
