#!/usr/bin/env bash
# Builds the Solidity fixtures of the EVM module's tests (Phase 7 S10b, M1 and M2): downloads the
# pinned `solc`, compiles `crates/modules/evm/tests/contracts/*.sol` into `.../out/`.
#
#   scripts/build-evm-contracts.sh           rebuild `out/` from the sources
#   scripts/build-evm-contracts.sh --check   compile into a temporary directory and fail if it
#                                            differs from `out/` (the artifacts match their sources)
#
# Pinned: solc 0.8.39 (linux-amd64) by SHA-256, the digest of the official `list.json`. Nothing is
# vendored: the compiler goes to `${SELENDRA_SOLC_DIR:-target/solc-0.8.39}/solc`. It is downloaded
# to a temporary file, verified, and only then made executable and moved into place, so a second
# run downloads nothing. The default EVM version of solc 0.8.39 is osaka (it has `CLZ`): the
# flags always say prague, the genesis fork. Progress goes to stderr.
set -euo pipefail

VERSION="0.8.39"
SHA256="b8b0642d46838575d3177628b685564b52f51f2aee546cb4dce781951d23c666"
URL="https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.39+commit.ce47f2c8"

mode="build"
case "${1:-}" in
    "") ;;
    --check) mode="check" ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 2
        ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sources="${root}/crates/modules/evm/tests/contracts"
out="${sources}/out"
dir="${SELENDRA_SOLC_DIR:-${root}/target/solc-${VERSION}}"
solc="${dir}/solc"

digest_ok() {
    [[ -f "${solc}" ]] && echo "${SHA256}  ${solc}" | sha256sum -c --status -
}

if ! digest_ok; then
    mkdir -p "${dir}"
    download="$(mktemp -p "${dir}" solc.XXXXXX)"
    trap 'rm -f "${download}"' EXIT
    echo "downloading ${URL}" >&2
    curl -fsSL --retry 3 -o "${download}" "${URL}"
    if ! echo "${SHA256}  ${download}" | sha256sum -c - >&2; then
        echo "SHA-256 mismatch: refusing the download" >&2
        exit 1
    fi
    chmod +x "${download}"
    mv -f "${download}" "${solc}"
fi

# Compiles every source into the (new) directory `$1`. The flags are fixed; `--metadata-hash none`
# keeps the code free of the sources' hash. A contract with no code (an interface) leaves empty
# `.bin` files: they and its ABI are removed, so `out/` holds one set per deployable contract.
compile() {
    local target="$1"
    mkdir -p "${target}"
    (
        cd "${sources}"
        "${solc}" --evm-version prague --optimize --optimize-runs 200 --metadata-hash none \
            --bin --bin-runtime --abi --overwrite -o "${target}" -- *.sol >&2
    )
    local bin
    for bin in "${target}"/*.bin; do
        if [[ ! -s "${bin}" ]]; then
            local name="${bin%.bin}"
            rm -f "${name}.bin" "${name}.bin-runtime" "${name}.abi"
        fi
    done
}

if [[ "${mode}" == "check" ]]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT
    echo "compiling into a temporary directory" >&2
    compile "${tmp}/out"
    if ! diff -r "${tmp}/out" "${out}" >&2; then
        echo "the artifacts in ${out} do not match their sources: run scripts/build-evm-contracts.sh" >&2
        exit 1
    fi
    echo "the artifacts match their sources" >&2
else
    rm -rf "${out}"
    compile "${out}"
    echo "built ${out}" >&2
fi
