#!/usr/bin/env bash
# Fetches the Ethereum Execution Spec Tests (EEST) state tests the conformance runner needs
# (Phase 7 S10a, M1 and M2) and prints the directory to give it (`SELENDRA_STATE_TESTS`).
#
# Pinned: release v5.4.0, asset `fixtures_stable.tar.gz`, by SHA-256. Nothing is vendored: the
# fixtures go to `${SELENDRA_FIXTURES:-target/fixtures}/eest-v5.4.0/`. Idempotent: a marker file
# holds the digest of what was extracted (it is written last), and a second run downloads
# nothing. Progress goes to stderr; stdout is the directory only.
set -euo pipefail

VERSION="v5.4.0"
SHA256="92cf1b47ad12fb27163261fc3c1cea5df72439cab507983d06b56c94f8741909"
URL="https://github.com/ethereum/execution-spec-tests/releases/download/${VERSION}/fixtures_stable.tar.gz"

root="${SELENDRA_FIXTURES:-target/fixtures}/eest-${VERSION}"
marker="${root}/.sha256"

if [[ -f "${marker}" && "$(cat "${marker}")" == "${SHA256}" && -d "${root}/state_tests" ]]; then
    echo "state tests already fetched" >&2
    echo "$(cd "${root}" && pwd)/state_tests"
    exit 0
fi

mkdir -p "${root}"
# An unfinished earlier run has no marker, and its extraction is overwritten below.
rm -f "${marker}"

# The archive is this run's own file (concurrent runs share only the extraction directory): the
# digest is checked on the file that is extracted, and the file is deleted on any exit.
archive="$(mktemp -p "${root}" fixtures_stable.XXXXXX.tar.gz)"
trap 'rm -f "${archive}"' EXIT

echo "downloading ${URL}" >&2
curl -fsSL --retry 3 -o "${archive}" "${URL}"

if ! echo "${SHA256}  ${archive}" | sha256sum -c - >&2; then
    echo "SHA-256 mismatch: refusing the download" >&2
    exit 1
fi

# Only the top-level state tests (the archive also holds the blockchain and engine tests, which
# have their own `state_tests` directories: the pattern is anchored).
tar -xzf "${archive}" -C "${root}" --strip-components=1 --wildcards 'fixtures/state_tests/*'
rm -f "${archive}"
if [[ ! -d "${root}/state_tests" ]]; then
    echo "the archive has no state_tests directory" >&2
    exit 1
fi
echo "${SHA256}" > "${marker}"

echo "$(cd "${root}" && pwd)/state_tests"
