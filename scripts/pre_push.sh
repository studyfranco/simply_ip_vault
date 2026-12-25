#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

test_log=$(mktemp)
trap 'rm -f -- "$test_log"' EXIT
cargo test --workspace --verbose --color never 2>&1 | tee "$test_log"
if ! grep -Eq '^test result: ok\.' "$test_log" ||
    grep -E '^test result:' "$test_log" | grep -Ev '0 failed; 0 ignored;'; then
    echo "Every test suite must pass with zero failed and zero ignored tests." >&2
    exit 1
fi

rm -f Cargo.lock && cargo generate-lockfile --quiet
if chrono_tree="$(cargo tree -i chrono 2>&1)"; then
    echo "ERROR: forbidden dependency 'chrono' found in dependency tree:" >&2
    echo "$chrono_tree" >&2
    exit 1
elif [[ "$chrono_tree" != *"did not match any packages"* ]]; then
    echo "ERROR: failed to inspect dependency tree for 'chrono':" >&2
    echo "$chrono_tree" >&2
    exit 1
fi
cargo audit --deny warnings
bash -n scripts/test_e2e.sh scripts/pre_push.sh scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
