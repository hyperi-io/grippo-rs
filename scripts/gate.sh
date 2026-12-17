#!/usr/bin/env bash
# Project:   grippo
# File:      scripts/gate.sh
# Purpose:   The pre-push gate: lockfiles, fmt, clippy on four targets, the bench feature matrix, hyperi-ci check
# Language:  Bash
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Prints one `GATE <step> rc=<n>` line a step and runs them all, so no `set -e`.
# `--no-check` skips hyperi-ci check. Logs go to ${GATE_DIR} (default target/gate).

set -uo pipefail

# A build host's sccache server may drop its connection. Cargo goes on without it.
export SCCACHE_IGNORE_SERVER_IO_ERROR=1
# The build hosts have a PMU, so a growth check that can't count fails here.
export GRIPPO_REQUIRE_PMU=1

GATE_DIR="${GATE_DIR:-target/gate}"
mkdir -p "${GATE_DIR}"
failed=0
host=""

# step LABEL COMMAND...: run COMMAND into a log for the step, report its status, show its diagnostics.
step() {
    local label="${1}" code=0
    shift
    "$@" >"${GATE_DIR}/${label}.log" 2>&1 || code=$?
    echo "GATE ${label} rc=${code}"
    if [[ "${code}" -ne 0 ]]; then
        failed=$((failed + 1))
        grep -E -A8 '^(error|warning)' "${GATE_DIR}/${label}.log" | head -n 40
    fi
}

# clippy_on TARGET CARGO_ARGS...: clippy with warnings denied, on TARGET unless it is the host.
clippy_on() {
    local target="${1}"
    shift
    if [[ "${target}" == "${host}" ]]; then
        cargo clippy "$@" -- -D warnings
    else
        rustup target add "${target}" >/dev/null 2>&1
        cargo clippy "$@" --target "${target}" -- -D warnings
    fi
}

# bench_feature_steps: cargo check of grippo-bench for none and for each feature set gate_features.py lists.
bench_feature_steps() {
    local features feature rc=0
    features="$(python3 scripts/gate_features.py grippo-bench)" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        echo "GATE gate_features rc=${rc}, bench-features steps not run"
        failed=$((failed + 1))
        return
    fi
    for feature in "" $(tr ',' ' ' <<<"${features}"); do
        step "bench-features-${feature:-none}" cargo check --tests --manifest-path crates/grippo-bench/Cargo.toml \
            --no-default-features ${feature:+--features "${feature}"}
    done
}

main() {
    local lock dir label target no_c
    host="$(rustc -vV | sed -n 's/^host: //p')"
    git log -1 --format='%h %s'

    # Every tracked Cargo.lock has to resolve, as .hyperi-ci.yaml's cargo_lock check says.
    while IFS= read -r lock; do
        dir="$(dirname "${lock}")"
        label="${dir/#./root}"
        step "locked-${label//\//-}" cargo metadata --locked --format-version 1 --manifest-path "${dir}/Cargo.toml"
    done < <(git ls-files '*Cargo.lock')

    step fmt cargo fmt --all --check

    step clippy-x86_64-unknown-linux-gnu clippy_on x86_64-unknown-linux-gnu -p grippo --all-features --all-targets
    step clippy-aarch64-unknown-linux-gnu clippy_on aarch64-unknown-linux-gnu -p grippo --all-features --all-targets
    # A Linux host's C compiler can't build a C-backed dependency for darwin, so that pass lints the lib and bins on the features that reach none.
    # Tests, benches and examples take dev-dependencies that build C, and CI's darwin job covers those.
    if no_c="$(python3 scripts/gate_features.py grippo --no-c)"; then
        echo "darwin features without C: ${no_c}"
        step clippy-aarch64-apple-darwin clippy_on aarch64-apple-darwin -p grippo --features "${no_c}" --lib --bins
    else
        echo "GATE gate_features rc=1, clippy-aarch64-apple-darwin not run"
        failed=$((failed + 1))
    fi
    # The library alone, as --all-targets would build the C-backed dev-dependencies for wasm32.
    step clippy-wasm32-wasip2 clippy_on wasm32-wasip2 -p grippo --lib

    # The bench crate (its harness ported from Derek's Gungraun bench automation framework) builds on Linux alone so its other targets compile to an empty main.
    for target in aarch64-unknown-linux-gnu aarch64-apple-darwin; do
        step "clippy-bench-${target}" clippy_on "${target}" -p grippo-bench --all-targets
    done
    bench_feature_steps

    if [[ "${1:-}" != "--no-check" ]]; then
        step hyperi-ci-check hyperi-ci check
        echo "full log: ${GATE_DIR}/hyperi-ci-check.log"
        tail -n 15 "${GATE_DIR}/hyperi-ci-check.log"
    fi

    echo "GATE ${failed} step(s) failed"
    [[ "${failed}" -eq 0 ]]
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
