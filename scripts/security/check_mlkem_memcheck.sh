#!/usr/bin/env bash
# Run from the repository root on x86-64 Linux with Valgrind headers installed.
set -euo pipefail
manifest=gauntlet/tier8_ct/ctgrind_harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
binary="$CARGO_TARGET_DIR/release/ctgrind_harness"
git rev-parse HEAD
uname -srmo
lscpu | sed -n '/^Model name:/p'
rustc -vV
valgrind --version
sha256sum "$manifest" "${manifest%/*}/Cargo.lock"
cargo build --release --locked --manifest-path "$manifest"
sha256sum "$binary"
status=0
# Keep both results if a check fails.
for mode in control marked; do
    args=()
    if [[ $mode == control ]]; then args+=(--control); fi
    echo "Running $mode"
    valgrind --tool=memcheck --track-origins=yes --error-exitcode=1 "$binary" "${args[@]}" || status=1
done
exit "$status"
