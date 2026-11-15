#!/usr/bin/env bash
# Compile the compatibility probe against an unchanged historical source tree.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(git rev-parse --show-toplevel)"
baseline="${1:-053476ced49da503ea187dd941797b1b9e6540b8}"
scratch_root="$HOME/warehouse/nsshared-public-ingress-compat"
mkdir -p "$scratch_root"
scratch="$(mktemp -d "$scratch_root/run-XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
git archive "$baseline" | tar -x -C "$scratch"
cp tools/compat/public_ingress_old_peer.rs "$scratch/crates/nsshared-control/tests/public_ingress_old_peer.rs"
cp crates/nsshared-control/tests/vectors/account/usage/public-ingress.vec "$scratch/crates/nsshared-control/tests/vectors/account/usage/"
cd "$scratch"
# Respect the caller's isolated target, or place all build output inside scratch.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$scratch/target}"
cargo test -p nsshared-control --test public_ingress_old_peer --locked
