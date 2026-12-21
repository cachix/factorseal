#!/usr/bin/env bash
# Run in the Linux development shell after installing the browser test dependencies.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
node extensions/browser/build.mjs
cargo build --locked -p factorseal --all-features --bin factorseal-browser
cargo test --locked -p factorseal --all-features --lib --no-run \
  --message-format=json-render-diagnostics > "$work/build.jsonl"
test_bin=$(jq -er 'select(.target.name=="factorseal" and .profile.test and .executable) | .executable' "$work/build.jsonl")
mkdir "$work/deps"
cp "$test_bin" "$work/deps/test"
strip --strip-debug -o "$work/factorseal-browser" "$(dirname "$test_bin")/../factorseal-browser"
tar -cf "$work/fixture.tar" extensions/browser/{tests/{node_modules,passkeys.mjs},dist/chromium} \
  -C "$work" deps factorseal-browser

nix build --impure --file nix/tests/passkeys.nix --out-link "$work/driver"
export FACTORSEAL_VM_FIXTURE="$work/fixture.tar"
# Isolate the driver's shared files, VM disks and virtual TPM state per run.
export XDG_RUNTIME_DIR="$work"
cd "$work"
"$work/driver/bin/nixos-test-driver" --no-interactive
