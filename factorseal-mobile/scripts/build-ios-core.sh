#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "${1:-Release}" in
  Debug) profile=release ;;
  *) profile=mobile ;;
esac
output="$root/build/ios"
case "$PLATFORM_NAME" in
  iphoneos) target=aarch64-apple-ios ;;
  iphonesimulator) target=aarch64-apple-ios-sim ;;
  *) echo "Unsupported iOS platform $PLATFORM_NAME" >&2; exit 1 ;;
esac
env -i HOME="$HOME" PATH="$HOME/.cargo/bin:$PATH" IPHONEOS_DEPLOYMENT_TARGET=16.0 \
  cargo build --locked --manifest-path "$root/core/Cargo.toml" --package factorseal-mobile \
  --profile "$profile" --target "$target" --target-dir "$output/target" --features gpui
cp "$output/target/$target/$profile/libfactorseal_mobile.a" "$TARGET_TEMP_DIR/"
