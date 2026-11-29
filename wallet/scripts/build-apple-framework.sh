#!/usr/bin/env bash
set -euo pipefail

wallet_root="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$wallet_root/.." && pwd)"
xcodebuild -version >/dev/null
xcrun --sdk iphoneos --show-sdk-path >/dev/null
xcrun --sdk iphonesimulator --show-sdk-path >/dev/null

# Installation is explicit; this script never changes the Rust toolchain or Xcode selection.
for rust_target in aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim; do
    if ! rustup target list --installed | rg -qx "$rust_target"; then
        echo "Missing Rust target: $rust_target. Install it with rustup target add $rust_target" >&2
        exit 1
    fi
    cargo build --manifest-path "$repo_root/Cargo.toml" --locked --release \
        -p epidermis-wallet-native --target "$rust_target"
done

output="$wallet_root/ios/Native/EpidermisWalletNative.xcframework"
if [ -e "$output" ]; then
    echo "Framework already exists: $output. Remove it explicitly before rebuilding." >&2
    exit 1
fi
mkdir -p "$(dirname "$output")"
xcodebuild -create-xcframework \
    -library "$repo_root/target/aarch64-apple-darwin/release/libepidermis_wallet_native.a" \
    -headers "$wallet_root/ios/Sources/CWalletNative/include" \
    -library "$repo_root/target/aarch64-apple-ios/release/libepidermis_wallet_native.a" \
    -headers "$wallet_root/ios/Sources/CWalletNative/include" \
    -library "$repo_root/target/aarch64-apple-ios-sim/release/libepidermis_wallet_native.a" \
    -headers "$wallet_root/ios/Sources/CWalletNative/include" \
    -output "$output"
