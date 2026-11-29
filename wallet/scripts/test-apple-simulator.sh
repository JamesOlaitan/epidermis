#!/usr/bin/env bash
set -euo pipefail

wallet_root="$(cd "$(dirname "$0")/.." && pwd)"
repo_root="$(cd "$wallet_root/.." && pwd)"
simulator_id="${1:?Provide a disposable iPhone Simulator UDID}"
mkdir -p "$repo_root/target"
results="$(mktemp -d "$repo_root/target/apple-validation.XXXXXX")"
echo "Apple validation artifacts: $results"
project="$wallet_root/apple-checks/WalletAppleChecks.xcodeproj"
input_pid=""

xcrun simctl list devices available --json > "$results/devices.json"
python3 - "$simulator_id" "$results/devices.json" <<'PY'
import json,sys
values=json.load(open(sys.argv[2]))["devices"].values()
if not any(item["udid"] == sys.argv[1] for group in values for item in group):
    raise SystemExit("Choose an available Simulator UDID, never a physical device")
PY
xcrun devicectl device settings biometrics --device "$simulator_id" --json-output "$results/biometrics-before.json" >/dev/null
original_biometrics="$(python3 - "$results/biometrics-before.json" <<'PY'
import json,sys
items=json.load(open(sys.argv[1]))["result"]["biometrics"]
assert len(items)==1, "Choose a simulator with one biometric type"
print("--enable" if items[0]["enabled"] else "--disable")
PY
)"

# Only the selected simulator's biometric state is changed; preserve the caller's setting.
cleanup() {
    if [[ -n "$input_pid" ]]; then kill "$input_pid" 2>/dev/null || true; fi
    xcrun devicectl device settings biometrics --device "$simulator_id" "$original_biometrics" >/dev/null
}
trap cleanup EXIT

if [[ ! -d "$wallet_root/ios/Native/EpidermisWalletNative.xcframework" ]]; then
    make -C "$wallet_root" ios-framework
fi
if [[ ! -d "$project" ]]; then
    xcodegen generate --spec "$wallet_root/apple-checks/project.yml"
fi

cd "$wallet_root/ios"
xcodebuild test -scheme EpidermisWallet-Package \
    -destination "platform=iOS Simulator,id=$simulator_id" \
    -derivedDataPath "$repo_root/target/apple-unit-derived" \
    -resultBundlePath "$results/unit-tests.xcresult" CODE_SIGNING_ALLOWED=NO > "$results/unit-tests.log" 2>&1

ui_command=(xcodebuild test -project "$project" -scheme WalletAppleChecks
    -destination "platform=iOS Simulator,id=$simulator_id"
    -derivedDataPath "$repo_root/target/apple-ui-derived" CODE_SIGN_IDENTITY=-)

xcrun devicectl device settings biometrics --device "$simulator_id" --disable
"${ui_command[@]}" -resultBundlePath "$results/no-biometrics.xcresult" \
    -only-testing:WalletChecksUITests/KeychainUITests/testMissingBiometricsDeniesEnrollment > "$results/no-biometrics.log" 2>&1

xcrun devicectl device settings biometrics --device "$simulator_id" --enable
python3 "$wallet_root/apple-checks/simulator-input.py" "$simulator_id" "$results/ui-tests.log" > "$results/biometric-input.log" 2>&1 &
input_pid=$!
"${ui_command[@]}" -resultBundlePath "$results/ui-tests.xcresult" \
    -skip-testing:WalletChecksUITests/KeychainUITests/testMissingBiometricsDeniesEnrollment > "$results/ui-tests.log" 2>&1
wait "$input_pid"
input_pid=""
echo "Apple simulator checks passed. Results: $results"
