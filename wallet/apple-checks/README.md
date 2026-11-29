# Apple platform checks

This development-only app hosts the production Keychain adapter and approval view. It supplies Face ID usage text and a Keychain access group, which a bare unsigned test bundle cannot supply. It uses only `com.epidermis.development.apple-checks` for its disposable keys. It is not the production wallet app.

## Files and responsibilities

- `Host/WalletChecksApp.swift`: run actual enrollment, private-key unlock, and local provisioning recovery; report test status.
- `Host/ReviewLayoutCheck.swift`: render the real approval screen with display fixtures; host the canvas preview. Fixture adapters cannot generate a proof.
- `Host/TestHost.entitlements`: scope Keychain access to the test app's signed identifier.
- `Tests/KeychainUITests.swift`: drive persistence, authentication, recovery, and denial checks.
- `Tests/ReviewLayoutUITests.swift`: check complete long values, large text, rejection, clipping, and touch targets.
- `project.yml`: generate the test project with XcodeGen; generated signing settings stay out of Git.
- `simulator-input.py`: feed requested biometric events through Xcode's simulator API; refuse physical device IDs.

## Simulator

Requires Xcode 27+, XcodeGen, and the framework from `make -C wallet ios-framework`. Use a disposable simulator: toggling biometric enrollment can invalidate its stored keys.

```sh
make -C wallet test-apple-simulator SIMULATOR_ID=<booted-simulator-udid>
```

The runner creates the project if missing, runs package unit tests, checks enrollment denial with biometrics disabled, then checks success, recovery, failed-match denial, background cancellation, and both layouts with biometrics enabled. A nonmatching face may leave Face ID waiting for another attempt; the test checks that no key is released and then cancels by backgrounding. The runner restores the prior biometric setting and retains result bundles and logs in `target/apple-validation.*`.

The full backend subprocess test stays on macOS because iOS cannot launch Go/Rust command-line executables. `make -C wallet test` runs that integration separately.

## Physical iPhone

Generate the project with `xcodegen generate --spec wallet/apple-checks/project.yml`, then open `WalletAppleChecks.xcodeproj`. Select your Team for the app and UI-test targets. The phone must be paired, unlocked, in Developer Mode, and trust your development certificate. Signing identities and Team IDs belong to local Xcode configuration.

Run the round trip with the phone facing you. The test drives the buttons; complete the Face ID prompts as they appear:

```sh
xcodebuild test \
  -project wallet/apple-checks/WalletAppleChecks.xcodeproj \
  -scheme WalletAppleChecks \
  -destination 'platform=iOS,id=<device-udid>' \
  -only-testing:WalletChecksUITests/KeychainUITests/testBiometricUnlockAndProvisioningRecovery \
  -allowProvisioningUpdates
```

The test verifies public-key identity across app restart, unlocks through real biometrics, removes only the test enrollment metadata, restarts, recovers the existing private key, and deletes its disposable test items. Simulator biometric-input commands are never used for this test.

## Xcode canvas

Open `Host/ReviewLayoutCheck.swift` and resume the **Approval review** preview in Xcode's canvas. Its `#Preview` renders `ApprovalScreen` with a long destination, all signed fields, and the normal Reject action. It uses local display fixtures and no network or real enrollment. Select `WalletChecks` as the preview host if Xcode asks.

Keep authentication and signing changes in the SDK. Add behavior to this host only when a real OS policy or display needs verification; keep fixture data separate from live Keychain checks.
