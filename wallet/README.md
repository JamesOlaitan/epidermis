# Wallet

The wallet lets a person **review an exact action and sign their approval for it**. In a two-approval bank transfer, each wallet shows the amount and accounts, then produces one signed approval. The bank's backend collects both approvals and gets the final decision from the service. [Trust API](../services/README.md)

This is an iOS 17+ Swift package with a wallet actor and a SwiftUI approval screen. The host app handles pairing, enrollment transport, incoming links, approval delivery, and navigation.

## Review to signature

1. **Start from an established pairing.** The host supplies the bank's HTTPS origin for fetching requests and its audience for checking whom the approval is for. The incoming link supplies the request ID. The wallet fetches from the configured origin and blocks redirects so the request ID stays with that service. During enrollment, a trusted issuer signs a credential that ties the wallet's public key to the holder's claims. [Pairing](ios/Sources/EpidermisWallet/RelyingParty.swift) · [Request client](ios/Sources/EpidermisWallet/ApprovalRequestClient.swift)
2. **Keep the details the user reviewed.** `Wallet.prepare` fetches the pending transfer and loads the enrolled credential. Rust checks the request ID, audience, action digest, validity period, and approval requirements. It verifies the credential against the issuer saved at enrollment and rejects characters that can obscure what the screen shows. Swift keeps the validated context and displays every signed field. Keep the raw field names and values visible even when adding friendly formatting. [Preparation](ios/Sources/EpidermisWallet/Wallet.swift#L81) · [Native checks](native/src/review.rs#L64) · [Display](ios/Sources/EpidermisWalletUI/ApprovalScreen.swift#L74)
3. **Sign after explicit approval.** `Wallet.approve` reserves the review and requests a fresh biometric match before reading the key. Authentication can take time. When it returns, the wallet checks that the review is still active. Rust checks that the saved context matches what was reviewed, validates it again, and signs the challenge. The wallet checks cancellation and expiry before releasing the proof. Rejecting clears the review, so a late biometric match cannot revive it. [Approval and rejection](ios/Sources/EpidermisWallet/Wallet.swift#L110) · [Signing](native/src/lib.rs#L54)

The wallet checks its enrollment copy of the issuer metadata. Final verification uses the backend's current issuer permissions and revocations.

## Why the code is split this way

- **Actor-managed state machine.** A review goes from ready to reserved while signing, then clears on rejection, failure, or completion. Swift can resume other work while the actor awaits biometrics, so the wallet checks the review ID again after unlocking the key. Keep that state in `Wallet` so signing and cancellation use the same record. [State and transitions](ios/Sources/EpidermisWallet/Wallet.swift#L110)
- **Ports and adapters.** `Wallet` calls interfaces for key storage, native crypto, and request loading. The public initializer connects Keychain, Rust, and HTTPS. Tests can hold a key unlock open or advance the clock to exercise timing. Keep transport in the request client and the signing format and credential rules in Core. Both the wallet and the service use the same Rust wire types. [Wallet interfaces](ios/Sources/EpidermisWallet/Ports.swift) · [Core](../core/README.md) · [Wire crate](../core/wire/src/lib.rs)

## Where to look next

- **What if the user rejects while Face ID is still running?** [Late authentication test](ios/Tests/EpidermisWalletTests/WalletFlowTests.swift#L155)
- **What if the request expires during authentication or signing?** [Expiry tests](ios/Tests/EpidermisWalletTests/WalletFlowTests.swift#L170)
- **What if enrollment stops after creating the key?** [Provisioning recovery test](ios/Tests/EpidermisWalletTests/ProvisioningRecoveryTests.swift#L55)
- **How do two wallet approvals become a server receipt?** [End-to-end transfer test](ios/Tests/EpidermisWalletTests/ServiceIntegrationTests.swift#L55)

## Use it in an app

<details>
<summary>Host setup, enrollment, and approval delivery</summary>

1. Add `wallet/ios` as a local Swift package and link `EpidermisWallet` and `EpidermisWalletUI`. Create one `Wallet(vaultNamespace:)` per app session with a stable, app-specific namespace. Configure `NSFaceIDUsageDescription`, signing, and a matching Keychain access group. [Example entitlements](apple-checks/Host/TestHost.entitlements)
2. Create `RelyingParty` from authenticated app configuration and call `createEnrollmentKey(for:)`. Send the public key through the host's authenticated issuer enrollment flow. Import the returned credential with `importCredential(_:issuer:for:)` using independently authenticated issuer metadata. The wallet checks the credential against the saved public key and issuer before storing it. `enrollmentPublicKey(for:)` retrieves the existing key's public part for issuance retries. `credentials(for:)` lists saved credentials. [Enrollment and import](ios/Sources/EpidermisWallet/Wallet.swift#L35)
3. Present `ApprovalScreen(wallet:party:credentialID:requestID:onDecision:)` with the saved credential ID and incoming nonce. On `.approved`, forward `SignedApproval.submissionJSON` to the authenticated proof collector. It combines the presentations and calls `/v1/verifications` using the backend API token. On `.rejected`, dismiss the screen. Rejection stays local. [Approval screen](ios/Sources/EpidermisWalletUI/ApprovalScreen.swift) · [Service API](../services/README.md#http-reference)

</details>

## Key and request rules

<details>
<summary>Keychain protection, interrupted enrollment, and request handling</summary>

- **Pairing and request links.** Keys are scoped to the canonical HTTPS origin and audience. Credentials still carry the issuer's stable subject ID and claims. The random 256-bit nonce grants read access to the pending action, so keep request URLs out of logs, analytics, referrers, and caches. The client checks the final URL and JSON media type, streams at most 1 MiB, and leaves backend bearer credentials with the proof collector. [Pairing scope](ios/Sources/EpidermisWallet/RelyingParty.swift) · [Fetch rules](ios/Sources/EpidermisWallet/ApprovalRequestClient.swift)
- **Key protection.** The protocol uses SLH-DSA-SHA2-128s and Apple's Secure Enclave signing interface uses P-256. The wallet therefore stores its key bytes in Keychain and signs in Rust. Private items use `WhenPasscodeSetThisDeviceOnly`, `biometryCurrentSet`, and disabled synchronization. Each unlock uses a fresh biometric-only `LAContext` with reuse and passcode fallback disabled. Metadata uses `WhenUnlockedThisDeviceOnly`. Removing the passcode or changing enrolled biometrics can make the key inaccessible. Plan issuer-approved re-enrollment and revocation for key loss. [Keychain rules](ios/Sources/EpidermisWallet/KeychainWalletVault.swift) · [Biometric policy](ios/Sources/EpidermisWallet/KeychainItems.swift)
- **Secret handling.** Signing briefly puts key bytes in the app process, so this design trusts that process. Rust clears native output buffers on release, and Swift clears its owned secret buffer. Swift `Data` copies can outlive that cleanup. Keep keys out of JSON and subprocess arguments, and keep keys, credentials, requests, and proofs out of logs. Reuse the native adapter when changing signing. [Swift bridge](ios/Sources/EpidermisWallet/NativeWalletCrypto.swift) · [Rust C boundary](native/src/ffi.rs) · [Core key access](../core/src/crypto.rs#L26)
- **Interrupted enrollment.** Keychain stores the private key and metadata as two items. If writing metadata fails, the saved key remains. `recoverEnrollmentKey(for:)` uses a fresh biometric unlock, derives that key's public part in Rust, and publishes a missing empty enrollment record. A completed enrollment blocks recovery. [Recovery implementation](ios/Sources/EpidermisWallet/Wallet.swift#L47) · [Write order](ios/Sources/EpidermisWallet/KeychainWalletVault.swift#L24)

</details>

## Build and verify

With Rust/Cargo, Go 1.23+, Swift 6+, and Make, run from the repository root.

```sh
make -C wallet test
```

This runs the Swift wallet flow, a two-wallet integration through native Rust and the Go service on loopback port 18082, and the service regression checks. The integration uses a temporary issuer and checks replay rejection. For Swift unit tests after `make -C wallet build`, run `swift test --package-path wallet/ios --disable-xctest`. [Makefile](Makefile)

<details>
<summary>Apple framework and simulator checks</summary>

Select full Xcode and install the Apple Silicon Rust targets.

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
make -C wallet ios-framework
```

The package uses `ios/Native/EpidermisWalletNative.xcframework` when built. It contains arm64 Mac, iPhone, and simulator slices. After Rust changes, remove the generated framework before rebuilding. Local macOS tests can link the workspace release library directly. Distribute the packaged framework. [Swift package](ios/Package.swift) · [Build script](scripts/build-apple-framework.sh)

Install XcodeGen and boot a disposable iPhone simulator. Replace `YOUR_SIMULATOR_UDID` with its ID.

```sh
make -C wallet test-apple-simulator SIMULATOR_ID=YOUR_SIMULATOR_UDID
```

The runner uses a disposable Keychain namespace, restores the previous biometric setting, and saves `.xcresult` bundles under `target/`. See the recorded hardware and simulator results when changing key protection, display, or cancellation behavior. [Validation results](VALIDATION.md) · [Hardware signing and preview](apple-checks/README.md)

</details>
