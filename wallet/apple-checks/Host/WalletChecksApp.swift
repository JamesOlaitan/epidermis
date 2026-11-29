import Foundation
import Security
import SwiftUI

@testable import EpidermisWallet

// This app is a development test host, with its own disposable Keychain namespace.
@main
struct WalletChecksApp: App {
  @StateObject private var checks = KeychainChecks()

  var body: some Scene {
    WindowGroup {
      if ProcessInfo.processInfo.arguments.contains("--review-layout") {
        ReviewLayoutCheck()
      } else {
        ScrollView {
          VStack(alignment: .leading, spacing: 20) {
            Text("Epidermis Keychain checks").font(.title)
            Text("These checks use only this app's disposable test keys.")
            Text(checks.status).accessibilityIdentifier("status")
            Text(checks.publicKey).font(.caption.monospaced()).accessibilityIdentifier("publicKey")
            Button("Create test enrollment") { Task { await checks.createEnrollment() } }
              .accessibilityIdentifier("create")
            Button("Unlock original key") { Task { await checks.unlockKey() } }
              .accessibilityIdentifier("unlock")
            Button("Remove test metadata") { Task { await checks.removeMetadata() } }
              .accessibilityIdentifier("removeMetadata")
            Button("Recover existing enrollment") { Task { await checks.recoverEnrollment() } }
              .accessibilityIdentifier("recover")
            Button("Delete this app's test keys", role: .destructive) {
              Task { await checks.clearTestKeys() }
            }
            .accessibilityIdentifier("clear")
          }
          .padding(24)
          .buttonStyle(.bordered)
        }
        .task { await checks.loadEnrollment() }
      }
    }
  }
}

@MainActor
final class KeychainChecks: ObservableObject {
  @Published private(set) var status = "Ready"
  @Published private(set) var publicKey = "No enrollment"
  private let namespace = "com.epidermis.development.apple-checks"
  private let party: RelyingParty
  private let vault: KeychainWalletVault
  private let wallet: Wallet

  init() {
    party = try! RelyingParty(
      name: "Epidermis test host", origin: URL(string: "https://wallet-checks.example")!,
      audience: "wallet-checks.example")
    vault = KeychainWalletVault(namespace: namespace)
    wallet = Wallet(
      crypto: NativeWalletCrypto(), vault: vault, requests: UnusedRequests(),
      now: { UInt64(Date().timeIntervalSince1970) })
  }

  func loadEnrollment() async {
    do {
      publicKey = try await vault.publicKey(scope: party.scope) ?? "No enrollment"
    } catch { status = String(describing: error) }
  }

  func createEnrollment() async {
    do {
      publicKey = try await wallet.createEnrollmentKey(for: party)
      status = "Created"
    } catch { status = String(describing: error) }
  }

  func unlockKey() async {
    status = "Waiting for authentication"
    do {
      var secret = try await vault.unlockKey(
        scope: party.scope, reason: "Verify the disposable Epidermis key")
      defer { secret.resetBytes(in: 0..<secret.count) }
      let restored = try NativeWalletCrypto().publicKey(secret: secret)
      guard restored == publicKey else { throw WalletError.nativeFailure("key_mismatch") }
      status = "Unlocked original key"
    } catch { status = String(describing: error) }
  }

  func removeMetadata() async {
    let result = SecItemDelete(
      [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: namespace,
        kSecAttrAccount as String: "record:" + party.scope,
        kSecAttrSynchronizable as String: false,
        kSecUseDataProtectionKeychain as String: true,
      ] as CFDictionary)
    if result == errSecSuccess {
      publicKey = "No enrollment"
      status = "Metadata removed"
    } else {
      status = "Metadata removal failed: \(result)"
    }
  }

  func recoverEnrollment() async {
    status = "Waiting for authentication"
    do {
      publicKey = try await wallet.recoverEnrollmentKey(for: party)
      status = "Recovered existing key"
    } catch { status = String(describing: error) }
  }

  func clearTestKeys() async {
    let result = SecItemDelete(
      [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: namespace,
        kSecAttrSynchronizable as String: false,
        kSecUseDataProtectionKeychain as String: true,
      ] as CFDictionary)
    if result == errSecSuccess || result == errSecItemNotFound {
      publicKey = "No enrollment"
      status = "Test keys deleted"
    } else {
      status = "Test cleanup failed: \(result)"
    }
  }
}

private struct UnusedRequests: ApprovalRequestLoading {
  func load(id: String, party: RelyingParty) async throws -> Data {
    throw WalletError.requestUnavailable
  }
}
