import Foundation
import LocalAuthentication
import Security
import Testing

@testable import EpidermisWallet

private final class InterruptedKeychain: KeychainItems, @unchecked Sendable {
  private let lock = NSLock()
  private var values: [String: Data] = [:]
  private var failRecordWrite = true
  var privateReadStatus: OSStatus = errSecSuccess
  var authenticationError: WalletError?
  private(set) var privateReads = 0

  func add(_ query: [String: Any]) -> OSStatus {
    lock.withLock {
      let account = query[kSecAttrAccount as String] as! String
      if account.hasPrefix("record:"), failRecordWrite { return errSecNotAvailable }
      if values[account] != nil { return errSecDuplicateItem }
      values[account] = query[kSecValueData as String] as? Data
      return errSecSuccess
    }
  }

  func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
    lock.withLock {
      let account = query[kSecAttrAccount as String] as! String
      guard values[account] != nil else { return errSecItemNotFound }
      values[account] = attributes[kSecValueData as String] as? Data
      return errSecSuccess
    }
  }

  func read(_ query: [String: Any]) -> (OSStatus, Data?) {
    lock.withLock {
      let account = query[kSecAttrAccount as String] as! String
      if account.hasPrefix("key:") { privateReads += 1 }
      if account.hasPrefix("key:"), privateReadStatus != errSecSuccess {
        return (privateReadStatus, nil)
      }
      guard let data = values[account] else { return (errSecItemNotFound, nil) }
      return (errSecSuccess, data)
    }
  }

  func authenticate(_ context: LAContext, reason: String) async throws {
    if let error = lock.withLock({ authenticationError }) { throw error }
  }
  func supportsBiometrics() -> Bool { true }
  func allowMetadataPublication() { lock.withLock { failRecordWrite = false } }
}

struct ProvisioningRecoveryTests {
  @Test func restartRecoveryPreservesThePreviouslyWrittenPrivateKey() async throws {
    let items = InterruptedKeychain()
    let party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    let originalVault = KeychainWalletVault(namespace: "test-only", items: items)
    var original = try NativeWalletCrypto().generateKey()
    defer { original.secret.resetBytes(in: 0..<original.secret.count) }
    // Simulate termination after the private item was committed, before metadata publication.
    await #expect(throws: WalletError.storageFailure(errSecNotAvailable)) {
      try await originalVault.saveKey(scope: party.scope, key: original)
    }
    let restartedVault = KeychainWalletVault(namespace: "test-only", items: items)
    let wallet = Wallet(
      crypto: NativeWalletCrypto(), vault: restartedVault, requests: FixedRequests(data: Data()),
      now: { 100 })
    await #expect(throws: WalletError.deviceKeyMissing) {
      try await wallet.enrollmentPublicKey(for: party)
    }
    await #expect(throws: WalletError.deviceKeyExists) {
      try await wallet.createEnrollmentKey(for: party)
    }
    await #expect(throws: WalletError.storageFailure(errSecNotAvailable)) {
      try await wallet.recoverEnrollmentKey(for: party)
    }
    items.allowMetadataPublication()
    #expect(try await wallet.recoverEnrollmentKey(for: party) == original.publicKey)
    #expect(try await wallet.enrollmentPublicKey(for: party) == original.publicKey)
    #expect(
      try await restartedVault.unlockKey(scope: party.scope, reason: "Test recovery")
        == original.secret)
    await #expect(throws: WalletError.deviceKeyExists) {
      try await wallet.recoverEnrollmentKey(for: party)
    }
  }

  @Test func recoveryRequiresAnExistingUnlockableKey() async throws {
    let items = InterruptedKeychain()
    let party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    let vault = KeychainWalletVault(namespace: "test-only", items: items)
    let wallet = Wallet(
      crypto: NativeWalletCrypto(), vault: vault, requests: FixedRequests(data: Data()),
      now: { 100 })
    await #expect(throws: WalletError.deviceKeyMissing) {
      try await wallet.recoverEnrollmentKey(for: party)
    }
    items.privateReadStatus = errSecUserCanceled
    await #expect(throws: WalletError.cancelled) {
      try await wallet.recoverEnrollmentKey(for: party)
    }
    #expect(try await vault.publicKey(scope: party.scope) == nil)
  }
  @Test func failedAuthenticationNeverReadsPrivateKeyMaterial() async throws {
    for failure in [WalletError.cancelled, .biometricAuthenticationFailed] {
      let items = InterruptedKeychain()
      items.authenticationError = failure
      let vault = KeychainWalletVault(namespace: "test-only", items: items)
      await #expect(throws: failure) {
        try await vault.unlockKey(scope: "scope", reason: "Test denial")
      }
      #expect(items.privateReads == 0)
    }
  }

}
