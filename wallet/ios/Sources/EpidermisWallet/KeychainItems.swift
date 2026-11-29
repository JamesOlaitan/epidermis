import Foundation
import LocalAuthentication
import Security

// This seam replaces OS calls in interruption tests; queries and access policies stay explicit.
protocol KeychainItems: Sendable {
  func add(_ query: [String: Any]) -> OSStatus
  func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus
  func read(_ query: [String: Any]) -> (OSStatus, Data?)
  func authenticate(_ context: LAContext, reason: String) async throws
  func supportsBiometrics() -> Bool
}

struct SystemKeychainItems: KeychainItems {
  func add(_ query: [String: Any]) -> OSStatus {
    SecItemAdd(query as CFDictionary, nil)
  }

  func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
    SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
  }

  func read(_ query: [String: Any]) -> (OSStatus, Data?) {
    var value: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &value)
    return (status, value as? Data)
  }

  func authenticate(_ context: LAContext, reason: String) async throws {
    do {
      guard
        try await context.evaluatePolicy(
          .deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
      else {
        throw WalletError.biometricAuthenticationFailed
      }
    } catch let error as LAError {
      switch error.code {
      case .userCancel, .appCancel, .systemCancel, .userFallback:
        throw WalletError.cancelled
      case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
        throw WalletError.biometricProtectionUnavailable
      default:
        throw WalletError.biometricAuthenticationFailed
      }
    }
  }

  func supportsBiometrics() -> Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }
}
