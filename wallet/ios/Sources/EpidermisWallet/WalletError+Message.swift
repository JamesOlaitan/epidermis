import Foundation

extension WalletError: LocalizedError {
  public var errorDescription: String? {
    switch self {
    case .invalidParty: "This service has not been paired with the wallet."
    case .invalidRequestID, .requestUnavailable: "This approval request could not be retrieved."
    case .requestTooLarge: "This request exceeds the wallet's size limit."
    case .deviceKeyExists: "This service already has an enrollment key on this device."
    case .deviceKeyMissing:
      "The device key is unavailable. Contact the issuer to enroll this device again."
    case .credentialMissing: "Choose an enrolled credential for this service."
    case .busy: "Finish or reject the current request first."
    case .reviewMissing: "Review the request before approving it."
    case .cancelled: "The approval was cancelled."
    case .storageFailure: "The wallet could not access its device storage."
    case .biometricAuthenticationFailed: "Biometric authentication failed."
    case .biometricProtectionUnavailable:
      "Set a device passcode and enroll Face ID or Touch ID to use this wallet."
    case .nativeFailure(let code):
      switch code {
      case "request_expired", "credential_not_valid":
        "This request or credential is no longer valid. Ask for a new request."
      case "audience_mismatch", "action_mismatch", "review_changed", "request_mismatch":
        "The request does not match the approval context."
      case "unsafe_display_text": "This action contains text that cannot be displayed safely."
      default: "The request could not be verified."
      }
    }
  }
}
