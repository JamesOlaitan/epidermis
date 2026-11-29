import Foundation

public struct Claim: Codable, Equatable, Sendable {
  public let kind: String
  public let value: String
}

public struct Action: Codable, Equatable, Sendable {
  public let kind: String
  public let fields: [[String]]
}

/// Issuer keys must come from the enrollment integration, never an approval request.
public struct TrustedIssuer: Codable, Equatable, Sendable {
  public let id: String
  public let publicKey: String
  public let allowedClaimKinds: [String]
  public let active: Bool

  public init(id: String, publicKey: String, allowedClaimKinds: [String], active: Bool) {
    self.id = id
    self.publicKey = publicKey
    self.allowedClaimKinds = allowedClaimKinds
    self.active = active
  }

  enum CodingKeys: String, CodingKey {
    case id, active
    case publicKey = "public_key"
    case allowedClaimKinds = "allowed_claim_kinds"
  }
}

public struct CredentialSummary: Codable, Equatable, Sendable {
  public let id: String
  public let issuer: String
  public let claims: [Claim]
  public let expiresAt: UInt64

  enum CodingKeys: String, CodingKey {
    case id, issuer, claims
    case expiresAt = "expires_at"
  }
}

struct ValidatedReview: Decodable, Sendable {
  let contextDigest: String
  let action: Action
  let audience: String
  let challengeID: String
  let expiresAt: UInt64
  let credentialID: String
  let issuerID: String
  let requiredApprovers: Int
  let requiredClaims: [Claim]

  enum CodingKeys: String, CodingKey {
    case action, audience
    case contextDigest = "context_digest"
    case challengeID = "challenge_id"
    case expiresAt = "expires_at"
    case credentialID = "credential_id"
    case issuerID = "issuer_id"
    case requiredApprovers = "required_approvers"
    case requiredClaims = "required_claims"
  }
}

public struct ApprovalReview: Sendable {
  public let id: UUID
  public let partyName: String
  public let origin: URL
  public let action: Action
  public let audience: String
  public let expiresAt: UInt64
  public let issuerID: String
  public let requiredApprovers: Int
}

public struct SignedApproval: Sendable {
  public let challengeID: String
  /// The relying-party backend collects these submissions before calling verification.
  public let submissionJSON: Data
}

public enum WalletError: Error, Equatable, Sendable {
  case invalidParty
  case invalidRequestID
  case requestUnavailable
  case requestTooLarge
  case deviceKeyExists
  case deviceKeyMissing
  case credentialMissing
  case busy
  case reviewMissing
  case cancelled
  case storageFailure(Int32)
  case biometricAuthenticationFailed
  case biometricProtectionUnavailable
  case nativeFailure(String)
}
