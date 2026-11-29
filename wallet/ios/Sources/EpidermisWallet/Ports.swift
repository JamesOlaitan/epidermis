import Foundation

struct DeviceKey: Sendable {
  var secret: Data
  let publicKey: String
}

struct StoredCredential: Codable, Sendable {
  let document: Data
  let issuer: TrustedIssuer
  let summary: CredentialSummary
}

struct ApprovalContext: Codable, Sendable {
  let requestJSON: String
  let credentialJSON: String
  let issuer: TrustedIssuer
  let holderPublicKey: String
  let expectedAudience: String

  enum CodingKeys: String, CodingKey {
    case issuer
    case requestJSON = "request_json"
    case credentialJSON = "credential_json"
    case holderPublicKey = "holder_public_key"
    case expectedAudience = "expected_audience"
  }
}

protocol WalletCrypto: Sendable {
  func generateKey() throws -> DeviceKey
  func publicKey(secret: Data) throws -> String
  func validateCredential(context: ApprovalContext, now: UInt64) throws -> CredentialSummary
  func review(context: ApprovalContext, now: UInt64) throws -> ValidatedReview
  func sign(context: ApprovalContext, digest: String, secret: Data, now: UInt64) throws -> Data
}

protocol WalletVault: Sendable {
  func publicKey(scope: String) async throws -> String?
  func saveKey(scope: String, key: DeviceKey) async throws
  func restoreEnrollment(scope: String, publicKey: String) async throws
  func saveCredential(scope: String, credential: StoredCredential) async throws
  func credential(scope: String, id: String) async throws -> StoredCredential
  func credentials(scope: String) async throws -> [CredentialSummary]
  func unlockKey(scope: String, reason: String) async throws -> Data
}

protocol ApprovalRequestLoading: Sendable {
  func load(id: String, party: RelyingParty) async throws -> Data
}
