import Foundation

public actor Wallet {
  private struct Pending: Sendable {
    let id: UUID
    let party: RelyingParty
    let context: ApprovalContext
    let summary: ValidatedReview
  }

  private let crypto: any WalletCrypto
  private let vault: any WalletVault
  private let requests: any ApprovalRequestLoading
  private let now: @Sendable () -> UInt64
  private var busy = false
  private var pending: Pending?

  public init(vaultNamespace: String) {
    self.crypto = NativeWalletCrypto()
    self.vault = KeychainWalletVault(namespace: vaultNamespace)
    self.requests = ApprovalRequestClient()
    self.now = { UInt64(max(0, Date().timeIntervalSince1970)) }
  }

  init(
    crypto: any WalletCrypto, vault: any WalletVault, requests: any ApprovalRequestLoading,
    now: @escaping @Sendable () -> UInt64
  ) {
    self.crypto = crypto
    self.vault = vault
    self.requests = requests
    self.now = now
  }

  public func createEnrollmentKey(for party: RelyingParty) async throws -> String {
    try beginOperation()
    defer { busy = false }
    guard try await vault.publicKey(scope: party.scope) == nil else {
      throw WalletError.deviceKeyExists
    }
    var key = try crypto.generateKey()
    defer { key.secret.resetBytes(in: 0..<key.secret.count) }
    try await vault.saveKey(scope: party.scope, key: key)
    return key.publicKey
  }

  public func recoverEnrollmentKey(for party: RelyingParty) async throws -> String {
    try beginOperation()
    defer { busy = false }
    guard try await vault.publicKey(scope: party.scope) == nil else {
      throw WalletError.deviceKeyExists
    }
    var secret = try await vault.unlockKey(
      scope: party.scope, reason: "Recover the existing enrollment for \(party.name)")
    defer { secret.resetBytes(in: 0..<secret.count) }
    try Task.checkCancellation()
    let publicKey = try crypto.publicKey(secret: secret)
    try await vault.restoreEnrollment(scope: party.scope, publicKey: publicKey)
    return publicKey
  }

  public func importCredential(_ document: Data, issuer: TrustedIssuer, for party: RelyingParty)
    async throws -> CredentialSummary
  {
    try beginOperation()
    defer { busy = false }
    let publicKey = try await enrollmentPublicKey(for: party)
    let context = try approvalContext(
      request: Data(), document: document, issuer: issuer, publicKey: publicKey, party: party)
    let summary = try crypto.validateCredential(context: context, now: now())
    try await vault.saveCredential(
      scope: party.scope,
      credential: StoredCredential(document: document, issuer: issuer, summary: summary))
    return summary
  }

  public func credentials(for party: RelyingParty) async throws -> [CredentialSummary] {
    try await vault.credentials(scope: party.scope)
  }

  public func prepare(requestID: String, credentialID: String, for party: RelyingParty) async throws
    -> ApprovalReview
  {
    try beginOperation()
    defer { busy = false }
    let document = try await requests.load(id: requestID, party: party)
    let credential = try await vault.credential(scope: party.scope, id: credentialID)
    let publicKey = try await enrollmentPublicKey(for: party)
    let context = try approvalContext(
      request: document, document: credential.document, issuer: credential.issuer,
      publicKey: publicKey, party: party)
    let summary = try crypto.review(context: context, now: now())
    guard summary.challengeID == requestID else {
      throw WalletError.nativeFailure("request_mismatch")
    }
    try Task.checkCancellation()
    let id = UUID()
    pending = Pending(id: id, party: party, context: context, summary: summary)
    return ApprovalReview(
      id: id,
      partyName: party.name,
      origin: party.origin,
      action: summary.action,
      audience: summary.audience,
      expiresAt: summary.expiresAt,
      issuerID: summary.issuerID,
      requiredApprovers: summary.requiredApprovers)
  }

  public func approve(reviewID: UUID) async throws -> SignedApproval {
    let review = try reserveApproval(reviewID)
    defer {
      busy = false
      pending = nil
    }
    try checkPublicationDeadline(review.summary.expiresAt)
    var secret = try await vault.unlockKey(
      scope: review.party.scope, reason: "Approve the action reviewed for \(review.party.name)")
    defer { secret.resetBytes(in: 0..<secret.count) }
    try requireActiveReview(reviewID)
    let submission = try crypto.sign(
      context: review.context, digest: review.summary.contextDigest, secret: secret, now: now())
    try requireActiveReview(reviewID)
    try checkPublicationDeadline(review.summary.expiresAt)
    return SignedApproval(challengeID: review.summary.challengeID, submissionJSON: submission)
  }

  public func deny(reviewID: UUID) throws {
    guard pending?.id == reviewID else { throw WalletError.reviewMissing }
    // An authentication result arriving later cannot revive a rejected request.
    pending = nil
  }

  private func beginOperation() throws {
    guard !busy, pending == nil else { throw WalletError.busy }
    busy = true
  }

  private func reserveApproval(_ id: UUID) throws -> Pending {
    guard !busy else { throw WalletError.busy }
    guard let pending, pending.id == id else { throw WalletError.reviewMissing }
    busy = true
    return pending
  }

  private func requireActiveReview(_ id: UUID) throws {
    try Task.checkCancellation()
    guard pending?.id == id else { throw WalletError.cancelled }
  }

  public func enrollmentPublicKey(for party: RelyingParty) async throws -> String {
    guard let key = try await vault.publicKey(scope: party.scope) else {
      throw WalletError.deviceKeyMissing
    }
    return key
  }

  private func checkPublicationDeadline(_ deadline: UInt64) throws {
    guard now() < deadline else { throw WalletError.nativeFailure("request_expired") }
  }

  private func approvalContext(
    request: Data, document: Data, issuer: TrustedIssuer, publicKey: String, party: RelyingParty
  ) throws -> ApprovalContext {
    guard request.count <= 1 << 20, document.count <= 1 << 20,
      let requestJSON = String(data: request, encoding: .utf8),
      let credentialJSON = String(data: document, encoding: .utf8)
    else { throw WalletError.requestTooLarge }
    return ApprovalContext(
      requestJSON: requestJSON,
      credentialJSON: credentialJSON,
      issuer: issuer,
      holderPublicKey: publicKey,
      expectedAudience: party.audience)
  }
}
