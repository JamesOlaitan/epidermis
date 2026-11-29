import Foundation
import Testing

@testable import EpidermisWallet

// Test adapters are intentionally confined to this target; production always uses Keychain.
actor MemoryVault: WalletVault {
  var keys: [String: DeviceKey] = [:]
  var stored: [String: [StoredCredential]] = [:]
  var unlockCount = 0
  var suspendUnlock = false
  var unlockWaiter: CheckedContinuation<Data, any Error>?
  var unlockStarted: CheckedContinuation<Void, Never>?

  func publicKey(scope: String) -> String? { keys[scope]?.publicKey }
  func saveKey(scope: String, key: DeviceKey) throws {
    guard keys[scope] == nil else { throw WalletError.deviceKeyExists }
    keys[scope] = key
  }
  func restoreEnrollment(scope: String, publicKey: String) throws {
    guard let key = keys[scope], key.publicKey == publicKey else {
      throw WalletError.deviceKeyMissing
    }
  }
  func saveCredential(scope: String, credential: StoredCredential) {
    stored[scope, default: []].append(credential)
  }
  func credential(scope: String, id: String) throws -> StoredCredential {
    guard let credential = stored[scope]?.first(where: { $0.summary.id == id }) else {
      throw WalletError.credentialMissing
    }
    return credential
  }
  func credentials(scope: String) -> [CredentialSummary] {
    stored[scope, default: []].map(\.summary)
  }
  func unlockKey(scope: String, reason: String) async throws -> Data {
    unlockCount += 1
    guard let key = keys[scope] else { throw WalletError.deviceKeyMissing }
    if !suspendUnlock { return key.secret }
    return try await withCheckedThrowingContinuation { continuation in
      unlockWaiter = continuation
      unlockStarted?.resume()
      unlockStarted = nil
    }
  }
  func holdUnlock() { suspendUnlock = true }
  func waitForUnlock() async {
    if unlockWaiter != nil { return }
    await withCheckedContinuation { unlockStarted = $0 }
  }
  func releaseUnlock(scope: String) {
    unlockWaiter?.resume(returning: keys[scope]!.secret)
    unlockWaiter = nil
  }
}

final class TestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var value: UInt64 = 100
  func now() -> UInt64 { lock.withLock { value } }
  func set(_ time: UInt64) { lock.withLock { value = time } }
}

struct FixedRequests: ApprovalRequestLoading {
  let data: Data
  func load(id: String, party: RelyingParty) async throws -> Data { data }
}

struct FlowCrypto: WalletCrypto {
  let clockAfterSigning: TestClock?
  init(clockAfterSigning: TestClock? = nil) { self.clockAfterSigning = clockAfterSigning }
  func generateKey() throws -> DeviceKey {
    DeviceKey(secret: Data([1]), publicKey: UUID().uuidString)
  }
  func publicKey(secret: Data) throws -> String { "restored-public-key" }
  func validateCredential(context: ApprovalContext, now: UInt64) throws -> CredentialSummary {
    guard context.credentialJSON == "credential" else {
      throw WalletError.nativeFailure("credential_not_valid")
    }
    return CredentialSummary(id: "credential", issuer: "employer", claims: [], expiresAt: 200)
  }
  func review(context: ApprovalContext, now: UInt64) throws -> ValidatedReview {
    guard now < 200 else { throw WalletError.nativeFailure("request_expired") }
    return ValidatedReview(
      contextDigest: "digest", action: Action(kind: "transfer", fields: [["amount", "25"]]),
      audience: context.expectedAudience,
      challengeID: String(repeating: "a", count: 64), expiresAt: 200, credentialID: "credential",
      issuerID: "employer", requiredApprovers: 2, requiredClaims: [])
  }
  func sign(context: ApprovalContext, digest: String, secret: Data, now: UInt64) throws -> Data {
    guard now < 200 else { throw WalletError.nativeFailure("request_expired") }
    clockAfterSigning?.set(200)
    return Data(context.requestJSON.utf8)
  }
}

struct FlowFixture {
  let wallet: Wallet
  let vault = MemoryVault()
  let clock: TestClock
  let party: RelyingParty
  let issuer = TrustedIssuer(
    id: "employer", publicKey: "public", allowedClaimKinds: ["role"], active: true)
  let requestID = String(repeating: "a", count: 64)

  init(expireDuringSigning: Bool = false) throws {
    let clock = TestClock()
    self.clock = clock
    party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    wallet = Wallet(
      crypto: FlowCrypto(clockAfterSigning: expireDuringSigning ? clock : nil), vault: vault,
      requests: FixedRequests(data: Data("original request".utf8)), now: { clock.now() })
  }

  func enroll() async throws {
    _ = try await wallet.createEnrollmentKey(for: party)
    _ = try await wallet.importCredential(Data("credential".utf8), issuer: issuer, for: party)
  }

  func prepare() async throws -> ApprovalReview {
    try await wallet.prepare(requestID: requestID, credentialID: "credential", for: party)
  }
}

struct WalletFlowTests {
  @Test func approvalRequiresReviewAndUsesRetainedContext() async throws {
    let fixture = try FlowFixture()
    await #expect(throws: WalletError.reviewMissing) {
      try await fixture.wallet.approve(reviewID: UUID())
    }
    try await fixture.enroll()
    let review = try await fixture.prepare()
    #expect(review.action.fields == [["amount", "25"]])
    let proof = try await fixture.wallet.approve(reviewID: review.id)
    #expect(proof.submissionJSON == Data("original request".utf8))
    #expect(await fixture.vault.unlockCount == 1)
    await #expect(throws: WalletError.reviewMissing) {
      try await fixture.wallet.approve(reviewID: review.id)
    }
  }

  @Test func rejectionNeverUnlocksAKey() async throws {
    let fixture = try FlowFixture()
    try await fixture.enroll()
    let review = try await fixture.prepare()
    try await fixture.wallet.deny(reviewID: review.id)
    await #expect(throws: WalletError.reviewMissing) {
      try await fixture.wallet.approve(reviewID: review.id)
    }
    #expect(await fixture.vault.unlockCount == 0)
  }

  @Test func lateAuthenticationCannotReviveARejectedReview() async throws {
    let fixture = try FlowFixture()
    try await fixture.enroll()
    let review = try await fixture.prepare()
    await fixture.vault.holdUnlock()
    let approval = Task { try await fixture.wallet.approve(reviewID: review.id) }
    await fixture.vault.waitForUnlock()
    await #expect(throws: WalletError.busy) {
      try await fixture.wallet.approve(reviewID: review.id)
    }
    try await fixture.wallet.deny(reviewID: review.id)
    await fixture.vault.releaseUnlock(scope: fixture.party.scope)
    await #expect(throws: WalletError.cancelled) { try await approval.value }
  }

  @Test func expiryDuringAuthenticationPreventsSigning() async throws {
    let fixture = try FlowFixture()
    try await fixture.enroll()
    let review = try await fixture.prepare()
    await fixture.vault.holdUnlock()
    let approval = Task { try await fixture.wallet.approve(reviewID: review.id) }
    await fixture.vault.waitForUnlock()
    fixture.clock.set(200)
    await fixture.vault.releaseUnlock(scope: fixture.party.scope)
    await #expect(throws: WalletError.nativeFailure("request_expired")) { try await approval.value }
  }

  @Test func expiryDuringSigningPreventsPublishing() async throws {
    let fixture = try FlowFixture(expireDuringSigning: true)
    try await fixture.enroll()
    let review = try await fixture.prepare()
    await #expect(throws: WalletError.nativeFailure("request_expired")) {
      try await fixture.wallet.approve(reviewID: review.id)
    }
  }

  @Test func expiredReviewDoesNotPromptForBiometrics() async throws {
    let fixture = try FlowFixture()
    try await fixture.enroll()
    let review = try await fixture.prepare()
    fixture.clock.set(200)
    await #expect(throws: WalletError.nativeFailure("request_expired")) {
      try await fixture.wallet.approve(reviewID: review.id)
    }
    #expect(await fixture.vault.unlockCount == 0)
  }

  @Test func keyCreationNeverReplacesAnExistingEnrollment() async throws {
    let fixture = try FlowFixture()
    let original = try await fixture.wallet.createEnrollmentKey(for: fixture.party)
    await #expect(throws: WalletError.deviceKeyExists) {
      try await fixture.wallet.createEnrollmentKey(for: fixture.party)
    }
    #expect(try await fixture.wallet.enrollmentPublicKey(for: fixture.party) == original)
    let other = try RelyingParty(
      name: "Other", origin: URL(string: "https://other.example")!, audience: "other.example")
    let otherKey = try await fixture.wallet.createEnrollmentKey(for: other)
    #expect(otherKey != original)
  }

  @Test func invalidCredentialIsNotSaved() async throws {
    let fixture = try FlowFixture()
    _ = try await fixture.wallet.createEnrollmentKey(for: fixture.party)
    await #expect(throws: WalletError.nativeFailure("credential_not_valid")) {
      try await fixture.wallet.importCredential(
        Data("invalid".utf8), issuer: fixture.issuer, for: fixture.party)
    }
    #expect(try await fixture.wallet.credentials(for: fixture.party).isEmpty)
  }
}
