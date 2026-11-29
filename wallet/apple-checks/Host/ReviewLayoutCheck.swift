import EpidermisWalletUI
import Foundation
import SwiftUI

@testable import EpidermisWallet

// Display fixtures exercise the real approval view without enrolling an issuer or approving a proof.
struct ReviewLayoutCheck: View {
  static let destination = "US" + String(repeating: "1234567890", count: 100) + "TAIL"
  @State private var rejected = false
  private let party = try! RelyingParty(
    name: "Layout fixture bank", origin: URL(string: "https://bank.example")!,
    audience: "bank.example")
  private let wallet = Wallet(
    crypto: LayoutCrypto(), vault: LayoutVault(), requests: UnusedLayoutRequests(),
    now: { UInt64(Date().timeIntervalSince1970) })

  var body: some View {
    if rejected {
      Text("Review rejected")
    } else {
      ApprovalScreen(
        wallet: wallet, party: party, credentialID: "fixture",
        requestID: String(repeating: "a", count: 64)
      ) { decision in
        if case .rejected = decision { rejected = true }
      }
    }
  }
}

private struct LayoutCrypto: WalletCrypto {
  func generateKey() throws -> DeviceKey { throw WalletError.requestUnavailable }
  func publicKey(secret: Data) throws -> String { throw WalletError.requestUnavailable }
  func validateCredential(context: ApprovalContext, now: UInt64) throws -> CredentialSummary {
    throw WalletError.requestUnavailable
  }
  func sign(context: ApprovalContext, digest: String, secret: Data, now: UInt64) throws -> Data {
    throw WalletError.requestUnavailable
  }
  func review(context: ApprovalContext, now: UInt64) throws -> ValidatedReview {
    ValidatedReview(
      contextDigest: "fixture",
      action: Action(
        kind: "bank.transfer",
        fields: [
          ["amount_minor", "2500000000"], ["currency", "USD"],
          ["destination_account", ReviewLayoutCheck.destination],
          ["source_account", "US987654321"],
        ]), audience: "bank.example", challengeID: String(repeating: "a", count: 64),
      expiresAt: now + 300,
      credentialID: "fixture", issuerID: "layout-fixture", requiredApprovers: 2, requiredClaims: [])
  }
}

private actor LayoutVault: WalletVault {
  func publicKey(scope: String) -> String? { "fixture" }
  func saveKey(scope: String, key: DeviceKey) throws { throw WalletError.requestUnavailable }
  func restoreEnrollment(scope: String, publicKey: String) throws {
    throw WalletError.requestUnavailable
  }
  func saveCredential(scope: String, credential: StoredCredential) throws {
    throw WalletError.requestUnavailable
  }
  func credentials(scope: String) -> [CredentialSummary] { [] }
  func unlockKey(scope: String, reason: String) throws -> Data {
    throw WalletError.requestUnavailable
  }
  func credential(scope: String, id: String) -> StoredCredential {
    StoredCredential(
      document: Data("fixture".utf8),
      issuer: TrustedIssuer(
        id: "layout-fixture", publicKey: "fixture", allowedClaimKinds: [], active: true),
      summary: CredentialSummary(
        id: "fixture", issuer: "layout-fixture", claims: [], expiresAt: UInt64.max))
  }
}

private struct UnusedLayoutRequests: ApprovalRequestLoading {
  func load(id: String, party: RelyingParty) async throws -> Data { Data("fixture".utf8) }
}

#Preview("Approval review") {
  ReviewLayoutCheck()
}
