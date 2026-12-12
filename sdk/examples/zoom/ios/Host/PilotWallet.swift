import Combine
import EpidermisSDK
import EpidermisWallet
import Foundation

struct PilotReview: Identifiable {
  let invitation: ApprovalInvitation
  let credentialID: String
  let party: RelyingParty
  var id: String { invitation.requestID }
}

struct PilotPairing: Codable {
  let origin: URL

  func relyingParty() throws -> RelyingParty {
    try RelyingParty(name: "Epidermis meeting pilot", origin: origin, audience: "epidermis.zoom.pilot")
  }
}

@MainActor final class PilotWallet: ObservableObject {
  let wallet = Wallet(vaultNamespace: "com.epidermis.development.zoom-pilot")
  private let delivery = ApprovalDelivery()
  private var pending: (SignedApproval, PilotReview)?
  private var queuedInvitation: URL?
  private var didRestore = false
  @Published private(set) var party: RelyingParty?
  @Published private(set) var publicKey: String?
  @Published private(set) var credentials: [CredentialSummary] = []
  @Published var selectedCredential = ""
  @Published var review: PilotReview?
  @Published private(set) var sending = false
  @Published private(set) var canRetry = false
  @Published private(set) var message = ""

  func restorePairing() async {
    guard !didRestore else { return }
    defer {
      didRestore = true
      if let queuedInvitation {
        self.queuedInvitation = nil
        openInvitation(queuedInvitation)
      }
    }
    guard let data = UserDefaults.standard.data(forKey: "pilot-pairing") else { return }
    do {
      party = try JSONDecoder().decode(PilotPairing.self, from: data).relyingParty()
      try await loadEnrollment()
    } catch { message = error.localizedDescription }
  }

  func importFile(_ url: URL) async {
    do {
      let opened = url.startAccessingSecurityScopedResource()
      defer { if opened { url.stopAccessingSecurityScopedResource() } }
      guard let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
        size <= 64 << 10
      else { throw ApprovalDeliveryError.invalidResponse }
      let data = try Data(contentsOf: url)
      if let party {
        try await importCredential(data, for: party)
      } else {
        party = try JSONDecoder().decode(PilotPairing.self, from: data).relyingParty()
        UserDefaults.standard.set(data, forKey: "pilot-pairing")
        message = "Paired. Create a key for enrollment."
      }
      try await loadEnrollment()
    } catch { message = error.localizedDescription }
  }

  func provisionKey(recover: Bool) async {
    guard let party else { return }
    do {
      publicKey =
        if recover { try await wallet.recoverEnrollmentKey(for: party) }
        else { try await wallet.createEnrollmentKey(for: party) }
      message = "Share the public key with the pilot organizer."
    } catch { message = error.localizedDescription }
  }

  func openInvitation(_ url: URL) {
    guard didRestore else {
      queuedInvitation = url
      return
    }
    do {
      guard let party, !selectedCredential.isEmpty else {
        message = "Import an enrollment credential before opening the invitation."
        return
      }
      guard review == nil, pending == nil else {
        message = "Finish the current approval before opening another invitation."
        return
      }
      review = PilotReview(
        invitation: try ApprovalInvitation(url: url), credentialID: selectedCredential, party: party)
    } catch { message = error.localizedDescription }
  }

  func deliver(_ approval: SignedApproval, for review: PilotReview) {
    pending = (approval, review)
    Task { await sendPendingApproval() }
  }

  func sendPendingApproval() async {
    guard !sending, let (approval, review) = pending else { return }
    sending = true
    canRetry = false
    defer { sending = false }
    do {
      let result = try await delivery.submit(approval, invitation: review.invitation, for: review.party)
      switch result {
      case .pending(let received, let required):
        message = "Approval delivered. \(received) of \(required) submissions received."
      case .verified(let receipt):
        message = "Verified with \(receipt.approvalCount) approvals."
      }
      pending = nil
    } catch {
      message = error.localizedDescription
      canRetry = true
    }
  }

  func discardPendingApproval() {
    pending = nil
    canRetry = false
    message = "Approval discarded from this device."
  }

  private func importCredential(_ data: Data, for party: RelyingParty) async throws {
    guard let bundle = try JSONSerialization.jsonObject(with: data) as? [String: Any],
      let issuer = bundle["issuer"] as? [String: Any],
      let credential = bundle["credential"] as? [String: Any]
    else { throw ApprovalDeliveryError.invalidResponse }
    let metadata = try JSONDecoder().decode(
      TrustedIssuer.self, from: JSONSerialization.data(withJSONObject: issuer))
    let saved = try await wallet.importCredential(
      JSONSerialization.data(withJSONObject: credential), issuer: metadata, for: party)
    selectedCredential = saved.id
    message = "Credential imported."
  }

  private func loadEnrollment() async throws {
    guard let party else { return }
    publicKey = try? await wallet.enrollmentPublicKey(for: party)
    credentials = try await wallet.credentials(for: party)
    if selectedCredential.isEmpty { selectedCredential = credentials.first?.id ?? "" }
  }
}
