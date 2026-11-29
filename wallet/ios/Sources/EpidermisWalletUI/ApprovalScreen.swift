import EpidermisWallet
import SwiftUI

public enum ApprovalDecision: Sendable {
  case approved(SignedApproval)
  case rejected
}

public struct ApprovalScreen: View {
  private let wallet: Wallet
  private let party: RelyingParty
  private let credentialID: String
  private let requestID: String
  private let onDecision: @MainActor (ApprovalDecision) -> Void
  @State private var review: ApprovalReview?
  @State private var failure: String?
  @State private var approving = false
  @State private var finished = false

  public init(
    wallet: Wallet, party: RelyingParty, credentialID: String, requestID: String,
    onDecision: @escaping @MainActor (ApprovalDecision) -> Void
  ) {
    self.wallet = wallet
    self.party = party
    self.credentialID = credentialID
    self.requestID = requestID
    self.onDecision = onDecision
  }

  public var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 20) {
        Text("Review this action").font(.largeTitle.bold())
        Text(party.name).font(.title2)
        Text(party.origin.absoluteString).font(.callout).foregroundStyle(.secondary)
        if let failure {
          Text(failure).foregroundStyle(.red)
          Button("Close", action: reject)
        } else if let review {
          reviewFields(review)
          TimelineView(.periodic(from: .now, by: 1)) { timeline in
            let expired = timeline.date.timeIntervalSince1970 >= Double(review.expiresAt)
            Text(
              expired
                ? "This request has expired."
                : "Expires in \(max(0, Int(Double(review.expiresAt) - timeline.date.timeIntervalSince1970))) seconds"
            )
            HStack(spacing: 24) {
              Button("Reject", role: .destructive, action: reject)
              Button(
                approving ? "Authenticating…" : "Approve with Face ID or Touch ID", action: approve
              )
              .buttonStyle(.borderedProminent)
              .disabled(approving || finished || expired)
            }
          }
        } else {
          ProgressView("Checking the request…")
          Button("Reject", role: .destructive, action: reject)
        }
      }
      .padding(24)
      .frame(maxWidth: 650, alignment: .leading)
    }
    .task { await loadReview() }
    .onDisappear {
      // Navigation away must also suppress a late authentication callback.
      finished = true
      if let review { Task { try? await wallet.deny(reviewID: review.id) } }
    }
  }

  @ViewBuilder private func reviewFields(_ review: ApprovalReview) -> some View {
    Text(review.action.kind).font(.headline)
    ForEach(Array(review.action.fields.enumerated()), id: \.offset) { _, field in
      VStack(alignment: .leading, spacing: 6) {
        Text(field[0]).font(.caption).foregroundStyle(.secondary)
        Text(verbatim: field[1])
          .font(.body.monospaced())
          .fixedSize(horizontal: false, vertical: true)
          .textSelection(.enabled)
      }
      Divider()
    }
    Text("Credential issuer: \(review.issuerID)")
    Text("This action requires \(review.requiredApprovers) approval(s).")
    Text("Approve only if every value matches the action you intended.")
      .font(.callout)
  }

  private func loadReview() async {
    do {
      let result = try await wallet.prepare(
        requestID: requestID, credentialID: credentialID, for: party)
      if finished {
        try? await wallet.deny(reviewID: result.id)
        return
      }
      review = result
    } catch is CancellationError {
      return
    } catch {
      failure = error.localizedDescription
    }
  }

  private func approve() {
    guard let review, !approving, !finished else { return }
    approving = true
    Task {
      do {
        let approval = try await wallet.approve(reviewID: review.id)
        guard !finished else { return }
        finished = true
        onDecision(.approved(approval))
      } catch {
        if !finished { failure = error.localizedDescription }
      }
      approving = false
    }
  }

  private func reject() {
    guard !finished else { return }
    finished = true
    Task {
      if let review { try? await wallet.deny(reviewID: review.id) }
      onDecision(.rejected)
    }
  }
}
