import EpidermisWallet
import Foundation

public struct ApprovalReceipt: Decodable, Equatable, Sendable {
  public let challengeID: String
  public let actionDigest: String
  public let approvalCount: Int
  public let verifiedAt: UInt64
}

public enum ApprovalDeliveryStatus: Equatable, Sendable {
  case pending(received: Int, required: Int)
  case verified(ApprovalReceipt)
}

public enum ApprovalDeliveryError: Error, Equatable, LocalizedError, Sendable {
  case invalidInvitation
  case approvalMismatch
  case invalidResponse
  case rejected(status: Int, code: String)

  public var errorDescription: String? {
    switch self {
    case .invalidInvitation: "This approval link is invalid."
    case .approvalMismatch: "This signature belongs to another approval request."
    case .invalidResponse: "The approval server returned an invalid response."
    case .rejected(_, "duplicate_approver"): "Each approval must come from a different holder."
    case .rejected(_, "challenge_expired"): "This request has expired."
    case .rejected(_, "verification_in_progress"): "Verification is in progress. Try sending again."
    case .rejected(_, "unexpected_approver"): "This invitation belongs to a different approver."
    case .rejected(_, let code): "The approval server rejected the submission (\(code))."
    }
  }
}

public struct ApprovalDelivery: Sendable {
  private let session: URLSession

  public init() {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.urlCache = nil
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.timeoutIntervalForResource = 35
    session = URLSession(configuration: configuration, delegate: NoDeliveryRedirects(), delegateQueue: nil)
  }

  init(session: URLSession) { self.session = session }

  public func submit(
    _ approval: SignedApproval, invitation: ApprovalInvitation, for party: RelyingParty
  ) async throws -> ApprovalDeliveryStatus {
    guard approval.challengeID == invitation.requestID
    else { throw ApprovalDeliveryError.approvalMismatch }
    return try await send(approval.submissionJSON, invitation: invitation, to: party.origin)
  }

  // The paired origin comes from trusted host configuration. A link carries only capabilities.
  func send(_ document: Data, invitation: ApprovalInvitation, to origin: URL)
    async throws -> ApprovalDeliveryStatus
  {
    let url = origin.appending(path: "v1/approvals/\(invitation.requestID)")
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.httpBody = document
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.setValue("Bearer \(invitation.token)", forHTTPHeaderField: "Authorization")
    let (bytes, response) = try await session.bytes(for: request)
    let limit = 16 << 10
    guard let http = response as? HTTPURLResponse, http.url == url,
      http.mimeType?.lowercased() == "application/json", response.expectedContentLength <= limit
    else { throw ApprovalDeliveryError.invalidResponse }

    var data = Data()
    for try await byte in bytes {
      guard data.count < limit else { throw ApprovalDeliveryError.invalidResponse }
      data.append(byte)
    }
    return try readStatus(data, httpStatus: http.statusCode, requestID: invitation.requestID)
  }

  private func readStatus(_ data: Data, httpStatus: Int, requestID: String) throws
    -> ApprovalDeliveryStatus
  {
    guard let response = try? JSONDecoder().decode(DeliveryResponse.self, from: data)
    else { throw ApprovalDeliveryError.invalidResponse }
    switch (httpStatus, response.state) {
    case (202, "pending"):
      if let received = response.received, let required = response.required,
        (1...16).contains(required), received > 0, received < required
      {
        return .pending(received: received, required: required)
      }
    case (200, "verified"):
      if let receipt = response.receipt, receipt.challengeID == requestID,
        ApprovalInvitation.isIdentifier(receipt.actionDigest), (1...16).contains(receipt.approvalCount)
      {
        return .verified(receipt)
      }
    case (400...599, nil):
      if let code = response.error,
        code.range(of: "^[a-z_]{1,64}$", options: .regularExpression) != nil
      {
        throw ApprovalDeliveryError.rejected(status: httpStatus, code: code)
      }
    default: break
    }
    throw ApprovalDeliveryError.invalidResponse
  }
}

private struct DeliveryResponse: Decodable {
  let state: String?
  let received: Int?
  let required: Int?
  let receipt: ApprovalReceipt?
  let error: String?
}

private final class NoDeliveryRedirects: NSObject, URLSessionTaskDelegate, Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}
