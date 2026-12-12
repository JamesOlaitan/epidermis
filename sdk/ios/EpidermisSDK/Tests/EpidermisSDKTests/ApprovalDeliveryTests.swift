import Foundation
import Testing

@testable import EpidermisSDK

private let requestID = String(repeating: "a", count: 64)
private let token = String(repeating: "b", count: 64)
private let origin = URL(string: "https://pilot.example")!
private let invitePrefix = "epidermis-approval://approve/"

@Test func parsesOnlyCanonicalInvitationCapabilities() throws {
  let good = URL(string: invitePrefix + requestID + "#" + token)!
  #expect(try ApprovalInvitation(url: good).requestID == requestID)
  for bad in [
    "https://approve/" + requestID + "#" + token,
    invitePrefix + requestID + "?origin=https://other.example#" + token,
    invitePrefix + requestID + "/#" + token,
    invitePrefix + requestID.uppercased() + "#" + token,
    invitePrefix + requestID + "#" + String(token.dropLast()),
    invitePrefix + "%" + "61" + requestID.dropFirst() + "#" + token,
  ] {
    #expect(throws: ApprovalDeliveryError.invalidInvitation) {
      try ApprovalInvitation(url: URL(string: bad)!)
    }
  }
}

private final class DeliveryProtocol: URLProtocol, @unchecked Sendable {
  nonisolated(unsafe) static var status = 202
  nonisolated(unsafe) static var payload = Data()

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func startLoading() {
    #expect(request.url?.absoluteString == "https://pilot.example/v1/approvals/" + requestID)
    #expect(request.httpMethod == "POST")
    #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer " + token)
    let response = HTTPURLResponse(
      url: request.url!, statusCode: Self.status, httpVersion: "HTTP/1.1",
      headerFields: ["Content-Type": "application/json"])!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Self.payload)
    client?.urlProtocolDidFinishLoading(self)
  }
  override func stopLoading() {}
}

@Suite(.serialized) struct ApprovalDeliveryTests {
  @Test func distinguishesASubmissionFromAReceipt() async throws {
    let invitation = try ApprovalInvitation(url: URL(string: invitePrefix + requestID + "#" + token)!)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [DeliveryProtocol.self]
    let session = URLSession(configuration: configuration)
    defer { session.invalidateAndCancel() }
    let delivery = ApprovalDelivery(session: session)

    DeliveryProtocol.status = 202
    DeliveryProtocol.payload = Data(#"{"state":"pending","received":1,"required":2}"#.utf8)
    #expect(
      try await delivery.send(Data(), invitation: invitation, to: origin)
        == .pending(received: 1, required: 2))

    DeliveryProtocol.status = 200
    DeliveryProtocol.payload = Data("""
      {"state":"verified","receipt":{"challengeID":"\(requestID)","actionDigest":"\(token)","approvalCount":2,"verifiedAt":100}}
      """.utf8)
    guard case .verified(let receipt) = try await delivery.send(
      Data(), invitation: invitation, to: origin)
    else { Issue.record("Expected a receipt"); return }
    #expect(receipt.approvalCount == 2)
    #expect(receipt.challengeID == requestID)

    DeliveryProtocol.payload = Data("""
      {"state":"verified","receipt":{"challengeID":"\(token)","actionDigest":"\(token)","approvalCount":2,"verifiedAt":100}}
      """.utf8)
    await #expect(throws: ApprovalDeliveryError.invalidResponse) {
      try await delivery.send(Data(), invitation: invitation, to: origin)
    }
  }

  @Test func rejectsAnOversizedReply() async throws {
    let invitation = try ApprovalInvitation(url: URL(string: invitePrefix + requestID + "#" + token)!)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [DeliveryProtocol.self]
    let session = URLSession(configuration: configuration)
    defer { session.invalidateAndCancel() }
    DeliveryProtocol.status = 202
    DeliveryProtocol.payload = Data(#"{"state":"pending","received":1,"required":2}"#.utf8)
    DeliveryProtocol.payload.append(Data(repeating: 32, count: (16 << 10) - DeliveryProtocol.payload.count))
    let delivery = ApprovalDelivery(session: session)
    #expect(
      try await delivery.send(Data(), invitation: invitation, to: origin)
        == .pending(received: 1, required: 2))
    DeliveryProtocol.payload.append(32)
    await #expect(throws: ApprovalDeliveryError.invalidResponse) {
      try await delivery.send(Data(), invitation: invitation, to: origin)
    }
  }
}
