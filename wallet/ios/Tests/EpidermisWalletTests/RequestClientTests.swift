import Foundation
import Testing

@testable import EpidermisWallet

private final class ResponseProtocol: URLProtocol, @unchecked Sendable {
  nonisolated(unsafe) static var status = 200
  nonisolated(unsafe) static var media = "application/json"
  nonisolated(unsafe) static var body = Data("{}".utf8)
  nonisolated(unsafe) static var advertisedLength: Int?
  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func startLoading() {
    #expect(request.url?.host == "bank.example")
    #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
    #expect(request.value(forHTTPHeaderField: "Accept") == "application/json")
    var headers = ["Content-Type": Self.media]
    if let length = Self.advertisedLength { headers["Content-Length"] = String(length) }
    let response = HTTPURLResponse(
      url: request.url!, statusCode: Self.status, httpVersion: "HTTP/1.1", headerFields: headers)!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Self.body)
    client?.urlProtocolDidFinishLoading(self)
  }
  override func stopLoading() {}
}

@Suite(.serialized) struct RequestClientTests {
  private func client() -> ApprovalRequestClient {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [ResponseProtocol.self]
    return ApprovalRequestClient(session: URLSession(configuration: configuration))
  }

  @Test func requestUsesTheConfiguredOriginWithoutBackendCredentials() async throws {
    ResponseProtocol.status = 200
    ResponseProtocol.media = "application/json"
    ResponseProtocol.body = Data("{}".utf8)
    ResponseProtocol.advertisedLength = nil
    let party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    let data = try await client().load(id: String(repeating: "a", count: 64), party: party)
    #expect(data == Data("{}".utf8))
  }

  @Test func invalidResponsesAreNotApprovalRequests() async throws {
    let party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    ResponseProtocol.body = Data("{}".utf8)
    ResponseProtocol.advertisedLength = nil
    for (status, media) in [
      (302, "application/json"), (410, "application/json"), (200, "text/html"),
    ] {
      ResponseProtocol.status = status
      ResponseProtocol.media = media
      await #expect(throws: WalletError.requestUnavailable) {
        try await client().load(id: String(repeating: "a", count: 64), party: party)
      }
    }
  }

  @Test func streamedBodyLimitAcceptsExactlyOneMiB() async throws {
    let party = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    ResponseProtocol.status = 200
    ResponseProtocol.media = "application/json"
    ResponseProtocol.advertisedLength = nil
    ResponseProtocol.body = Data(repeating: 32, count: 1 << 20)
    #expect(
      try await client().load(id: String(repeating: "a", count: 64), party: party).count == 1 << 20)
    ResponseProtocol.body.append(32)
    await #expect(throws: WalletError.requestTooLarge) {
      try await client().load(id: String(repeating: "a", count: 64), party: party)
    }
    ResponseProtocol.body = Data()
    ResponseProtocol.advertisedLength = (1 << 20) + 1
    await #expect(throws: WalletError.requestTooLarge) {
      try await client().load(id: String(repeating: "a", count: 64), party: party)
    }
  }

  @Test func redirectDelegateNeverForwardsACapability() throws {
    let url = URL(string: "https://bank.example")!
    let response = HTTPURLResponse(url: url, statusCode: 302, httpVersion: nil, headerFields: nil)!
    let session = URLSession(configuration: .ephemeral)
    let task = session.dataTask(with: url)
    RefuseRedirects().urlSession(
      session, task: task, willPerformHTTPRedirection: response,
      newRequest: URLRequest(url: URL(string: "https://other.example")!)
    ) { redirected in
      #expect(redirected == nil)
    }
    session.invalidateAndCancel()
  }
}
