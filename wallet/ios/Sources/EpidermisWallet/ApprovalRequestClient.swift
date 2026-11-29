import Foundation

final class RefuseRedirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    // A redirect must never move the request capability to a different destination.
    completionHandler(nil)
  }
}

struct ApprovalRequestClient: ApprovalRequestLoading {
  let session: URLSession

  init() {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.urlCache = nil
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.timeoutIntervalForRequest = 15
    self.session = URLSession(
      configuration: configuration, delegate: RefuseRedirects(), delegateQueue: nil)
  }

  init(session: URLSession) { self.session = session }

  func load(id: String, party: RelyingParty) async throws -> Data {
    let url = try party.requestURL(id: id)
    var request = URLRequest(url: url)
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    let (bytes, response) = try await session.bytes(for: request)
    try validateResponse(response, requestedURL: url)
    var data = Data()
    for try await byte in bytes {
      guard data.count < 1 << 20 else { throw WalletError.requestTooLarge }
      data.append(byte)
    }
    return data
  }

  private func validateResponse(_ response: URLResponse, requestedURL: URL) throws {
    guard let http = response as? HTTPURLResponse,
      http.statusCode == 200,
      http.url == requestedURL,
      http.mimeType?.lowercased() == "application/json"
    else { throw WalletError.requestUnavailable }
    guard response.expectedContentLength <= 1 << 20 else { throw WalletError.requestTooLarge }
  }
}
