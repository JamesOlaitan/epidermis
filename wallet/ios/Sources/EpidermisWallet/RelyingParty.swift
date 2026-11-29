import CryptoKit
import Foundation

/// The host app supplies this pairing independently of links or request payloads.
public struct RelyingParty: Sendable {
  public let name: String
  public let origin: URL
  public let audience: String

  public init(name: String, origin: URL, audience: String) throws {
    guard !name.isEmpty, !audience.isEmpty,
      var components = URLComponents(url: origin, resolvingAgainstBaseURL: false),
      components.scheme == "https", let host = components.host, !host.isEmpty,
      components.user == nil, components.password == nil,
      components.query == nil, components.fragment == nil,
      components.path.isEmpty || components.path == "/"
    else { throw WalletError.invalidParty }
    components.host = host.lowercased()
    components.path = ""
    if components.port == 443 { components.port = nil }
    guard let canonical = components.url else { throw WalletError.invalidParty }
    self.name = name
    self.origin = canonical
    self.audience = audience
  }

  var scope: String {
    SHA256.hash(data: Data((origin.absoluteString + "\0" + audience).utf8))
      .map { String(format: "%02x", $0) }.joined()
  }

  func requestURL(id: String) throws -> URL {
    guard id.count == 64, id.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
    else { throw WalletError.invalidRequestID }
    return origin.appendingPathComponent("v1/wallet/requests").appendingPathComponent(id)
  }
}
