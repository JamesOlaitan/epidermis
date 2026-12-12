import Foundation

public struct ApprovalInvitation: Equatable, Sendable {
  public let requestID: String
  let token: String

  public init(url: URL) throws {
    guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
      parts.scheme == "epidermis-approval", parts.host == "approve",
      parts.user == nil, parts.password == nil, parts.port == nil, parts.query == nil,
      let token = parts.percentEncodedFragment,
      parts.percentEncodedPath.first == "/"
    else { throw ApprovalDeliveryError.invalidInvitation }
    let requestID = String(parts.percentEncodedPath.dropFirst())
    guard Self.isIdentifier(requestID), Self.isIdentifier(token)
    else { throw ApprovalDeliveryError.invalidInvitation }
    self.requestID = requestID
    self.token = token
  }

  static func isIdentifier(_ value: String) -> Bool {
    value.utf8.count == 64 && value.utf8.allSatisfy {
      (48...57).contains($0) || (97...102).contains($0)
    }
  }
}
