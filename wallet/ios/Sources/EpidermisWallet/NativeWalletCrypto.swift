import CWalletNative
import Foundation

struct NativeWalletCrypto: WalletCrypto {
  private struct Request: Encodable {
    let operation: String
    var context: ApprovalContext? = nil
    var now: UInt64? = nil
    var reviewDigest: String? = nil
    enum CodingKeys: String, CodingKey {
      case operation, context, now
      case reviewDigest = "review_digest"
    }
  }
  private struct PublicKeyResponse: Decodable {
    let publicKey: String
    enum CodingKeys: String, CodingKey { case publicKey = "public_key" }
  }
  private struct CredentialResponse: Decodable { let credential: CredentialSummary }
  private struct ReviewResponse: Decodable { let review: ValidatedReview }
  private struct SignResponse: Decodable {
    let approvalJSON: String
    enum CodingKeys: String, CodingKey { case approvalJSON = "approval_json" }
  }
  private struct Failure: Decodable { let error: String }

  func generateKey() throws -> DeviceKey {
    var secret = try takeBuffer(epidermis_wallet_generate_key())
    do {
      return DeviceKey(secret: secret, publicKey: try publicKey(secret: secret))
    } catch {
      secret.resetBytes(in: 0..<secret.count)
      throw error
    }
  }

  func publicKey(secret: Data) throws -> String {
    let response: PublicKeyResponse = try call(Request(operation: "public_key"), secret: secret)
    return response.publicKey
  }

  func validateCredential(context: ApprovalContext, now: UInt64) throws -> CredentialSummary {
    let response: CredentialResponse = try call(
      Request(operation: "import_credential", context: context, now: now))
    return response.credential
  }

  func review(context: ApprovalContext, now: UInt64) throws -> ValidatedReview {
    let response: ReviewResponse = try call(
      Request(operation: "review", context: context, now: now))
    return response.review
  }

  func sign(context: ApprovalContext, digest: String, secret: Data, now: UInt64) throws -> Data {
    let response: SignResponse = try call(
      Request(operation: "sign", context: context, now: now, reviewDigest: digest), secret: secret)
    return Data(response.approvalJSON.utf8)
  }

  private func call<T: Decodable>(_ request: Request, secret: Data = Data()) throws -> T {
    let input = try JSONEncoder().encode(request)
    guard input.count <= 8 << 20 else { throw WalletError.requestTooLarge }
    let output = input.withUnsafeBytes { inputBytes in
      secret.withUnsafeBytes { secretBytes in
        epidermis_wallet_call(
          inputBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), input.count,
          secretBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), secret.count)
      }
    }
    return try JSONDecoder().decode(T.self, from: takeBuffer(output))
  }

  private func takeBuffer(_ buffer: WalletBuffer) throws -> Data {
    defer { epidermis_wallet_free(buffer) }
    guard let pointer = buffer.data, buffer.len <= 8 << 20 else {
      throw WalletError.nativeFailure("native_failure")
    }
    let bytes = Data(bytes: pointer, count: buffer.len)
    if buffer.status != 0 {
      let failure = try JSONDecoder().decode(Failure.self, from: bytes)
      throw WalletError.nativeFailure(failure.error)
    }
    return bytes
  }
}
