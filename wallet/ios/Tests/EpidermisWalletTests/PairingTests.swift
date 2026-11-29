import Foundation
import Testing

@testable import EpidermisWallet

struct PairingTests {
  @Test func httpsPairingNormalizesTheDefaultPort() throws {
    let first = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example:443/")!, audience: "bank.example")
    let second = try RelyingParty(
      name: "Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    #expect(first.scope == second.scope)
    _ = try first.requestURL(id: String(repeating: "a", count: 64))
    #expect(throws: WalletError.invalidRequestID) {
      try first.requestURL(id: String(repeating: "a", count: 63))
    }
    #expect(throws: WalletError.invalidRequestID) {
      try first.requestURL(id: String(repeating: "A", count: 64))
    }
  }

  @Test func pairingRejectsUntrustedURLForms() {
    for address in [
      "http://bank.example", "https://user@bank.example", "https://bank.example/other",
      "https://bank.example?token=1", "https://bank.example/#fragment",
    ] {
      #expect(throws: WalletError.invalidParty) {
        try RelyingParty(name: "Bank", origin: URL(string: address)!, audience: "bank.example")
      }
    }
  }

  @Test func nativeKeyGenerationRestoresDistinctKeys() throws {
    var first = try NativeWalletCrypto().generateKey()
    var second = try NativeWalletCrypto().generateKey()
    defer {
      first.secret.resetBytes(in: 0..<first.secret.count)
      second.secret.resetBytes(in: 0..<second.secret.count)
    }
    #expect(first.publicKey.count == 64)
    #expect(first.publicKey != second.publicKey)
  }
}
