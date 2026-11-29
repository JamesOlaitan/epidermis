#if os(macOS)
// This test launches local backend executables; iOS runs the platform-independent suites.
import Foundation
import Testing

@testable import EpidermisWallet

// Only this test adapter permits loopback HTTP; the shipping client requires HTTPS.
private struct LoopbackRequests: ApprovalRequestLoading {
  let origin: URL
  func load(id: String, party: RelyingParty) async throws -> Data {
    let url = origin.appendingPathComponent("v1/wallet/requests/" + id)
    let (data, response) = try await URLSession.shared.data(from: url)
    guard (response as? HTTPURLResponse)?.statusCode == 200 else {
      throw WalletError.requestUnavailable
    }
    return data
  }
}

private struct TestBackend {
  let origin = URL(string: "http://127.0.0.1:18082")!
  let apiToken = String(repeating: "a", count: 32)
  let adminToken = String(repeating: "b", count: 32)

  func request(_ method: String, _ path: String, token: String, body: Any, status: Int) async throws
    -> Data
  {
    var request = URLRequest(url: origin.appendingPathComponent(path))
    request.httpMethod = method
    request.httpBody = try JSONSerialization.data(withJSONObject: body)
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    let (data, response) = try await URLSession.shared.data(for: request)
    #expect((response as? HTTPURLResponse)?.statusCode == status)
    return data
  }

  func waitUntilHealthy(_ process: Process) async throws {
    for _ in 0..<100 {
      guard process.isRunning else { throw WalletError.requestUnavailable }
      if let (_, response) = try? await URLSession.shared.data(
        from: origin.appendingPathComponent("healthz")),
        (response as? HTTPURLResponse)?.statusCode == 200
      {
        return
      }
      try await Task.sleep(for: .milliseconds(100))
    }
    throw WalletError.requestUnavailable
  }
}

struct ServiceIntegrationTests {
  @Test func twoIOSWalletsAuthorizeTheSavedGoAction() async throws {
    let environment = ProcessInfo.processInfo.environment
    guard let serverPath = environment["EPIDERMIS_TRUST_API"],
      let bridgePath = environment["EPIDERMIS_BRIDGE"],
      let fixturePath = environment["EPIDERMIS_ENROLL_FIXTURE"]
    else {
      // The Make target supplies these; ordinary Swift tests do not start a server.
      return
    }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let backend = TestBackend()
    let now = UInt64(Date().timeIntervalSince1970)
    let config: [String: Any] = [
      "audience": "bank.example",
      "policies": [
        [
          "id": "transfer", "action_kind": "bank.transfer", "ttl_seconds": 180,
          "approval": [
            "required_claims": [["kind": "role", "value": "treasury_approver"]],
            "min_distinct_approvers": 2,
          ],
        ]
      ],
      "registry": ["revision": 0, "valid_until": now + 600, "issuers": [], "revoked": []],
    ]
    let configURL = directory.appendingPathComponent("config.json")
    try JSONSerialization.data(withJSONObject: config).write(to: configURL)
    let server = Process()
    server.executableURL = URL(fileURLWithPath: serverPath)
    server.arguments = [
      "-config", configURL.path, "-bridge", bridgePath, "-state",
      directory.appendingPathComponent("state.json").path, "-listen", "127.0.0.1:18082",
    ]
    server.environment = environment.merging([
      "EPIDERMIS_API_TOKEN": backend.apiToken, "EPIDERMIS_ADMIN_TOKEN": backend.adminToken,
    ]) { _, new in new }
    server.standardOutput = FileHandle.nullDevice
    try server.run()
    defer {
      if server.isRunning {
        server.terminate()
        server.waitUntilExit()
      }
    }
    try await backend.waitUntilHealthy(server)
    let party = try RelyingParty(
      name: "Test Bank", origin: URL(string: "https://bank.example")!, audience: "bank.example")
    let loader = LoopbackRequests(origin: backend.origin)
    let wallets = (0..<2).map { _ in
      Wallet(
        crypto: NativeWalletCrypto(), vault: MemoryVault(), requests: loader,
        now: { UInt64(Date().timeIntervalSince1970) })
    }
    var publicKeys: [String] = []
    for wallet in wallets { publicKeys.append(try await wallet.createEnrollmentKey(for: party)) }
    let enrollment = try enroll(publicKeys, executable: fixturePath, now: now)
    let issuer = try JSONSerialization.jsonObject(with: JSONEncoder().encode(enrollment.issuer))
    _ = try await backend.request(
      "PUT", "v1/admin/registry", token: backend.adminToken,
      body: ["revision": 0, "valid_until": now + 600, "issuers": [issuer], "revoked": []],
      status: 200)
    var credentialIDs: [String] = []
    for (index, wallet) in wallets.enumerated() {
      let summary = try await wallet.importCredential(
        enrollment.credentials[index], issuer: enrollment.issuer, for: party)
      credentialIDs.append(summary.id)
    }
    let created = try await backend.request(
      "POST", "v1/challenges", token: backend.apiToken,
      body: [
        "policy_id": "transfer",
        "action": [
          "kind": "bank.transfer",
          "fields": [
            ["amount_minor", "2500000000"], ["currency", "USD"],
            ["destination_account", "US123456789"], ["source_account", "US987654321"],
          ],
        ],
      ], status: 201)
    let challenge = try #require(JSONSerialization.jsonObject(with: created) as? [String: Any])
    let challengeID = try #require(challenge["id"] as? String)
    var presentations: [Any] = []
    for (index, wallet) in wallets.enumerated() {
      let review = try await wallet.prepare(
        requestID: challengeID, credentialID: credentialIDs[index], for: party)
      #expect(review.action.fields[0] == ["amount_minor", "2500000000"])
      let signed = try await wallet.approve(reviewID: review.id)
      let submission = try #require(
        JSONSerialization.jsonObject(with: signed.submissionJSON) as? [String: Any])
      presentations.append(contentsOf: try #require(submission["presentations"] as? [Any]))
    }
    let body: [String: Any] = ["challenge_id": challengeID, "presentations": presentations]
    let receiptData = try await backend.request(
      "POST", "v1/verifications", token: backend.apiToken, body: body, status: 200)
    let receipt = try #require(JSONSerialization.jsonObject(with: receiptData) as? [String: Any])
    #expect(receipt["approval_count"] as? Int == 2)
    _ = try await backend.request(
      "POST", "v1/verifications", token: backend.apiToken, body: body, status: 409)
    await #expect(throws: WalletError.requestUnavailable) {
      try await loader.load(id: challengeID, party: party)
    }
  }

  private func enroll(_ publicKeys: [String], executable: String, now: UInt64) throws -> (
    issuer: TrustedIssuer, credentials: [Data]
  ) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    let input = Pipe()
    let output = Pipe()
    process.standardInput = input
    process.standardOutput = output
    try process.run()
    try input.fileHandleForWriting.write(
      contentsOf: JSONSerialization.data(withJSONObject: [
        "public_keys": publicKeys, "now": now, "expires_at": now + 600,
      ]))
    try input.fileHandleForWriting.close()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    #expect(process.terminationStatus == 0)
    let response = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let issuerJSON = try #require(response["issuer"])
    let credentials = try #require(response["credentials"] as? [Any])
    let issuer = try JSONDecoder().decode(
      TrustedIssuer.self, from: JSONSerialization.data(withJSONObject: issuerJSON))
    return (issuer, try credentials.map { try JSONSerialization.data(withJSONObject: $0) })
  }
}

#endif
