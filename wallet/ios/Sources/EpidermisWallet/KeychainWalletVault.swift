import Foundation
import LocalAuthentication
import Security

actor KeychainWalletVault: WalletVault {
  private struct Record: Codable {
    let version: Int
    let publicKey: String
    var credentials: [StoredCredential]
  }

  private let namespace: String
  private let items: any KeychainItems

  init(namespace: String, items: any KeychainItems = SystemKeychainItems()) {
    self.namespace = namespace
    self.items = items
  }

  func publicKey(scope: String) throws -> String? {
    try loadRecord(scope: scope)?.publicKey
  }

  func saveKey(scope: String, key: DeviceKey) throws {
    guard try loadRecord(scope: scope) == nil else { throw WalletError.deviceKeyExists }
    let record = Record(version: 1, publicKey: key.publicKey, credentials: [])
    let data = try encodedRecord(record)
    try addPrivateKey(scope: scope, secret: key.secret)
    // Keep the key if publication fails or the process stops here. Explicit recovery
    // reconstructs metadata from this same key. No cleanup can delete a concurrent recovery.
    try addRecord(scope: scope, data: data)
  }

  func restoreEnrollment(scope: String, publicKey: String) throws {
    guard try loadRecord(scope: scope) == nil else { throw WalletError.deviceKeyExists }
    let record = Record(version: 1, publicKey: publicKey, credentials: [])
    try addRecord(scope: scope, data: encodedRecord(record))
  }

  func saveCredential(scope: String, credential: StoredCredential) throws {
    guard var record = try loadRecord(scope: scope) else { throw WalletError.deviceKeyMissing }
    record.credentials.removeAll { $0.summary.id == credential.summary.id }
    record.credentials.append(credential)
    let data = try encodedRecord(record)
    let result = items.update(
      query(account: "record:" + scope),
      attributes: [kSecValueData as String: data])
    guard result == errSecSuccess else { throw WalletError.storageFailure(result) }
  }

  func credential(scope: String, id: String) throws -> StoredCredential {
    guard
      let credential = try loadRecord(scope: scope)?.credentials.first(where: {
        $0.summary.id == id
      })
    else { throw WalletError.credentialMissing }
    return credential
  }

  func credentials(scope: String) throws -> [CredentialSummary] {
    try loadRecord(scope: scope)?.credentials.map(\.summary) ?? []
  }

  func unlockKey(scope: String, reason: String) async throws -> Data {
    let context = LAContext()
    defer { context.invalidate() }
    context.localizedReason = reason
    context.localizedCancelTitle = "Reject"
    context.localizedFallbackTitle = ""
    context.touchIDAuthenticationAllowableReuseDuration = 0
    guard items.supportsBiometrics()
    else { throw WalletError.biometricProtectionUnavailable }
    // Request a fresh match explicitly. Keychain authorization caching alone is insufficient.
    try await items.authenticate(context, reason: reason)
    try Task.checkCancellation()
    var request = query(account: "key:" + scope)
    request[kSecUseAuthenticationContext as String] = context
    request[kSecReturnData as String] = true
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    let (status, data) = items.read(request)
    if status == errSecUserCanceled { throw WalletError.cancelled }
    if status == errSecItemNotFound { throw WalletError.deviceKeyMissing }
    guard status == errSecSuccess, let data else {
      throw WalletError.storageFailure(status)
    }
    return data
  }

  private func addPrivateKey(scope: String, secret: Data) throws {
    guard items.supportsBiometrics()
    else { throw WalletError.biometricProtectionUnavailable }
    var error: Unmanaged<CFError>?
    guard
      let protection = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error)
    else { throw WalletError.biometricProtectionUnavailable }
    var request = query(account: "key:" + scope)
    request[kSecAttrAccessControl as String] = protection
    request[kSecValueData as String] = secret
    let result = items.add(request)
    if result == errSecDuplicateItem { throw WalletError.deviceKeyExists }
    guard result == errSecSuccess else { throw WalletError.storageFailure(result) }
  }

  private func addRecord(scope: String, data: Data) throws {
    var request = query(account: "record:" + scope)
    request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    request[kSecValueData as String] = data
    let result = items.add(request)
    guard result == errSecSuccess else { throw WalletError.storageFailure(result) }
  }

  private func loadRecord(scope: String) throws -> Record? {
    var request = query(account: "record:" + scope)
    request[kSecReturnData as String] = true
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    let context = LAContext()
    defer { context.invalidate() }
    context.interactionNotAllowed = true
    request[kSecUseAuthenticationContext as String] = context
    let (status, data) = items.read(request)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data else {
      throw WalletError.storageFailure(status)
    }
    guard data.count <= 1 << 20 else { throw WalletError.requestTooLarge }
    let record = try JSONDecoder().decode(Record.self, from: data)
    guard record.version == 1 else { throw WalletError.storageFailure(errSecDecode) }
    return record
  }

  private func encodedRecord(_ record: Record) throws -> Data {
    let data = try JSONEncoder().encode(record)
    guard data.count <= 1 << 20 else { throw WalletError.requestTooLarge }
    return data
  }

  private func query(account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: namespace,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: false,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }
}
