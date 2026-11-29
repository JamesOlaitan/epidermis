// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let nativeLibrary = packageDirectory.appendingPathComponent("../../target/release")
  .standardizedFileURL.path
let frameworkPath = "Native/EpidermisWalletNative.xcframework"
let nativeTarget: Target =
  FileManager.default.fileExists(
    atPath: packageDirectory.appendingPathComponent(frameworkPath).path)
  ? .binaryTarget(name: "CWalletNative", path: frameworkPath)
  : .target(
    name: "CWalletNative",
    publicHeadersPath: "include",
    linkerSettings: [
      .linkedLibrary("epidermis_wallet_native"),
      .unsafeFlags(
        ["-L", nativeLibrary, "-Xlinker", "-rpath", "-Xlinker", nativeLibrary],
        .when(platforms: [.macOS])),
    ])

let package = Package(
  name: "EpidermisWallet",
  platforms: [.iOS(.v17), .macOS(.v14)],
  products: [
    .library(name: "EpidermisWallet", targets: ["EpidermisWallet"]),
    .library(name: "EpidermisWalletUI", targets: ["EpidermisWalletUI"]),
  ],
  targets: [
    nativeTarget,
    .target(name: "EpidermisWallet", dependencies: ["CWalletNative"]),
    .target(name: "EpidermisWalletUI", dependencies: ["EpidermisWallet"]),
    .testTarget(name: "EpidermisWalletTests", dependencies: ["EpidermisWallet"]),
  ],
  swiftLanguageModes: [.v6]
)
