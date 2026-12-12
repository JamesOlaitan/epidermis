// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "EpidermisSDK",
  platforms: [.iOS(.v17), .macOS(.v14)],
  products: [.library(name: "EpidermisSDK", targets: ["EpidermisSDK"])],
  dependencies: [.package(name: "EpidermisWallet", path: "../../../wallet/ios")],
  targets: [
    .target(name: "EpidermisSDK", dependencies: ["EpidermisWallet"]),
    .testTarget(name: "EpidermisSDKTests", dependencies: ["EpidermisSDK"]),
  ]
)
