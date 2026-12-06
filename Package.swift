// swift-tools-version: 6.0
// GrovKeysKit: the app's core, shared by the Grov Keys app (Grov Keys.xcodeproj) and Workspace for
// Mac. Everything but the Secure Enclave builds and is tested on Linux too, against the real
// OpenSSH and git tools; the Secure Enclave key (SecureEnclaveKey.swift) is macOS only.
import PackageDescription

let package = Package(
  name: "GrovKeysKit",
  platforms: [.macOS(.v13)],
  products: [.library(name: "GrovKeysKit", targets: ["GrovKeysKit"])],
  dependencies: [
    // CryptoKit's API on every platform (re-exports CryptoKit on Apple's).
    .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0")
  ],
  targets: [
    .target(
      name: "GrovKeysKit",
      dependencies: [.product(name: "Crypto", package: "swift-crypto")],
      path: "GrovKeysKit/Sources/GrovKeysKit"
    ),
    .testTarget(
      name: "GrovKeysKitTests",
      dependencies: ["GrovKeysKit", .product(name: "Crypto", package: "swift-crypto")],
      path: "GrovKeysKit/Tests/GrovKeysKitTests",
      resources: [.copy("Fixtures")]
    ),
  ]
)
