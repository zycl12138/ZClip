// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "s02swiftcbor",
  dependencies: [.package(url: "https://github.com/valpackett/SwiftCBOR", from: "0.5.0")],
  targets: [.executableTarget(name: "verify", dependencies: ["SwiftCBOR"], path: "Sources/verify")]
)
