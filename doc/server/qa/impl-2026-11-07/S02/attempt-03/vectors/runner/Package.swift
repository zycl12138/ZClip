// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "s02swiftproto",
  dependencies: [.package(url: "https://github.com/valpackett/SwiftCBOR", from: "0.5.0")],
  targets: [
    .systemLibrary(name: "CSodium", path: "Sources/CSodium"),
    .executableTarget(name: "verify", dependencies: ["SwiftCBOR", "CSodium"], path: "Sources/verify", linkerSettings: [.unsafeFlags(["-L", "/opt/homebrew/lib", "-lsodium"])])
  ]
)
