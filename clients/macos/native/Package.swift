// swift-tools-version:6.1
import PackageDescription

// 原生能力独立成包，允许不启动 Flutter 或访问数据库的内存单元测试。
let package = Package(
    name: "ZClipNative",
    platforms: [.macOS(.v12)],
    products: [.library(name: "ZClipNative", targets: ["ZClipNative"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-certificates.git", exact: "1.21.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "4.0.0"..<"6.0.0"),
    ],
    targets: [
        .target(name: "CZClipTLS", linkerSettings: [.linkedFramework("Security")]),
        .target(name: "ZClipNative", dependencies: [
            "CZClipTLS",
            .product(name: "X509", package: "swift-certificates"),
            .product(name: "Crypto", package: "swift-crypto"),
        ], linkerSettings: [.linkedLibrary("sqlite3")]),
        .testTarget(name: "ZClipNativeTests", dependencies: ["ZClipNative"]),
    ],
    swiftLanguageModes: [.v5]
)
