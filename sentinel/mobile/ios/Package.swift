// swift-tools-version:5.9
// SENTINEL for iOS: `SentinelKit` (app logic over the Rust core, testable
// with `swift test` on macOS) and the generated UniFFI bindings. Build the
// XCFramework and the bindings first: scripts/build-xcframework.sh
import PackageDescription

let package = Package(
    name: "SentinelKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "SentinelKit", targets: ["SentinelKit"])],
    targets: [
        // Static libraries of the Rust core + C header (module SentinelFFIFFI).
        .binaryTarget(name: "SentinelCoreRust", path: "build/SentinelCore.xcframework"),
        // Generated Swift bindings (never committed).
        .target(name: "SentinelFFI", dependencies: ["SentinelCoreRust"], path: "Generated/SentinelFFI",
                linkerSettings: [.linkedFramework("Security")]),
        .target(name: "SentinelKit", dependencies: ["SentinelFFI"], path: "Sources/SentinelKit"),
        .testTarget(name: "SentinelKitTests", dependencies: ["SentinelKit"], path: "Tests/SentinelKitTests"),
    ]
)
