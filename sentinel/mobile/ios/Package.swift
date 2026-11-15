// swift-tools-version:5.9
// SENTINEL for iOS: `SentinelKit` (app logic over the Rust core) and the
// generated UniFFI bindings.
// - Apple: XCFramework from scripts/build-xcframework.sh.
// - Linux (tests without a Mac): scripts/build-linux.sh links the host build
//   of the core as a system library.
import PackageDescription

#if os(Linux)
let core: Target = .systemLibrary(name: "SentinelFFIFFI", path: "build/linux")
let coreDep: Target.Dependency = "SentinelFFIFFI"
#else
let core: Target = .binaryTarget(name: "SentinelCoreRust", path: "build/SentinelCore.xcframework")
let coreDep: Target.Dependency = "SentinelCoreRust"
#endif

let package = Package(
    name: "SentinelKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "SentinelKit", targets: ["SentinelKit"])],
    targets: [
        core,
        // Generated Swift bindings (never committed).
        .target(name: "SentinelFFI", dependencies: [coreDep], path: "Generated/SentinelFFI",
                linkerSettings: [.linkedFramework("Security", .when(platforms: [.iOS, .macOS]))]),
        .target(name: "SentinelKit", dependencies: ["SentinelFFI"], path: "Sources/SentinelKit"),
        .testTarget(name: "SentinelKitTests", dependencies: ["SentinelKit"], path: "Tests/SentinelKitTests"),
    ]
)
