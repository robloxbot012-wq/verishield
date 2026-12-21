// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "VeriShieldKit",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "VeriShieldKit",
            targets: ["VeriShieldKit"]
        )
    ],
    dependencies: [],
    targets: [
        .target(
            name: "VeriShieldKit",
            dependencies: [],
            path: "Sources/VeriShieldKit"
        ),
        .testTarget(
            name: "VeriShieldKitTests",
            dependencies: ["VeriShieldKit"],
            path: "Tests/VeriShieldKitTests"
        )
    ]
)
