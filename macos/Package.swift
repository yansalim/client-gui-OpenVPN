// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ConectorVPN",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "ConectorVPNCore", targets: ["ConectorVPNCore"]),
        .executable(name: "ConectorVPN", targets: ["ConectorVPN"]),
    ],
    targets: [
        .target(
            name: "ConectorVPNCore",
            path: "Sources/ConectorVPNCore"
        ),
        .executableTarget(
            name: "ConectorVPN",
            dependencies: ["ConectorVPNCore"],
            path: "Sources/ConectorVPN"
        ),
        .testTarget(
            name: "ConectorVPNCoreTests",
            dependencies: ["ConectorVPNCore"],
            path: "Tests/ConectorVPNCoreTests"
        ),
    ]
)
