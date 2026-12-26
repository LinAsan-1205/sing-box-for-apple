// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "MinkProxyExtension",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "MinkProxyCrypto",
            targets: ["MinkProxyCrypto"]
        ),
        .library(
            name: "MinkProxyClient",
            targets: ["MinkProxyClient"]
        ),
        .library(
            name: "MinkProxyUI",
            targets: ["MinkProxyUI"]
        ),
    ],
    targets: [
        .target(
            name: "MinkProxyCrypto",
            path: "Sources/MinkProxyCrypto"
        ),
        .target(
            name: "MinkProxyClient",
            dependencies: ["MinkProxyCrypto"],
            path: "Sources/MinkProxyClient"
        ),
        .target(
            name: "MinkProxyUI",
            dependencies: ["MinkProxyClient", "MinkProxyCrypto"],
            path: "Sources/MinkProxyUI"
        ),
        .testTarget(
            name: "MinkProxyExtensionTests",
            dependencies: ["MinkProxyCrypto", "MinkProxyClient", "MinkProxyUI"],
            path: "Tests/MinkProxyExtensionTests"
        ),
    ]
)
