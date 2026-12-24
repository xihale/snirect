// swift-tools-version: 5.9
import PackageDescription

let releaseSwiftSettings: [SwiftSetting] = [
    .unsafeFlags(["-Osize"], .when(configuration: .release)),
]

let releaseDeadStripSettings: [LinkerSetting] = [
    .unsafeFlags(["-Xlinker", "-dead_strip"], .when(configuration: .release)),
]

let package = Package(
    name: "SnirectApp",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "Snirect", targets: ["Snirect"]),
        .library(name: "SnirectTunnel", targets: ["SnirectTunnel"]),
        .library(name: "SnirectWidgets", targets: ["SnirectWidgets"]),
    ],
    targets: [
        .binaryTarget(
            name: "SnirectCoreGo",
            path: "Frameworks/SnirectCoreGo.xcframework"
        ),
        .target(
            name: "SnirectCore",
            dependencies: ["SnirectCoreGo"],
            path: "Sources/SnirectCore",
            resources: [
                .process("Resources"),
            ],
            swiftSettings: releaseSwiftSettings,
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("Security"),
                .linkedFramework("WidgetKit"),
            ] + releaseDeadStripSettings
        ),
        .target(
            name: "Snirect",
            dependencies: ["SnirectCore"],
            path: "Sources/Snirect",
            resources: [
                .process("Resources"),
            ],
            swiftSettings: releaseSwiftSettings,
            linkerSettings: [
                .linkedFramework("AppIntents"),
                .linkedFramework("CoreTelephony"),
            ] + releaseDeadStripSettings
        ),
        .target(
            name: "SnirectTunnel",
            dependencies: ["SnirectCore"],
            path: "Sources/SnirectTunnel",
            swiftSettings: releaseSwiftSettings,
            linkerSettings: releaseDeadStripSettings
        ),
        .target(
            name: "SnirectWidgets",
            dependencies: ["SnirectCore"],
            path: "Sources/SnirectWidgets",
            resources: [
                .process("Resources"),
            ],
            swiftSettings: releaseSwiftSettings,
            linkerSettings: [
                .linkedFramework("AppIntents"),
                .linkedFramework("NetworkExtension"),
                .linkedFramework("WidgetKit"),
            ] + releaseDeadStripSettings
        ),
        .testTarget(
            name: "SnirectCoreTests",
            dependencies: ["SnirectCore"],
            path: "Tests/SnirectCoreTests"
        ),
        .testTarget(
            name: "SnirectTests",
            dependencies: ["Snirect", "SnirectCore"],
            path: "Tests/SnirectTests"
        ),
    ]
)
