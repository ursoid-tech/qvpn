import ProjectDescription

let project = Project(
    name: "QlinqVPN",
    organizationName: "sleepybishop.io",
    settings: .settings(
        base: [
            "SWIFT_VERSION": "5",
            "CODE_SIGN_STYLE": "Automatic",
            "DEVELOPMENT_TEAM": "REPLACE_TEAM_ID",
        ]
    ),
    targets: [
        .target(
            name: "QlinqVPN",
            destinations: [.iPhone, .iPad],
            product: .app,
            bundleId: "io.sleepybishop.ios.qlinqvpn",
            deploymentTargets: .iOS("16.0"),
            infoPlist: .file(path: "QlinqVPN/Info.plist"),
            sources: ["QlinqVPN/**"],
            resources: ["QlinqVPN/Assets.xcassets"],
            entitlements: .file(path: "QlinqVPN/QlinqVPN.entitlements"),
            dependencies: [
                .target(name: "QlinqVPNTunnel"),
            ]
        ),
        .target(
            name: "QlinqVPNTunnel",
            destinations: [.iPhone, .iPad],
            product: .appExtension,
            bundleId: "io.sleepybishop.ios.qlinqvpn.tunnel",
            deploymentTargets: .iOS("16.0"),
            infoPlist: .file(path: "QlinqVPNTunnel/Info.plist"),
            sources: ["QlinqVPNTunnel/**", "QlinqVPN/Models/Shared/**"],
            entitlements: .file(path: "QlinqVPNTunnel/QlinqVPNTunnel.entitlements"),
            settings: .settings(
                base: [
                    "SWIFT_OBJC_BRIDGING_HEADER": "QlinqVPNTunnel/QlinqVPNTunnel-Bridging-Header.h",
                    "HEADER_SEARCH_PATHS": "$(SRCROOT)/../../include $(OPENSSL_IOS_PREFIX)/include",
                    "LIBRARY_SEARCH_PATHS": "$(SRCROOT)/../.. $(SRCROOT)/../../deps/qlinq $(OPENSSL_IOS_PREFIX)/lib",
                    "OTHER_LDFLAGS": "-lqlinq-vpn -lqlinq -lssl -lcrypto",
                ]
            )
        ),
    ],
    schemes: [
        .scheme(
            name: "QlinqVPN",
            buildAction: .buildAction(targets: ["QlinqVPN"]),
            runAction: .runAction(configuration: .release, executable: "QlinqVPN"),
            archiveAction: .archiveAction(configuration: .release),
            profileAction: .profileAction(configuration: .release, executable: "QlinqVPN")
        ),
    ]
)
