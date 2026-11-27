# qlinq-vpn for iOS

SwiftUI iOS/iPadOS client and `NEPacketTunnelProvider` Network Extension for `qlinq-vpn`, bridged directly to `libqlinq-vpn.a` and `deps/qlinq/libqlinq.a`.

## Features

- Multi-profile management stored in App Group + Keychain (`group.io.sleepybishop.ios.qlinqvpn`)
- 32-byte key import (file, base64, or hex) and in-app key generation with matching HKDF fingerprint
- Configurable `qlinq` delivery mode (`Fixed-Rate FEC`, `Datagram`, `Rateless FEC`, `Reliable`), Multipath toggle, MTU, tunnel IPs, and DNS
- Live per-interface path telemetry over `NEPacketTunnelProvider.handleAppMessage` IPC (traffic share bars, state, RTT, TX/RX, loss, and CWND)

## Building (macOS with Xcode & Tuist)

Set `DEVELOPMENT_TEAM` and `OPENSSL_IOS_PREFIX` in `Project.swift` (or Xcode build settings), then:

```sh
cd clients/ios
make generate
xcodebuild -workspace QlinqVPN.xcworkspace -scheme QlinqVPN -sdk iphoneos build
```
