# qlinq-vpn for Android

Android `VpnService` client for `qlinq-vpn`, compiling the repository's shared C core (`src/*` + `deps/qlinq`) directly via the Android NDK.

## Features

- Single 32-byte key (paste base64/hex, import raw/base64 file, or generate in-app with fingerprint verification)
- Delivery mode selector (`Fixed-Rate FEC`, `Datagram`, `Rateless FEC`, `Reliable`)
- Multipath Wi-Fi + Cellular link aggregation (`ConnectivityManager` multi-network + `VpnService.protect()` on every QUIC UDP socket)
- Global tunnel mode or Per-App Whitelist (`addAllowedApplication`)
- Live aggregate and per-path telemetry (interface share bars, state, TX/RX bytes, RTT, lost packets, CWND, and FEC recovery stats)
- Handshake `Test` button

## Building

```sh
cd clients/android
./gradlew :app:assembleDebug
./gradlew :app:lintDebug
# Single-ABI release APK (unsigned until signing is configured):
./gradlew :app:assembleRelease -Pabi=arm64-v8a
```
