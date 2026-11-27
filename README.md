# qlinq-vpn

`qlinq-vpn` is a minimal, zero-PKI QUIC VPN powered by [`qlinq`](deps/qlinq), combining single-key simplicity with multipath scheduling and forward error correction across Linux, macOS, BSD, Android, and iOS.

## Features

- **Single 32-Byte Secret (`vpn.key`)**: Server and clients share one 32-byte key (raw binary file, base64, or 64-char hex). `qlinq-vpn` deterministically derives ECDSA P-256 CA, server, and client identities via HKDF-SHA256 for mutual TLS 1.3 with cryptographic SPKI pinning, post-TLS token authentication, and optional `X25519MLKEM768` hybrid post-quantum key exchange.
- **QUIC + Forward Error Correction**: Runs over `qlinq` with configurable delivery modes—`fixedrate` Reed-Solomon FEC (default), `datagram`, `rateless` RaptorQ FEC, or `reliable` streams—paired with BBR congestion control and automatic IPv4/IPv6 TCP SYN MSS clamping.
- **Multipath Link Aggregation**: Dynamically schedules and fails over across up to four network interfaces (e.g. Wi-Fi + Cellular or dual WAN).
- **Native Multi-Platform Clients**:
  - **CLI & Exit Server (`./qlinq-vpn`)**: Single binary for Linux, macOS, and BSD with policy routing (`SO_MARK` / split routes) and server NAT setup.
  - **Linux NetworkManager ([`clients/network-manager`](clients/network-manager))**: Native `org.freedesktop.NetworkManager.VPN.Plugin` D-Bus service (`nm-qlinq-vpn-service`) and profile CLI (`qlinq-vpn-nm`).
  - **Android ([`clients/android`](clients/android))**: Kotlin / Jetpack Compose `VpnService` client building the shared C core in place via NDK CMake.
  - **iOS ([`clients/ios`](clients/ios))**: SwiftUI app and `NEPacketTunnelProvider` Network Extension bridged directly to `libqlinq-vpn`.

## Building

Ensure `deps/qlinq` is initialized and built, then compile `qlinq-vpn`:

```sh
make -j4
make check
```

For portable binaries intended to run across different CPU generations, pass `CODEC_TARGET=portable`:

```sh
make CODEC_TARGET=portable -j4
```

## Quick Start

### 1. Generate a Shared Key

```sh
./qlinq-vpn genkey vpn.key
```

Prints the base64 key and public HKDF fingerprint for importing into mobile or NetworkManager profiles.

### 2. Start an Exit Server

```sh
# Listen on UDP 4433 (or 443 to blend with HTTP/3 QUIC)
sudo ./qlinq-vpn server vpn.key auto 4433
```

### 3. Connect from the CLI

```sh
# Verify QUIC + mTLS + token handshake (unprivileged, no TUN created)
./qlinq-vpn test vpn.key <server-host-or-ip> 4433

# Connect full tunnel (default: fixedrate FEC + BBR + multipath)
sudo ./qlinq-vpn client vpn.key <server-host-or-ip> 4433

# Custom mode, explicit uplinks, and live per-path telemetry every 2s
sudo ./qlinq-vpn -M rateless -u wlan0 -u wwan0 -s 2000 client vpn.key <server-host-or-ip> 4433
```

### 4. Connect via Linux NetworkManager

```sh
sudo make -C clients/network-manager install
sudo systemctl reload dbus NetworkManager

sudo qlinq-vpn-nm add office \
  --server <server-host-or-ip> \
  --port 4433 \
  --key ./vpn.key \
  --mode fixedrate \
  --multipath on

qlinq-vpn-nm up office
```

## Repository Layout

- `include/qlinq_vpn.h`, `src/` — Embeddable `libqlinq-vpn` C11 core and `qlinq-vpn` CLI/server
- `t/` — Unit and end-to-end encrypted tunnel test suite
- `clients/network-manager/` — Linux NetworkManager D-Bus plugin and `qlinq-vpn-nm` CLI
- `clients/android/` — Android NDK + Jetpack Compose `VpnService` client
- `clients/ios/` — iOS / iPadOS SwiftUI + `NEPacketTunnelProvider` client
- `deps/qlinq/` — Underlying QUIC + MPQUIC + FEC transport engine

## Bibliography

`qlinq-vpn` builds directly on the single-secret UX and mobile client patterns pioneered by the DSVPN ecosystem:

1. Denis, F. (`jedisct1`). *DSVPN: A Dead Simple VPN*. <https://github.com/jedisct1/dsvpn> — Inspiration for the single 32-byte shared key workflow, deterministic `64:ff9b::/96` IPv6 tunnel derivation, in-place TCP SYN MSS clamping, and cross-platform OS routing model.
2. Denis, F. (`jedisct1`). *dsvpn-ios: DSVPN Client for iOS*. <https://github.com/jedisct1/dsvpn-ios> — Reference for the Tuist project layout, App Group Keychain profile storage, SwiftUI interface, and `NEPacketTunnelProvider` C bridge in [`clients/ios`](clients/ios).
3. dongyuwei. *dsvpn-Android: DSVPN Client for Android*. <https://github.com/dongyuwei/dsvpn-Android> — Reference for the in-place Android NDK CMake build, `VpnService.protect()` socket protection, per-app whitelist mode, and handshake test workflow in [`clients/android`](clients/android).

## License

[MIT](LICENSE)
