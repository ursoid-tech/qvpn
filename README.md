# qlinq-vpn

`qlinq-vpn` is an experimental, single-secret QUIC VPN built on
[`qlinq`](https://github.com/sleepybishop/qlinq). It combines mutual TLS 1.3,
optional forward error correction, and multipath transport without manually
managed certificates.


## Features and limits

- One random 32-byte key derives P-256 CA/client/server identities, SPKI pins,
  and a post-TLS authentication token through HKDF-SHA256. Key input supports a
  raw file, base64, or 64-character hex. Everyone holding the key can impersonate
  either endpoint; rotate it everywhere to revoke access.
- Four delivery modes: `fixedrate` Reed-Solomon FEC (default), `datagram`,
  `rateless` RaptorQ FEC, and `reliable` streams. BBR is the default congestion
  controller. Optional hybrid key exchange depends on the linked TLS backend.
- Multipath discovery across up to four interfaces, with per-path telemetry.
  `--uplink` filters additional discovered paths; the initial path follows the
  OS route. It is not an exclusive egress-interface restriction.
- IPv4 internet exit on Linux with `iproute2`, `iptables`, and IPv4 forwarding.
  Default client setup routes native IPv6 into the tunnel to prevent default
  IPv6 bypass; the server does **not** configure IPv6 internet forwarding/NAT.
- One active client per server process. A newly authenticated client replaces
  the previous client. Use a separate instance, key, tunnel addresses, and
  routing configuration for independent peers.
- The CLI manages default internet routes while preserving more-specific main
  table routes (including LAN routes). It does not configure DNS or provide a
  persistent kill switch. Android/iOS and NetworkManager manage DNS through
  their platform APIs; those integrations still require real routing tests.

## Build

Install a C11 compiler, GNU Make, Git, Python 3, `pkg-config`, and OpenSSL 3
headers/libraries. Linux NetworkManager integration additionally needs GLib/GIO
headers. On Debian/Ubuntu, the build packages are `build-essential`, `git`,
`python3`, `pkg-config`, `libssl-dev`, and optionally `libglib2.0-dev`.
Tests also use `dbus`; `python3-gi` and `gir1.2-glib-2.0` enable the private-bus
profile creation test. Clang is required for sanitizer checks.

```sh
make bootstrap-deps
make -j4
make check
```

The bootstrap downloads a pinned transport revision and its pinned submodules.
It preserves existing checkouts and rejects mismatched revisions or unexpected
tracked edits. The transport applies its recorded Picotls patch when building.

For binaries intended for different CPU generations, disable native codec
optimization. Changing build flags automatically rebuilds affected objects:

```sh
make CODEC_TARGET=portable -j4 check
make CODEC_TARGET=portable check-sanitize
```

NetworkManager binaries are built when GIO is available on Linux. Use
`WITH_NM=0` for just the CLI/library. `make install` installs the CLI under
`/usr/local/sbin` by default and supports `PREFIX` and `DESTDIR`.

Automatic CLI networking is supported on Linux. macOS and BSD callers must
configure addresses, MTU, routing, DNS, and any exit NAT themselves using
`--no-routes`; unsafe/incomplete automatic configuration is rejected. Native
mobile build instructions: [Android](clients/android), [iOS](clients/ios).

## Quick start (Linux)

Generate a key at a new path. Existing files are preserved; the file is created
with mode `0600`. Generation also prints the base64 secret, so protect terminal
output and logs. Prefer key-file paths over inline secrets in shell commands.

```sh
./qlinq-vpn genkey vpn.key
```

Start an IPv4 exit server and connect a client using a securely copied key:

```sh
# UDP 4433 must be reachable on the server.
sudo ./qlinq-vpn server vpn.key auto 4433

# Handshake check: unprivileged, without TUN or route changes.
./qlinq-vpn test vpn.key <server-host-or-ip> 4433

# Default internet routes through the tunnel; configure DNS separately.
sudo ./qlinq-vpn client vpn.key <server-host-or-ip> 4433

# Optional FEC mode, discovered uplinks, and telemetry every two seconds.
sudo ./qlinq-vpn -M rateless -u wlan0 -u wwan0 -s 2000 client vpn.key <server-host-or-ip> 4433
```

Automatic setup requires network administration privileges and working IPv6
routing support. Setup fails and rolls back if required routes/firewall commands
fail. The server enables `net.ipv4.ip_forward`; that host-wide setting remains
enabled after shutdown. Review the host firewall and forwarding policy before
use. Avoid overlapping VPN instances using the default addresses and table.

For Linux NetworkManager:

```sh
sudo make -C clients/network-manager install
sudo systemctl reload dbus NetworkManager
sudo qlinq-vpn-nm add office \
  --server <server-host-or-ip> --port 4433 --key ./vpn.key \
  --mode fixedrate --multipath on
qlinq-vpn-nm up office
```

See the [NetworkManager README](clients/network-manager) for secret storage,
profile export, and installation details. `add` creates a profile without
silently deleting an existing profile.

## Prior art

The single-secret workflow and client patterns draw on the DSVPN ecosystem:

1. Frank Denis (`jedisct1`), [DSVPN](https://github.com/jedisct1/dsvpn):
   single-key workflow, IPv6 tunnel derivation, MSS clamping, and OS routing model.
2. Frank Denis (`jedisct1`), [dsvpn-ios](https://github.com/jedisct1/dsvpn-ios):
   Tuist layout, App Group Keychain storage, SwiftUI, and Packet Tunnel bridge.
3. dongyuwei, [dsvpn-Android](https://github.com/dongyuwei/dsvpn-Android):
   NDK build, socket protection, per-app whitelist, and handshake testing.

