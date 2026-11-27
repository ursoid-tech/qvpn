# qlinq-vpn for Linux NetworkManager

Native NetworkManager VPN integration for `qlinq-vpn`:

- `nm-qlinq-vpn-service`: D-Bus service implementing `org.freedesktop.NetworkManager.VPN.Plugin` (`org.freedesktop.NetworkManager.qlinq-vpn`). Opens the `qlinq-vpn` TUN interface, negotiates QUIC + mTLS + FEC over `libqlinq-vpn`, and hands IPv4/IPv6 addressing, routes, MTU, and DNS to NetworkManager.
- `qlinq-vpn-nm`: Standalone CLI helper to generate keys, create/export `.nmconnection` profiles, and bring tunnels up/down via `nmcli`.

## Build & Install

```sh
make
make check
sudo make install
sudo systemctl reload dbus NetworkManager
```

## Usage

```sh
# Add profile directly into NetworkManager
sudo qlinq-vpn-nm add myvpn \
  --server vpn.example.com \
  --port 4433 \
  --key /path/to/vpn.key \
  --mode fixedrate \
  --multipath on

# Activate / inspect live per-path telemetry / deactivate
qlinq-vpn-nm up myvpn
qlinq-vpn-nm status
qlinq-vpn-nm status --json
qlinq-vpn-nm down myvpn
```
