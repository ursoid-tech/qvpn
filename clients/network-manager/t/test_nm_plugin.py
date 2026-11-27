#!/usr/bin/env python3
import configparser
import os
import shutil
import socket
import stat
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NM_DIR = os.path.dirname(HERE)
ROOT_DIR = os.path.abspath(os.path.join(NM_DIR, "..", ".."))
QLINQ_VPN_BIN = os.path.join(ROOT_DIR, "qlinq-vpn")
QLINQ_VPN_NM_BIN = os.path.join(NM_DIR, "qlinq-vpn-nm")
NM_SERVICE_BIN = os.path.join(NM_DIR, "nm-qlinq-vpn-service")


def pick_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_cli_keyfile_export(tmp):
    key_path = os.path.join(tmp, "vpn.key")
    out = subprocess.check_output([QLINQ_VPN_NM_BIN, "genkey", key_path], text=True)
    assert "base64:" in out and "fingerprint:" in out
    assert os.path.getsize(key_path) == 32

    kf_path = os.path.join(tmp, "office.nmconnection")
    subprocess.check_call([
        QLINQ_VPN_NM_BIN, "add", "office",
        "--server", "203.0.113.10",
        "--port", "4433",
        "--key", key_path,
        "--mode", "rateless",
        "--multipath", "on",
        "--uplinks", "wlan0,wwan0",
        "--mtu", "1380",
        "--dns", "1.1.1.1,9.9.9.9",
        "--split-only",
        "--write-keyfile", kf_path,
    ])
    mode = stat.S_IMODE(os.stat(kf_path).st_mode)
    assert mode == 0o600, f"expected 0600, got {oct(mode)}"

    cp = configparser.ConfigParser(interpolation=None)
    cp.read(kf_path)
    assert cp["connection"]["type"] == "vpn"
    assert cp["vpn"]["service-type"] == "org.freedesktop.NetworkManager.qlinq-vpn"
    assert cp["vpn"]["remote"] == "203.0.113.10"
    assert cp["vpn"]["mode"] == "rateless"
    assert cp["vpn"]["multipath"] == "yes"
    assert cp["vpn"]["uplinks"] == "wlan0,wwan0"
    assert cp["ipv4"]["never-default"] == "true"
    assert len(cp["vpn-secrets"]["key"]) == 44
    print("ok 1 - qlinq-vpn-nm genkey and .nmconnection keyfile export")
    return key_path, cp["vpn-secrets"]["key"]


def test_dbus_plugin_lifecycle(tmp, key_path, key_b64):
    if not shutil.which("dbus-daemon") or not shutil.which("gdbus"):
        print("ok 2 - SKIP D-Bus daemon test (dbus-daemon/gdbus not installed)")
        return

    port = pick_udp_port()
    bus_proc = subprocess.Popen(
        ["dbus-daemon", "--session", "--print-address=1", "--nofork"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    srv_proc = None
    svc_proc = None
    try:
        bus_addr = bus_proc.stdout.readline().strip()
        assert bus_addr, "failed to read dbus-daemon address"
        env = os.environ.copy()
        env["DBUS_SESSION_BUS_ADDRESS"] = bus_addr

        srv_proc = subprocess.Popen(
            [QLINQ_VPN_BIN, "--no-routes", "--no-multipath", "server", key_path, "127.0.0.1", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        bus_name = "org.freedesktop.NetworkManager.qlinq-vpn.test"
        svc_proc = subprocess.Popen(
            [NM_SERVICE_BIN, "--session-bus", "--mock-tun", "--persist", "--bus-name", bus_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        ready = False
        for _ in range(40):
            rc = subprocess.call(
                [
                    "gdbus", "call", "--session",
                    "--dest", bus_name,
                    "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                    "--method", "org.freedesktop.DBus.Properties.Get",
                    "org.freedesktop.NetworkManager.VPN.Plugin", "State",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if rc == 0:
                ready = True
                break
            time.sleep(0.05)
        assert ready, "nm-qlinq-vpn-service did not register on session bus"

        need_out = subprocess.check_output(
            [
                "gdbus", "call", "--session",
                "--dest", bus_name,
                "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                "--method", "org.freedesktop.NetworkManager.VPN.Plugin.NeedSecrets",
                "{'vpn': {'data': <{'remote': '127.0.0.1'}>}}",
            ],
            env=env,
            text=True,
        )
        assert "('vpn',)" in need_out, f"unexpected NeedSecrets output: {need_out}"

        conn_variant = (
            "{'vpn': {'data': <{'remote': '127.0.0.1', 'port': '" + str(port) + "', "
            "'mode': 'fixedrate', 'multipath': 'no', 'mtu': '1380', "
            "'local-ip': '192.168.192.1', 'remote-ip': '192.168.192.254'}>, "
            "'secrets': <{'key': '" + key_b64 + "'}>}}"
        )
        subprocess.check_call(
            [
                "gdbus", "call", "--session",
                "--dest", bus_name,
                "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                "--method", "org.freedesktop.NetworkManager.VPN.Plugin.Connect",
                conn_variant,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
        )

        started = False
        for _ in range(80):
            prop = subprocess.check_output(
                [
                    "gdbus", "call", "--session",
                    "--dest", bus_name,
                    "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                    "--method", "org.freedesktop.DBus.Properties.Get",
                    "org.freedesktop.NetworkManager.VPN.Plugin", "State",
                ],
                env=env,
                text=True,
            )
            if "uint32 4" in prop or "<4>" in prop:
                started = True
                break
            time.sleep(0.05)
        assert started, "NM VPN plugin did not transition to STARTED (4)"

        # Query GetStats via qlinq-vpn-nm status (--json and human-readable table)
        stats_json = subprocess.check_output(
            [QLINQ_VPN_NM_BIN, "status", "--session-bus", "--bus-name", bus_name, "--json"],
            env=env,
            text=True,
        )
        assert '"connected":true' in stats_json, f"expected connected=true in {stats_json}"
        assert '"interface":"lo"' in stats_json, f"expected lo path in {stats_json}"
        assert '"state":"active"' in stats_json, f"expected active path in {stats_json}"

        stats_human = subprocess.check_output(
            [QLINQ_VPN_NM_BIN, "status", "--session-bus", "--bus-name", bus_name],
            env=env,
            text=True,
        )
        assert "Per-Path Breakdown:" in stats_human and "lo" in stats_human, stats_human

        subprocess.check_call(
            [
                "gdbus", "call", "--session",
                "--dest", bus_name,
                "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                "--method", "org.freedesktop.NetworkManager.VPN.Plugin.Disconnect",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
        )
        prop = subprocess.check_output(
            [
                "gdbus", "call", "--session",
                "--dest", bus_name,
                "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                "--method", "org.freedesktop.DBus.Properties.Get",
                "org.freedesktop.NetworkManager.VPN.Plugin", "State",
            ],
            env=env,
            text=True,
        )
        assert "uint32 6" in prop or "<6>" in prop, f"expected STOPPED (6), got {prop}"
        print("ok 2 - nm-qlinq-vpn-service D-Bus NeedSecrets, Connect, STARTED, and Disconnect")
    finally:
        for p in (svc_proc, srv_proc, bus_proc):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()


def main():
    with tempfile.TemporaryDirectory(prefix="qlinq-vpn-nm-test-") as tmp:
        key_path, key_b64 = test_cli_keyfile_export(tmp)
        test_dbus_plugin_lifecycle(tmp, key_path, key_b64)


if __name__ == "__main__":
    main()
