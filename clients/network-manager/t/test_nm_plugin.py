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
NM_TEST_SERVER_BIN = os.path.join(NM_DIR, "t", "test_nm_server")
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


def test_profile_safety(tmp, key_path):
    base = [QLINQ_VPN_NM_BIN, "add", "safe", "--server", "203.0.113.10",
            "--key", key_path]
    existing = os.path.join(tmp, "existing.nmconnection")
    with open(existing, "w") as f:
        f.write("keep existing profile\n")
    for path in (existing, os.path.join(tmp, "profile-link")):
        if path != existing:
            os.symlink(existing, path)
        rc = subprocess.call(base + ["--write-keyfile", path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert rc != 0, "export must refuse existing files and symlinks"
        with open(existing) as f:
            assert f.read() == "keep existing profile\n"
    for option, value in (("--port", "4433x"), ("--port", "+4433"),
                          ("--mtu", "1380x"), ("--dns", "invalid-dns"),
                          ("--server", "host\nsetting=value"),
                          ("--server", "a" * 256),
                          ("--uplinks", "a,b,c,d,e"),
                          ("--uplinks", "interface-name-too-long")):
        output = os.path.join(tmp, "invalid.nmconnection")
        rc = subprocess.call(base + [option, value, "--write-keyfile", output],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert rc != 0 and not os.path.exists(output), (option, value)
    print("ok - safe profile export and strict argument validation")


def test_structured_profile_add(tmp, key_path, key_b64):
    if not shutil.which("dbus-daemon"):
        print("ok - SKIP profile add test (dbus-daemon unavailable)")
        return
    try:
        from gi.repository import Gio, GLib
    except ImportError:
        print("ok - SKIP profile add test (Python GObject introspection unavailable)")
        return
    bus_proc = subprocess.Popen(
        ["dbus-daemon", "--session", "--print-address=1", "--nofork"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    proc = None
    connection = None
    try:
        address = bus_proc.stdout.readline().strip()
        connection = Gio.DBusConnection.new_for_address_sync(
            address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
            Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        connection.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus", "RequestName",
            GLib.Variant("(su)", ("org.freedesktop.NetworkManager", 0)),
            GLib.VariantType("(u)"), Gio.DBusCallFlags.NONE, 1000, None)
        xml = """<node><interface name="org.freedesktop.NetworkManager.Settings">
          <method name="AddConnection"><arg type="a{sa{sv}}" direction="in"/>
          <arg type="o" direction="out"/></method></interface></node>"""
        info = Gio.DBusNodeInfo.new_for_xml(xml)
        received = []

        def add_connection(conn, sender, path, interface, method, params, invocation):
            received.append(params.unpack()[0])
            invocation.return_value(GLib.Variant(
                "(o)", ("/org/freedesktop/NetworkManager/Settings/1",)))

        connection.register_object("/org/freedesktop/NetworkManager/Settings",
                                   info.interfaces[0], add_connection, None, None)
        env = os.environ.copy()
        env["DBUS_SYSTEM_BUS_ADDRESS"] = address
        proc = subprocess.Popen([
            QLINQ_VPN_NM_BIN, "add", "office", "--server", "203.0.113.10",
            "--key", key_path, "--dns", "1.1.1.1,2606:4700:4700::1111",
            "--uplinks", "wlan0,wwan0", "--split-only"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.01)
        assert proc.poll() == 0, "structured profile creation failed or timed out"
        assert len(received) == 1
        settings = received[0]
        assert settings["connection"]["type"] == "vpn"
        assert settings["connection"]["autoconnect"] is False
        assert settings["vpn"]["data"]["dns"] == "1.1.1.1,2606:4700:4700::1111"
        assert settings["vpn"]["data"]["uplinks"] == "wlan0,wwan0"
        assert settings["vpn"]["secrets"]["key"] == key_b64
        assert settings["ipv4"]["never-default"] is True
        assert settings["ipv6"]["never-default"] is True
        print("ok - structured NetworkManager AddConnection preserves lists and secrets")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        if connection:
            connection.close_sync(None)
        bus_proc.terminate()
        bus_proc.wait(timeout=3)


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
    srv_log_path = os.path.join(tmp, "server.log")
    svc_log_path = os.path.join(tmp, "service.log")
    srv_log = open(srv_log_path, "w")
    svc_log = open(svc_log_path, "w")
    try:
        bus_addr = bus_proc.stdout.readline().strip()
        assert bus_addr, "failed to read dbus-daemon address"
        env = os.environ.copy()
        env["DBUS_SESSION_BUS_ADDRESS"] = bus_addr

        srv_proc = subprocess.Popen(
            [NM_TEST_SERVER_BIN, key_path, str(port)],
            stdout=srv_log,
            stderr=srv_log,
            env=env,
        )

        bus_name = "org.freedesktop.NetworkManager.qlinq-vpn.test"
        svc_proc = subprocess.Popen(
            [NM_SERVICE_BIN, "--session-bus", "--mock-tun", "--persist", "--bus-name", bus_name],
            stdout=svc_log,
            stderr=svc_log,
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
        for key_setting in (
                "{'data': <{'remote': '127.0.0.1', 'key-file': '" + key_path + "'}>}",
                "{'data': <{'remote': '127.0.0.1'}>, 'secrets': <{'key': '" + key_path + "'}>}"):
            need_out = subprocess.check_output([
                "gdbus", "call", "--session", "--dest", bus_name,
                "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
                "--method", "org.freedesktop.NetworkManager.VPN.Plugin.NeedSecrets",
                "{'vpn': " + key_setting + "}"], env=env, text=True)
            assert "('vpn',)" in need_out, "service must not read profile-supplied key paths"

        # subscribe to Ip4Config / Ip6Config signals when Gio is available
        ip4_signals = []
        ip6_signals = []
        gio_conn = None
        try:
            from gi.repository import Gio, GLib
            gio_conn = Gio.DBusConnection.new_for_address_sync(
                bus_addr,
                Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT |
                Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                None, None)
            gio_conn.signal_subscribe(
                bus_name, "org.freedesktop.NetworkManager.VPN.Plugin",
                "Ip4Config", "/org/freedesktop/NetworkManager/VPN/Plugin",
                None, Gio.DBusSignalFlags.NONE,
                lambda c, s, o, i, sig, params: ip4_signals.append(params.unpack()[0]))
            gio_conn.signal_subscribe(
                bus_name, "org.freedesktop.NetworkManager.VPN.Plugin",
                "Ip6Config", "/org/freedesktop/NetworkManager/VPN/Plugin",
                None, Gio.DBusSignalFlags.NONE,
                lambda c, s, o, i, sig, params: ip6_signals.append(params.unpack()[0]))
        except ImportError:
            GLib = None

        conn_variant = (
            "{'connection': {'id': <'office'>, "
            "'uuid': <'11111111-2222-3333-4444-555555555555'>}, "
            "'ipv4': {'never-default': <true>}, "
            "'ipv6': {'never-default': <false>}, "
            "'vpn': {'data': <{'remote': '127.0.0.1', 'port': '" + str(port) + "', "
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
            if GLib is not None:
                while GLib.MainContext.default().iteration(False):
                    pass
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
        if not started:
            with open(srv_log_path) as f:
                server_log = f.read()
            with open(svc_log_path) as f:
                service_log = f.read()
            raise AssertionError("NM VPN plugin did not transition to STARTED (4)\n"
                                 + server_log + "\n" + service_log)

        if gio_conn is not None:
            for _ in range(10):
                while GLib.MainContext.default().iteration(False):
                    pass
                time.sleep(0.01)
            assert ip4_signals and ip6_signals, "expected Ip4Config and Ip6Config signals"
            assert ip4_signals[-1]["never-default"] is True, ip4_signals[-1]
            assert ip6_signals[-1]["never-default"] is False, ip6_signals[-1]
            print("ok - mixed split-IPv4 / full-IPv6 never-default policies preserved")

        # rejected replacement must preserve active connection
        invalid_variant = conn_variant.replace("'port': '" + str(port) + "'",
                                               "'port': '4433x'")
        assert subprocess.call([
            "gdbus", "call", "--session", "--dest", bus_name,
            "--object-path", "/org/freedesktop/NetworkManager/VPN/Plugin",
            "--method", "org.freedesktop.NetworkManager.VPN.Plugin.Connect",
            invalid_variant], env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) != 0

        # query stats via qlinq-vpn-nm status (--json, named profile, and absent profile)
        stats_json = subprocess.check_output(
            [QLINQ_VPN_NM_BIN, "status", "--session-bus", "--json", "office"],
            env=env,
            text=True,
        )
        assert '"connected":true' in stats_json, f"expected connected=true in {stats_json}"
        assert '"interface":"lo"' in stats_json, f"expected lo path in {stats_json}"
        assert '"state":"active"' in stats_json, f"expected active path in {stats_json}"

        absent_res = subprocess.run(
            [QLINQ_VPN_NM_BIN, "status", "--session-bus", "--json", "other-vpn"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert absent_res.returncode != 0 and absent_res.stdout == "", (
            f"status --json other-vpn must fail without leaking office stats: {absent_res}"
        )

        stats_human = subprocess.check_output(
            [QLINQ_VPN_NM_BIN, "status", "--session-bus", "--bus-name", bus_name],
            env=env,
            text=True,
        )
        assert "Per-Path Breakdown:" in stats_human and "lo" in stats_human, stats_human

        # simulate server outage and verify transition to STARTING (3) then recovery to STARTED (4)
        srv_proc.terminate()
        srv_proc.wait(timeout=3)
        srv_proc = None

        reconnecting_observed = False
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
            if "uint32 3" in prop or "<3>" in prop:
                reconnecting_observed = True
                break
            time.sleep(0.05)
        assert reconnecting_observed, "plugin did not transition to STARTING (3) during outage"

        srv_proc = subprocess.Popen(
            [NM_TEST_SERVER_BIN, key_path, str(port)],
            stdout=srv_log,
            stderr=srv_log,
            env=env,
        )
        recovered = False
        for _ in range(100):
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
                recovered = True
                break
            time.sleep(0.05)
        assert recovered, "plugin did not recover to STARTED (4) after server restart"
        if gio_conn is not None:
            gio_conn.close_sync(None)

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
                    p.wait()
        srv_log.close()
        svc_log.close()


def main():
    with tempfile.TemporaryDirectory(prefix="qlinq-vpn-nm-test-") as tmp:
        key_path, key_b64 = test_cli_keyfile_export(tmp)
        test_profile_safety(tmp, key_path)
        test_structured_profile_add(tmp, key_path, key_b64)
        test_dbus_plugin_lifecycle(tmp, key_path, key_b64)


if __name__ == "__main__":
    main()
