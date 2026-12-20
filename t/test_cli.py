#!/usr/bin/env python3
"""Check CLI validation and safe key generation without networking."""
from pathlib import Path
import os
import subprocess
import tempfile

binary = Path(__file__).resolve().parent.parent / "qlinq-vpn"


def run(*args):
    return subprocess.run([str(binary), *args], capture_output=True, text=True)


for args in (
    ("--mtu", "1380junk", "test", "missing", "localhost"),
    ("--mtu", "+1380", "test", "missing", "localhost"),
    ("--stats-ms", "2000junk", "test", "missing", "localhost"),
    ("--stats-ms", "184467440737095516160", "test", "missing", "localhost"),
    ("genkey", "unused", "unexpected"),
    ("printkey", "unused", "unexpected"),
):
    assert run(*args).returncode != 0, args

with tempfile.TemporaryDirectory(prefix="qvpn-cli-") as directory:
    key = Path(directory) / "vpn.key"
    assert run("genkey", str(key)).returncode == 0
    original = key.read_bytes()
    assert len(original) == 32
    assert os.stat(key).st_mode & 0o777 == 0o600
    assert run("genkey", str(key)).returncode != 0
    assert key.read_bytes() == original
    for port in ("4433junk", "+4433", "-1", "0", "65536"):
        result = run("test", str(key), "localhost", port)
        assert result.returncode != 0 and "invalid port" in result.stderr, port
    assert run("test", str(key), "localhost", "4433", "extra").returncode != 0
    assert run("client", str(key), "x" * 300).returncode != 0
    assert run("client", str(key), "localhost", "4433", "auto", "invalid-ip").returncode != 0

    invalid_media_cases = [
        (("--media-lane", "test", str(key), "localhost"), "--media-lane requires --mode auto"),
        (("-M", "reliable", "--media-lane", "test", str(key), "localhost"), "--media-lane requires --mode auto"),
        (("-M", "fixedrate", "--media-lane", "test", str(key), "localhost"), "--media-lane requires --mode auto"),
        (("-M", "auto", "--media-udp", "5004:60", "test", str(key), "localhost"), "unknown option '--media-udp'"),
        (("-M", "auto", "--media-detect", "test", str(key), "localhost"), "unknown option '--media-detect'"),
        (("-M", "auto", "--media-lane", "--media-audio-deadline-ms", "0", "test", str(key), "localhost"), "--media-audio-deadline-ms must be 1..60000"),
        (("-M", "auto", "--media-lane", "--media-video-deadline-ms", "0", "test", str(key), "localhost"), "--media-video-deadline-ms must be 1..60000"),
        (("-u", "wwan0:cap=bad", "test", str(key), "localhost"), "invalid --uplink spec"),
        (("-u", "wwan0:priority=1", "test", str(key), "localhost"), "invalid --uplink spec"),
        (("-u", "wwan0:max=10M", "test", str(key), "localhost"), "invalid --uplink spec"),
        (("-u", "wwan0:prio=1:prio=2", "test", str(key), "localhost"), "invalid --uplink spec"),
    ]

    for cli_args, expected_err in invalid_media_cases:
        result = run(*cli_args)
        assert result.returncode != 0, cli_args
        assert "failed to load 32-byte key" not in result.stderr, result.stderr
        assert expected_err in result.stderr, (cli_args, result.stderr)

    # Valid --media-lane, per-media deadlines, and --uplink priority/cap specs
    # must pass CLI parsing and config_valid().
    result = run(
        "-M", "auto", "--media-lane",
        "--media-audio-deadline-ms", "55", "--media-video-deadline-ms", "220",
        "-u", "wlan0:prio=0", "-u", "wwan0:prio=1:cap=10M",
        "test", str(key), ":::",
    )
    assert result.returncode != 0
    assert "cannot resolve server host" in result.stderr, result.stderr

print("ok - CLI numeric bounds, argument lengths, and key-file preservation")
