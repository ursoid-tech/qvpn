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

print("ok - CLI numeric bounds, argument lengths, and key-file preservation")
