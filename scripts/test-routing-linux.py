#!/usr/bin/env python3
"""Run with CAP_NET_ADMIN in an empty Linux network namespace and azvpn/azvpnd on PATH."""

import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

PEER = "198.51.100.8"
PROFILE = """<AzVpnProfile>
<serverlist><ServerEntry><fqdn>test.invalid</fqdn></ServerEntry></serverlist>
<clientauth><type>usernamepass</type><usernamepass><username>test</username><password>test</password></usernamepass></clientauth>
<clientconfig>
<includeroutes>
<route><destination>198.18.0.0</destination><mask>24</mask></route>
<route><destination>203.0.113.0</destination><mask>24</mask></route>
<route><destination>2001:db8:41::</destination><mask>48</mask></route>
</includeroutes>
<excluderoutes>
<route><destination>203.0.113.64</destination><mask>26</mask></route>
<route><destination>192.0.2.128</destination><mask>25</mask></route>
<route><destination>2001:db8:41:1::</destination><mask>64</mask></route>
</excluderoutes>
</clientconfig></AzVpnProfile>"""


def peer(config: Path) -> None:
    """Speak only the OpenVPN management commands needed by this test."""
    lines = config.read_text().splitlines()
    _, host, port = next(
        line for line in lines if line.startswith("management ")
    ).split()
    cookie = next(line[5:] for line in lines if line.startswith("echo "))
    with (
        socket.create_connection((host, int(port))) as conn,
        conn.makefile("rb") as reader,
    ):
        assert reader.readline().strip() == b"echo all"
        conn.sendall(f"1,{cookie}\nEND\n".encode())
        for command in (
            "state on",
            "log on",
            "bytecount 1",
            "hold off",
            "hold release",
        ):
            assert reader.readline().decode().strip() == command
            conn.sendall(b"SUCCESS: accepted\n")
        push = [
            "topology subnet",
            "ifconfig 10.73.0.2 255.255.255.0",
            "route-gateway 10.73.0.1",
            "ifconfig-ipv6 fd42:73::2/64 fd42:73::1",
            "route 192.0.2.0 255.255.255.0",
        ]
        if os.environ["TEST_FULL_TUNNEL"] == "1":
            push.append("redirect-gateway")
        conn.sendall(f">STATE:1,CONNECTED,SUCCESS,10.73.0.2,{PEER},443,,\n".encode())
        conn.sendall(
            f">LOG:1,I,PUSH: Received control message: 'PUSH_REPLY,{','.join(push)}'\n".encode()
        )
        assert reader.readline() == b""


def ip(*args: str) -> str:
    return subprocess.check_output(["ip", *args], text=True, timeout=5)


def interface(address: str) -> str | None:
    result = subprocess.run(
        ["ip", "-j", "route", "get", address], capture_output=True, timeout=5
    )
    return json.loads(result.stdout)[0]["dev"] if result.returncode == 0 else None


def table() -> tuple[list[str], list[str], list[str]]:
    return (
        sorted(ip("-4", "route").splitlines()),
        sorted(ip("-6", "route").splitlines()),
        sorted(ip("-4", "route", "show", "table", "42").splitlines()),
    )


def exercise(root: Path, full_tunnel: bool) -> None:
    profile = root / "profile.xml"
    profile.write_text(PROFILE)
    socket_path = root / "ready"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
        ready.bind(str(socket_path))
        ready.settimeout(10)
        env = dict(
            os.environ,
            AZVPND_OPENVPN=str(Path(__file__).resolve()),
            AZVPND_SOCKET=str(root / "rpc"),
            NOTIFY_SOCKET=str(socket_path),
            AZVPND_GROUP="root",
            AZVPN_CLEANUP_MANIFEST=str(root / "cleanup.json"),
            TEST_FULL_TUNNEL=str(int(full_tunnel)),
        )
        daemon = subprocess.Popen(["azvpnd"], env=env)
        try:
            assert b"READY=1" in ready.recv(512)
            before = table()
            subprocess.run(
                ["azvpn", "up", "--ephemeral", "--profile", profile],
                env=env,
                check=True,
                timeout=15,
            )
            expected = {
                "203.0.113.5": "vpn-test",
                "203.0.113.90": "lan-test",
                "192.0.2.1": "vpn-test",
                "192.0.2.154": "lan-test",
                PEER: "lan-test",
                "8.8.8.8": "vpn-test" if full_tunnel else "lan-test",
                "2001:db8:41::1": "vpn-test",
                "2001:db8:41:1::1": None,
            }
            for address, want in expected.items():
                got = interface(address)
                assert got == want, (address, got, want)
            # Simulate the tunnel losing one owned route before teardown. A
            # prefix-only delete here would remove the surviving policy route.
            ip("route", "del", "192.0.2.0/25", "via", "10.73.0.1", "dev", "vpn-test")
            subprocess.run(
                ["azvpn", "down", "--ephemeral"], env=env, check=True, timeout=10
            )
            assert table() == before, (table(), before)
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)


def main() -> None:
    if {entry["ifname"] for entry in json.loads(ip("-j", "link"))} != {"lo"}:
        raise SystemExit("Run in an empty test network namespace with only loopback.")
    # The daemon reads system target state on startup. Use a disposable filesystem too.
    if Path("/var/lib/azvpn/target.json").exists():
        raise SystemExit("Use a disposable environment without a saved VPN target.")
    ip("link", "set", "lo", "up")
    created: list[str] = []
    try:
        for name, addr in [("lan-test", "10.71.0.2/24"), ("vpn-test", "10.73.0.2/24")]:
            ip("link", "add", name, "type", "dummy")
            created.append(name)
            ip("address", "add", addr, "dev", name)
            ip("link", "set", name, "up")
        ip("-6", "address", "add", "fd42:73::2/64", "dev", "vpn-test", "nodad")
        ip("route", "add", "default", "via", "10.71.0.1")
        ip("route", "add", "198.18.0.0/24", "via", "10.73.0.1", "dev", "vpn-test")
        ip(
            "route",
            "add",
            "table",
            "42",
            "192.0.2.0/25",
            "via",
            "10.71.0.1",
            "dev",
            "lan-test",
        )
        for full_tunnel in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                exercise(Path(directory), full_tunnel)
    finally:
        for name in reversed(created):
            ip("link", "del", name)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--config"]:
        peer(Path(sys.argv[2]))
    else:
        main()
