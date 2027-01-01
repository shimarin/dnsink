"""Requires privileges in a test VM; all changes happen in fresh network namespaces."""
import os
import signal
import socket
import struct
import subprocess as sp
import tempfile
from pathlib import Path


def ip(*args):
    sp.run(["ip", *args], check=True)


def endpoint(index, port):
    """Create socket in its own namespace and attach it to the test router."""
    name = f"v{index}"
    subnet = f"192.0.{index}."
    router = os.open("/proc/self/ns/net", os.O_RDONLY)
    os.unshare(os.CLONE_NEWNET)
    ip("link", "add", "eth0", "type", "veth", "peer", "name", name)
    # Pass a network namespace FD via /proc to iproute2.
    sp.run(["ip", "link", "set", name, "netns", f"/proc/self/fd/{router}"],
           pass_fds=(router,), check=True)
    ip("addr", "add", subnet + "2/24", "dev", "eth0")
    ip("link", "set", "eth0", "up")
    ip("route", "add", "default", "via", subnet + "1")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((subnet + "2", port))
    os.setns(router)
    os.close(router)
    ip("addr", "add", subnet + "1/24", "dev", name)
    ip("link", "set", name, "up")
    return sock


def exchange(hook, blocked=True):
    sp.run(["nft", "-f", "-"], check=True, text=True, input=f"""
destroy table inet dnsink
table inet dnsink {{
    chain test {{
        type filter hook {hook} priority filter + 10; policy accept;
        udp sport 53 queue flags bypass to 42
    }}
}}
""")
    query = b"\x03ads\x07example\x04test\0\0\x01\0\x01"
    original = struct.pack("!6H", 7, 0x81a0, 1, 1, 0, 0) + query
    original += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, b"\xc0\x00\x02\x01")
    for src, dst in ([forward] if hook == "forward" else local):
        dst.settimeout(2)
        src.sendto(original, dst.getsockname())
        actual = dst.recv(512)
        if blocked:
            assert actual[:12] == struct.pack("!6H", 7, 0x8183, 1, 0, 1, 0), actual
            assert actual.endswith(struct.pack("!I", 37)), actual
        else:
            assert actual == original
    print(hook, "NXDOMAIN" if blocked else "pass", "OK")


os.unshare(os.CLONE_NEWNET)
ip("link", "set", "lo", "up")
Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
forward = endpoint(2, 53), endpoint(3, 0)
local = []
for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
    pair = [socket.socket(family, socket.SOCK_DGRAM) for _ in range(2)]
    for sock, port in zip(pair, (53, 0)):
        sock.bind((address, port))
    local.append(pair)

with tempfile.TemporaryDirectory() as tmp:
    db = Path(tmp) / "rules.db"
    config = Path(tmp) / "test.conf"
    config.write_text("queue = 42\nttl = 300\nlog-rate = 10\n")
    args = ["./dnsink", "-c", config, "--db", db, "--ttl", "37"]
    sp.run(args + ["--build", "rules.txt"], check=True)
    exchange("input", False)
    with sp.Popen(args, stderr=sp.PIPE, text=True) as proc:
        def expect(prefix):
            for line in proc.stderr:
                print(line.strip())
                if line.startswith(prefix):
                    return
            raise RuntimeError("daemon exited")

        try:
            expect("listening")
            for hook in ("input", "output", "forward"):
                exchange(hook)
            db.unlink()
            proc.send_signal(signal.SIGHUP)
            expect("keeping previous")
            exchange("input")
            empty = Path(tmp) / "empty"
            empty.touch()
            sp.run(args + ["--build", empty], check=True)
            proc.send_signal(signal.SIGHUP)
            expect("rules reloaded")
            exchange("input", False)
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            print(proc.stderr.read())
        assert proc.returncode == 0
