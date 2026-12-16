#!/usr/bin/env python3
"""Verify the isolated INF-7 gambling demo and record Squid-side evidence."""
from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import shutil
import subprocess
import sys
import time

from tls_support import ROOT, compose, current_mode, probe
from tests.lib import sample_filter, squidlog

NAMES = ("pokerstars.com", "www.pokerstars.com")
TESTWEB = "172.30.0.50"


def preflight() -> None:
    if not shutil.which("tshark"):
        raise RuntimeError("Install tshark on the host first")
    if current_mode() != "selective":
        raise RuntimeError("Run make tls-mode MODE=selective first")
    hosts = compose("exec", "-T", "squid", "cat", "/etc/hosts").stdout
    rows = [line.partition("#")[0].split() for line in hosts.splitlines()]
    feed = ROOT / "policy/lists/feeds/ut1_gambling.txt"
    gambling = sample_filter.DomainSet(sample_filter.load_list(feed))
    for name in NAMES:
        if {row[0] for row in rows if name in row[1:]} != {TESTWEB}:
            raise RuntimeError(f"Missing or conflicting Squid hosts entry for {name}")
        if gambling.match(name) is None:
            raise RuntimeError(f"{name} absent from UT1 gambling")
    filtered = sample_filter.filter_earlier(list(NAMES), feed, {"net_staff"})
    if filtered.kept != list(NAMES):
        raise RuntimeError(filtered.note(feed.name))


# Include Docker's loopback resolver (its port may be rewritten), WAN and
# inbound proxy SYNs. Avoid recording client requests and Basic credentials.
CAPTURE = """
tcpdump -U -nn -i any -y LINUX_SLL2 -s 160 -w - 'host 127.0.0.11 or port 53 or ip6 or
  (src host 172.30.0.10 and not tcp src port 3128) or
  (tcp dst port 3128 and tcp[tcpflags] & tcp-syn != 0)' &
pid=$!
read stop || true
kill -TERM "$pid"
wait "$pid"
"""


def capture(path: Path, seconds: int) -> None:
    cmd = ["docker", "compose", "--profile", "capture", "run", "--rm", "--no-deps",
           "-T", "sniffer", "sh", "-ec", CAPTURE]
    with path.open("xb") as output, subprocess.Popen(
        cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.PIPE
    ) as proc:
        try:
            deadline = time.monotonic() + 30
            while path.stat().st_size < 24:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("tcpdump did not start")
                time.sleep(0.1)
            # Positive control on WAN: TCP handshake to testweb, no HTTP request.
            compose("exec", "-T", "squid", "bash", "-c", f": >/dev/tcp/{TESTWEB}/80", timeout=5)
            if seconds:
                print(f"Firefox: alice, open https://{NAMES[0]}/ now ({seconds}s)", flush=True)
                time.sleep(seconds)
            else:
                for scheme in ("http", "https"):
                    result = probe("alice", f"{scheme}://{NAMES[0]}/", f"{path.stem}-{scheme}")
                    print(scheme, result["http_code"], result["outcome"], result["reason"])
                    if (result["http_code"], result["outcome"], result["reason"]) != (403, "BLOCK", "gambling"):
                        raise RuntimeError("Expected the gambling block page")
            time.sleep(1)
        finally:
            _, errors = proc.communicate(input=b"stop\n", timeout=15)
            print(errors.decode(errors="replace").strip(), file=sys.stderr)
        if proc.returncode or b"\n0 packets dropped by kernel" not in errors:
            raise RuntimeError("Capture failed or packets lost")


def count(path: Path, display_filter: str) -> int:
    result = subprocess.run(["tshark", "-n", "-r", str(path), "-Y", display_filter,
                             "-T", "fields", "-e", "frame.number"],
                            check=True, capture_output=True, text=True)
    return len(result.stdout.splitlines())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firefox", type=int, default=0, metavar="SECONDS",
                        help="capture a manual browser run instead of sending probes")
    args = parser.parse_args()
    if not 0 <= args.firefox <= 120:
        parser.error("capture duration must be 0..120 seconds")
    preflight()
    mode = "firefox" if args.firefox else "probe"
    path = ROOT / "captures" / f"inf7-{mode}-{datetime.now():%Y%m%d-%H%M%S}.pcap"
    path.parent.mkdir(exist_ok=True)
    print(path, flush=True)
    offset = squidlog.mark().lab
    capture(path, args.firefox)
    control = count(path, f"ip.src == 172.30.0.10 && ip.dst == {TESTWEB} "
                          "&& tcp.dstport == 80 && tcp.flags.syn == 1")
    proxy = count(path, "tcp.dstport == 3128 && tcp.flags.syn == 1")
    dns = count(path, "dns || ip.addr == 127.0.0.11 || udp.port == 53 || tcp.port == 53")
    external = count(path, "((ip.src == 172.30.0.10 && ip.dst != 172.30.0.0/24) "
                           "|| (ipv6 && ipv6.dst != ::1)) "
                           "&& (tcp || udp)")
    print(f"WAN control SYN={control}, proxy SYN={proxy}, DNS={dns}, external TCP/UDP={external}")
    denied = any(
        row["user"] == "alice" and row["method"] == "CONNECT"
        and row["url"] == f"{NAMES[0]}:443" and row["result"] == "TCP_DENIED"
        and row["policy"] == "gambling" and row["hierarchy"] == "HIER_NONE"
        for row in squidlog.iter_records(since=offset)
    )
    if not denied:
        raise RuntimeError("No new alice CONNECT denial with policy=gambling and HIER_NONE")
    if not control or proxy < (1 if args.firefox else 2) or dns or external:
        raise RuntimeError("Inconclusive capture. Inspect the PCAP and retry with other traffic stopped.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"INF-7: {error}")
