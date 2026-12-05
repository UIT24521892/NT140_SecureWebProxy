"""S11: audit and logging (spec §13 S11). Owner: THR-6.

T11.1 checks every policy denial of the whole run, so it is most useful after the
other scenarios (`make test`). Its seed requests give it one denial per reason
that plain HTTP can show, so `make test S=S11` alone is meaningful too.
T11.2 runs this file as `python3 tests/scenarios/s11_audit.py summary`.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # when run directly for T11.2
    sys.path.insert(0, str(REPO_ROOT))

from tests.lib.model import ACTORS, RUN_SCOPE, Case  # noqa: E402

# One request per http_access reason visible over plain HTTP (spec §5.3, §5.4).
# malware-content (ICAP, not TCP_DENIED) and sni-threat (TLS) are covered by S5/S8.
SEED = [
    ("alice", "http://uitbank-secure-login.lab.test/login", "BLOCK:phishing"),
    ("alice", "http://malware-cdn.lab.test/payload.bin", "BLOCK:malware"),
    ("alice", "http://dns.lab.test/dns-query", "BLOCK:doh"),
    ("alice", "http://172.30.0.50/", "BLOCK:ip-literal"),
    ("alice", "http://gamble.lab.test/", "BLOCK:gambling"),
    ("alice", "http://social.lab.test/", "BLOCK:worktime"),
    ("alice", "http://allowed.lab.test/upload", "BLOCK:path"),
    ("alice", "http://downloads.lab.test/files/setup.exe", "BLOCK:filetype"),
    ("alice", "http://downloads.lab.test/dl/a1b2c3", "BLOCK:filetype-mime"),
    ("guest", "http://social.lab.test/", "BLOCK:social"),
    ("guest", "http://games.lab.test/", "BLOCK:games"),
    ("guest", "http://stream.lab.test/", "BLOCK:streaming"),
    ("alice", "http://allowed.lab.test/", "ALLOW"),
]


def secrets() -> list[str]:
    """Lab passwords (spec §4) and their Basic credentials."""
    found = []
    for actor in ACTORS.values():
        if not actor.credential:
            continue
        _, password = actor.credential.split(":", 1)
        encoded = base64.b64encode(actor.credential.encode()).decode().rstrip("=")
        if password != "wrong":  # badpass: a common word, only its pair is checked
            found.append(password)
        found += [actor.credential, encoded]
    return list(dict.fromkeys(found))


CASES = [
    Case(id="T11.1", kind="logcheck", source=RUN_SCOPE, seed=SEED,
         state={"worktime": "always"},
         where={"result": r"TCP_DENIED.*", "status": 403}, fields={"policy": r".+"},
         note="every policy TCP_DENIED/403 of this run carries its reason"),
    Case(id="T11.2", kind="cmd", service="labvm", run_last=True,
         command=["python3", "tests/scenarios/s11_audit.py", "summary"],
         contains="SUMMARY_OK", note="log_summary.py writes cache hit ratio and policy table"),
    Case(id="T11.3", kind="logcheck", forbidden=secrets(),
         note="no Proxy-Authorization header or lab password in any log"),
]


def check_summary() -> int:
    """T11.2: run scripts/log_summary.py and check what spec §10.2 asks of it."""
    out = subprocess.run([sys.executable, "scripts/log_summary.py"], cwd=REPO_ROOT,
                         capture_output=True, text=True)
    print(out.stdout + out.stderr, end="")
    if out.returncode != 0:
        print(f"SUMMARY_BAD: log_summary.py exit {out.returncode}")
        return 1
    md_path, json_path = REPO_ROOT / "results/log_summary.md", REPO_ROOT / "results/log_summary.json"
    md = md_path.read_text(encoding="utf-8") if md_path.is_file() else ""
    data = json.loads(json_path.read_text(encoding="utf-8")) if json_path.is_file() else {}
    ratio = data.get("cache", {}).get("requests", {}).get("hit_ratio")
    policies = sorted(k for k in data.get("by_policy", {}) if k != "-")
    problems = [text for text, bad in (
        ("results/log_summary.md missing", not md),
        ("no cache hit ratio", ratio is None or "Hit ratio" not in md),
        ("no per-policy table", not policies or "## By policy" not in md),
    ) if bad]
    if problems:
        print("SUMMARY_BAD: " + "; ".join(problems))
        return 1
    print(f"policies: {', '.join(policies)}")
    # Kept short: the runner shows ~40 characters after the marker as evidence.
    print(f"SUMMARY_OK hit={ratio} policies={len(policies)} req={data.get('total_requests')}")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["summary"]:
        print(f"usage: {sys.argv[0]} summary", file=sys.stderr)
        sys.exit(2)
    sys.exit(check_summary())
