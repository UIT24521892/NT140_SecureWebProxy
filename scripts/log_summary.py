#!/usr/bin/env python3
"""Summarise access_lab.log into results/log_summary.{md,json} (spec §10.2, THR-7).

    python3 scripts/log_summary.py [--input LOG] [--json OUT] [--markdown OUT]

Splice is counted on TCP_TUNNEL. Bumps that delivered policy errors are
reported separately. An optional TLS trace identifies duplicate error pages.
Legacy logs lack the ICAP verdict and contribute no verified virus count.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from tests.lib import squidlog  # noqa: E402

# spec §5.6 reasons; a Squid default error counts as `default`.
REASONS = frozenset({
    "phishing", "malware", "doh", "ip-literal", "gambling", "social", "games",
    "streaming", "worktime", "path", "filetype", "filetype-mime",
    "malware-content", "sni-threat",
})
OUTCOMES = ("ALLOW", "DENY", "AUTH_REQUIRED")
TLS_MODES = ("splice", "bump", "terminate")
TOP_N = 10


def is_step(rec: dict) -> bool:
    """Successful CONNECT handshake line preceding the tunneled or bumped request."""
    return (rec.get("result") == "NONE_NONE" and rec.get("method") == "CONNECT"
            and rec.get("status") == 200 and rec.get("bump_mode") in ("splice", "bump")
            and rec.get("policy") not in REASONS)


def is_virus(rec: dict) -> bool:
    """c-icap sent an explicit virus verdict (Type=0)."""
    return re.match(r"^\s*Type\s*=\s*0\s*;", rec.get("icap_infection") or "") is not None


def outcome(rec: dict) -> str:
    if rec.get("status") == 407:
        return "AUTH_REQUIRED"
    if ("DENIED" in str(rec.get("result") or "")
            or rec.get("policy") in REASONS or (rec.get("status") == 403 and is_virus(rec))):
        return "DENY"
    return "ALLOW"


def reason(rec: dict) -> str:
    """Block reason of a DENY record, `-` for anything else."""
    if outcome(rec) != "DENY":
        return "-"
    if rec.get("policy") in REASONS:
        return str(rec["policy"])
    return "malware-content" if is_virus(rec) else "default"


def host(rec: dict) -> str:
    url = str(rec.get("url") or "")
    if "://" in url:
        try:
            return urlsplit(url).hostname or "-"
        except ValueError:
            return "-"
    # CONNECT logs authority form: host:port
    name, sep, port = url.rpartition(":")
    return name if sep and port.isdigit() else (url or "-")


def tls_mode(rec: dict) -> str | None:
    """Count each completed splice and each CONNECT that bumps or terminates."""
    mode = rec.get("bump_mode")
    if rec.get("method") != "CONNECT" or mode not in TLS_MODES:
        return None
    if mode == "splice" and rec.get("result") != "TCP_TUNNEL":
        return None
    return str(mode)


def cache_state(rec: dict) -> str | None:
    """spec §10.2: HIT when %Ss contains HIT."""
    result = str(rec.get("result") or "")
    if "HIT" in result:
        return "HIT"
    if "MISS" in result:
        return "MISS"
    if result.startswith("TCP_REFRESH_"):
        return "REVALIDATED"
    return None


def duplicate_error_pages(trace_path: Path) -> Counter:
    """Find inner 403 responses for denied CONNECTs using the trace's client port."""
    denied: set[tuple[str, str]] = set()
    duplicates: Counter = Counter()
    for rec, port in squidlog.trace_records(trace_path):
        connection = rec["client_ip"], port
        if rec["method"] == "CONNECT":
            denied.discard(connection)
            if (rec["bump_mode"] == "bump" and rec["status"] == 200
                    and outcome(rec) == "DENY"):
                denied.add(connection)
        elif connection in denied:
            denied.remove(connection)
            if rec["result"] == "NONE_NONE" and rec["status"] == 403:
                duplicates[tuple(rec.items())] += 1
    return duplicates


def load_records(path: Path) -> tuple[list[dict], int]:
    records: list[dict] = []
    malformed = 0
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                records.append(squidlog.parse_line(line))
            except squidlog.LogFormatError:
                malformed += 1
    return records, malformed


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _by(records: list[dict], key: str) -> dict[str, dict[str, int]]:
    table: dict[str, Counter] = defaultdict(Counter)
    for rec in records:
        table[str(rec.get(key) or "-")][outcome(rec)] += 1
    return {k: {o: c[o] for o in OUTCOMES} for k, c in sorted(table.items())}


def build_summary(records: list[dict], malformed: int = 0,
                  source: str = "-", duplicate_pages: Counter | None = None) -> dict[str, Any]:
    duplicate_pages = duplicate_pages.copy() if duplicate_pages else Counter()
    counted = []
    for rec in records:
        signature = tuple(rec.items())
        if duplicate_pages[signature]:
            duplicate_pages[signature] -= 1
        elif not is_step(rec):
            counted.append(rec)
    outcomes = Counter(outcome(r) for r in counted)
    denied = [r for r in counted if outcome(r) == "DENY"]

    by_reason: dict[str, Counter] = defaultdict(Counter)
    for rec in counted:
        by_reason[reason(rec)][outcome(rec)] += 1

    hits: Counter = Counter()
    hit_bytes: Counter = Counter()
    for rec in counted:
        state = cache_state(rec)
        if state:
            hits[state] += 1
            size = rec.get("bytes")
            hit_bytes[state] += size if isinstance(size, int) else 0
    tls = Counter(m for m in map(tls_mode, records) if m)
    forced_bumps = sum(tls_mode(r) == "bump" and outcome(r) == "DENY" for r in records)
    verdict_records = sum("icap_infection" in r for r in counted)

    return {
        "input": source,
        "total_lines": len(records) + malformed,
        "malformed_lines": malformed,
        "step_lines": len(records) - len(counted),
        "total_requests": len(counted),
        "outcomes": {o: outcomes[o] for o in OUTCOMES},
        "by_policy": {k: {o: c[o] for o in OUTCOMES}
                      for k, c in sorted(by_reason.items())},
        "by_user": _by(counted, "user"),
        "by_client_ip": _by(counted, "client_ip"),
        "top_blocked_domains": [
            {"domain": d, "count": n}
            for d, n in Counter(host(r) for r in denied).most_common(TOP_N)
        ],
        "cache": {
            kind: {**{key: totals[key] for key in ("HIT", "MISS", "REVALIDATED")},
                   "hit_ratio": _ratio(totals["HIT"], sum(totals.values()))}
            for kind, totals in (("requests", hits), ("bytes", hit_bytes))
        },
        "tls_connections": {m: tls[m] for m in TLS_MODES},
        "tls_policy_bumps": forced_bumps,
        "virus_detected": sum(1 for r in counted if is_virus(r)) if verdict_records else None,
        "icap_verdict_records": verdict_records,
    }


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _table(title: str, head: str, rows: dict[str, dict[str, int]]) -> list[str]:
    lines = ["", f"## {title}", "", f"| {head} | ALLOW | DENY | AUTH_REQUIRED |",
             "|---|---:|---:|---:|"]
    lines += [f"| `{k}` | {v['ALLOW']} | {v['DENY']} | {v['AUTH_REQUIRED']} |"
              for k, v in rows.items()]
    return lines if rows else lines + ["| (none) | 0 | 0 | 0 |"]


def render_markdown(s: dict[str, Any]) -> str:
    out, req, byt = s["outcomes"], s["cache"]["requests"], s["cache"]["bytes"]
    tls = s["tls_connections"]
    virus = s["virus_detected"] if s["virus_detected"] is not None else "n/a"
    lines = [
        "# Squid access log summary",
        "",
        f"Source: `{s['input']}`. {s['total_lines']} lines, "
        f"{s['malformed_lines']} malformed, {s['step_lines']} SslBump step lines "
        "not counted as requests.",
        "",
        f"- Requests: **{s['total_requests']}**",
        f"- ALLOW: **{out['ALLOW']}**, DENY: **{out['DENY']}**, "
        f"AUTH_REQUIRED: **{out['AUTH_REQUIRED']}**",
        f"- Virus detected by ICAP: **{virus}** "
        f"({s['icap_verdict_records']}/{s['total_requests']} requests with an ICAP verdict field)",
        "",
        "## Cache",
        "",
        "| | HIT | MISS | Revalidated | Hit ratio |",
        "|---|---:|---:|---:|---:|",
        f"| Requests | {req['HIT']} | {req['MISS']} | {req['REVALIDATED']} | {_pct(req['hit_ratio'])} |",
        f"| Bytes | {byt['HIT']} | {byt['MISS']} | {byt['REVALIDATED']} | {_pct(byt['hit_ratio'])} |",
        "",
        "## TLS connections",
        "",
        f"- Splice: {tls['splice']}",
        f"- Bump: {tls['bump']} ({s['tls_policy_bumps']} forced by policy denial)",
        f"- Terminate: {tls['terminate']}",
        "",
        "## Top blocked domains",
        "",
        "| Domain | Count |",
        "|---|---:|",
    ]
    lines += [f"| `{d['domain']}` | {d['count']} |" for d in s["top_blocked_domains"]]
    if not s["top_blocked_domains"]:
        lines.append("| (none) | 0 |")
    lines += _table("By policy", "Policy", s["by_policy"])
    lines += _table("By user", "User", s["by_user"])
    lines += _table("By client IP", "Client IP", s["by_client_ip"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", type=Path, default=squidlog.DEFAULT_LOG)
    ap.add_argument("--tls-trace", type=Path, help="matching access_tls.log for duplicate error pages")
    ap.add_argument("--json", type=Path, default=REPO_ROOT / "results/log_summary.json")
    ap.add_argument("--markdown", type=Path, default=REPO_ROOT / "results/log_summary.md")
    args = ap.parse_args(argv)

    if not args.input.is_file():
        print(f"log_summary: {args.input} not found (run `make up` and `make test` first)",
              file=sys.stderr)
        return 1
    records, malformed = load_records(args.input)
    trace = args.tls_trace
    if trace is None and args.input.name == "access_lab.log":
        trace = args.input.with_name("access_tls.log")
    if args.tls_trace and not args.tls_trace.is_file():
        ap.error(f"TLS trace not found: {args.tls_trace}")
    duplicates = duplicate_error_pages(trace) if trace else None
    summary = build_summary(records, malformed, str(args.input), duplicates)

    for path in (args.json, args.markdown):
        path.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    args.markdown.write_text(render_markdown(summary), encoding="utf-8")

    out = summary["outcomes"]
    print(f"Wrote {args.json} and {args.markdown}")
    print(f"Requests {summary['total_requests']}: ALLOW {out['ALLOW']}, "
          f"DENY {out['DENY']}, AUTH_REQUIRED {out['AUTH_REQUIRED']}, "
          f"virus {summary['virus_detected']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
