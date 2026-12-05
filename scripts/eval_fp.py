#!/usr/bin/env python3
"""False-positive candidates of the blocklists against Tranco top-N (spec §12.4). Owner: THR-8.

    python3 scripts/eval_fp.py [--top 10000] [--refresh]

Intersects the Tranco list offline with every blocklist, using squid `dstdomain`
semantics (`.example.com` = domain and subdomains, `host` = that host only), and
writes results/eval_fp.md. Nothing in the lists or in Tranco is resolved or fetched.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LISTS = REPO_ROOT / "policy" / "lists"
RESULTS = REPO_ROOT / "results"
CACHE = RESULTS / "cache" / "tranco-top-1m.csv.zip"
STATS = RESULTS / "feeds_stats.json"
OUT = RESULTS / "eval_fp.md"

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"  # spec §12.4 [VERIFY], docs/verify-log.md
USER_AGENT = "NT140-lab-feed-updater"
CACHE_MAX_AGE = 24 * 3600
MAX_ZIP = 64 * 1024 * 1024
EXAMPLES = 10

# Blocklists (spec §5.1, §5.2): list file -> squid ACL and the reason it blocks with.
LIST_FILES: list[tuple[str, str]] = [
    ("local/phishing.txt", "threat_phishing"), ("feeds/phishing.txt", "threat_phishing"),
    ("feeds/ut1_phishing.txt", "threat_phishing"),
    ("local/malware.txt", "threat_malware"), ("feeds/malware.txt", "threat_malware"),
    ("feeds/ut1_malware.txt", "threat_malware"),
    ("local/doh.txt", "doh_providers"),
    ("local/gambling.txt", "cat_gambling"), ("feeds/ut1_gambling.txt", "cat_gambling"),
    ("local/social.txt", "cat_social"), ("feeds/ut1_social_networks.txt", "cat_social"),
    ("local/games.txt", "cat_games"), ("feeds/ut1_games.txt", "cat_games"),
    ("local/streaming.txt", "cat_streaming"),
]


def load_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip().lower() for ln in path.read_text(encoding="utf-8", errors="replace")
            .splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


class DomainSet:
    """squid dstdomain matching, offline."""

    def __init__(self, entries: list[str]) -> None:
        self.dotted = {e[1:] for e in entries if e.startswith(".")}
        self.exact = {e for e in entries if not e.startswith(".")}
        self.size = len(entries)

    def match(self, host: str) -> str | None:
        """The entry that matches host, or None."""
        if host in self.exact:
            return host
        labels = host.split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.dotted:
                return "." + ".".join(labels[i:])
        return None


@dataclass
class Hit:
    rank: int
    domain: str
    entry: str


# --- Tranco ------------------------------------------------------------------
def load_tranco(refresh: bool, count: int) -> tuple[list[tuple[int, str]], str]:
    """Use a cached Tranco archive and validate a refresh before publishing it."""
    if not refresh and CACHE.exists() and time.time() - CACHE.stat().st_mtime < CACHE_MAX_AGE:
        try:
            return tranco_top(CACHE.read_bytes(), count), f"cache {CACHE.relative_to(REPO_ROOT)}"
        except (OSError, ValueError, zipfile.BadZipFile):
            pass  # The next valid download replaces the damaged cache.
    req = urllib.request.Request(TRANCO_URL, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (fixed source)
            data = resp.read(MAX_ZIP + 1)
            final = resp.geturl()
            modified = resp.headers.get("Last-Modified", "")
        if len(data) > MAX_ZIP:
            raise ValueError(f"Tranco zip larger than {MAX_ZIP} bytes")
        rows = tranco_top(data, count)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        if CACHE.exists():
            print(f"eval_fp: download failed ({exc}), using the stale cache", file=sys.stderr)
            return tranco_top(CACHE.read_bytes(), count), f"cache {CACHE.relative_to(REPO_ROOT)} (download failed)"
        raise
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=CACHE.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, CACHE)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return rows, final + (f" (Last-Modified {modified})" if modified else "")


def tranco_top(data: bytes, top: int) -> list[tuple[int, str]]:
    """First `top` rows of the CSV inside the zip: (rank, domain). Parsed as text only."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
        if name is None:
            raise ValueError("no .csv in the Tranco zip")
        rows: list[tuple[int, str]] = []
        with zf.open(name) as fh:
            for raw in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                rank, separator, domain = raw.strip().partition(",")
                if not separator or rank != str(len(rows) + 1) or not domain:
                    raise ValueError("invalid Tranco rank/domain row")
                rows.append((int(rank), domain.lower().rstrip(".")))
                if len(rows) == top:
                    return rows
    raise ValueError(f"Tranco has only {len(rows)} of the requested {top} rows")


def evaluate(rows: list[tuple[int, str]], domains: DomainSet) -> list[Hit]:
    hits = []
    for rank, domain in rows:
        entry = domains.match(domain)
        if entry:
            hits.append(Hit(rank, domain, entry))
    return hits


def md_examples(hits: list[Hit]) -> str:
    return ", ".join(f"#{h.rank} `{h.domain}` (`{h.entry}`)" for h in hits[:EXAMPLES]) or "-"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Blocklists vs Tranco top-N (spec §12.4)")
    ap.add_argument("--top", type=int, default=10000, help="Tranco top N (default 10000)")
    ap.add_argument("--refresh", action="store_true", help="download Tranco even if cached")
    args = ap.parse_args(argv)
    if not 1 <= args.top <= 1_000_000:
        ap.error("--top must be between 1 and 1000000")

    try:
        rows, source = load_tranco(args.refresh, args.top)
    except (urllib.error.URLError, OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"eval_fp: cannot get the Tranco list: {exc}", file=sys.stderr)
        return 1

    files = {rel: DomainSet(load_list(LISTS / rel)) for rel, _ in LIST_FILES}
    file_hits = {name: evaluate(rows, domains) for name, domains in files.items()}

    stats = json.loads(STATS.read_text(encoding="utf-8")) if STATS.exists() else {}
    n = len(rows)
    pct = (lambda k: f"{100 * k / n:.2f}%") if n else (lambda k: "-")
    lines = [
        "# Đánh giá false positive của blocklist (spec §12.4)",
        "",
        f"- Thời điểm: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- Tranco: top {n} domain, nguồn {source}",
        f"- Feed: {stats.get('generated_at', 'chưa chạy `make feeds`')} "
        "(xem `results/feeds_stats.json`)",
        "- Cách so khớp: offline, đúng ngữ nghĩa `dstdomain` của Squid (`.d` khớp `d` và "
        "mọi subdomain; `host` chỉ khớp đúng host đó). Báo cáo dùng hostname nguyên văn từ Tranco.",
        "- Ý nghĩa: với list **threat** (phishing, malware, doh) mỗi domain phổ biến bị khớp là "
        "một **ứng viên false positive** cần xem lại. Với list **category** (gambling, social, "
        "games, streaming), khớp domain phổ biến thường là chặn đúng chủ đích (vd mạng xã hội); "
        "chỉ là FP nếu domain không thuộc category đó. Đây là báo cáo, không phải tiêu chí pass/fail.",
        "",
        "## Theo từng file list",
        "",
        "| List | ACL | Số entry | Domain Tranco bị khớp | Tỉ lệ | Ví dụ (hạng, host, entry khớp) |",
        "|---|---|---:|---:|---:|---|",
    ]
    for rel, acl in LIST_FILES:
        hits = file_hits[rel]
        lines.append(f"| `{rel}` | `{acl}` | {files[rel].size} | {len(hits)} | {pct(len(hits))} "
                     f"| {md_examples(hits)} |")
    dropped = [s for s in stats.get("sources", []) if s.get("never_block_dropped")]
    lines += ["", "## Entry bị loại bởi `never_block.txt` khi chuẩn hóa (spec §12.2)", ""]
    if dropped:
        lines += ["| Nguồn | Bị loại | Ví dụ |", "|---|---:|---|"]
        lines += [f"| {s['name']} | {s['never_block_dropped']} | "
                  f"{', '.join('`%s`' % e for e in s.get('never_block_examples', [])) or '-'} |"
                  for s in dropped]
    else:
        lines.append("Không có (hoặc chưa chạy `make feeds`).")
    skipped = [s for s in stats.get("sources", []) if s.get("status") != "ok"]
    if skipped:
        lines += ["", "## Nguồn không cập nhật được", ""]
        lines += [f"- {s['name']}: {s['status']}, {s.get('error', '')}" for s in skipped]
    lines.append("")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")

    print(f"eval_fp: Tranco top {n} ({source})")
    print(f"{'list':<34} {'entries':>8} {'tranco hits':>12}")
    for rel, _ in LIST_FILES:
        print(f"{rel:<34} {files[rel].size:>8} {len(file_hits[rel]):>12}")
    print(f"eval_fp: wrote {OUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
