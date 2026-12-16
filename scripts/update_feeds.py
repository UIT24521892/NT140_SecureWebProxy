#!/usr/bin/env python3
"""Download and normalise threat feeds and UT1 categories (spec §12). Owner: THR-5.

    python3 scripts/update_feeds.py [--only urlhaus,openphish,ut1] [--no-reload]

Writes policy/lists/feeds/{phishing,malware,threat_ips,ut1_<cat>}.txt, a dated snapshot
and results/feeds_stats.json, then checks and reloads squid if it is running.

SAFETY (spec §12.2, CLAUDE.md §7): feed contents are untrusted text. They are parsed
only; no host or URL taken from a feed is ever resolved, fetched or probed here.
"""
from __future__ import annotations

import argparse
import csv
import http.client
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Container
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
LISTS = REPO_ROOT / "policy" / "lists"
LOCAL = LISTS / "local"
FEEDS = LISTS / "feeds"
RAW = FEEDS / "raw.d"   # each feed file before the cross-file dedup, see main()
STATS = REPO_ROOT / "results" / "feeds_stats.json"

USER_AGENT = "NT140-lab-feed-updater"  # spec §12.2
TIMEOUT = 120
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_MEMBER = 256 * 1024 * 1024

# spec §12.1 [VERIFY]. The legacy URLhaus exports (/downloads/hostfile/ ...) answer
# 410 since 2026-10-21 and need an Auth-Key (docs/verify-log.md). The keyed export
# below is the one URLhaus documents publicly; {key} comes from ABUSECH_AUTH_KEY.
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
OPENPHISH_URL = "https://openphish.com/feed.txt"
UT1_URL = "https://dsi.ut-capitole.fr/blacklists/download/{cat}.tar.gz"
UT1_DEFAULT = "gambling games social_networks phishing malware"

# Files squid loads (conf.d/11-acl-lists.conf). They must exist, even empty (spec §5.1).
REQUIRED = ["phishing.txt", "malware.txt", "threat_ips.txt", "ut1_gambling.txt",
            "ut1_games.txt", "ut1_social_networks.txt", "ut1_phishing.txt", "ut1_malware.txt"]

# Domain ACLs and the order squid loads their files (conf.d/11-acl-lists.conf).
# Squid 6.14 (dstdomain and ssl::server_name) aborts with "Bungled ... acl" when a
# `.parent` in one file of an ACL covers an entry of an earlier file, and on `.a`/`a`
# in either order; only `.parent` first, subdomain later is a WARNING
# (docs/verify-log.md 2026-12-05). So no cross-file coverage may remain in an ACL.
PHISHING = ["local/phishing.txt", "feeds/phishing.txt", "feeds/ut1_phishing.txt"]
MALWARE = ["local/malware.txt", "feeds/malware.txt", "feeds/ut1_malware.txt"]
ACL_FILES: dict[str, list[str]] = {
    "cat_social": ["local/social.txt", "feeds/ut1_social_networks.txt"],
    "cat_games": ["local/games.txt", "feeds/ut1_games.txt"],
    "cat_gambling": ["local/gambling.txt", "feeds/ut1_gambling.txt"],
    "threat_phishing": PHISHING,
    "threat_malware": MALWARE,
    "threat_sni": PHISHING + MALWARE,
}
# Feed file -> files whose `.parent` entries make one of its entries redundant, so the
# entry is dropped. threat_sni loads both families: a malware entry under a phishing
# `.parent` is dropped because threat_phishing comes first in http_access (spec §5.4)
# and the block reason stays the same. The reverse would change the reason, so such a
# conflict (and one where the covered entry is in local/) stops the update instead.
COVERERS: dict[str, list[str]] = {
    "feeds/ut1_social_networks.txt": ["local/social.txt"],
    "feeds/ut1_games.txt": ["local/games.txt"],
    "feeds/ut1_gambling.txt": ["local/gambling.txt"],
    "feeds/phishing.txt": PHISHING,
    "feeds/ut1_phishing.txt": PHISHING,
    "feeds/malware.txt": PHISHING + MALWARE,
    "feeds/ut1_malware.txt": PHISHING + MALWARE,
}

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


@dataclass
class SourceStats:
    name: str
    url: str
    output: list[str]
    status: str = "pending"          # ok | error | skipped
    error: str = ""
    bytes: int = 0
    records: int = 0                 # non-comment lines read from the source
    invalid: int = 0
    ip_kept: int = 0                 # written to threat_ips.txt
    ip_ignored: int = 0              # IPs in a category list (spec §12.2)
    never_block_dropped: int = 0
    never_block_examples: list[str] = field(default_factory=list)
    duplicates: int = 0              # same entry twice, or covered by a .parent in the file
    covered_by_acl: int = 0          # covered by a .parent in another file of the ACL
    written: int = 0
    snapshot: str = ""


# --- environment -----------------------------------------------------------
def env_value(key: str, default: str = "") -> str:
    """Environment first, then .env (the Makefile does not export it)."""
    if os.environ.get(key):
        return os.environ[key]
    env_file = REPO_ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                value = line.split("=", 1)[1].strip().strip('"').strip("'")
                if value:
                    return value
    return default


# --- download --------------------------------------------------------------
def fetch(url: str) -> bytes:
    """GET a feed source (never a host from inside a feed)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (fixed sources)
        data = resp.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError(f"larger than {MAX_DOWNLOAD} bytes")
    return data


def describe_error(exc: Exception, keyed: bool = False) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    return type(exc).__name__ if keyed else f"{type(exc).__name__}: {exc}"


# --- normalisation (spec §12.2) -----------------------------------------------
def normalise(raw: str) -> tuple[str, str]:
    """Return ("host", name) | ("ip", address) | ("invalid", raw)."""
    value = raw.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    value = value.lstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value:
        return "invalid", raw
    try:
        address = ipaddress.ip_address(value)
        if getattr(address, "scope_id", None):
            return "invalid", raw
        return "ip", str(address)
    except ValueError:
        pass
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return "invalid", raw
    return ("host", value) if HOST_RE.match(value) else ("invalid", raw)


def records_of(text: str) -> list[str]:
    """Non-empty, non-comment lines."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("#", ";", "//")):
            out.append(line)
    return out


def host_of_record(line: str, csv_source: bool) -> str:
    """Extract a valid HTTP(S) authority from a URLhaus CSV row or OpenPhish line."""
    try:
        fields = next(csv.reader([line], strict=True)) if csv_source else [line]
        url = next((field.strip() for field in fields
                    if field.strip().lower().startswith(("http://", "https://"))), "")
        parsed = urlsplit(url)
        return parsed.hostname or ""
    except (csv.Error, ValueError):
        return ""


def load_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip().lower() for ln in path.read_text(encoding="utf-8", errors="replace")
            .splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def suffixes(host: str) -> list[str]:
    """a.b.c -> [a.b.c, b.c, c]"""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


class Allowlist:
    """never_block.txt with dstdomain semantics (spec §5.1, §12.2)."""

    def __init__(self, entries: list[str]) -> None:
        self.dotted = {e[1:] for e in entries if e.startswith(".")}
        self.exact = {e for e in entries if not e.startswith(".")}
        self.names = self.dotted | self.exact

    def blocks(self, entry: str) -> bool:
        """True if the feed entry would block something on the allowlist (or is on it)."""
        dotted = entry.startswith(".")
        host = entry.lstrip(".")
        if host in self.exact or any(s in self.dotted for s in suffixes(host)):
            return True
        # A feed `.parent` that covers an allowlisted name would block it too.
        return dotted and any(n == host or n.endswith("." + host) for n in self.names)


class Coverage:
    """Find entries already covered by a `.parent` in the same list."""

    def __init__(self, entries: "list[str] | set[str] | None" = None) -> None:
        self.dotted: set[str] = set()
        self.dotted = {entry[1:] for entry in entries or () if entry.startswith(".")}

    def parent_of(self, entry: str) -> str | None:
        """The `.parent` here that matches the entry (`.a.com` matches `a.com` and
        `.x.a.com`, not `.a.com`), or None. Squid warns about exactly these
        (docs/verify-log.md)."""
        host = entry.lstrip(".")
        sfx = suffixes(host)
        for s in (sfx[1:] if entry.startswith(".") else sfx):
            if s in self.dotted:
                return "." + s
        return None

    def covers(self, entry: str) -> bool:
        return self.parent_of(entry) is not None


def dedup_file(entries: list[str]) -> tuple[list[str], int]:
    """Drop duplicates and entries covered by a `.parent` of the same file (spec §12.2)."""
    uniq = set(entries)
    own = Coverage(uniq)
    kept = sorted((e for e in uniq if not own.covers(e)),
                  key=lambda e: (e.lstrip("."), e))
    return kept, len(entries) - len(kept)


def prune_across(content: dict[str, list[str]], targets: list[str]) -> dict[str, int]:
    """Drop entries of each target feed file covered by a `.parent` of a COVERERS file.
    `content` maps every list file to its entries and is updated in place. Coverage is
    taken before pruning: a `.parent` dropped here is itself covered by a broader one."""
    cover = {rel: Coverage(entries) for rel, entries in content.items()}
    dropped: dict[str, int] = {}
    for rel in targets:
        others = [cover[g] for g in COVERERS.get(rel, []) if g != rel and g in cover]
        kept = [e for e in content[rel] if not any(c.covers(e) for c in others)]
        dropped[rel] = len(content[rel]) - len(kept)
        content[rel] = kept
    return dropped


@dataclass(frozen=True)
class Conflict:
    """An entry of one file of an ACL covered by a `.parent` in another file of it."""
    acl: str
    covered_file: str
    entry: str
    parent_file: str
    parent: str

    @property
    def files(self) -> tuple[str, str]:
        return self.covered_file, self.parent_file

    @property
    def local(self) -> bool:
        """True if a hand-maintained local/ list is part of the conflict."""
        return any(rel.startswith("local/") for rel in self.files)

    def __str__(self) -> str:
        return (f"{self.acl}: {self.covered_file}:{self.entry} is covered by "
                f"{self.parent} in {self.parent_file}")


def find_conflicts(content: dict[str, list[str]], limit: int | None = None) -> list[Conflict]:
    """Cross-file coverage left in an ACL, i.e. what would make squid abort."""
    found: list[Conflict] = []
    for acl, files in ACL_FILES.items():
        for rel in dict.fromkeys(files):
            cover = Coverage(content.get(rel, []))
            if not cover.dotted:
                continue
            for other in dict.fromkeys(files):
                if other == rel:
                    continue
                for entry in content.get(other, []):
                    parent = cover.parent_of(entry)
                    if parent is not None:
                        found.append(Conflict(acl, other, entry, rel, parent))
                        if limit is not None and len(found) >= limit:
                            return found
    return found


def acl_conflicts(content: dict[str, list[str]], limit: int = 10) -> list[str]:
    return [str(c) for c in find_conflicts(content, limit)]


def assemble(active: dict[str, list[str]], frozen: Container[str]
             ) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Every list file of an ACL as squid would load it after this run, pruned across
    files. `active` maps refreshed feed files to their unpruned entries. A kept feed
    file is rebuilt from its unpruned copy in raw.d/, unless it is `frozen` (then its
    current content is used, so it can only lose entries)."""
    content = {rel: load_list(LISTS / rel) for files in ACL_FILES.values() for rel in files}
    for rel in COVERERS:
        if rel not in active and rel not in frozen and (RAW / Path(rel).name).exists():
            content[rel] = load_list(RAW / Path(rel).name)
    content.update(active)
    dropped = prune_across(content, [r for r in COVERERS if content.get(r)])
    return content, dropped


@dataclass
class Settled:
    content: dict[str, list[str]]
    dropped: dict[str, int]                      # prune_across() result
    blamed: dict[str, Conflict] = field(default_factory=dict)   # refreshed file not written
    frozen: dict[str, Conflict] = field(default_factory=dict)   # kept file not rebuilt
    fatal: list[Conflict] = field(default_factory=list)         # nothing may be written


def settle(fresh: dict[str, list[str]]) -> Settled:
    """Build the lists and remove the cross-file conflicts prune_across() leaves.

    A conflict with a local/ list is fatal: the team must fix local/. A conflict
    between two feed files (e.g. a phishing host under a malware `.parent` in
    threat_sni, which is not pruned because that would change its block reason) is
    removed by keeping the previous version of each file involved: a refreshed file
    is not written (its source fails) and a kept file is not rebuilt from raw.d/.
    Repeat until clean; if no file can be reverted any more, the conflict is fatal."""
    active = dict(fresh)
    blamed: dict[str, Conflict] = {}
    frozen: dict[str, Conflict] = {}
    while True:
        content, dropped = assemble(active, frozen)
        found = find_conflicts(content)
        if not found:
            return Settled(content, dropped, blamed, frozen)
        progress = False
        if not any(c.local for c in found):
            for c in found:
                for rel in c.files:
                    if rel in blamed or rel in frozen:
                        continue
                    if rel in active:
                        del active[rel]
                        blamed[rel] = c
                        progress = True
                    elif rel in COVERERS and (RAW / Path(rel).name).exists():
                        frozen[rel] = c
                        progress = True
        if not progress:
            return Settled(content, dropped, blamed, frozen, found)


# --- sources -----------------------------------------------------------------
@dataclass
class Normalised:
    hosts: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)


def normalise_records(lines: list[str], st: SourceStats, *, dotted: bool, keep_ips: bool,
                      allow: Allowlist) -> Normalised:
    out = Normalised()
    for line in lines:
        st.records += 1
        token = line.split()[0] if dotted else host_of_record(line, st.name == "urlhaus")
        kind, value = normalise(token)
        if kind == "invalid":
            st.invalid += 1
        elif kind == "ip":
            if keep_ips:
                out.ips.append(value)
            else:
                st.ip_ignored += 1
        else:
            entry = "." + value if dotted else value
            if allow.blocks(entry):
                st.never_block_dropped += 1
                if len(st.never_block_examples) < 10:
                    st.never_block_examples.append(entry)
            else:
                out.hosts.append(entry)
    out.ips = sorted(set(out.ips))
    st.ip_kept = len(out.ips) if keep_ips else 0
    return out


def ut1_domains(data: bytes, category: str) -> str:
    """Read the requested category's `domains` member without extracting the archive."""
    domain_member = f"{category}/domains"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            if member.isfile() and member.name.removeprefix("./") == domain_member:
                if member.size > MAX_MEMBER:
                    raise ValueError(f"{member.name} larger than {MAX_MEMBER} bytes")
                handle = tar.extractfile(member)
                if handle is None:
                    break
                return handle.read().decode("utf-8", "replace")
    raise ValueError(f"archive has no {domain_member} member")


# --- output ------------------------------------------------------------------
def write_atomic(path: Path, lines: list[str], header: str) -> None:
    """Temp file in the same directory, then rename (spec §12.2)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(header)
            fh.writelines(line + "\n" for line in lines)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def squid_reload() -> int:
    """squid -k parse, then reconfigure if it is clean (spec §12.2).
    0 = ok or not running, 2 = the parse failed (the caller rolls back), 1 = other error."""
    def compose(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "compose", *args], cwd=REPO_ROOT, capture_output=True,
                              text=True, errors="replace", timeout=300)
    try:
        ps = compose("ps", "--services", "--status", "running")
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"feeds: cannot query docker compose ({exc}); use --no-reload for offline updates", file=sys.stderr)
        return 1
    if ps.returncode != 0:
        print(f"feeds: cannot query squid state (compose ps exit {ps.returncode})", file=sys.stderr)
        return 1
    if "squid" not in ps.stdout.split():
        print("feeds: squid is not running, the lists are loaded at next `make up`")
        return 0
    parse = compose("exec", "-T", "squid", "squid", "-k", "parse")
    text = parse.stdout + parse.stderr
    bad = [ln for ln in text.splitlines() if re.search(r"\b(ERROR|FATAL)\b", ln)]
    warn = [ln for ln in text.splitlines() if "WARNING" in ln]
    print(f"feeds: squid -k parse exit={parse.returncode}, {len(bad)} ERROR/FATAL, "
          f"{len(warn)} WARNING lines")
    for line in (bad or warn)[:5]:
        print("  " + line.strip())
    if parse.returncode != 0 or bad:
        print("feeds: NOT reconfiguring squid", file=sys.stderr)
        return 2
    sys.path.insert(0, str(REPO_ROOT))
    from tests.lib.lab import cache_log_offset, wait_squid_ready  # noqa: E402
    offset = cache_log_offset()
    started = time.monotonic()
    rec = compose("exec", "-T", "squid", "squid", "-k", "reconfigure")
    if rec.returncode == 0:
        try:  # squid closes its ports while re-reading the lists
            wait_squid_ready(offset)
        except RuntimeError as exc:
            print(f"feeds: {exc}", file=sys.stderr)
            return 1
    print(f"feeds: squid -k reconfigure exit={rec.returncode}, "
          f"ready after {time.monotonic() - started:.1f}s")
    return 0 if rec.returncode == 0 else 1


# --- main --------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Update threat feeds and UT1 categories (spec §12)")
    ap.add_argument("--only", default="urlhaus,openphish,ut1",
                    help="comma-separated sources (default: all)")
    ap.add_argument("--categories", help="UT1 categories (default: UT1_CATEGORIES)")
    ap.add_argument("--no-reload", action="store_true", help="do not touch squid")
    args = ap.parse_args(argv)

    wanted = {s.strip() for s in args.only.split(",") if s.strip()}
    if not wanted or not wanted <= {"urlhaus", "openphish", "ut1"}:
        ap.error("--only must list urlhaus, openphish, or ut1")
    cats = list(dict.fromkeys((args.categories or env_value("UT1_CATEGORIES", UT1_DEFAULT)).split()))
    if "ut1" in wanted and any(not re.fullmatch(r"[a-z0-9_]+", cat) for cat in cats):
        ap.error("UT1 category names may only contain lowercase letters, digits and underscores")
    key = env_value("ABUSECH_AUTH_KEY")
    now = datetime.now(timezone.utc).astimezone()
    snap_dir = FEEDS / "snapshots" / now.strftime("%Y-%m-%d")
    allow = Allowlist(load_list(LOCAL / "never_block.txt"))
    FEEDS.mkdir(parents=True, exist_ok=True)

    stats: list[SourceStats] = []
    fresh: dict[str, list[str]] = {}       # feed file -> normalised entries (this run)
    owner: dict[str, SourceStats] = {}
    ip_parts: dict[str, list[str]] = {}    # source -> IPs for threat_ips.txt

    def failed(st: SourceStats, message: str) -> None:
        st.status, st.error = "error", message
        print(f"feeds: {st.name}: FAILED ({message}); keeping the previous file", file=sys.stderr)

    def run(st: SourceStats, url: str, *, keyed: bool = False) -> bytes | None:
        print(f"feeds: {st.name}: GET {st.url}", flush=True)
        try:
            data = fetch(url)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            failed(st, describe_error(exc, keyed))
            return None
        st.bytes = len(data)
        return data

    def stage(st: SourceStats, text: str, output: str, *, category: bool = False) -> None:
        norm = normalise_records(records_of(text), st, dotted=category, keep_ips=not category, allow=allow)
        if st.records == st.invalid:
            failed(st, "source payload has no valid entries")
            return
        fresh[output], owner[output] = norm.hosts, st
        if not category:
            ip_parts[st.name] = norm.ips

    if "urlhaus" in wanted:
        st = SourceStats("urlhaus", URLHAUS_URL.format(key="<ABUSECH_AUTH_KEY>"),
                         ["malware.txt", "threat_ips.txt"])
        stats.append(st)
        if not key:
            st.status = "skipped"
            st.error = ("ABUSECH_AUTH_KEY is empty: abuse.ch exports need an Auth-Key "
                        "(free at https://auth.abuse.ch/); keeping the previous file")
            print(f"feeds: urlhaus: SKIPPED ({st.error})", file=sys.stderr)
        elif (data := run(st, URLHAUS_URL.format(key=quote(key, safe="")), keyed=True)) is not None:
            stage(st, data.decode("utf-8-sig", "replace"), "feeds/malware.txt")

    if "openphish" in wanted:
        st = SourceStats("openphish", OPENPHISH_URL, ["phishing.txt", "threat_ips.txt"])
        stats.append(st)
        if (data := run(st, OPENPHISH_URL)) is not None:
            stage(st, data.decode("utf-8-sig", "replace"), "feeds/phishing.txt")

    if "ut1" in wanted:
        for cat in cats:
            url = UT1_URL.format(cat=cat)
            st = SourceStats(f"ut1:{cat}", url, [f"ut1_{cat}.txt"])
            stats.append(st)
            if (data := run(st, url)) is None:
                continue
            try:
                text = ut1_domains(data, cat)
            except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
                failed(st, describe_error(exc))
                continue
            stage(st, text, f"feeds/ut1_{cat}.txt", category=True)

    # Dedup inside each file (spec §12.2), then across the files of each ACL, because
    # squid aborts on cross-file coverage (see ACL_FILES). The cross-file step always
    # starts again from every source's unpruned list (raw.d/), refreshed or kept, so a
    # source updated alone neither leaves a conflict nor loses an entry for good: an
    # entry dropped under another source's `.parent` comes back when that parent goes.
    for rel in fresh:
        fresh[rel], dup = dedup_file(fresh[rel])
        owner[rel].duplicates += dup
    raw_fresh = dict(fresh)
    settled = settle(raw_fresh)
    content = settled.content
    stale: dict[str, list[str]] = {}       # kept feed file whose final content changed

    if settled.fatal:
        if any(c.local for c in settled.fatal):
            print("feeds: these entries would make squid abort, fix the local/ lists:",
                  file=sys.stderr)
        else:
            print("feeds: these feed entries would make squid abort and no refreshed file "
                  "explains them (the lists on disk already conflict), nothing written:",
                  file=sys.stderr)
        for c in settled.fatal[:10]:
            print(f"  {c}", file=sys.stderr)
        for st in owner.values():
            failed(st, "cross-file conflict in an ACL")
        fresh.clear()
        ip_parts.clear()
    else:
        # A phishing host under a malware `.parent` (or the reverse of what COVERERS
        # prunes) is a policy question, not a local/ typo: only the files involved wait.
        for rel, c in settled.blamed.items():
            print(f"feeds: {rel}: conflicts with another feed file, {c}", file=sys.stderr)
            st = owner[rel]
            failed(st, f"feed-vs-feed conflict: {c}")
            ip_parts.pop(st.name, None)
            del fresh[rel]
        for rel, c in settled.frozen.items():
            print(f"feeds: {rel}: kept as is, its rebuild from raw.d/ conflicts with another "
                  f"feed file, {c}", file=sys.stderr)
        for rel, n in settled.dropped.items():
            if rel in fresh:
                owner[rel].covered_by_acl = n
                fresh[rel] = content[rel]
            elif content[rel] != load_list(LISTS / rel):
                stale[rel] = content[rel]
                print(f"feeds: {rel}: kept source rebuilt against the other files of its ACL, "
                      f"{n} entries covered elsewhere")

    # Every list write goes through save(), so a failed squid parse can roll back.
    backup: dict[Path, bytes | None] = {}

    def save(path: Path, lines: list[str], header: str) -> None:
        if path not in backup:
            backup[path] = path.read_bytes() if path.exists() else None
        write_atomic(path, lines, header)

    stamp = now.isoformat(timespec="seconds")
    for rel, entries in fresh.items():
        st = owner[rel]
        header = (f"# {st.name} {stamp} ({len(entries)} entries), "
                  "generated by scripts/update_feeds.py, do not edit\n")
        save(LISTS / rel, entries, header)
        if rel in COVERERS:
            save(RAW / Path(rel).name, raw_fresh[rel], header)
        st.written = len(entries)
        st.status = "ok"
    for rel, entries in stale.items():
        with (LISTS / rel).open(encoding="utf-8") as source:
            first = source.readline()
        header = first.rstrip("\n").split(" [rebuilt ")[0] if first.startswith("#") else "#"
        if rel in COVERERS and not (RAW / Path(rel).name).exists():
            save(RAW / Path(rel).name, load_list(LISTS / rel), header + "\n")
        save(LISTS / rel, entries, f"{header} [rebuilt {stamp}: {len(entries)} entries]\n")

    # threat_ips.txt = IPs of every threat source; per-source parts survive a failed run.
    ip_dir = FEEDS / "threat_ips.d"
    ip_list = FEEDS / "threat_ips.txt"
    if ip_parts and not any(ip_dir.glob("*.txt")) and load_list(ip_list):
        save(ip_dir / "legacy.txt", load_list(ip_list), "# IPs without source metadata\n")
    for src, ips in ip_parts.items():
        save(ip_dir / f"{src}.txt", ips, f"# {src} {stamp}\n")
    if ip_parts:
        parts = list(sorted(ip_dir.glob("*.txt")))
        if {"openphish", "urlhaus"} <= {part.stem for part in parts}:
            parts = [part for part in parts if part.stem != "legacy"]
        all_ips = sorted({ip for part in parts for ip in load_list(part)})
        save(ip_list, all_ips, f"# threat IPs {stamp} ({len(all_ips)} entries), from "
                               f"{', '.join(p.stem for p in parts)}\n")
        fresh["feeds/threat_ips.txt"] = all_ips

    # Squid aborts on a missing ACL file (spec §5.1).
    for name in REQUIRED:
        if not (FEEDS / name).exists():
            save(FEEDS / name, [], "")

    # Dated snapshot of what was refreshed today (spec §12.2).
    for rel, entries in fresh.items():
        with (LISTS / rel).open(encoding="utf-8") as source:
            header = source.readline()
        save(snap_dir / Path(rel).name, raw_fresh.get(rel, entries), header)
        if rel in owner:
            owner[rel].snapshot = str((snap_dir / Path(rel).name).relative_to(REPO_ROOT))

    rc = squid_reload() if (fresh or stale) and not args.no_reload else 0
    if rc == 2:
        for path, data in backup.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                write_atomic(path, [], data.decode("utf-8"))
        print(f"feeds: rolled back {len(backup)} files to their previous content", file=sys.stderr)
        for st in owner.values():
            if st.status == "ok":
                failed(st, "squid -k parse failed, rolled back")
                st.written, st.snapshot = 0, ""
        rc = 1

    files = {name: len(load_list(FEEDS / name)) for name in REQUIRED}
    STATS.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(STATS, [json.dumps({
        "generated_at": stamp, "user_agent": USER_AGENT, "ut1_categories": cats,
        "never_block": sorted(("." + d for d in allow.dotted)) + sorted(allow.exact),
        "sources": [asdict(s) for s in stats], "files": files,
    }, indent=2)], "")

    print("\nsource                 status   records  invalid  ip  never_block  dup   acl  written")
    for s in stats:
        print(f"{s.name:<22} {s.status:<8} {s.records:>7} {s.invalid:>8} "
              f"{s.ip_kept + s.ip_ignored:>3} {s.never_block_dropped:>12} {s.duplicates:>4} "
              f"{s.covered_by_acl:>5} {s.written:>8}")
    print("\nfiles: " + ", ".join(f"{k}={v}" for k, v in files.items()))
    print(f"stats: {STATS.relative_to(REPO_ROOT)}; snapshot: {snap_dir.relative_to(REPO_ROOT)}")

    if stats and all(s.status != "ok" for s in stats):
        print("feeds: no source could be updated", file=sys.stderr)
        return 1
    return rc

if __name__ == "__main__":
    sys.exit(main())
