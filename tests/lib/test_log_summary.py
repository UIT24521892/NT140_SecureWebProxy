#!/usr/bin/env python3
"""Unit tests for scripts/log_summary.py (THR-7). Stdlib only, no lab needed.

    python3 tests/lib/test_log_summary.py        # from the repo root

Line shapes are copied from a real access_lab.log (arm64, 2026-11-11).
"""
from __future__ import annotations

from collections import Counter
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.lib import squidlog  # noqa: E402

_spec = importlib.util.spec_from_file_location("log_summary", ROOT / "scripts/log_summary.py")
assert _spec and _spec.loader
ls = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ls)


def rec(result: str, status: str, method: str, url: str, *, bump: str = "-",
        policy: str = "-", adapt: str = "-", user: str = "alice",
        ip: str = "10.10.0.101", size: str = "100", infection: str | None = None) -> dict:
    fields = ["2026-11-11T20:00:00.000", "5", ip, user, result, status, size, method,
              url, "-", bump, policy, "text/html", adapt, "T.1", "HIER_DIRECT"]
    if infection is not None:
        fields.append(infection)
    return squidlog.parse_line("\t".join(fields))


SPLICE_OPEN = rec("NONE_NONE", "200", "CONNECT", "allowed.lab.test:443", bump="splice")
SPLICE_CLOSE = rec("TCP_TUNNEL", "200", "CONNECT", "allowed.lab.test:443", bump="splice")
BUMP_OPEN = rec("NONE_NONE", "200", "CONNECT", "allowed.lab.test:443", bump="bump")
BUMP_GET = rec("TCP_MISS", "200", "GET", "https://allowed.lab.test/", bump="bump")
BUMP_DENY = rec("TCP_DENIED", "200", "CONNECT", "social.lab.test:443", bump="bump",
                policy="social")
BUMP_DENY_PAGE = rec("NONE_NONE", "403", "GET", "https://social.lab.test/")
TERMINATE = rec("NONE_NONE", "200", "CONNECT", "threat.lab.test:443", bump="terminate",
                policy="sni-threat")
AUTH = rec("TCP_DENIED", "407", "GET", "http://allowed.lab.test/", user="-")
HTTP_DENY = rec("TCP_DENIED", "403", "GET", "http://gamble.lab.test/", policy="gambling")
NO_REASON = rec("TCP_DENIED", "403", "GET", "http://127.0.0.1/")
VIRUS = rec("TCP_MISS", "403", "GET", "http://av-origin.lab.test/files/eicar.com",
            adapt="1", ip="10.20.0.101", user="-", infection="Type=0; Resolution=2;")
VIRUS_ADMIN = rec("TCP_MISS", "403", "GET", "http://av-origin.lab.test/files/eicar.com",
                  adapt="1", policy="group-admin", user="admin1", infection="Type=0; Resolution=2;")
CLEAN_403 = rec("TCP_MISS", "403", "GET", "http://allowed.lab.test/private", adapt="1", infection="-")
CLEAN = rec("TCP_MISS", "200", "GET", "http://av-origin.lab.test/files/clean.txt", adapt="0")
BYPASSED_EICAR = rec("TCP_MEM_HIT", "200", "GET",
                     "http://av-origin.lab.test/files/eicar.com?failopen=1", size="300")
MIME_DENY = rec("TCP_DENIED_REPLY", "403", "GET", "http://downloads.lab.test/dl/a1",
                policy="filetype-mime", adapt="254")


class Rules(unittest.TestCase):
    def test_step_lines(self) -> None:
        for r in (SPLICE_OPEN, BUMP_OPEN):
            self.assertTrue(ls.is_step(r))
        for r in (TERMINATE, SPLICE_CLOSE, BUMP_DENY, BUMP_GET, BUMP_DENY_PAGE,
                  rec("NONE_NONE", "503", "GET", "https://allowed.lab.test/")):
            self.assertFalse(ls.is_step(r))

    def test_outcome_and_reason(self) -> None:
        self.assertEqual(ls.outcome(AUTH), "AUTH_REQUIRED")
        self.assertEqual(ls.reason(AUTH), "-")
        self.assertEqual(ls.reason(HTTP_DENY), "gambling")
        self.assertEqual(ls.reason(BUMP_DENY), "social")
        self.assertEqual(ls.reason(TERMINATE), "sni-threat")
        self.assertEqual(ls.reason(NO_REASON), "default")
        self.assertEqual(ls.reason(VIRUS), "malware-content")
        self.assertEqual(ls.reason(VIRUS_ADMIN), "malware-content")
        self.assertEqual(ls.reason(MIME_DENY), "filetype-mime")
        for r in (CLEAN, BYPASSED_EICAR, BUMP_GET, SPLICE_CLOSE):
            self.assertEqual(ls.outcome(r), "ALLOW")

    def test_virus_needs_an_explicit_icap_verdict(self) -> None:
        self.assertTrue(ls.is_virus(VIRUS))
        self.assertFalse(ls.is_virus(BYPASSED_EICAR))  # eicar URL but served
        self.assertFalse(ls.is_virus(MIME_DENY))       # denied by Squid, not ICAP
        self.assertFalse(ls.is_virus(HTTP_DENY))       # no adaptation
        self.assertFalse(ls.is_virus(CLEAN_403))
        self.assertEqual(ls.outcome(CLEAN_403), "ALLOW")
        self.assertIsNone(ls.build_summary([CLEAN])["virus_detected"])

    def test_host(self) -> None:
        self.assertEqual(ls.host(BUMP_DENY), "social.lab.test")
        self.assertEqual(ls.host(HTTP_DENY), "gamble.lab.test")
        self.assertEqual(ls.host(NO_REASON), "127.0.0.1")

    def test_tls_one_line_per_connection(self) -> None:
        modes = [ls.tls_mode(r) for r in (SPLICE_OPEN, SPLICE_CLOSE, BUMP_OPEN, BUMP_GET,
                                          BUMP_DENY, BUMP_DENY_PAGE, TERMINATE)]
        self.assertEqual([m for m in modes if m], ["splice", "bump", "bump", "terminate"])


class Summary(unittest.TestCase):
    RECORDS = [SPLICE_OPEN, SPLICE_CLOSE, BUMP_OPEN, BUMP_GET, BUMP_DENY, BUMP_DENY_PAGE,
               TERMINATE, AUTH, HTTP_DENY, NO_REASON, VIRUS, VIRUS_ADMIN, CLEAN,
               BYPASSED_EICAR, MIME_DENY]

    def test_counts(self) -> None:
        s = ls.build_summary(self.RECORDS, malformed=1, source="x",
                             duplicate_pages=Counter({tuple(BUMP_DENY_PAGE.items()): 1}))
        self.assertEqual(s["total_lines"], 16)
        self.assertEqual(s["step_lines"], 3)
        self.assertEqual(s["total_requests"], 12)
        self.assertEqual(s["outcomes"], {"ALLOW": 4, "DENY": 7, "AUTH_REQUIRED": 1})
        self.assertEqual(s["virus_detected"], 2)
        self.assertEqual(s["tls_connections"], {"splice": 1, "bump": 2, "terminate": 1})
        self.assertEqual(s["tls_policy_bumps"], 1)
        self.assertEqual(s["by_policy"]["malware-content"]["DENY"], 2)
        self.assertEqual(s["by_policy"]["default"]["DENY"], 1)
        self.assertNotIn("group-admin", s["by_policy"])
        blocked = {d["domain"]: d["count"] for d in s["top_blocked_domains"]}
        self.assertEqual(blocked["av-origin.lab.test"], 2)
        self.assertNotIn("allowed.lab.test", blocked)  # 407 is not a block
        req = s["cache"]["requests"]
        self.assertEqual((req["HIT"], req["MISS"]), (1, 4))
        self.assertEqual(req["hit_ratio"], 0.2)

    def test_revalidated_requests_are_in_the_denominator(self) -> None:
        refresh = rec("TCP_REFRESH_UNMODIFIED", "200", "GET", "http://allowed.lab.test/")
        requests = ls.build_summary([BYPASSED_EICAR, refresh])["cache"]["requests"]
        self.assertEqual(requests, {"HIT": 1, "MISS": 0, "REVALIDATED": 1, "hit_ratio": 0.5})

    def test_empty_log(self) -> None:
        s = ls.build_summary([])
        self.assertIsNone(s["cache"]["requests"]["hit_ratio"])
        self.assertIn("n/a", ls.render_markdown(s))

    def test_cli_writes_both_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            log = d / "access_lab.log"
            log.write_text("bad line\n", encoding="utf-8")
            code = ls.main(["--input", str(log), "--json", str(d / "s.json"),
                            "--markdown", str(d / "s.md")])
            self.assertEqual(code, 0)
            data = json.loads((d / "s.json").read_text(encoding="utf-8"))
            self.assertEqual((data["input"], data["malformed_lines"]), (str(log), 1))
            md = (d / "s.md").read_text(encoding="utf-8")
            for part in ("## Cache", "## By policy", "## By user", "## By client IP"):
                self.assertIn(part, md)

    def test_cli_missing_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(ls.main(["--input", str(Path(tmp) / "none.log")]), 1)


if __name__ == "__main__":
    unittest.main()
