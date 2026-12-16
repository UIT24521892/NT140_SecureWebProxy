#!/usr/bin/env python3
"""Unit tests for tests/lib/sample_filter.py. Stdlib only, no lab needed.

    python3 tests/lib/test_sample_filter.py        # from the repo root

The conf.d and lists below are made up (`*.example`); the shape of the lines follows
docker/squid/conf/conf.d/11-acl-lists.conf and 40-access.conf (spec §5.2, §5.4).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.lib import sample_filter as sf  # noqa: E402

GUEST = {"net_guest"}
STAFF = {"net_staff"}

LISTS = {
    "feeds/phish.txt": ["phish-only.example", "both-exact.example", ".evil.example"],
    "feeds/gamble.txt": ["bet.example", ".casino.example"],
    "feeds/games.txt": ["play.example", "both-exact.example", "a.evil.example",
                        "bet.example", "x.casino.example", "casino.example", "fun.example",
                        "10.1.2.3"],
}
ACLS = """\
acl net_staff src 10.10.0.0/24
acl net_guest src 10.20.0.0/24
acl dst_is_ip dstdom_regex -n ^[0-9]+(\\.[0-9]+){3}$
acl dryrun req_header X-Lab-Dryrun -i ^1$
acl mark_phishing annotate_transaction policy=phishing
acl mark_gambling annotate_transaction policy=gambling
acl mark_games annotate_transaction policy=games
acl mark_ip_literal annotate_transaction policy=ip-literal
acl threat_phishing dstdomain "/etc/squid/policy/lists/feeds/phish.txt"
acl cat_gambling dstdomain "/etc/squid/policy/lists/feeds/gamble.txt"
acl cat_games dstdomain "/etc/squid/policy/lists/feeds/games.txt"
acl doh_providers dstdomain dns.example .resolver.example
"""
ACCESS = """\
# order matters
http_access deny !dryrun to_localhost
http_access deny threat_phishing mark_phishing
http_access deny doh_providers mark_doh
http_access deny net_guest dst_is_ip mark_ip_literal
http_access deny net_guest cat_gambling mark_gambling
http_access deny net_guest cat_games mark_games
http_access allow net_guest
http_access deny !authenticated
http_access deny work_hours cat_games mark_worktime
http_access deny cat_gambling mark_gambling
http_access deny all
"""


class SampleFilterTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        conf = base / "conf.d"
        conf.mkdir()
        (conf / "11-acl.conf").write_text(ACLS, encoding="utf-8")
        (conf / "40-access.conf").write_text(ACCESS, encoding="utf-8")
        self.policy_root = base / "policy"
        for rel, entries in LISTS.items():
            path = self.policy_root / "lists" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(["# comment", *entries]) + "\n", encoding="utf-8")
        self.policy = sf.Policy(conf, self.policy_root)

    def run_filter(self, rel: str, src: set[str]) -> sf.FilterResult:
        path = self.policy_root / "lists" / rel
        hosts = sorted({e.lstrip(".") for e in LISTS[rel]})
        return sf.filter_earlier(hosts, path, src, self.policy)

    def test_parse(self) -> None:
        self.assertEqual(self.policy.acls["doh_providers"].values,
                         ["dns.example", ".resolver.example"])
        self.assertEqual(self.policy.acls["dst_is_ip"].flags, {"-n"})
        self.assertEqual(self.policy.acls_loading(self.policy_root / "lists/feeds/games.txt"),
                         {"cat_games"})

    def test_exact_and_parent(self) -> None:
        res = self.run_filter("feeds/games.txt", GUEST)
        self.assertEqual(res.target, "http_access deny net_guest cat_games mark_games")
        # exact: both-exact (phishing), bet (gambling); .parent: a.evil (.evil),
        # casino and x.casino (.casino); IP literal caught by dst_is_ip.
        self.assertEqual(res.kept, ["fun.example", "play.example"])
        self.assertEqual(res.excluded, {"threat_phishing": 2, "cat_gambling": 3, "dst_is_ip": 1})
        self.assertEqual(res.total_excluded, 6)
        self.assertIn("excluded 6 hosts matched by earlier ACLs", res.note("x"))

    def test_exact_entry_does_not_cover_subdomain(self) -> None:
        # `bet.example` (no dot) matches only itself, not sub.bet.example.
        self.assertFalse(self.policy.host_match("cat_gambling", "sub.bet.example"))
        self.assertTrue(self.policy.host_match("cat_gambling", "BET.example"))
        self.assertTrue(self.policy.host_match("cat_gambling", "casino.example"))

    def test_actor_changes_the_rule(self) -> None:
        # Staff: the guest lines do not apply, the staff games line comes before the
        # staff gambling line, and the IP rule is guest-only, so only phishing is earlier.
        res = self.run_filter("feeds/games.txt", STAFF)
        self.assertEqual(res.target, "http_access deny work_hours cat_games mark_worktime")
        self.assertEqual(res.excluded, {"threat_phishing": 2})
        self.assertIn("bet.example", res.kept)

    def test_first_list_keeps_everything(self) -> None:
        res = self.run_filter("feeds/phish.txt", STAFF)
        self.assertEqual(res.target, "http_access deny threat_phishing mark_phishing")
        self.assertEqual(res.excluded, {})
        self.assertEqual(len(res.kept), 3)
        self.assertEqual(res.note("x"), "excluded 0 hosts matched by earlier ACLs")

    def test_unused_list(self) -> None:
        path = self.policy_root / "lists/feeds/other.txt"
        res = sf.filter_earlier(["a.example"], path, GUEST, self.policy)
        self.assertIsNone(res.target)
        self.assertEqual(res.kept, ["a.example"])
        self.assertIn("nothing excluded", res.note("feeds/other.txt"))

    def test_order_is_kept(self) -> None:
        hosts = ["zz.example", "bet.example", "aa.example"]
        res = sf.filter_earlier(hosts, self.policy_root / "lists/feeds/games.txt",
                                GUEST, self.policy)
        self.assertEqual(res.kept, ["zz.example", "aa.example"])


class RealConfTest(unittest.TestCase):
    """The repo conf.d gives the order of spec §5.4 for the probe_sample lists."""

    def test_targets(self) -> None:
        policy = sf.Policy()
        feeds = sf.POLICY_ROOT / "lists" / "feeds"
        want = {
            ("ut1_gambling.txt", "guest"): "http_access deny net_guest cat_gambling mark_gambling",
            ("ut1_social_networks.txt", "guest"): "http_access deny net_guest cat_social mark_social",
            ("ut1_games.txt", "guest"): "http_access deny net_guest cat_games mark_games",
            ("phishing.txt", "staff"): "http_access deny threat_phishing mark_phishing",
            ("malware.txt", "staff"): "http_access deny threat_malware mark_malware",
        }
        for (name, actor), line in want.items():
            src = GUEST if actor == "guest" else STAFF
            idx = policy.target_index(policy.acls_loading(feeds / name), src)
            self.assertIsNotNone(idx, name)
            assert idx is not None
            self.assertEqual(policy.rules[idx].text, line, name)
        # Host ACLs before the guest games rule, in conf order (spec §5.4).
        idx = policy.target_index({"cat_games"}, GUEST)
        assert idx is not None
        earlier = [t.lstrip("!") for r in policy.rules[:idx] for t in r.tokens
                   if policy.acls.get(t.lstrip("!")) is not None
                   and policy.acls[t.lstrip("!")].type == "dstdomain"]
        self.assertEqual(earlier, ["threat_phishing", "threat_malware", "doh_providers",
                                   "cat_gambling", "cat_social"])


if __name__ == "__main__":
    unittest.main()
