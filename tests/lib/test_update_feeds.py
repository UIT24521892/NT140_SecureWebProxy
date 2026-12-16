"""Offline tests for scripts/update_feeds.py cross-file dedup and rollback (spec §12.2)."""
from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import update_feeds as uf  # noqa: E402


def ut1_archive(category: str, domains: list[str]) -> bytes:
    data = "".join(d + "\n" for d in domains).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(f"{category}/domains")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class PruneAcrossTest(unittest.TestCase):
    def test_exact_feed_entry_under_ut1_parent_is_dropped(self) -> None:
        content = {"local/phishing.txt": [],
                   "feeds/phishing.txt": ["0365dd.com", "x.roblox.ly", "keep.example"],
                   "feeds/ut1_phishing.txt": [".0365dd.com", ".roblox.ly"]}
        dropped = uf.prune_across(content, ["feeds/phishing.txt", "feeds/ut1_phishing.txt"])
        self.assertEqual(content["feeds/phishing.txt"], ["keep.example"])
        self.assertEqual(content["feeds/ut1_phishing.txt"], [".0365dd.com", ".roblox.ly"])
        self.assertEqual(dropped["feeds/phishing.txt"], 2)
        self.assertEqual(uf.acl_conflicts(content), [])

    def test_identical_dotted_entries_are_kept(self) -> None:
        # Squid 6.14 accepts the same `.a` in two files (docs/verify-log.md).
        content = {"local/games.txt": [".a.test"], "feeds/ut1_games.txt": [".a.test", ".b.test"]}
        uf.prune_across(content, ["feeds/ut1_games.txt"])
        self.assertEqual(content["feeds/ut1_games.txt"], [".a.test", ".b.test"])
        self.assertEqual(uf.acl_conflicts(content), [])

    def test_feed_entry_under_local_parent_is_dropped(self) -> None:
        content = {"local/social.txt": [".social.lab.test"],
                   "feeds/ut1_social_networks.txt": [".m.social.lab.test", ".other.test"]}
        uf.prune_across(content, ["feeds/ut1_social_networks.txt"])
        self.assertEqual(content["feeds/ut1_social_networks.txt"], [".other.test"])

    def test_malware_under_phishing_parent_is_dropped_not_the_reverse(self) -> None:
        content = {rel: [] for rel in uf.PHISHING + uf.MALWARE}
        content["feeds/ut1_phishing.txt"] = [".p.test"]
        content["feeds/malware.txt"] = ["x.p.test"]
        content["feeds/phishing.txt"] = ["y.m.test"]
        content["feeds/ut1_malware.txt"] = [".m.test"]
        uf.prune_across(content, [rel for rel in uf.COVERERS if rel in content])
        self.assertEqual(content["feeds/malware.txt"], [])
        # Dropping y.m.test from phishing would change its block reason: reported instead.
        self.assertEqual(content["feeds/phishing.txt"], ["y.m.test"])
        conflicts = uf.acl_conflicts(content)
        self.assertEqual(len(conflicts), 1)
        self.assertIn("threat_sni: feeds/phishing.txt:y.m.test", conflicts[0])

    def test_local_entry_under_feed_parent_is_a_conflict(self) -> None:
        content = {"local/gambling.txt": ["bet.test"], "feeds/ut1_gambling.txt": [".bet.test"]}
        uf.prune_across(content, ["feeds/ut1_gambling.txt"])
        self.assertEqual(content["feeds/ut1_gambling.txt"], [".bet.test"])
        self.assertEqual(len(uf.acl_conflicts(content)), 1)


class FeedTree(unittest.TestCase):
    """main() with fake downloads in a temporary repo tree."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.lists = root / "policy" / "lists"
        (self.lists / "local").mkdir(parents=True)
        (self.lists / "feeds").mkdir()
        for name in ("phishing", "malware", "social", "games", "gambling", "never_block"):
            (self.lists / "local" / f"{name}.txt").write_text("")
        self.old = "# previous\nold.example\n"
        for name in uf.REQUIRED:
            (self.lists / "feeds" / name).write_text(self.old)
        self.patches = [
            mock.patch.object(uf, "REPO_ROOT", root),
            mock.patch.object(uf, "LISTS", self.lists),
            mock.patch.object(uf, "LOCAL", self.lists / "local"),
            mock.patch.object(uf, "FEEDS", self.lists / "feeds"),
            mock.patch.object(uf, "RAW", self.lists / "feeds" / "raw.d"),
            mock.patch.object(uf, "STATS", root / "results" / "feeds_stats.json"),
            mock.patch.object(uf, "fetch", self.fake_fetch),
        ]
        for p in self.patches:
            p.start()
        self.ut1 = ["0365dd.com", "old.example"]

    def tearDown(self) -> None:
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def fake_fetch(self, url: str) -> bytes:
        raise NotImplementedError

    def feed(self, name: str) -> list[str]:
        return uf.load_list(self.lists / "feeds" / name)


class MainTest(FeedTree):
    def fake_fetch(self, url: str) -> bytes:
        if url == uf.OPENPHISH_URL:
            return b"https://0365dd.com/login\nhttps://keep.example/a\n"
        return ut1_archive("phishing", self.ut1)

    def run_main(self, reload_rc: int, only: str = "openphish,ut1") -> int:
        with mock.patch.object(uf, "squid_reload", return_value=reload_rc), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return uf.main(["--only", only, "--categories", "phishing"])

    def test_no_cross_file_coverage_is_written(self) -> None:
        self.assertEqual(self.run_main(0), 0)
        self.assertEqual(self.feed("phishing.txt"), ["keep.example"])
        self.assertEqual(self.feed("ut1_phishing.txt"), [".0365dd.com", ".old.example"])
        # malware.txt was not refreshed but its kept entry is now covered by UT1;
        # raw.d/ keeps it for a later rebuild.
        self.assertEqual(self.feed("malware.txt"), [])
        self.assertEqual(self.feed("raw.d/malware.txt"), ["old.example"])
        self.assertEqual(self.feed("raw.d/phishing.txt"), ["0365dd.com", "keep.example"])
        content = {rel: uf.load_list(self.lists / rel)
                   for files in uf.ACL_FILES.values() for rel in files}
        self.assertEqual(uf.acl_conflicts(content), [])

    def test_entry_comes_back_when_the_parent_goes(self) -> None:
        self.assertEqual(self.run_main(0), 0)
        self.assertNotIn("0365dd.com", self.feed("phishing.txt"))
        self.ut1 = ["other.example"]
        self.assertEqual(self.run_main(0, only="ut1"), 0)
        self.assertEqual(self.feed("phishing.txt"), ["0365dd.com", "keep.example"])
        self.assertEqual(self.feed("malware.txt"), ["old.example"])

    def test_failed_parse_rolls_back(self) -> None:
        self.assertEqual(self.run_main(2), 1)
        for name in uf.REQUIRED:
            self.assertEqual((self.lists / "feeds" / name).read_text(), self.old, name)
        self.assertFalse(list((self.lists / "feeds" / "snapshots").rglob("*.txt")))
        self.assertFalse((self.lists / "feeds" / "threat_ips.d" / "openphish.txt").exists())
        self.assertFalse(list((self.lists / "feeds" / "raw.d").glob("*.txt")))

    def test_local_conflict_stops_before_writing(self) -> None:
        (self.lists / "local" / "phishing.txt").write_text("x.0365dd.com\n")
        with mock.patch.object(uf, "squid_reload") as reload:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = uf.main(["--only", "openphish,ut1", "--categories", "phishing"])
        self.assertEqual(rc, 1)
        reload.assert_not_called()
        for name in uf.REQUIRED:
            self.assertEqual((self.lists / "feeds" / name).read_text(), self.old, name)


class FeedConflictTest(FeedTree):
    """A phishing host under a malware `.parent` (threat_sni) blocks only its sources."""

    CATS = "gambling games social_networks phishing malware"

    def setUp(self) -> None:
        super().setUp()
        self.openphish = b"https://evil.example/login\nhttps://keep.example/a\n"
        self.cats = {"gambling": ["bet.example"], "games": ["play.example"],
                     "social_networks": ["chat.example"], "phishing": ["fish.example"],
                     "malware": ["evil.example", "bad.example"]}

    def fake_fetch(self, url: str) -> bytes:
        if url == uf.OPENPHISH_URL:
            return self.openphish
        cat = url.rsplit("/", 1)[1].removesuffix(".tar.gz")
        return ut1_archive(cat, self.cats[cat])

    def run_ut1(self, only: str = "openphish,ut1", cats: str = CATS
                ) -> tuple[int, str, mock.MagicMock]:
        err = io.StringIO()
        with mock.patch.object(uf, "squid_reload", return_value=0) as reload, \
                redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = uf.main(["--only", only, "--categories", cats])
        return rc, err.getvalue(), reload

    def status(self) -> dict[str, str]:
        stats = json.loads((Path(self.tmp.name) / "results" / "feeds_stats.json").read_text())
        return {s["name"]: s["status"] for s in stats["sources"]}

    def assert_clean_on_disk(self) -> None:
        content = {rel: uf.load_list(self.lists / rel)
                   for files in uf.ACL_FILES.values() for rel in files}
        self.assertEqual(uf.acl_conflicts(content), [])

    def test_feed_vs_feed_fails_only_the_sources_involved(self) -> None:
        rc, err, reload = self.run_ut1()
        self.assertEqual(rc, 0)
        reload.assert_called_once()
        self.assertEqual(self.status(), {
            "openphish": "error", "ut1:gambling": "ok", "ut1:games": "ok",
            "ut1:social_networks": "ok", "ut1:phishing": "ok", "ut1:malware": "error"})
        # Both files of the conflicting pair keep their previous content.
        self.assertEqual((self.lists / "feeds" / "phishing.txt").read_text(), self.old)
        self.assertEqual((self.lists / "feeds" / "ut1_malware.txt").read_text(), self.old)
        self.assertFalse((self.lists / "feeds" / "threat_ips.d" / "openphish.txt").exists())
        # Unrelated lists are refreshed.
        self.assertEqual(self.feed("ut1_gambling.txt"), [".bet.example"])
        self.assertEqual(self.feed("ut1_games.txt"), [".play.example"])
        self.assertEqual(self.feed("ut1_social_networks.txt"), [".chat.example"])
        self.assertEqual(self.feed("ut1_phishing.txt"), [".fish.example"])
        # The message names the two feed files and the entry, and does not blame local/.
        self.assertIn("threat_sni: feeds/phishing.txt:evil.example is covered by "
                      ".evil.example in feeds/ut1_malware.txt", err)
        self.assertNotIn("fix the local/", err)
        self.assert_clean_on_disk()

    def test_kept_parent_fails_only_the_refreshed_source(self) -> None:
        (self.lists / "feeds" / "ut1_malware.txt").write_text(".evil.example\n")
        rc, err, _ = self.run_ut1(only="openphish")
        self.assertEqual(rc, 1)   # the only source run could not be updated
        self.assertEqual(self.status(), {"openphish": "error"})
        self.assertEqual((self.lists / "feeds" / "phishing.txt").read_text(), self.old)
        self.assertNotIn("fix the local/", err)
        self.assert_clean_on_disk()

    def test_kept_rebuild_that_conflicts_is_not_written(self) -> None:
        # OpenPhish y.m.example was pruned under UT1 phishing `.m.example`; UT1 malware
        # has `.m.example` too. When UT1 phishing drops it, rebuilding phishing.txt from
        # raw.d/ would put y.m.example under the malware parent: keep phishing.txt as is.
        raw = self.lists / "feeds" / "raw.d"
        raw.mkdir()
        (raw / "phishing.txt").write_text("y.m.example\n")
        (self.lists / "feeds" / "phishing.txt").write_text("# kept\n")
        (self.lists / "feeds" / "ut1_phishing.txt").write_text(".m.example\n")
        (self.lists / "feeds" / "ut1_malware.txt").write_text(".m.example\n")
        self.cats["phishing"] = ["other.example"]
        rc, err, _ = self.run_ut1(only="ut1", cats="phishing")
        self.assertEqual(rc, 0)
        self.assertEqual(self.status(), {"ut1:phishing": "ok"})
        self.assertEqual(self.feed("ut1_phishing.txt"), [".other.example"])
        self.assertEqual((self.lists / "feeds" / "phishing.txt").read_text(), "# kept\n")
        self.assertIn("feeds/phishing.txt: kept as is", err)
        self.assert_clean_on_disk()

    def test_local_conflict_still_stops_everything(self) -> None:
        (self.lists / "local" / "games.txt").write_text("x.play.example\n")
        rc, err, reload = self.run_ut1()
        self.assertEqual(rc, 1)
        reload.assert_not_called()
        self.assertIn("fix the local/ lists", err)
        for name in uf.REQUIRED:
            self.assertEqual((self.lists / "feeds" / name).read_text(), self.old, name)


if __name__ == "__main__":
    unittest.main()
