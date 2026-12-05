"""S3: category filtering with the UT1 blacklists (spec §13 S3). Owner: THR-5.

T3.1-T3.3 sample hosts from the downloaded UT1 lists and probe them with dryrun
(spec §12.3): squid never connects to them. They are SKIP while `make feeds` has not
filled the lists. T3.4 only produces the FP report (no pass/fail on its numbers).
"""
from tests.lib.model import Case

FEEDS = "policy/lists/feeds/"

CASES = [
    Case(id="T3.1", kind="probe_sample", actor="guest", list_file=FEEDS + "ut1_gambling.txt",
         expect="BLOCK:gambling", priority="P1", note="20 UT1 hosts, dryrun"),
    Case(id="T3.2", kind="probe_sample", actor="guest",
         list_file=FEEDS + "ut1_social_networks.txt", expect="BLOCK:social", priority="P1",
         note="20 UT1 hosts, dryrun"),
    Case(id="T3.3", kind="probe_sample", actor="guest", list_file=FEEDS + "ut1_games.txt",
         expect="BLOCK:games", priority="P1", note="20 UT1 hosts, dryrun"),
    Case(id="T3.4", kind="cmd", service="labvm", command=["python3", "scripts/eval_fp.py"],
         contains="results/eval_fp.md", priority="P1",
         note="FP report vs Tranco (spec §12.4); report only"),
]
