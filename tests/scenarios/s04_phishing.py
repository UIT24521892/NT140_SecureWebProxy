"""S4: anti-phishing and malicious domains (spec §13 S4). Owner: THR-6.

T4.1-T4.4, T4.7, T4.8 use the local seed lists (spec §5.1). T4.5/T4.6 sample the
downloaded feeds with dryrun (spec §12.3); they are SKIP while the feeds are empty
(THR-5) and never let the proxy connect to a feed host.
"""
from tests.lib.model import Case

PHISH = "uitbank-secure-login.lab.test/login"

CASES = [
    Case(id="T4.1", actor="alice", url="http://" + PHISH, expect="BLOCK:phishing"),
    Case(id="T4.2", actor="admin1", url="http://" + PHISH, expect="BLOCK:phishing",
         note="threat lists apply to admins too"),
    Case(id="T4.3", actor="guest", url="https://" + PHISH, expect="TLS_ERROR",
         fields={"result": "TCP_DENIED", "status": 200, "method": "CONNECT", "policy": "phishing"},
         limitation=True, note="CONNECT denied, guest does not trust the block-page CA"),
    Case(id="T4.4", actor="alice", url="http://uitbank.lab.test/", expect="ALLOW",
         note="the real bank site is not blocked by mistake"),
    Case(id="T4.5", kind="probe_sample", actor="alice", list_file="policy/lists/feeds/phishing.txt",
         expect="BLOCK:phishing", priority="P1", note="20 feed hosts, dryrun"),
    Case(id="T4.6", kind="probe_sample", actor="alice", list_file="policy/lists/feeds/malware.txt",
         expect="BLOCK:malware", priority="P1", note="20 feed hosts, dryrun"),
    Case(id="T4.7", actor="alice", url="http://malware-cdn.lab.test/payload.bin",
         expect="BLOCK:malware"),
    Case(id="T4.8", actor="alice", url="http://uitbank-verify-account.lab.test/login",
         expect="ALLOW", limitation=True, note="zero-day phishing not in any list yet"),
]
