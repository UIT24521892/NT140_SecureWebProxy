"""Leave out sample hosts that an earlier http_access rule matches (spec §5.4). Owner: THR.

probe_sample expects every sampled host to be blocked with the reason of its list.
http_access is first-match, so a host that is also in a list checked earlier (e.g. a
ut1_games host that is also in ut1_gambling) is blocked with the earlier reason even
though squid is right. Such hosts are removed before sampling.

The ACLs and their order are read from the squid conf.d files of the repo (the same
files the squid image copies), so nothing here repeats the order by hand. Conditions
that cannot be evaluated offline (work_hours, authentication, dryrun, mark_*, dst) are
taken as "may match": a host is removed as soon as an earlier rule could catch it.
Excluding too much only shrinks the pool; keeping such a host would fail a correct proxy.
"""
from __future__ import annotations

import importlib.util
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CONF_DIR = REPO_ROOT / "docker" / "squid" / "conf" / "conf.d"
POLICY_ROOT = REPO_ROOT / "policy"
SQUID_POLICY = "/etc/squid/policy/"  # bind mount of ./policy (docker-compose.yml)
HOST_TYPES = ("dstdomain", "dstdom_regex")


def _load_eval_fp() -> Any:
    # Reuse the offline dstdomain matcher of scripts/eval_fp.py (same semantics).
    if "eval_fp" in sys.modules:
        return sys.modules["eval_fp"]
    spec = importlib.util.spec_from_file_location("eval_fp", REPO_ROOT / "scripts" / "eval_fp.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["eval_fp"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


_eval_fp = _load_eval_fp()
DomainSet = _eval_fp.DomainSet
load_list = _eval_fp.load_list


@dataclass
class Acl:
    name: str
    type: str
    flags: set[str] = field(default_factory=set)
    values: list[str] = field(default_factory=list)  # inline values
    files: list[Path] = field(default_factory=list)  # quoted files, mapped to the repo


@dataclass
class Rule:
    action: str  # allow | deny
    tokens: list[str]  # ACL names, "!" kept

    @property
    def text(self) -> str:
        return f"http_access {self.action} " + " ".join(self.tokens)


class Policy:
    """acl and http_access lines of squid conf.d, in include order."""

    def __init__(self, conf_dir: Path = CONF_DIR, policy_root: Path = POLICY_ROOT) -> None:
        self.policy_root = policy_root
        self.acls: dict[str, Acl] = {}
        self.rules: list[Rule] = []
        self._matchers: dict[str, Any] = {}
        # squid.conf does `include /etc/squid/conf.d/*.conf`: glob order.
        for conf in sorted(conf_dir.glob("*.conf")):
            for line in conf.read_text(encoding="utf-8").splitlines():
                self._parse(line)

    def _map(self, squid_path: str) -> Path | None:
        if squid_path.startswith(SQUID_POLICY):
            return self.policy_root / squid_path[len(SQUID_POLICY):]
        return None

    def _parse(self, line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        words = line.split()
        if words[0] == "http_access" and len(words) > 2:
            self.rules.append(Rule(words[1], words[2:]))
        elif words[0] == "acl" and len(words) > 3:
            name, kind = words[1], words[2]
            acl = self.acls.setdefault(name, Acl(name, kind))
            rest = words[3:]
            while rest and rest[0].startswith("-") and len(rest[0]) > 1:
                acl.flags.add(rest.pop(0))
            for value in rest:
                if len(value) > 1 and value.startswith('"') and value.endswith('"'):
                    mapped = self._map(value[1:-1])
                    if mapped is not None:
                        acl.files.append(mapped)
                else:
                    acl.values.append(value)

    def acls_loading(self, list_file: Path) -> set[str]:
        """Host ACLs that load this list file."""
        target = list_file.resolve()
        return {a.name for a in self.acls.values()
                if a.type in HOST_TYPES and any(f.resolve() == target for f in a.files)}

    def host_match(self, name: str, host: str) -> bool:
        matcher = self._matchers.get(name)
        acl = self.acls[name]
        if matcher is None:
            entries = [v.lower() for v in acl.values]
            for path in acl.files:
                entries += load_list(path)
            if acl.type == "dstdomain":
                matcher = DomainSet(entries)
            else:
                flags = re.IGNORECASE if "-i" in acl.flags else 0
                matcher = [re.compile(e, flags) for e in entries]
            self._matchers[name] = matcher
        if acl.type == "dstdomain":
            return matcher.match(host.lower()) is not None
        return any(rx.search(host) for rx in matcher)

    def rule_state(self, rule: Rule, host: str | None, src_acls: set[str]) -> tuple[bool, list[str]]:
        """(rule may match, host ACLs that matched host). host=None skips host ACLs."""
        hits: list[str] = []
        for token in rule.tokens:
            neg = token.startswith("!")
            name = token.lstrip("!")
            acl = self.acls.get(name)
            if acl is None:
                continue  # built-in or undefined here: may match
            if acl.type == "src":
                value = name in src_acls
            elif acl.type in HOST_TYPES and host is not None:
                value = self.host_match(name, host)
                if value and not neg:
                    hits.append(name)
            else:
                continue  # not decidable offline: may match
            if value == neg:
                return False, []

        return True, hits

    def target_index(self, acls: set[str], src_acls: set[str]) -> int | None:
        """First deny rule that uses one of `acls` and can apply to this source."""
        for i, rule in enumerate(self.rules):
            if rule.action == "deny" and acls & set(rule.tokens) \
                    and self.rule_state(rule, None, src_acls)[0]:
                return i
        return None


@dataclass
class FilterResult:
    kept: list[str]
    excluded: dict[str, int]  # host ACL of the earlier rule -> hosts removed
    target: str | None  # http_access line the case is about

    @property
    def total_excluded(self) -> int:
        return sum(self.excluded.values())

    def note(self, list_file: str) -> str:
        if self.target is None:
            return f"no http_access deny line uses {list_file}; nothing excluded"
        if not self.excluded:
            return "excluded 0 hosts matched by earlier ACLs"
        parts = ", ".join(f"{k}={v}" for k, v in sorted(self.excluded.items()))
        return f"excluded {self.total_excluded} hosts matched by earlier ACLs ({parts})"


def filter_earlier(hosts: list[str], list_file: Path, src_acls: set[str],
                   policy: Policy | None = None) -> FilterResult:
    """Keep the hosts that no http_access rule before the case's own rule can match.
    Order of `hosts` is kept, so sampling with a fixed seed stays deterministic."""
    policy = policy or load_policy()
    target = policy.target_index(policy.acls_loading(list_file), src_acls)
    if target is None:
        return FilterResult(list(hosts), {}, None)
    earlier = policy.rules[:target]
    kept: list[str] = []
    excluded: dict[str, int] = {}
    for host in hosts:
        for rule in earlier:
            applies, hits = policy.rule_state(rule, host, src_acls)
            if applies and hits:
                key = "+".join(hits)
                excluded[key] = excluded.get(key, 0) + 1
                break
        else:
            kept.append(host)
    return FilterResult(kept, excluded, policy.rules[target].text)


@lru_cache(maxsize=1)
def load_policy() -> Policy:
    return Policy()
