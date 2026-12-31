"""Render the audit ruleset without Ansible, and find rules that hide each other.

The kernel stops at the first rule that matches a call, and that rule's key is the
one logged. So a rule can take another's key, and a never rule can mute it.
"""

import functools
import hashlib
import json
import re
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jinja2
import yaml
from ansible.plugins.test.core import version_compare

ROLE = Path(__file__).resolve().parent.parent / "ansible/roles/hyperi_linux"
sys.path.insert(0, str(ROLE.parents[1] / "plugins/filter"))
import hyperi_linux as filters  # noqa: E402 - the role's folder isn't a package

# Two rules that need different values in one of these never match the same call.
_ONE_VALUE = (
    *("arch", "exe", "success", "auid", "uid", "euid", "a0", "a1", "a2", "saddr_fam"),
    *("subj_type", "subj_role", "fstype", "msgtype", "filetype"),
)
_OPEN = {"open", "openat", "openat2"}
# The calls each -F perm= letter covers, from the kernel's audit_*.h lists.
_PERM_CALLS = {
    "r": _OPEN
    | {"quotactl", "readlink", "readlinkat"}
    | {"getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr"},
    "w": _OPEN
    | {"acct", "bind", "creat", "fallocate", "ftruncate", "quotactl", "swapon"}
    | {"link", "linkat", "mkdir", "mkdirat", "mknod", "mknodat", "truncate"}
    | {"rename", "renameat", "renameat2", "rmdir", "symlink", "symlinkat"}
    | {"unlink", "unlinkat"},
    "x": {"execve", "execveat"},
    "a": {"chmod", "fchmod", "fchmodat", "fchmodat2", "link", "linkat"}
    | {"chown", "fchown", "fchownat", "lchown"}
    | {"setxattr", "lsetxattr", "fsetxattr"}
    | {"removexattr", "lremovexattr", "fremovexattr"},
}
_NO_LOGIN = {"unset", "-1", "4294967295"}
# What a service has that is a file though its name has no ending.
_FILES = re.compile(
    r"/default/|bin/|_key$|/(Caddyfile|Corefile|secret|oratab|token|stash|easyrsa|charon"
    r"|SECRET_KEY|kea-api-password|sasl_passwd|mysqld|mariadbd|sshd-(session|auth)"
    r"|(salt|postfix)/master|dovecot/config|\.(runner|env|path|credentials\w*))$"
)


@functools.cache
def templates() -> jinja2.Environment:
    """Return a Jinja environment that renders the role's templates as Ansible does."""
    environment = jinja2.Environment(
        loader=jinja2.FileSystemLoader(ROLE / "templates"),
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined,
        autoescape=False,  # noqa: S701 - audit rules, never HTML
    )
    ours = filters.FilterModule().filters().items()
    environment.filters |= {f"hyperi.linux.{name}": x for name, x in ours}
    environment.filters["bool"] = lambda value: (
        str(value).lower() in ("true", "yes", "1")
    )
    environment.tests["version"] = version_compare
    return environment


@functools.cache
def variables() -> dict[str, Any]:
    """Return the role's defaults and vars."""
    out: dict[str, Any] = {}
    for name in ("defaults/main.yml", "vars/main.yml", "vars/services.yml"):
        text = (ROLE / name).read_text(encoding="utf-8")
        out |= yaml.safe_load(text)
    return out


def homes(*people: str) -> dict[str, list[str]]:
    """Return the variables of a host whose homes have every folder a rule needs."""
    known = variables()
    files = [
        *(x["path"] for x in known["hyperi_linux_login_files"]),
        *(x["path"] for x in known["hyperi_linux_developer_login_files"]),
        *known["hyperi_linux_developer_autorun_files"],
        *known["hyperi_linux_developer_extension_files"],
    ]
    units = {".config", ".config/systemd", ".config/systemd/user"}
    folders = {".", ".ssh", *units, *(str(Path(x).parent) for x in files)}
    return {
        "hyperi_linux_user_homes": list(people),
        "hyperi_linux_present_dirs": [
            *known["hyperi_linux_watch_dirs"],
            *(str(Path(h, f)) for h in ("/root", *people) for f in sorted(folders)),
        ],
    }


def every_service(profiles: Sequence[str]) -> list[dict[str, object]]:
    """Fit the services to a host that has every one of them."""
    services = variables()["hyperi_linux_services"]
    names = {x for service in services.values() for x in service.get("accounts", ())}
    accounts = {name: ["x", str(uid)] for uid, name in enumerate(sorted(names), 101)}
    paths = [path.replace("*", "1") for path in filters.service_paths(services)]
    present = {
        path: "f" if _FILES.search(path) or Path(path).suffix not in ("", ".d") else "d"
        for path in paths
    }
    return filters.services_here(services, profiles, present, accounts)


def render(
    profiles: Sequence[str],
    *,
    lsm: str = "apparmor",
    syscalls: Mapping[str, Sequence[str]] | None = None,
    extra: Mapping[str, object] | None = None,
) -> str:
    """Render the ruleset as the role writes it for a list of profiles.

    The files in rules/ aren't it: they split rules so that any host can load them,
    and every extra line costs every syscall.

    Args:
        profiles: Levels, overlays and services, in any order.
        lsm: The host's security module: apparmor, selinux or both.
        syscalls: The syscall names auditctl knows there, per arch. None keeps all.
        extra: Role variables to set, such as a host's home directories.

    Returns:
        The ruleset's text.
    """
    known = variables()
    levels = [x for x in known["hyperi_linux_levels"] if x in profiles]
    chosen = {
        "ansible_managed": "",
        "hyperi_linux_effective_level": levels[-1] if levels else "medium",
        "hyperi_linux_effective_overlays": [
            x for x in known["hyperi_linux_overlays"] if x in profiles
        ],
        "hyperi_linux_lsm": lsm,
        "hyperi_linux_present_dirs": known["hyperi_linux_watch_dirs"],
        "hyperi_linux_services_here": every_service(profiles),
        "hyperi_linux_syscalls": syscalls or {},
    }
    template = templates().get_template("hyperi-audit.rules.j2")
    return template.render(known | chosen | dict(extra or {}))


@dataclass(frozen=True, slots=True, eq=False)
class Rule:
    """One audit rule, taken apart.

    Attributes:
        line: The rule in -a form.
        never: Whether it mutes what it matches.
        filter_list: The kernel list it is on, such as exit.
        calls: The syscalls it names, or none for any.
        fields: Each -F as name, operator and value.
        keys: Its keys.
        values: The fields again, by name and operator.
        what: What it matches, however it is written and whatever its keys.
    """

    line: str
    never: bool
    filter_list: str
    calls: frozenset[str]
    fields: tuple[tuple[str, str, str], ...]
    keys: frozenset[str]
    values: Mapping[tuple[str, str], frozenset[str]]
    what: tuple[object, ...]

    def get(self, name: str, operator: str = "=") -> frozenset[str]:
        """Return the values the rule gives one field."""
        return self.values.get((name, operator), frozenset())

    def places(self) -> list[tuple[str, str]]:
        """Return each path the rule names, with whether it is a path or a dir."""
        return [(p, kind) for kind in ("path", "dir") for p in self.get(kind)]


def _watch(line: str) -> str:
    """Write a -w line as the -a rule the kernel holds for it."""
    path = line.split()[1]
    perm = re.findall(r"-p (\S+)", line) or ["arwx"]
    keys = " ".join(re.findall(r"-k \S+", line))
    kind = "dir" if path.endswith("/") else "path"
    return f"-a always,exit -F {kind}={path} -F perm={perm[0]} {keys}"


@functools.cache
def _rule(raw: str) -> Rule:
    """Take one line apart. The same line gives the same object, so checks can cache."""
    line = " ".join((_watch(raw) if raw.startswith("-w ") else raw).split())
    where = line.split()[1].split(",")
    fields = re.findall(r"-[FC] (\w+)(!=|>=|<=|&=|=|>|<|&)(\S+)", line)
    # The kernel reads wa and aw as one.
    fields = [
        (name, operator, "".join(sorted(value)) if name == "perm" else value)
        for name, operator, value in fields
    ]
    values: dict[tuple[str, str], frozenset[str]] = {}
    for name, operator, value in fields:
        values[name, operator] = values.get((name, operator), frozenset()) | {value}
    never = "never" in where
    filter_list = next(x for x in where if x not in ("never", "always"))
    calls = frozenset(re.findall(r"-S (\S+)", line))
    matched = tuple(x for x in fields if x[0] != "key")
    return Rule(
        line=line,
        never=never,
        filter_list=filter_list,
        calls=calls,
        fields=matched,
        keys=frozenset(re.findall(r"(?:-k |-F key=)(\S+)", line)),
        values=values,
        what=(never, filter_list, calls, frozenset(matched)),
    )


def parse(text: str) -> list[Rule]:
    """Return a ruleset's rules in the order they load."""
    return [_rule(x) for x in text.splitlines() if x.startswith(("-a ", "-w "))]


def _walked(text: str) -> list[Rule]:
    """Return the rules every system call is checked against.

    The kernel files a rule on one path under that file, so other calls skip it.
    """
    return [r for r in parse(text) if r.filter_list == "exit" and not r.get("path")]


def walked(text: str) -> int:
    """Return how many rules every system call is checked against."""
    return len(_walked(text))


def checksum(text: str) -> str:
    """Return a checksum of the rules every system call is checked against.

    Their order counts and their keys don't, as a longer key costs a call nothing.
    """
    rules = [
        [r.never, sorted(r.calls), sorted(" ".join(x) for x in r.fields)]
        for r in _walked(text)
    ]
    return hashlib.sha256(json.dumps(rules).encode()).hexdigest()[:12]


def _under(path: str, folder: str) -> bool:
    return (path.rstrip("/") + "/").startswith(folder.rstrip("/") + "/")


def _places_apart(a: Rule, b: Rule) -> bool:
    if not a.places() or not b.places():
        return False
    for x, x_kind in a.places():
        for y, y_kind in b.places():
            if (
                x == y
                or (y_kind == "dir" and _under(x, y))
                or (x_kind == "dir" and _under(y, x))
            ):
                return False
    return True


def _calls(rule: Rule) -> set[str] | None:
    """Return the calls a rule can match, or None for any."""
    if rule.calls:
        return set(rule.calls)
    perms = {letter for value in rule.get("perm") for letter in value}
    return set().union(*(_PERM_CALLS[p] for p in perms)) if perms else None


@functools.cache
def apart(a: Rule, b: Rule) -> bool:
    """Return True when no call can match both rules. False means one might."""
    if a.filter_list != b.filter_list:
        return True
    # A file opened to read and write matches a rule for either.
    x_perm, y_perm = set("".join(a.get("perm"))), set("".join(b.get("perm")))
    both = {"r", "w"} <= x_perm | y_perm
    if x_perm and y_perm and not x_perm & y_perm and not both:
        return True
    a_calls, b_calls = _calls(a), _calls(b)
    if a_calls is not None and b_calls is not None and not a_calls & b_calls:
        return True
    for name in _ONE_VALUE:
        x, y = a.get(name), b.get(name)
        if x and y and not x & y:
            return True
        if x & b.get(name, "!=") or y & a.get(name, "!="):
            return True
    for one, other in ((a, b), (b, a)):
        if "0" in one.get("auid") and other.get("auid", ">="):
            return True
        if "1" in one.get("success") and any(x[0] == "-" for x in other.get("exit")):
            return True
    return _places_apart(a, b)


def within(a: Rule, b: Rule) -> bool:
    """Return True when every call a matches, b matches too, by their fields."""
    a_calls, b_calls = _calls(a), _calls(b)
    if b_calls is not None and (a_calls is None or not a_calls <= b_calls):
        return False
    # An account with no login id has the highest number, so auid>=1000 matches it too.
    people = a.get("auid") - _NO_LOGIN
    return all(
        x in a.fields or (people and x[:2] == ("auid", "!=") and x[2] in _NO_LOGIN)
        for x in b.fields
        if x[0] != "perm"
    )


def narrowness(rule: Rule) -> tuple[int, int, int]:
    """Rank how little a rule matches: an account, a file, a folder by depth, or none.

    Fields break a tie, as each one a rule has rules something out.
    """
    names = ("uid", "euid", "subj_role")
    account = frozenset[str]().union(*(rule.get(name) for name in names))
    paths, dirs = rule.get("path"), rule.get("dir")
    if account - {"0"}:
        kind, depth = 3, 0
    elif paths:
        kind, depth = 2, 0
    elif dirs:
        kind, depth = 1, max(d.rstrip("/").count("/") for d in dirs)
    else:
        kind, depth = 0, 0
    return kind, depth, sum(name != "arch" for name, _, _ in rule.fields)


def covered(rule: Rule, combined: Sequence[Rule], before: Mapping[tuple, int]) -> bool:
    """Return True when a wider rule with the same keys stands in for a rule.

    A mute in front of the wider rule hides the event all the same, unless it was in
    front of the rule in its own ruleset too.
    """

    def inside(other: Rule) -> bool:
        more = {x for x in other.fields if x[0] not in ("path", "dir", "arch")}
        if not other.get("dir") or not more <= set(rule.fields):
            return False
        if other.get("arch") and rule.get("arch") != other.get("arch"):
            return False
        places = [p for p, kind in other.places() if kind == "dir"]
        return any(_under(x, place) for place in places for x, _ in rule.places())

    def looser(other: Rule) -> bool:
        named = rule.calls <= other.calls if rule.calls else not other.calls
        return named and set(other.fields) <= set(rule.fields)

    def muted(at: int) -> bool:
        return any(
            x.never
            and before.get(x.what, before[rule.what]) >= before[rule.what]
            and not apart(x, rule)
            for x in combined[:at]
        )

    return any(
        rule.keys <= other.keys
        and not other.never
        and other.filter_list == rule.filter_list
        and (looser(other) or (not other.calls and inside(other)))
        and not muted(at)
        for at, other in enumerate(combined)
    )


def _tied(rule: Rule, other: Rule, ties: Collection[tuple[str, str]]) -> bool:
    """Return True when one rule's key may go to the other's."""
    return any(a in rule.keys and b in other.keys for a, b in ties)


def clashes(
    alone: str, together: str, ties: Collection[tuple[str, str]] = ()
) -> list[str]:
    """Say what a combination takes from a profile's own ruleset.

    A narrower rule in front may take the key, as it says more about the event.

    Args:
        alone: The ruleset for one profile.
        together: The ruleset for that profile and others.
        ties: Pairs of keys, neither narrower, whose first may go to the second.

    Returns:
        One entry for each rule missing, muted, or behind one at least as wide.
    """
    mine, combined = parse(alone), parse(together)
    own = {rule.what: i for i, rule in enumerate(mine)}
    index = {rule.what: i for i, rule in enumerate(combined)}
    added = [(i, rule) for i, rule in enumerate(combined) if rule.what not in own]
    out = []
    for rule in mine:
        # A mute that goes, or a record type no longer dropped, only adds events.
        if rule.never or rule.filter_list == "exclude":
            continue
        at = index.get(rule.what)
        if at is None or not (
            rule.keys <= combined[at].keys or _tied(rule, combined[at], ties)
        ):
            if not covered(rule, combined, own):
                out.append(f"missing: {rule.line}")
            continue
        # A rule both have can be in front in one and behind in the other.
        moved = [
            (i, x)
            for i, x in enumerate(combined[:at])
            if own.get(x.what, -1) > own[rule.what]
        ]
        for i, other in [*added, *moved]:
            if i > at or apart(other, rule):
                continue
            if other.never and not _tied(rule, other, ties):
                out.append(f"muted: {rule.line}\n    by: {other.line}")
            elif not other.never and not (
                combined[at].keys <= other.keys
                or _tied(combined[at], other, ties)
                or within(other, rule)
                or narrowness(other) > narrowness(rule)
            ):
                out.append(f"key taken: {rule.line}\n    by: {other.line}")
    return out
