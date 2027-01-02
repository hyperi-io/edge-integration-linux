"""Fit an audit ruleset to its host, and find where the host takes syslog."""

import json
import re
from collections.abc import Callable, Mapping, Sequence
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

import yaml

_SYSCALL = re.compile(r" -S (\S+)")
_EXEC_PATH = re.compile(r"(-w |-F path=)(\S+)")
_DIR = re.compile(r"-F dir=(\S+)")
_EXE = re.compile(r" -F exe(!?=)(\S+)")
_PATH_FIELD = re.compile(r"(?:^-w |-F (?:path|dir|exe)=)(\S+)")
# Programs that are many commands in one file. A rule on one name would log them all.
_MANY_IN_ONE = {"busybox", "coreutils", "pg_wrapper", "systemctl"}
_ROLE = re.compile(r"-F subj_role=(\S+)")
_KEY = re.compile(r"(\s-k |\s-F key=)(\S+)")
# Copied from hyperi-agent, which decides the technique for each key.
_LABELS = Path(__file__).resolve().parents[2] / "roles/hyperi_linux/files/labels.json"
# The parts of an rsyslog config. A comment or a string can name a setting that isn't
# one, and a directive has the rest of its line.
_RSYSLOG = re.compile(
    r"""
    /\*.*?(?:\*/|\Z) | \#[^\n]*
    | (?:^|(?<=\*/)) [ \t]* \$(?P<directive>\w+) [ \t]+ "?(?P<value>[^\s"]*) [^\n]*
    | (?<![\w.$!]) workdirectory
      (?:\s|/\*(?:[^*]|\*(?!/))*\*/)* = (?:\s|/\*(?:[^*]|\*(?!/))*\*/)*
      "(?P<quoted>(?:\\.|[^"\\])*)"
    | "(?:\\.|[^"\\])*" | '(?:\\.|[^'\\\n])*'
    """,
    re.VERBOSE | re.DOTALL | re.MULTILINE | re.IGNORECASE,
)
# A listener on one of these takes a connection to 127.0.0.1.
_LOOPBACK_HOSTS = (None, "0.0.0.0", "127.0.0.1", "localhost", "::")  # noqa: S104 - compared, never bound


def _rejoin(lines: Sequence[str], text: str) -> str:
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _is_exec_rule(line: str) -> bool:
    return " -p x" in line or "-F perm=x" in line


def _watch(line: str, path: str) -> str:
    return _EXEC_PATH.sub(lambda m: m.group(1) + path, line)


def _keys(rule: str) -> list[str]:
    return [key for _, key in _KEY.findall(rule)]


def _without_keys(rule: str) -> str:
    return " ".join(_KEY.sub("", rule).split())


def key_labels() -> dict[str, str]:
    """Return each audit key that has a technique, with its ids in front.

    A key another tool matches whole, such as SigmaHQ's, is left out.
    """
    rows = json.loads(_LABELS.read_text(encoding="utf-8"))["rules"]
    return {
        row["key"]: "_".join([*row["label"], row["key"]])
        for row in rows
        if row["source"] == "audit-key" and row["label"] and not row.get("literal")
    }


def label_keys(text: str, labels: bool) -> str:
    """Put the ATT&CK ids in front of each rule's keys.

    Args:
        text: The rendered ruleset.
        labels: Whether the keys get their ids.

    Returns:
        The ruleset with its keys named.
    """
    if not labels:
        return text
    known = key_labels()
    out = [
        _KEY.sub(lambda m: m[1] + known.get(m[2], m[2]), line)
        if line.startswith(("-a ", "-w "))
        else line
        for line in text.splitlines()
    ]
    return _rejoin(out, text)


def fit_syscalls(
    text: str,
    tables: Mapping[str, Sequence[str]],
    links: Mapping[str, str] | None = None,
    shared: Sequence[str] = (),
    absent: Sequence[str] = (),
) -> str:
    """Drop the ``-S`` names the host lacks and point path rules at real files.

    - An unknown syscall name makes auditctl reject the whole rule. arm64 has only
      the *at forms of unlink, open and rename, and older audit releases lack newer
      names. A rule left with no syscall becomes a comment.
    - An exec watch or a ``dir=`` rule on a link never fires, so it gets the target.
    - A write watch on a link misses the file behind it, so the target gets one too.
    - An exec watch on a file that is many commands would log them all under one key,
      so it becomes a comment.
    - A repeated rule goes, as the kernel logs the first. Its key joins the first only
      where that has two, because a second key turns both to hex.
    - Older kernels reject a rule over an ``exe`` that isn't there.

    Args:
        text: The rendered ruleset.
        tables: Syscall names per arch, keyed ``b64`` and ``b32``, from
            ``ausyscall --dump``. An empty or missing table leaves its rules
            as written.
        links: Watched paths that are symlinks, mapped to their targets.
        shared: Watched programs whose file has many other names.
        absent: Programs an ``exe`` names that aren't on the host.

    Returns:
        The ruleset as auditctl on this host will load it.
    """
    out: list[str] = []
    first: dict[str, int] = {}
    for line in text.splitlines():
        if line.startswith("-a ") and " -S " in line:
            arch = "b32" if "-F arch=b32" in line else "b64"
            known = set(tables.get(arch) or ())
            if known:
                missing = [s for s in _SYSCALL.findall(line) if s not in known]
                for name in missing:
                    line = re.sub(rf" -S {re.escape(name)}(?=\s|$)", "", line)
                if " -S " not in line:
                    line = f"## no such syscall here: {' '.join(missing)}"
        if line.startswith("-a "):
            line = _fit_exe(line, links or {}, absent)
        if links is None or not line.startswith(("-a ", "-w ")):
            out.append(line)
            continue
        fitted = [line]
        if folder := _DIR.search(line):
            path = folder[1].rstrip("/")
            fitted = [line.replace(folder[0], f"-F dir={links.get(path, path)}")]
        elif found := _EXEC_PATH.search(line):
            path = found.group(2)
            target = links.get(path, path)
            if _is_exec_rule(line):
                name = PurePosixPath(target).name
                if path in shared or (
                    name in _MANY_IN_ONE and name != PurePosixPath(path).name
                ):
                    out.append(f"## {path} is one of many commands in one file")
                    continue
                fitted = [_watch(line, target)]
            elif target != path:
                fitted.append(_watch(line, target))
        # Two links to one binary, such as insmod and rmmod to kmod, make equal rules
        # too, and auditctl stops at the second.
        for one in fitted:
            rule = _without_keys(one)
            if rule not in first:
                first[rule] = len(out)
                out.append(one)
                continue
            have = _keys(out[first[rule]])
            new = [key for key in _keys(one) if key not in have]
            if len(have) > 1:
                out[first[rule]] += "".join(f" -k {key}" for key in new)
    return _rejoin(out, text)


def _fit_exe(line: str, links: Mapping[str, str], absent: Sequence[str]) -> str:
    """Point exe= at the real program, or do without one the host lacks."""
    found = _EXE.search(line)
    if not found:
        return line
    sign, path = found.groups()
    if path not in absent:
        return line.replace(found[0], f" -F exe{sign}{links.get(path, path)}")
    if sign == "!=":
        return line.replace(found[0], "")
    return f"## no {path} here"


def exec_paths(text: str) -> list[str]:
    """Return the paths the exec rules in a rendered ruleset watch.

    Args:
        text: The rendered ruleset.

    Returns:
        Each watched executable path once, in the order it first appears.
    """
    paths: dict[str, None] = {}
    for line in text.splitlines():
        if line.startswith(("-a ", "-w ")) and _is_exec_rule(line):
            for _, path in _EXEC_PATH.findall(line):
                paths[path] = None
    return list(paths)


def file_paths(text: str) -> list[str]:
    """Return the paths a rendered ruleset watches for writes or reads.

    Args:
        text: The rendered ruleset.

    Returns:
        Each path once, in the order it first appears.
    """
    paths: dict[str, None] = {}
    for line in text.splitlines():
        if line.startswith(("-a ", "-w ")) and not _is_exec_rule(line):
            for path in [m[1] for m in _EXEC_PATH.findall(line)] + _DIR.findall(line):
                paths[path.rstrip("/")] = None
    return list(paths)


def exe_paths(text: str) -> list[str]:
    """Return the programs a rendered ruleset names with exe, once each."""
    rules = [line for line in text.splitlines() if line.startswith("-a ")]
    return list(dict.fromkeys(m[2] for x in rules for m in _EXE.finditer(x)))


def paths(text: str) -> list[str]:
    """Return every path a rendered ruleset names, once each."""
    return sorted({*exec_paths(text), *file_paths(text), *exe_paths(text)})


def resolved(text: str, found: Sequence[str]) -> dict[str, object]:
    """Return where a rendered ruleset's paths lead on a host.

    Args:
        text: The rendered ruleset.
        found: What hyperi_linux_resolve printed for each of its paths.

    Returns:
        links has the target of each path, shared the programs whose file has more than
        10 names, and absent the programs of an exe field the host doesn't have. Ubuntu
        26.04's core tools share one file with 116 names, and bzip2 has three.
    """
    leads = {}
    for at, path in enumerate(paths(text)):
        names, there, link, target = found[at].split(" ", 3)
        leads[path] = (int(names), there == "1", link == "1", target)
    links, shared, absent = {}, [], []
    for path in file_paths(text):
        _, _, is_link, target = leads[path]
        # A history file can be a link to /dev/null, which everything reads.
        is_followed = is_link and not target.startswith("/dev/")
        links[path] = target if is_followed else path
    for path in exec_paths(text):
        names, _, _, links[path] = leads[path]
        if names > 10:
            shared.append(path)
    for path in exe_paths(text):
        _, is_there, _, target = leads[path]
        if is_there:
            links[path] = target
        else:
            absent.append(path)
    return {"links": links, "shared": shared, "absent": absent}


def split_syscalls(text: str, portable: Sequence[str]) -> str:
    """Give each syscall a host may lack a rule line of its own.

    For a ruleset that has to load on any host: under ``-i`` auditctl then
    skips only the line naming a syscall that host lacks. Every rule line
    costs each syscall a mask check, so names every host knows stay together.
    A rule for every program but one splits in two for the same reason: a mute
    that a host without the program skips, and the rule.

    Args:
        text: The rendered ruleset.
        portable: Syscall names every supported auditctl knows on every arch.

    Returns:
        The ruleset with each non-portable syscall on its own line.
    """
    keep = set(portable)
    out = []
    lines = []
    for line in text.splitlines():
        if line.startswith("-a always,exit ") and " -F exe!=" in line:
            mute = line.replace("-a always,exit ", "-a never,exit ", 1)
            lines.append(mute.replace(" -F exe!=", " -F exe="))
            line = _EXE.sub("", line)
        lines.append(line)
    for line in lines:
        names = _SYSCALL.findall(line) if line.startswith("-a ") else []
        if len(names) < 2:
            out.append(line)
            continue
        head = line[: line.index(" -S ")]
        tail = _SYSCALL.sub("", line[len(head) :])
        common = [n for n in names if n in keep]
        if common:
            out.append(f"{head}{''.join(f' -S {n}' for n in common)}{tail}")
        out.extend(f"{head} -S {n}{tail}" for n in names if n not in keep)
    return _rejoin(out, text)


def work_directories(config: str) -> list[str]:
    """Return each work directory an rsyslog config sets, once each.

    Args:
        config: The text of its files, one after the other.
    """
    found = []
    for part in _RSYSLOG.finditer(config):
        if (part["directive"] or "").lower() == "workdirectory":
            found.append(part["value"])
        elif part["quoted"]:
            found.append(re.sub(r"\\(.)", r"\1", part["quoted"]))
    return list(dict.fromkeys(x.rstrip("/") or "/" for x in found))


def _rule_lines(text: str) -> list[str]:
    return [x for x in text.splitlines() if x.startswith(("-a ", "-w "))]


def _needed_dir(rule: str) -> str | None:
    """The directory a path rule needs: the one it names, or its target's parent."""
    m = _PATH_FIELD.search(rule)
    if not m:
        return None
    target = PurePosixPath(m.group(1).rstrip("/") or "/")
    return str(target if "-F dir=" in rule else target.parent)


def rule_dirs(text: str) -> list[str]:
    """Return the directories a ruleset's path rules need to load.

    Args:
        text: A ruleset, such as the merged /etc/audit/audit.rules.

    Returns:
        Each directory once, in the order it first appears.
    """
    dirs: dict[str, None] = {}
    for rule in _rule_lines(text):
        needed = _needed_dir(rule)
        if needed is not None:
            dirs[needed] = None
    return list(dirs)


def unloadable(
    text: str, present: Sequence[str], selinux: bool, profiles: Sequence[str] = ()
) -> list[str]:
    """Return the rules this host can't hold, each with why.

    The kernel refuses a path rule whose directory is missing, an SELinux
    field without SELinux, an AppArmor profile it hasn't loaded, and an exact repeat
    of a rule it holds.

    Args:
        text: A ruleset, such as the merged /etc/audit/audit.rules.
        present: The directories that exist on the host.
        selinux: Whether the host runs SELinux.
        profiles: The AppArmor profiles in the kernel.

    Returns:
        Each rule the host can't hold, with the reason after it.
    """
    have = set(present)
    seen: set[str] = set()
    out = []
    for rule in _rule_lines(text):
        normal = " ".join(rule.split())
        needed = _needed_dir(rule)
        if normal in seen:
            out.append(f"{rule} (repeats an earlier rule)")
        elif "subj_type=" in rule and not selinux:
            out.append(f"{rule} (no SELinux)")
        elif (role := _ROLE.search(rule)) and role[1] not in profiles:
            out.append(f"{rule} (no AppArmor profile {role[1]})")
        elif needed is not None and needed not in have:
            out.append(f"{rule} (no {needed})")
        seen.add(normal)
    return out


def _mapping(node: Mapping, key: str) -> Mapping:
    value = node.get(key)
    return value if isinstance(value, Mapping) else {}


def ops_agent_ports(text: str) -> list[int]:
    """List the TCP ports a Google Cloud Ops Agent takes syslog on over loopback.

    A receiver counts only where a logging pipeline names it.

    Args:
        text: The agent's config.yaml.

    Returns:
        The ports, in the config's order. None for a config the agent can't load.
    """
    try:
        config = {"config": yaml.safe_load(text)}
    except yaml.YAMLError:
        return []
    logging = _mapping(_mapping(config, "config"), "logging")
    pipelines = _mapping(_mapping(logging, "service"), "pipelines")
    named = [_mapping(pipelines, key).get("receivers") for key in pipelines]
    used = [name for names in named if isinstance(names, list) for name in names]
    ports = []
    receivers = _mapping(logging, "receivers")
    for name in receivers:
        receiver = _mapping(receivers, name)
        takes_syslog = name in used and receiver.get("type") == "syslog"
        tcp = receiver.get("transport_protocol", "tcp") == "tcp"
        loopback = receiver.get("listen_host") in _LOOPBACK_HOSTS
        port = str(receiver.get("listen_port", ""))
        if takes_syslog and tcp and loopback and port.isdecimal():
            ports.append(int(port))
    return ports


def _found(patterns: Sequence[str], present: Mapping[str, str]) -> list[str]:
    """Return the paths here that the patterns name, where * is part of one name."""
    found = (
        path
        for pattern in patterns
        for path in present
        if path.count("/") == pattern.count("/") and fnmatchcase(path, pattern)
    )
    return list(dict.fromkeys(found))


def service_paths(services: Mapping[str, Mapping]) -> list[str]:
    """Return every path the services name, patterns and all, once each."""
    paths: dict[str, None] = {}
    for service in services.values():
        for field in ("config", "programs", "tools"):
            paths |= dict.fromkeys(service.get(field, ()))
        for secret in service.get("secrets", ()):
            paths |= dict.fromkeys([secret["path"], *secret.get("readers", ())])
    return list(paths)


def services_wanted(
    services: Mapping[str, Mapping],
    profiles: Sequence[str],
    leave_out: Sequence[str] = (),
) -> dict[str, Mapping]:
    """Return the services the profiles name, each by itself or by an overlay.

    One in leave_out stays out, whichever overlay has it.
    """
    wanted = set(profiles)
    return {
        name: service
        for name, service in services.items()
        if name not in leave_out
        and (name in wanted or wanted & set(service["overlays"]))
    }


def services_here(
    services: Mapping[str, Mapping],
    profiles: Sequence[str],
    present: Mapping[str, str],
    accounts: Mapping[str, Sequence[str]],
    quiet: Sequence[str] = (),
    leave_out: Sequence[str] = (),
) -> list[dict[str, object]]:
    """Fit the wanted services to the host: its paths, account numbers and programs.

    A service in vars/services.yml has these fields, all but overlays optional:

    - overlays: the names a site can ask for it by, beside its own.
    - config: its config folders and files, to log changes to. A rule on a folder sees
      a name in it made, renamed or deleted. An edit to a file under /etc is logged by
      the levels, so outside /etc list each file that matters.
    - secrets: files or folders only the programs in readers should read. With none
      here, as for Java, PHP or a service in a container, a person's read is logged.
    - programs: the service and its module folders, to log a replaced one.
    - tools: admin commands, logged when a person runs one.
    - accounts: who it runs as, where any command that account runs is worth an event.
      Debian has some of them, such as www-data, with no service installed.
    - quiet_if: files, and a line in them that has the service start programs itself.

    Args:
        services: The services from vars/services.yml.
        profiles: What the site asked for.
        present: The paths on the host, each with ``d`` for a folder or ``f``.
        accounts: The host's password file, by account.
        quiet: The services whose quiet_if line is there.
        leave_out: Services the site doesn't want.

    Returns:
        One entry for each wanted service with a file on the host.
    """
    out = []
    present = dict(sorted(present.items()))
    for name, service in services_wanted(services, profiles, leave_out).items():
        config = _found(service.get("config", ()), present)
        programs = _found(service.get("programs", ()), present)
        secrets = [
            {
                "path": path,
                "folder": present[path] == "d",
                "readers": _found(secret.get("readers", ()), present),
            }
            for secret in service.get("secrets", ())
            for path in _found([secret["path"]], present)
        ]
        tools = _found(service.get("tools", ()), present)
        uids = sorted(
            {
                int(accounts[user][1])
                for user in service.get("accounts", ())
                if user in accounts and name not in quiet
            }
            - {0}
        )
        named = [x for x in service["overlays"] if x in profiles]
        entry = {
            "name": name,
            # Named by itself, it is in every overlay it belongs to.
            "overlays": named
            if named and name not in profiles
            else service["overlays"],
            "config": [x for x in config if present[x] == "f"],
            "config_folders": [x for x in config if present[x] == "d"],
            "programs": [x for x in programs if present[x] == "f"],
            "program_folders": [x for x in programs if present[x] == "d"],
            "secrets": secrets,
            "tools": tools,
            "uids": uids,
        }
        # Secrets such as /etc/ssl/private are on hosts without the service. sshd is
        # secrets alone.
        only_secrets = not service.keys() & {"config", "programs", "tools"}
        if config or programs or tools or (only_secrets and secrets):
            out.append(entry)
    return out


def account_keys(
    services: Sequence[Mapping], others: Sequence[int] = ()
) -> dict[int, str]:
    """Return the key each account's commands log under, one an account.

    Args:
        services: What services_here returned.
        others: Account numbers the site named itself.

    Returns:
        webshell for an account a web service has, service_exec for the rest.
    """
    web = {uid for x in services if "web" in x["overlays"] for uid in x["uids"]}
    uids = [*(uid for x in services for uid in x["uids"]), *others]
    return {uid: "webshell" if uid in web else "service_exec" for uid in uids}


def conf_lines(text: str, keys: Sequence[str]) -> dict[str, str]:
    """Return the line auditd.conf has for each setting, empty where it has none.

    Of two lines for one setting it is the last, the one lineinfile changes.

    Args:
        text: The host's auditd.conf.
        keys: The settings the role changes.
    """
    lines = text.splitlines()
    return {
        key: next((x for x in reversed(lines) if re.match(rf"\s*{key}\s*=", x)), "")
        for key in keys
    }


def conf_changed(text: str, written: Mapping[str, object]) -> list[str]:
    """Return the settings auditd.conf has with another value than the role wrote."""
    now = conf_lines(text, list(written))
    return [
        key
        for key, value in written.items()
        if now[key].partition("=")[2].strip() != str(value)
    ]


class FilterModule:
    """Ansible filter plugin entry point."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Return the filters this plugin provides."""
        return {
            "label_keys": label_keys,
            "fit_syscalls": fit_syscalls,
            "paths": paths,
            "resolved": resolved,
            "split_syscalls": split_syscalls,
            "service_paths": service_paths,
            "services_wanted": services_wanted,
            "services_here": services_here,
            "account_keys": account_keys,
            "rule_dirs": rule_dirs,
            "conf_lines": conf_lines,
            "conf_changed": conf_changed,
            "unloadable": unloadable,
            "ops_agent_ports": ops_agent_ports,
            "work_directories": work_directories,
        }
