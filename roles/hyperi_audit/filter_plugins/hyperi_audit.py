"""Fit a rendered audit ruleset to the host it will load on."""

import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath

_SYSCALL = re.compile(r" -S (\S+)")
_EXEC_PATH = re.compile(r"(-w |-F path=)(\S+)")
_PATH_FIELD = re.compile(r"(?:^-w |-F (?:path|dir|exe)=)(\S+)")
_KEY = re.compile(r"\s+-k (\S+)")
_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?_")

# Keys that would share one name without their id, and mean different things.
_PLAIN_KEYS = {
    "T1098_account": "chage",
    "T1136_account": "account_tools",
    "T1003.007_process_vm": "process_vm_read",
    "T1055_process_vm": "process_vm_write",
    "T1033_recon": "recon_user",
    "T1046_recon": "recon_scan",
    "T1049_recon": "recon_network",
    "T1082_recon": "recon_host",
    "T1135_recon": "recon_shares",
    "T1518.001_recon": "recon_security",
    "T1547_sysctl": "sysctl_config",
    "T1685_sysctl": "sysctl_exec",
}


def _rejoin(lines: Sequence[str], text: str) -> str:
    """Join lines, ending as the text they came from does."""
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _is_exec_rule(line: str) -> bool:
    return " -p x" in line or "-F perm=x" in line


def plain_key(key: str) -> str:
    """Return a key's name without its ATT&CK id."""
    return _PLAIN_KEYS.get(key) or _ATTACK_ID.sub("", key)


def name_keys(text: str, labels: bool) -> str:
    """Name each rule's keys, with or without their ATT&CK ids.

    Without ids a rule keeps one name of ours, its first, and any key of SigmaHQ's.
    The kernel logs a rule's keys as text only where there is one.

    Args:
        text: The rendered ruleset, its keys with their ids.
        labels: Whether the keys keep their ids.

    Returns:
        The ruleset with its keys named.
    """
    if labels:
        return text
    out = []
    for line in text.splitlines():
        keys = _KEY.findall(line) if line.startswith(("-a ", "-w ")) else []
        labelled = [key for key in keys if _ATTACK_ID.match(key)]
        if labelled:
            kept = [key for key in keys if key == labelled[0] or key not in labelled]
            names = dict.fromkeys(plain_key(key) for key in kept)
            line = _KEY.sub("", line) + "".join(f" -k {name}" for name in names)
        out.append(line)
    return _rejoin(out, text)


def fit_syscalls(
    text: str,
    tables: Mapping[str, Sequence[str]],
    links: Mapping[str, str] | None = None,
) -> str:
    """Drop the ``-S`` names the host lacks and point exec rules at real files.

    auditctl rejects a whole rule over one unknown syscall name. arm64 has no
    unlink, open or rename, only their *at forms, and older audit releases
    lack newer names. A rule left with no syscall becomes a comment. An exec
    watch on a symlink never fires, so its path becomes the link's target.

    Args:
        text: The rendered ruleset.
        tables: Syscall names per arch, keyed ``b64`` and ``b32``, from
            ``ausyscall --dump``. An empty or missing table leaves its rules
            as written.
        links: Exec-watched paths that are symlinks, mapped to their targets.

    Returns:
        The ruleset as auditctl on this host will load it.
    """
    out = []
    seen: set[str] = set()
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
        if links and _is_exec_rule(line):
            line = _EXEC_PATH.sub(
                lambda m: m.group(1) + links.get(m.group(2), m.group(2)), line
            )
            # Two links to one binary (insmod and rmmod to kmod) make the same
            # rule, which auditctl rejects as already loaded.
            rule = " ".join(line.split())
            if rule in seen:
                continue
            seen.add(rule)
        out.append(line)
    return _rejoin(out, text)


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


def split_syscalls(text: str, portable: Sequence[str]) -> str:
    """Give each syscall a host may lack a rule line of its own.

    For a ruleset that has to load on any host: under ``-i`` auditctl then
    skips only the line naming a syscall that host lacks. Every rule line
    costs each syscall a mask check, so names every host knows stay together.

    Args:
        text: The rendered ruleset.
        portable: Syscall names every supported auditctl knows on every arch.

    Returns:
        The ruleset with each non-portable syscall on its own line.
    """
    keep = set(portable)
    out = []
    for line in text.splitlines():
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


def unloadable(text: str, present: Sequence[str], selinux: bool) -> list[str]:
    """Return the rules this host can't hold, each with why.

    The kernel refuses a path rule whose directory is missing, an SELinux
    field without SELinux, and an exact repeat of a rule it holds.

    Args:
        text: A ruleset, such as the merged /etc/audit/audit.rules.
        present: The directories that exist on the host.
        selinux: Whether the host runs SELinux.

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
        elif needed is not None and needed not in have:
            out.append(f"{rule} (no {needed})")
        seen.add(normal)
    return out


class FilterModule:
    """Ansible filter plugin entry point."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Return the filters this plugin provides."""
        return {
            "hyperi_audit_name_keys": name_keys,
            "hyperi_audit_fit_syscalls": fit_syscalls,
            "hyperi_audit_exec_paths": exec_paths,
            "hyperi_audit_split_syscalls": split_syscalls,
            "hyperi_audit_rule_dirs": rule_dirs,
            "hyperi_audit_unloadable": unloadable,
        }
