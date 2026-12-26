"""The committed reference rulesets in rules/: current, and each level a superset.

Each heavier level must hold every rule of the lighter one, so a rule added to
low reaches medium and high mechanically. SUPERSEDED names the few lower-level
rules a heavier level replaces with a broader one.
"""

import hashlib
import re
from collections import defaultdict
from pathlib import Path

import pytest

import harness

RULES = harness.HERE.parent / "rules"
PROFILES = ("low", "medium", "high", "internet")
# The same files with ATT&CK ids in their keys.
LABELLED = "attack-labels/"
ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?_")


def _systemd_dir(path: str) -> str:
    return f"-a always,exit -F arch=b64 -F perm=wa -F dir={path} -k systemd"


def _ptrace(a0: str = "") -> str:
    request = f" -F a0={a0}" if a0 else ""
    return f"-a always,exit -F arch=b64 -S ptrace{request} -k ptrace"


# lighter-level rule -> the heavier-level rule that covers it (None: dropped).
SUPERSEDED = {
    # low drops CWD records to save volume. medium and up keep them.
    "-a always,exclude -F msgtype=CWD": None,
    # low watches the unit and generator dirs, medium their parents.
    _systemd_dir("/etc/systemd/system"): _systemd_dir("/etc/systemd"),
    _systemd_dir("/etc/systemd/system-generators"): _systemd_dir("/etc/systemd"),
    _systemd_dir("/usr/lib/systemd/system"): _systemd_dir("/usr/lib/systemd"),
    _systemd_dir("/usr/local/lib/systemd/system-generators"): _systemd_dir(
        "/usr/local/lib/systemd"
    ),
    # low logs the three ptrace write requests, medium every ptrace.
    _ptrace("0x4"): _ptrace(),
    _ptrace("0x5"): _ptrace(),
    _ptrace("0x6"): _ptrace(),
}


def rule_lines(text: str) -> list[str]:
    """Return the rule and control lines, comments and blanks dropped."""
    return [x for x in text.splitlines() if x and not x.startswith("#")]


def file_name(profile: str, folder: str = "") -> str:
    """Return a reference file's path under rules/."""
    return f"{folder}hyperi-audit-{profile}.rules"


def committed(profile: str, folder: str = "") -> str:
    """Return the committed reference ruleset for a profile."""
    return (RULES / file_name(profile, folder)).read_text(encoding="utf-8")


def keys_of(rule: str) -> list[str]:
    """Return a rule's keys in order."""
    return re.findall(r"-k (\S+)", rule)


def test_reference_files_are_current(tmp_path: Path) -> None:
    harness.run(
        [
            "ansible-playbook",
            "render_reference.yml",
            "-e",
            f"out_dir={tmp_path}",
        ],
        cwd=harness.HERE,
        env=harness.ansible_env(),
    )
    stale = [
        file_name(p, folder)
        for p in PROFILES
        for folder in ("", LABELLED)
        if (tmp_path / file_name(p, folder)).read_text(encoding="utf-8")
        != committed(p, folder)
    ]
    assert not stale, (
        f"rules/ is stale for {stale}: run "
        "`cd test && uv run ansible-playbook render_reference.yml` and commit"
    )


@pytest.mark.parametrize(
    ("lighter", "heavier"), [("low", "medium"), ("medium", "high")]
)
def test_heavier_level_holds_the_lighter_one(lighter: str, heavier: str) -> None:
    heavy = set(rule_lines(committed(heavier)))
    missing = []
    for line in rule_lines(committed(lighter)):
        if line in heavy or not line.startswith(("-a ", "-w ")):
            continue
        if line in SUPERSEDED and (
            SUPERSEDED[line] is None or SUPERSEDED[line] in heavy
        ):
            continue
        missing.append(line)
    assert not missing, f"{heavier} lacks these {lighter} rules:\n" + "\n".join(missing)


def test_internet_is_medium_with_its_overlays() -> None:
    internet = set(rule_lines(committed("internet")))
    dropped = [
        x
        for x in rule_lines(committed("medium"))
        if x not in internet and "-S connect" not in x
    ]
    assert not dropped, "internet lacks medium rules:\n" + "\n".join(dropped)


def test_every_rule_is_keyed() -> None:
    for profile in PROFILES:
        for line in rule_lines(committed(profile)):
            if line.startswith("-a always,exclude"):
                assert " -k " not in line, f"{profile}: exclude with a key: {line}"
            elif line.startswith(("-a ", "-w ")):
                assert " -k " in line or "key=" in line, f"{profile}: no key: {line}"


@pytest.mark.parametrize("profile", PROFILES)
def test_the_two_forms_differ_in_their_keys_alone(profile: str) -> None:
    plain, labelled = (rule_lines(committed(profile, f)) for f in ("", LABELLED))
    assert not [rule for rule in plain if ATTACK_ID.search(rule)]
    assert [x.partition(" -k ")[0].split() for x in plain] == [
        x.partition(" -k ")[0].split() for x in labelled
    ]
    assert len(set(plain)) == len(set(labelled))


def test_a_plain_name_means_one_thing() -> None:
    """Two ids share a plain name only where one rule has both.

    That is an id MITRE retired beside its replacement.
    """
    together, names = defaultdict(set), defaultdict(set)
    for profile in PROFILES:
        plain, labelled = (rule_lines(committed(profile, f)) for f in ("", LABELLED))
        for name, label in zip(plain, labelled, strict=True):
            keys = keys_of(label)
            for key in keys:
                together[key] |= set(keys)
            if keys:
                names[keys_of(name)[0]].add(keys[0])
    for name, keys in names.items():
        first, *others = sorted(keys)
        assert set(others) <= together[first], f"{name} is {sorted(keys)}"


def test_files_end_locked() -> None:
    for profile in PROFILES:
        assert rule_lines(committed(profile))[-1] == "-e 2", profile


# The "agents are a last resort" banner is the same text in edge-integration-windows,
# edge-integration-linux, edge-integration-macos and hyperi-agent. Change all four
# together and update this.
BANNER_SHA256 = "486b261e72bdfd72d859bdc5f08e7fae5d18666732f9f1bd7708e5c34ac3be41"


def test_readme_banner_matches_the_other_repos() -> None:
    lines = (
        (Path(__file__).parent.parent / "README.md")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    start = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("> **Agents are a last resort.**")
    )
    block = []
    for line in lines[start:]:
        if not line.startswith(">"):
            break
        block.append(line)
    digest = hashlib.sha256(("\n".join(block) + "\n").encode("utf-8")).hexdigest()
    assert digest == BANNER_SHA256
