"""The committed reference rulesets in rules/ and the pages made with them are current.

test_combinations.py checks that a heavier level logs all a lighter one does.
"""

import hashlib
import re
import sys
from pathlib import Path

import pytest

import harness
import ruleset

sys.path.insert(0, str(harness.HERE.parent / "scripts"))

import render_docs
import render_services

RULES = harness.HERE.parent / "rules"
PROFILES = ("low", "medium", "high")
# The same files with ATT&CK ids in their keys.
LABELLED = "attack-labels/"
ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?_")
# The keys whose rules also have one of SigmaHQ's, which its rules match whole.
SIGMA = {
    "network_connect_4": "connect4",
    "susp_activity": "base64 curl ftp nc ncat rat recon_network recon_scan scp sftp "
    "sniff socat ssh wget",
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
    return re.findall(r"(?:-k |-F key=)(\S+)", rule)


def test_the_services_and_the_coverage_page_are_current() -> None:
    fix = "run scripts/regenerate-shared.sh"
    services = render_services.OUT.read_text(encoding="utf-8")
    assert render_services.render() == services, fix
    page = render_docs.PAGE.read_text(encoding="utf-8")
    assert render_docs.coverage_page() == page, fix
    configuration = render_docs.CONFIGURATION.read_text(encoding="utf-8")
    assert render_docs.overlay_table() in configuration, fix


def test_a_renamed_field_in_the_shared_list_stops_the_render() -> None:
    row = {"id": "x", "overlays": [], "on": {"linux": {"starts_if": {}}}}
    with pytest.raises(ValueError, match="starts_if"):
        render_services.service(row)


@pytest.mark.parametrize(
    ("exceptions", "said"),
    [
        ({"ngnix": {"set": {}}}, "ngnix"),
        ({"nginx": {"set": {"acounts": []}}}, "acounts"),
        ({"nginx": {"set": {}, "wyh": ""}}, "wyh"),
    ],
)
def test_a_misspelled_exception_stops_the_render(exceptions: dict, said: str) -> None:
    with pytest.raises(ValueError, match=said):
        render_services.services(render_services.read("services"), exceptions)


def test_an_exception_for_no_overlay_stops_the_render() -> None:
    with pytest.raises(ValueError, match="tls-chek"):
        render_services.overlays(render_services.read("labels"), {"tls-chek": ""})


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
    made, kept = (
        {str(x.relative_to(top)): x.read_text(encoding="utf-8") for x in found}
        for top, found in ((x, x.rglob("*.rules")) for x in (tmp_path, RULES))
    )
    names = made.keys() | kept.keys()
    stale = sorted(x for x in names if made.get(x) != kept.get(x))
    assert not stale, (
        f"rules/ is stale for {stale}: run "
        "`cd test && uv run ansible-playbook render_reference.yml` and commit"
    )


@pytest.mark.parametrize("profile", PROFILES)
def test_the_render_without_ansible_is_the_same(profile: str) -> None:
    names = (harness.HERE / "portable-syscalls.txt").read_text(encoding="utf-8")
    portable = [x for x in names.splitlines() if not x.startswith("#")]
    text = ruleset.filters.split_syscalls(
        ruleset.render([profile], lsm="both"), portable
    )
    assert rule_lines(text) == rule_lines(committed(profile))


def test_every_rule_is_keyed() -> None:
    for profile in PROFILES:
        for line in rule_lines(committed(profile)):
            if line.startswith(("-a always,exclude", "-a never,user")):
                assert " -k " not in line, (
                    f"{profile}: auditctl rejects the key: {line}"
                )
            elif line.startswith(("-a ", "-w ")):
                assert " -k " in line or "key=" in line, f"{profile}: no key: {line}"


@pytest.mark.parametrize("profile", PROFILES)
def test_the_two_forms_differ_in_their_ids_alone(profile: str) -> None:
    plain, labelled = (rule_lines(committed(profile, f)) for f in ("", LABELLED))
    assert plain != labelled
    assert not [rule for rule in plain if ATTACK_ID.search(rule)]
    assert [ATTACK_ID.sub("", rule) for rule in labelled] == plain
    for rule in labelled:
        # The kernel holds a rule's keys as one string of at most 256 bytes.
        assert len("\x01".join(keys_of(rule)).encode()) <= 256, rule


def test_each_sigma_key_is_on_its_rules() -> None:
    pairs = [keys_of(rule) for rule in rule_lines(committed("high"))]
    for sigma, ours in SIGMA.items():
        beside = {keys[0] for keys in pairs if sigma in keys}
        assert beside == set(ours.split()), sigma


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
