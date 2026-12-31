"""docs/data/coverage.json says which keys show each goal: the rules have them there."""

import json
import sys
from pathlib import Path

import pytest

import ruleset

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import render_docs

REPO = Path(__file__).resolve().parent.parent
GOALS = json.loads((REPO / "docs/data/coverage.json").read_text(encoding="utf-8"))
GOALS = GOALS["goals"]
SHARED = json.loads(
    (REPO / "shared/rules/profiles/goals.json").read_text(encoding="utf-8")
)
# The profiles hyperi-agent says show each goal on Linux.
BY = {
    row["id"]: row["on"]["linux"]["by"]
    for row in SHARED["goals"]
    if "linux" in row["on"]
}
KNOWN = ruleset.variables()
LEVELS = KNOWN["hyperi_audit_levels"]
SERVICE_OVERLAYS = {
    overlay
    for service in KNOWN["hyperi_audit_services"].values()
    for overlay in service["overlays"]
}
RECORDS = {
    *("CONFIG_CHANGE", "DAEMON_END", "DAEMON_START", "SYSTEM_BOOT", "SYSTEM_SHUTDOWN"),
    *("USER_AUTH", "USER_LOGIN", "USER_START"),
}
HOME = ruleset.homes("/home/u")
EVERYTHING = ("high", *KNOWN["hyperi_audit_overlays"])
# low has these for fewer files.
MORE_FILES = ({"cred_read"}, {"shellprofile"})


def keys(*profiles: str, lsm: str) -> set[str]:
    """Return every key a mix of profiles can log."""
    rules = ruleset.parse(ruleset.render(profiles, lsm=lsm, extra=HOME))
    return {key for rule in rules if not rule.never for key in rule.keys}


def excluded(*profiles: str) -> set[str]:
    """Return the record types a mix of profiles throws away."""
    rules = ruleset.render(profiles).splitlines()
    return {x.rsplit("=", 1)[1] for x in rules if x.startswith("-a always,exclude")}


def test_every_goal_linux_has_is_there() -> None:
    assert set(GOALS) == set(BY)


def test_no_rule_throws_a_record_away_that_shows_a_goal() -> None:
    used = {x for row in GOALS.values() for x in row.get("records", ())}
    assert used == RECORDS
    for profiles in (*((x,) for x in LEVELS), EVERYTHING):
        assert not used & excluded(*profiles), profiles


def test_each_key_the_page_takes_from_the_shared_labels_is_a_rule_here() -> None:
    extra = HOME | {"hyperi_audit_containers": True}
    rules = ruleset.parse(ruleset.render(EVERYTHING, lsm="both", extra=extra))
    held = {key for rule in rules if not rule.never for key in rule.keys}
    assert {x for named in render_docs.shared_keys().values() for x in named} <= held


@pytest.mark.parametrize("lsm", ["apparmor", "selinux"])
@pytest.mark.parametrize("goal", GOALS)
def test_each_profile_named_has_the_keys_and_no_lighter_level_does(
    goal: str, lsm: str
) -> None:
    row = GOALS[goal]
    wanted = set(row.get("keys", ()))
    if not wanted:
        assert row.get("records") or row.get("syslog") or row["differs"]
        return
    assert set(row.get("by", ())) <= set(BY[goal])
    for profile in BY[goal]:
        wanted = set(row.get("by", {}).get(profile, row["keys"]))
        if profile in LEVELS:
            assert wanted <= keys(profile, lsm=lsm), profile
            lighter = LEVELS[: LEVELS.index(profile)]
            found = [level for level in lighter if wanted <= keys(level, lsm=lsm)]
            assert not found or wanted in MORE_FILES
        elif profile == "every-service":
            has = {x for x in SERVICE_OVERLAYS if wanted <= keys("low", x, lsm=lsm)}
            assert has == SERVICE_OVERLAYS - set(row.get("not", ()))
        else:
            assert wanted <= keys("low", profile, lsm=lsm), profile
            assert not wanted <= keys("low", lsm=lsm) or wanted in MORE_FILES
