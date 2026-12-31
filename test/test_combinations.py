"""Profiles add up: any mix, in any order, logs what each one logs by itself."""

import functools
import itertools

import pytest

import ruleset

KNOWN = ruleset.variables()
PROFILES = [*KNOWN["hyperi_audit_levels"], *KNOWN["hyperi_audit_overlays"]]
# Calls that are both things, where the event is logged under the second key.
TIES = {
    ("admin_exec", "setuid_exec"),
    # The same rule in two profiles, which keeps the key that says more.
    ("privileged", "account_tools"),
    ("privileged", "chage"),
    ("privileged", "cron"),
    ("privileged", "selinux"),
    ("service_exec", "webshell"),
    # What cron starts, which the compliance overlay names.
    *((f"{key}_exec", "cron") for key in ("admin", "root", "session", "priv_ctx")),
    *((f"{key}_exec", "cron") for key in ("setuid", "setgid")),
    # A program opening a key of its own to read and write.
    ("etc_write", "secret_own"),
    ("root_ssh", "cred_own"),
}
# A home with every login file in it, so each rule that needs one is there.
HOME = ruleset.homes("/home/u")


@functools.cache
def render(*profiles: str, lsm: str = "apparmor", containers: bool = False) -> str:
    """Render a mix of profiles for a host with one login account."""
    extra = HOME | {"hyperi_audit_containers": containers}
    return ruleset.render(profiles, lsm=lsm, extra=extra)


def alone(name: str, lsm: str) -> str:
    """Render one profile, an overlay with the lightest level under it."""
    level = [] if name in KNOWN["hyperi_audit_levels"] else ["low"]
    return render(*level, name, lsm=lsm)


@pytest.mark.parametrize("lsm", ["apparmor", "selinux"])
@pytest.mark.parametrize(
    "mix",
    [*itertools.combinations(PROFILES, 2), tuple(PROFILES)],
    ids="+".join,
)
def test_a_mix_logs_what_each_profile_logs_alone(
    mix: tuple[str, ...], lsm: str
) -> None:
    together = render(*mix, lsm=lsm)
    lost = [
        f"{name}: {clash}"
        for name in mix
        for clash in ruleset.clashes(alone(name, lsm), together, TIES)
    ]
    assert not lost, "\n".join(lost)


def test_a_build_runner_logs_every_read_of_a_login() -> None:
    assert "-k cred_own" in render("low")
    assert "-k cred_own" not in render("high", "build")


def test_no_mix_drops_a_record_type_a_profile_keeps() -> None:
    def dropped(*profiles: str) -> set[str]:
        return {x for x in render(*profiles).splitlines() if "always,exclude" in x}

    for pair in itertools.combinations(PROFILES, 2):
        for one in pair:
            assert dropped(*pair) <= dropped(one), pair


@pytest.mark.parametrize("service", KNOWN["hyperi_audit_services"])
def test_a_service_named_by_itself_adds_to_the_rest(service: str) -> None:
    together = render("high", "compliance", service)
    lost = ruleset.clashes(render("low", service), together, TIES)
    lost += ruleset.clashes(render("high", "compliance"), together, TIES)
    assert not lost, "\n".join(lost)


@pytest.mark.parametrize("lsm", ["apparmor", "selinux"])
@pytest.mark.parametrize("level", KNOWN["hyperi_audit_levels"])
def test_commands_in_containers_only_add(level: str, lsm: str) -> None:
    """What runs in one logs under one key, whatever a host's rules say of it."""
    host = {"admin_exec", "root_exec", "session_exec", "setuid_exec", "setgid_exec"}
    host |= {"priv_ctx_exec", "root_home", "root_localbin", "root_opt"}
    ties = {(key, "container_exec") for key in host}
    together = render(level, lsm=lsm, containers=True)
    assert not ruleset.clashes(render(level, lsm=lsm), together, ties)


@pytest.mark.parametrize("lsm", ["apparmor", "selinux"])
def test_only_a_level_gives_a_rule_two_keys(lsm: str) -> None:
    """Two keys arrive as hex, so a search for the level's key would find nothing."""

    def pairs(*profiles: str) -> set[frozenset[str]]:
        rules = ruleset.parse(render(*profiles, lsm=lsm))
        return {rule.keys for rule in rules if len(rule.keys) > 1}

    assert pairs(*PROFILES, *KNOWN["hyperi_audit_services"]) == pairs("high")


def test_the_order_and_repeats_change_nothing() -> None:
    first = render(*PROFILES)
    assert render(*reversed(PROFILES)) == first
    assert render(*PROFILES, *PROFILES) == first


def test_the_highest_level_wins_and_none_is_medium() -> None:
    assert render("low", "high", "medium") == render("high")
    assert render() == render("medium")


@pytest.mark.parametrize("lsm", ["apparmor", "selinux"])
@pytest.mark.parametrize("profiles", [*((p,) for p in PROFILES), tuple(PROFILES)])
def test_no_rule_is_written_twice(profiles: tuple[str, ...], lsm: str) -> None:
    """A second copy stops the load there, and the rules after it are missing."""
    lines = [rule.line for rule in ruleset.parse(render(*profiles, lsm=lsm))]
    assert sorted(lines) == sorted(set(lines))


WATCH = "-w /etc/x -p wa -k mine"


@pytest.mark.parametrize(
    ("before", "expected"),
    [
        ("-a never,exit -F dir=/etc -F perm=wa -k off", "muted"),
        ("-a always,exit -F arch=b64 -F dir=/etc -F perm=wa -k wide", "key taken"),
        ("-a always,exit -F path=/etc/x -F perm=wa -k both -k mine", ""),
        ("-a never,exit -F path=/etc/y -F perm=wa -k off", ""),
        ("-a never,exit -F path=/etc/x -F perm=x -k off", ""),
        ("-a never,exit -F arch=b64 -S mount -k off", ""),
        ("-a never,exit -F arch=b64 -S unlink -k off", "muted"),
    ],
    ids=["mute", "wide-first", "both-keys", "other-file", "perm", "call", "delete"],
)
def test_a_rule_in_front_of_another_is_found(before: str, expected: str) -> None:
    found = ruleset.clashes(WATCH, f"{before}\n{WATCH}")
    assert [x.split(":")[0] for x in found] == ([expected] if expected else [])


def test_a_rule_that_went_missing_is_found() -> None:
    assert ruleset.clashes(WATCH, "-e 2") == [
        "missing: -a always,exit -F path=/etc/x -F perm=wa -k mine"
    ]


WIDE = "-a always,exit -F dir=/etc -F perm=wa -k mine"


@pytest.mark.parametrize(
    ("together", "expected"),
    [
        (WIDE, ""),
        (WIDE.replace("perm=wa", "perm=aw"), ""),
        (f"{WIDE} -F uid=0", "missing"),
        (f"{WIDE} -F arch=b64", "missing"),
        (f"-a never,exit -F path=/etc/x -F perm=wa -k off\n{WIDE}", "missing"),
        ("-a always,exit -F arch=b64 -S mount -k mine", "missing"),
    ],
    ids=["wider", "letters", "one-account", "one-arch", "muted", "other-calls"],
)
def test_a_wider_rule_stands_in_only_where_it_logs_as_much(
    together: str, expected: str
) -> None:
    found = ruleset.clashes(WATCH, together)
    assert [x.split(":")[0] for x in found] == ([expected] if expected else [])


def test_a_mute_moved_in_front_of_a_rule_is_found() -> None:
    mute = "-a never,exit -F path=/etc/x -F perm=wa -F auid=1000 -k off"
    assert ruleset.clashes(f"{WATCH}\n{mute}", f"{WATCH}\n{mute}") == []
    (found,) = ruleset.clashes(f"{WATCH}\n{mute}", f"{mute}\n{WATCH}")
    assert found.startswith("muted: ")
    # The same where a wider rule has taken the watch's place.
    wider = "-a always,exit -F dir=/etc -F perm=wa -k mine"
    assert ruleset.clashes(f"{WATCH}\n{mute}", f"{wider}\n{mute}") == []
    (found,) = ruleset.clashes(f"{WATCH}\n{mute}", f"{mute}\n{wider}")
    assert found.startswith("missing: ")
    # The same where the watch's key may change to another.
    renamed, ties = WATCH.replace("mine", "theirs"), [("mine", "theirs")]
    assert ruleset.clashes(f"{WATCH}\n{mute}", f"{renamed}\n{mute}", ties) == []
    (found,) = ruleset.clashes(f"{WATCH}\n{mute}", f"{mute}\n{renamed}", ties)
    assert found.startswith("muted: ")
    other = "-a always,exit -F dir=/etc -F perm=wa -k other"
    (found,) = ruleset.clashes(WATCH, f"{other}\n{renamed}", ties)
    assert found.startswith("key taken: ")
