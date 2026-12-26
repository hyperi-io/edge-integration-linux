"""The role's filters that explain a shortfall in the rules the kernel holds."""

import importlib.util
from pathlib import Path

import pytest

_PLUGIN = (
    Path(__file__).resolve().parent.parent
    / "roles/hyperi_audit/filter_plugins/hyperi_audit.py"
)
_spec = importlib.util.spec_from_file_location("hyperi_audit_filters", _PLUGIN)
assert _spec is not None
assert _spec.loader is not None
filters = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(filters)

SUDO = "-w /etc/sudoers -p wa -k sudo"
NET = "-w /etc/sysconfig/network -p wa -k net"
SNAP = "-a always,exit -F dir=/var/lib/snapd -k snap"
SEMANAGE = "-a always,exit -F path=/usr/sbin/semanage -F perm=x -k se"
SELINUX = "-a always,exit -S execve -F subj_type=x_t -k sel"
REPEAT = "-w /etc/sudoers   -p wa -k sudo"
RULES = "\n".join(
    [
        "-b 8192",
        "# -w /etc/commented -p wa -k nope",
        SUDO,
        NET,
        SNAP,
        SEMANAGE,
        SELINUX,
        "-a always,exit -F arch=b64 -S mount -k mount",
        REPEAT,
        "-e 2",
    ]
)


@pytest.mark.parametrize(
    ("keys", "plain"),
    [
        ("-k T1059_root_tmp", "-k root_tmp"),
        ("-k T1548.001_setuid_set", "-k setuid_set"),
        ("-k T1685_logging -k T1562.006_logging", "-k logging"),
        ("-k T1685.004_audittools -k audittools", "-k audittools"),
        ("-k T1105_curl -k susp_activity", "-k curl -k susp_activity"),
        ("-k T1087.001_localuser -k T1098_account", "-k localuser"),
        (
            "-k T1040_sniff -k T1049_recon -k susp_activity",
            "-k sniff -k susp_activity",
        ),
        ("-k T1098_account", "-k account_files"),
        ("-k exclude_locklvm", "-k exclude_locklvm"),
        ("-F key=32bit-abi", "-F key=32bit-abi"),
    ],
)
def test_a_key_loses_its_attack_id_with_labels_off(keys: str, plain: str) -> None:
    text = f"# -w /x -k T1059_comment\n-w /etc/x -p wa {keys}\n-e 2\n"
    named = f"# -w /x -k T1059_comment\n-w /etc/x -p wa {plain}\n-e 2\n"
    assert filters.name_keys(text, labels=False) == named
    assert filters.name_keys(text, labels=True) == text


def test_rule_dirs_lists_each_needed_directory_once_in_order() -> None:
    assert filters.rule_dirs(RULES) == [
        "/etc",
        "/etc/sysconfig",
        "/var/lib/snapd",
        "/usr/sbin",
    ]


@pytest.mark.parametrize(
    ("present", "selinux", "expected"),
    [
        (
            ["/etc", "/etc/sysconfig", "/var/lib/snapd", "/usr/sbin"],
            True,
            [f"{REPEAT} (repeats an earlier rule)"],
        ),
        (
            ["/etc", "/usr/sbin"],
            False,
            [
                f"{NET} (no /etc/sysconfig)",
                f"{SNAP} (no /var/lib/snapd)",
                f"{SELINUX} (no SELinux)",
                f"{REPEAT} (repeats an earlier rule)",
            ],
        ),
        (
            [],
            True,
            [
                f"{SUDO} (no /etc)",
                f"{NET} (no /etc/sysconfig)",
                f"{SNAP} (no /var/lib/snapd)",
                f"{SEMANAGE} (no /usr/sbin)",
                f"{REPEAT} (repeats an earlier rule)",
            ],
        ),
    ],
    ids=["all-present", "debian-like", "nothing-present"],
)
def test_unloadable_names_each_rule_the_host_cannot_hold(
    present: list[str], selinux: bool, expected: list[str]
) -> None:
    assert filters.unloadable(RULES, present, selinux) == expected


@pytest.mark.parametrize(
    "text",
    ["", "-b 8192\n-e 2", "# only comments\n", "-a always,exit -S mount -k m"],
    ids=["empty", "control-lines", "comments", "no-paths"],
)
def test_rulesets_without_path_rules_need_nothing(text: str) -> None:
    assert filters.rule_dirs(text) == []
    assert filters.unloadable(text, [], selinux=False) == []
