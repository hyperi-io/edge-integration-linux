"""Role inputs: which ruleset layers deploy, and which inputs fail the run.

Each case names keys the deployed ruleset must and must not carry. A key belongs
to one layer or overlay, so a wrong selection shows up as a missing or extra key.
"""

import re
from collections.abc import Mapping

import pytest

import harness

# (extra vars, keys that must appear, keys that must not)
SELECTIONS = [
    (
        {"hyperi_audit_level": "low"},
        ["root_tmp", "shocker", "setuid_set", "pam"],
        ["connect4", "chroot", "priv_ctx_exec"],
    ),
    (
        {"hyperi_audit_level": "medium"},
        ["connect4", "perm_mod", "chroot", "boot"],
        ["socket", "session_exec", "webshell"],
    ),
    (
        {"hyperi_audit_level": "high"},
        ["socket", "exclude", "session_exec"],
        ["webshell", "runtime_ignore"],
    ),
    (
        {"hyperi_audit_level": "medium", "hyperi_audit_use_cases": ["edge"]},
        ["pam", "perm_mod"],
        ["connect4", "session_exec"],
    ),
    (
        {"hyperi_audit_level": "medium", "hyperi_audit_use_cases": ["webserver"]},
        ["webshell", "webserver_ignore", "connect4"],
        [],
    ),
    (
        {"hyperi_audit_level": "low", "hyperi_audit_use_cases": ["container-host"]},
        ["runtime_ignore"],
        ["namespace"],
    ),
    (
        {"hyperi_audit_profile_override": "internet"},
        ["webshell", "perm_mod"],
        ["connect4", "session_exec"],
    ),
]

# (extra vars, a fragment of the message the run must fail with)
INVALID = [
    ({"hyperi_audit_level": "extreme"}, "hyperi_audit_level must be one of"),
    ({"hyperi_audit_level": ""}, "hyperi_audit_level must be one of"),
    ({"hyperi_audit_attack_labels": "maybe"}, "must be true, false or empty"),
    ({"hyperi_audit_compliance": "maybe"}, "hyperi_audit_compliance must be true"),
    (
        {"hyperi_audit_profile_override": "lowest"},
        "hyperi_audit_profile_override must be one of",
    ),
    (
        {"hyperi_audit_use_cases": ["database"]},
        "hyperi_audit_use_cases must be a list of",
    ),
    ({"hyperi_audit_transport": "udp"}, "hyperi_audit_transport must be one of"),
    (
        {"hyperi_audit_transport": "syslog-tls", "hyperi_audit_tls_mode": "none"},
        "hyperi_audit_tls_mode must be one of",
    ),
    (
        {"hyperi_audit_transport": "relp-tls", "hyperi_audit_tls_mode": "server"},
        "relp-tls does not support tls_mode=server",
    ),
    (
        {"hyperi_audit_transport": "syslog-tls", "hyperi_audit_tls_mode": "server"},
        "hyperi_audit_tls_ca_file must be set",
    ),
    (
        {
            "hyperi_audit_transport": "syslog-tls",
            "hyperi_audit_tls_mode": "mutual",
            "hyperi_audit_tls_ca_file": "/etc/pki/ca.pem",
            "hyperi_audit_tls_client_cert": "/etc/pki/client.pem",
        },
        "must both be set for tls_mode=mutual",
    ),
    (
        {
            "hyperi_audit_transport": "syslog-tls",
            "hyperi_audit_tls_mode": "server",
            "hyperi_audit_tls_ca_file": "relative/ca.pem",
        },
        "must be an absolute path",
    ),
    (
        {
            "hyperi_audit_transport": "syslog-tls",
            "hyperi_audit_tls_mode": "server",
            "hyperi_audit_tls_ca_file": "/etc/pki/ca.pem",
            "hyperi_audit_receiver_address": "203.0.113.9",
        },
        "hyperi_audit_tls_permitted_peer must be set",
    ),
    ({"hyperi_audit_port_audit": "0"}, "must be a TCP port"),
    ({"hyperi_audit_port_syslog": "70000"}, "must be a TCP port"),
    ({"hyperi_audit_port_syslog": "12205x"}, "must be a TCP port"),
    ({"hyperi_audit_receiver_address": "a,b"}, "must be a host name or IP address"),
    (
        {"hyperi_audit_receiver_address": "collector.example:6514"},
        "must be a host name or IP address",
    ),
    ({"hyperi_audit_receiver_address": "-r.example"}, "must be a host name or IP"),
    ({"hyperi_audit_user_watch_max": "-1"}, "must be a whole number"),
    ({"hyperi_audit_receiver_address": ""}, "receiver address is not set"),
    ({"hyperi_audit_forward": "maybe"}, "hyperi_audit_forward must be true or false"),
]


def _id(extra_vars: Mapping[str, object]) -> str:
    return "-".join(
        f"{k.removeprefix('hyperi_audit_')}={v}" for k, v in extra_vars.items()
    )


@pytest.mark.parametrize(
    ("extra_vars", "present", "absent"),
    SELECTIONS,
    ids=[_id(ev) for ev, _, _ in SELECTIONS],
)
def test_selected_layers_are_deployed(
    extra_vars: dict[str, object],
    present: list[str],
    absent: list[str],
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro, extra_vars=extra_vars)
    rules = harness.read_file(name, harness.RULES_PATH)
    keys = set(re.findall(r"-k (\S+)", rules))
    missing = [k for k in present if k not in keys]
    extra = [k for k in absent if k in keys]
    assert not missing, f"{extra_vars}: missing {missing}"
    assert not extra, f"{extra_vars}: unexpected {extra}"


def test_attack_labels_stay_as_the_host_has_them_until_a_site_chooses(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    for setting, key in (
        ({"hyperi_audit_attack_labels": False}, "root_tmp"),
        ({}, "root_tmp"),
        ({"hyperi_audit_attack_labels": True}, "T1059_root_tmp"),
        # A key with no value in a vars file.
        ({"hyperi_audit_attack_labels": None}, "T1059_root_tmp"),
        ({"hyperi_audit_attack_labels": False}, "root_tmp"),
    ):
        keeps = setting == {"hyperi_audit_attack_labels": None}
        # A dry run finds the ids too.
        for dry_run in (True, False) if keeps else (False,):
            ran = harness.converge(distro, extra_vars=setting, dry_run=dry_run)
            said = "hyperi_audit_attack_labels to true or false to choose" in ran.stdout
            assert said == keeps
        rules = harness.read_file(name, harness.RULES_PATH)
        found = set(re.findall(r"-k (\S*root_tmp)$", rules, re.MULTILINE))
        assert found == {key}, setting


def test_the_old_rules_file_decides_only_without_the_current_one(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    old = "/etc/audit/rules.d/hs-audit.rules"
    backup = "/etc/audit/rules.d/old"
    harness.converge(distro, extra_vars={"hyperi_audit_attack_labels": False})
    try:
        harness.exec_in(name, f"mkdir -p {backup}")
        for path in (old, f"{backup}/hyperi-audit.rules"):
            harness.exec_in(name, f"echo '-w /x -p wa -k T1059_old' > {path}")
        harness.converge(distro)
        rules = harness.read_file(name, harness.RULES_PATH)
        assert "-k T1059_root_tmp" not in rules
        harness.exec_in(name, f"rm {harness.RULES_PATH}")
        harness.converge(distro)
        rules = harness.read_file(name, harness.RULES_PATH)
        assert "-k T1059_root_tmp" in rules
    finally:
        harness.exec_in(name, f"rm -rf {old} {backup} {harness.RULES_PATH}")


@pytest.mark.parametrize(
    ("distribution", "release_file", "release"),
    [
        ("CentOS", "redhat-release", "CentOS release 6.10 (Final)"),
        ("RedHat", "redhat-release", "Red Hat Enterprise Linux Server release 6.10"),
        ("OracleLinux", "oracle-release", "Oracle Linux Server release 6.10"),
        ("Scientific", "redhat-release", "Scientific Linux release 6.10 (Carbon)"),
    ],
)
def test_rhel_6_stops_the_run_before_it_changes_anything(
    representative: tuple[Mapping, str],
    distribution: str,
    release_file: str,
    release: str,
) -> None:
    distro, name = representative
    ours = f"{harness.RULES_PATH} {harness.FORWARDER_PATH}"
    script = f"""rm -f {ours}
    cp -L /etc/os-release /tmp/os-release && rm /etc/os-release
    printf 'ID="rhel"\\nNAME="el6"\\nVERSION_ID="6.10"\\n' > /etc/os-release
    echo '{release}' > /etc/{release_file}"""
    assert harness.exec_in(name, script).returncode == 0
    try:
        ran = harness.converge(distro, check=False)
        assert ran.returncode != 0
        said = " ".join(ran.stdout.split())
        wanted = f"7 and later, and this host runs {distribution} 6.10"
        assert wanted in said, said[-3000:]
        assert ran.stdout.count("TASK [hyperi_audit : ") == 1
        assert not harness.exec_in(name, f"ls {ours}").stdout
    finally:
        undo = f"mv /tmp/os-release /etc/os-release && rm /etc/{release_file}"
        harness.exec_in(name, undo)


def test_an_old_rsyslog_stops_the_run_before_any_config(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    ours = f"{harness.RULES_PATH} {harness.FORWARDER_PATH}"
    # Both PATH and sudo's secure_path have this ahead of the real one here.
    stub = "/usr/local/sbin/rsyslogd"
    script = f"""rm -f {ours}
    printf '#!/bin/sh\\necho rsyslogd 6.6.0, compiled with:\\n' > {stub}
    chmod +x {stub}"""
    assert harness.exec_in(name, script).returncode == 0
    try:
        ran = harness.converge(distro, check=False)
        assert ran.returncode != 0
        said = " ".join(ran.stdout.split())
        assert "7 or later, and this host has 6.6.0" in said, said[-3000:]
        assert "TASK [hyperi_audit : Create the rsyslog drop-in" not in ran.stdout
        assert not harness.exec_in(name, f"ls {ours}").stdout
    finally:
        harness.exec_in(name, f"rm {stub}")


def test_legacy_variable_still_names_the_receiver(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro, extra_vars={"collector_address": "legacy-receiver"})
    assert "legacy-receiver" in harness.read_file(name, harness.FORWARDER_PATH)


def test_forward_off_keeps_the_rules_and_removes_the_forwarder(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro)
    harness.read_file(name, harness.FORWARDER_PATH)
    harness.converge(
        distro,
        extra_vars={
            "hyperi_audit_forward": False,
            "hyperi_audit_receiver_address": "",
            "hyperi_audit_transport": "relp",
        },
    )
    assert harness.exec_in(name, "dpkg -s rsyslog-relp").returncode != 0
    left = harness.exec_in(name, f"test -e {harness.FORWARDER_PATH}")
    assert left.returncode != 0, "the forwarder drop-in is still there"
    rules = harness.read_file(name, harness.RULES_PATH)
    assert re.search(r"-k pam$", rules, re.MULTILINE)


@pytest.mark.parametrize(
    ("extra_vars", "message"), INVALID, ids=[_id(ev) for ev, _ in INVALID]
)
def test_invalid_input_fails_the_run(
    extra_vars: dict[str, object],
    message: str,
    representative: tuple[Mapping, str],
) -> None:
    distro, _ = representative
    result = harness.converge(distro, extra_vars=extra_vars, check=False)
    assert result.returncode != 0, f"run with {extra_vars} succeeded"
    assert message in result.stdout, result.stdout[-3000:]
