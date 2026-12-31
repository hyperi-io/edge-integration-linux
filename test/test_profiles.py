"""Role inputs: which ruleset layers deploy, and which inputs fail the run.

Each case names keys the deployed ruleset must and must not carry. A key belongs
to one layer or overlay, so a wrong selection shows up as a missing or extra key.
"""

import json
import re
from collections.abc import Mapping
from pathlib import Path

import pytest

import harness

# (extra vars, keys that must appear, keys that must not)
SELECTIONS = [
    (
        {"hyperi_linux_profiles": ["low"]},
        ["root_tmp", "service_shell", "etc_write", "ssh_binary"],
        ["admin_exec", "chroot", "perm_mod"],
    ),
    (
        {},
        ["admin_exec", "root_exec", "chroot", "boot"],
        ["perm_mod", "connect4", "session_exec", "webshell", "exclude"],
    ),
    (
        {"hyperi_linux_profiles": ["high", "low"]},
        ["perm_mod", "connect4", "session_exec", "service_shell"],
        ["webshell", "exclude"],
    ),
    # The image has the folder for private keys and no web server.
    (
        {"hyperi_linux_profiles": ["web"]},
        ["admin_exec"],
        ["webshell", "service_secret", "session_exec"],
    ),
    (
        {"hyperi_linux_automation_users": ["daemon"]},
        ["automation_ignore", "admin_exec"],
        [],
    ),
    (
        {
            "hyperi_linux_service_accounts": ["daemon"],
            "hyperi_linux_service_folders": ["/srv"],
        },
        ["service_exec", "service_config"],
        ["webshell"],
    ),
]


def _id(extra_vars: Mapping[str, object]) -> str:
    return "-".join(f"{k.removeprefix('hyperi_')}={v}" for k, v in extra_vars.items())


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


def test_attack_labels_are_off_until_a_site_turns_them_on(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    for setting, key in (
        ({}, "root_tmp"),
        ({"hyperi_attack_labels": True}, r"T\d{4}[\w.]*_root_tmp"),
        ({}, "root_tmp"),
    ):
        harness.converge(distro, extra_vars=setting)
        rules = harness.read_file(name, harness.RULES_PATH)
        found = set(re.findall(r"-k (\S*root_tmp)$", rules, re.MULTILINE))
        assert len(found) == 1, setting
        assert re.fullmatch(key, found.pop()), setting


def test_a_persons_link_moves_no_rule_but_to_a_file_they_own(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    script = r"""useradd -m -s /bin/bash site && cd /home/site
    mkdir .aws .kube && echo x > kube
    ln -s "$(printf '/tmp\n/tmp\n/tmp')" .config
    ln -s /etc/shadow .aws/credentials
    ln -s ../kube .kube/config
    chown -hR site ."""
    assert harness.exec_in(name, script).returncode == 0
    try:
        harness.converge(distro, extra_vars={"hyperi_linux_profiles": ["low"]})
        rules = harness.read_file(name, harness.RULES_PATH)
        assert re.search(r"-F dir=/etc -k etc_write$", rules, re.MULTILINE)
        assert re.search(r"-F dir=/etc/sudoers.d -k sudoers$", rules, re.MULTILINE)
        watched = re.findall(r"-F path=(\S+) .*-k cred_read$", rules, re.MULTILINE)
        assert "/home/site/.aws/credentials" in watched
        assert "/home/site/kube" in watched
        assert "/etc/shadow" not in watched
    finally:
        harness.exec_in(name, "userdel -r site")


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
        assert "TASK [hyperi.linux.hyperi_linux : Install" not in ran.stdout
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
        assert (
            "TASK [hyperi.linux.hyperi_linux : Create the rsyslog drop-in"
            not in ran.stdout
        )
        assert not harness.exec_in(name, f"ls {ours}").stdout
    finally:
        harness.exec_in(name, f"rm {stub}")


def test_forward_off_keeps_the_rules_and_removes_the_forwarder(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro)
    harness.read_file(name, harness.FORWARDER_PATH)
    harness.converge(
        distro,
        extra_vars={
            "hyperi_forward": False,
            "hyperi_receiver_address": "",
            "hyperi_receiver_transport": "relp",
        },
    )
    assert harness.exec_in(name, "dpkg -s rsyslog-relp").returncode != 0
    left = harness.exec_in(name, f"test -e {harness.FORWARDER_PATH}")
    assert left.returncode != 0, "the forwarder drop-in is still there"
    rules = harness.read_file(name, harness.RULES_PATH)
    assert re.search(r"-k pam$", rules, re.MULTILINE)


def _fleet(folder: Path, hosts: Mapping[str, Mapping]) -> tuple[int, str]:
    """Run the fleet play over some hosts, each with its own variables."""
    shared = {
        "ansible_connection": "community.docker.docker",
        "ansible_user": "root",
        "hyperi_receiver_address": harness.RECEIVER_ADDRESS,
        "hyperi_linux_start_services": False,
    }
    inventory = {"all": {"vars": shared, "children": {"linux": {"hosts": hosts}}}}
    (folder / "hosts.yml").write_text(json.dumps(inventory), encoding="utf-8")
    ran = harness.run(
        ["ansible-playbook", "-i", str(folder / "hosts.yml"), "hyperi.linux.fleet"],
        check=False,
        cwd=harness.HERE,
        env=harness.ansible_env(),
    )
    return ran.returncode, " ".join(ran.stdout.split())


def test_the_fleet_play_leaves_out_a_host_that_does_not_answer(
    representative: tuple[Mapping, str], tmp_path: Path
) -> None:
    _, name = representative
    harness.exec_in(name, f"rm -f {harness.RULES_PATH}")
    nobody = {
        "ansible_connection": "ssh",
        "ansible_host": "127.0.0.1",
        "ansible_port": 1,
    }
    hosts = {"here": {"ansible_host": name}, "gone": nobody}
    code, said = _fleet(tmp_path, hosts)
    assert code != 0
    assert "didn't answer and are as they were: gone" in said, said[-3000:]
    assert "-k etc_write" in harness.read_file(name, harness.RULES_PATH)


def test_a_bad_setting_on_one_host_stops_the_fleet_play_before_any_change(
    representative: tuple[Mapping, str], tmp_path: Path
) -> None:
    _, name = representative
    harness.exec_in(name, f"rm -f {harness.RULES_PATH}")
    hosts = {
        "here": {"ansible_host": name},
        "typo": {"ansible_host": name, "hyperi_profiles_webserver": ["web"]},
    }
    code, said = _fleet(tmp_path, hosts)
    assert code != 0
    assert "hyperi_profiles_webserver is set" in said, said[-3000:]
    assert harness.exec_in(name, f"test -e {harness.RULES_PATH}").returncode != 0
