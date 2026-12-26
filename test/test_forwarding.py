"""Plain TCP forwarding on every distro in the matrix.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Distros run one at a time, so the shared
receiver log stays unambiguous. On Leap 16.1 a work directory the host sets has
to exist, and is kept.
"""

from collections.abc import Mapping

import pytest

import harness


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    harness.skip_if_foreign_arch(distro)
    marker = harness.marker(distro)
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        # Old EL hosts have rules with ids, and keep the ids.
        labelled = bool(distro["family"] == "el" and distro.get("eol"))
        if labelled:
            old = "-w /x -p wa -k T1059_old"
            harness.exec_in(name, f"echo '{old}' > {harness.RULES_PATH}")
        harness.converge(distro)

        rules = harness.read_file(name, harness.RULES_PATH)
        state, key = ("on", "T1059_root_tmp") if labelled else ("off", "root_tmp")
        assert f"Level medium, overlays: none, ATT&CK labels {state}." in rules
        assert f" -k {key}\n" in rules
        # The role found the directories that are here.
        assert " -F dir=/etc/rsyslog.d " in rules
        assert rules.rstrip().endswith("-e 2")
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert harness.RECEIVER_ADDRESS in forwarder
        assert 'port="12201"' in forwarder or ":12201" in forwarder
        # The rest of the matrix sets its own, and keeps it.
        unset = distro["family"] == "suse" or distro["id"] == "oraclelinux-6"
        assert ("workdirectory" in forwarder.lower()) is unset

        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, marker)
        harness.assert_delivered_once(marker)
        harness.assert_a_tag_cannot_start_a_line(distro)
    finally:
        harness.teardown_uut(distro)


def test_the_hosts_own_work_directory_has_to_exist(network: str) -> None:
    distro = next(d for d in harness.DISTROS if d["id"] == "opensuse-leap-16.1")
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        own = "/etc/rsyslog.d/10-site.conf"
        harness.exec_in(name, f"echo '$WorkDirectory /srv/queue' > {own}")
        stopped = harness.converge(distro, check=False)
        assert stopped.returncode != 0
        assert "/srv/queue can not be accessed" in stopped.stdout

        harness.exec_in(name, "mkdir /srv/queue")
        harness.converge(distro)
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert "workdirectory" not in forwarder.lower()
    finally:
        harness.teardown_uut(distro)
