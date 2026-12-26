"""Plain TCP forwarding on every distro in the matrix, the TLS check included.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Each current distro then runs the TLS check on
its own python3. Distros run one at a time, so the shared receiver log stays
unambiguous. On Leap 16.1 a work directory the host sets has to exist, and is
kept.
"""

import json
from collections.abc import Mapping

import pytest

import harness

FILES = harness.HERE.parent / "roles/hyperi_audit/files"
CHECK = (
    "runuser -u hyperi-tls -- /usr/bin/python3 -I /opt/hyperi-tls/hyperi_tls_check.py"
)
RECORDS = "/var/log/hyperi-tls/records.ndjson"
AXES = {"tls.versions", "tls.ciphers", "tls.groups", "tls.signatures"}


def run_check(name: str) -> list[dict]:
    """Run one scan as the check's account and return the records it added."""
    before = harness.exec_in(name, f"cat {RECORDS}").stdout
    ran = harness.exec_in(name, CHECK)
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", "")
    after = harness.read_file(name, RECORDS)
    assert after.startswith(before)
    lines = after[len(before) :].splitlines()
    # rsyslog cuts a line past 8 KiB without a word.
    assert max(map(len, lines)) <= 7000
    return [json.loads(line) for line in lines]


def assert_shared_cases_pass(name: str) -> None:
    """Run the contract's cases on the host's own python3."""
    harness.run(["docker", "cp", str(FILES / "compliance"), f"{name}:/tmp/contract"])
    harness.run(["docker", "cp", str(harness.HERE / "judge_cases.py"), f"{name}:/tmp/"])
    ran = harness.exec_in(
        name,
        "/usr/bin/python3 -I -B /tmp/judge_cases.py /opt/hyperi-tls /tmp/contract",
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr


def assert_reports_compliance(name: str) -> None:
    """Scan twice, then require the records at the receiver and a refusal."""
    harness.exec_in(
        name, "test -s /etc/machine-id || printf '%032d\\n' 7 > /etc/machine-id"
    )
    product, *checks, summary = run_check(name)
    assert product["message"].endswith(
        "by HyperI started, https://hyperi.io/open-source/edge-integration-linux/"
    )
    has_gnutls = harness.exec_in(
        name, "ls /usr/lib64/libgnutls.so.30 /usr/lib/*/libgnutls.so.30"
    ).stdout
    for target in ("os-openssl", "os-gnutls") if has_gnutls else ("os-openssl",):
        found = {
            c["compliance"]["control"]
            for c in checks
            if c["target"]["id"] == target and c["check"]["found"]
        }
        assert found == AXES, target
    openssl = [c for c in checks if c["target"]["id"] == "os-openssl"]
    for check in openssl:
        assert check["target"]["version"][0].isdigit()
    assert summary["report"]["checks"] == len(checks)
    assert summary["report"]["reason"] == "start"

    # Nothing changed, so the next scan sends its summary alone.
    (again,) = run_check(name)
    assert again["report"]["reason"] == "interval"
    assert again["time"] > summary["time"]

    for record in (product, *checks, summary, again):
        line = json.dumps(record, separators=(",", ":"))
        harness.assert_delivered_once(line, "syslog", settle=0, tag=" hyperi-tls:")

    program = "/opt/hyperi-tls/hyperi_tls_judge.py"
    harness.exec_in(name, f"chmod o+w {program}")
    refused = harness.exec_in(name, CHECK)
    assert refused.returncode == 1
    assert program in refused.stderr
    # Every host words it the same, so match the whole record with its scan's id.
    line = harness.read_file(name, RECORDS).splitlines()[-1]
    assert f"nothing was checked, as {program}" in line
    harness.assert_delivered_once(line, "syslog", settle=0, tag=" hyperi-tls:")


def assert_no_one_forges_a_record(distro: Mapping) -> None:
    """Log under the check's tag, then name it in a line that has to arrive.

    On EL journald owns /dev/log, and a container runs no journald.
    """
    if distro["family"] == "el":
        return
    name = harness.uut_name(distro)
    forged, after = (harness.marker(distro, kind) for kind in ("FORGED", "AFTER"))
    harness.exec_in(name, f"logger -t hyperi-tls {forged}")
    harness.exec_in(name, f"logger -t someone about hyperi-tls {after}")
    harness.assert_delivered_once(after, "syslog", tag=" someone:")
    assert forged not in harness.receiver_log()


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    harness.skip_if_foreign_arch(distro)
    marker = harness.marker(distro)
    # The one end-of-life distro new enough for the check, and the old Ansible with it.
    compliance = not distro.get("eol") or distro["id"] == "ubuntu-20.04"
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        # Old EL hosts have rules with ids, and keep the ids.
        labelled = bool(distro["family"] == "el" and distro.get("eol"))
        if labelled:
            old = "-w /x -p wa -k T1059_old"
            harness.exec_in(name, f"echo '{old}' > {harness.RULES_PATH}")
        harness.converge(distro, {"hyperi_audit_compliance": compliance})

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
        if compliance:
            assert "-F dir=/opt/hyperi-tls" in rules
            assert_shared_cases_pass(name)
            assert_reports_compliance(name)
            assert_no_one_forges_a_record(distro)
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


# The policy a host with SELinux on already has, and its images don't.
_SELINUX_POLICY = {
    "rocky-9": "dnf -q -y install selinux-policy-targeted",
    "opensuse-leap-16.1": "zypper -n -q install selinux-policy-targeted",
}


@pytest.mark.parametrize(
    "distro",
    [d for d in harness.DISTROS if d["id"] in _SELINUX_POLICY],
    ids=lambda d: d["id"],
)
def test_the_selinux_policy_builds_and_loads(distro: Mapping, network: str) -> None:
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        policy = harness.exec_in(name, _SELINUX_POLICY[distro["id"]])
        assert policy.returncode == 0, policy.stderr
        # An extra var wins over what the role reads from the container.
        harness.converge(distro, {"hyperi_audit_selinux_enabled": True})
        modules = harness.exec_in(name, "semodule -l").stdout
        assert "rsyslog_read_audit_logs" in modules
        ports = harness.exec_in(name, "semanage port -l | grep ^syslogd_port_t").stdout
        assert "12201" in ports
        assert "12205" in ports
    finally:
        harness.teardown_uut(distro)
