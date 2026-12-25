"""Plain TCP forwarding on every distro in the matrix, the TLS check included.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Each current distro then runs the TLS check on
its own python3. Distros run one at a time, so the shared receiver log stays
unambiguous.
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
    openssl = [c for c in checks if c["target"]["id"] == "os-openssl"]
    assert {c["compliance"]["control"] for c in openssl} == AXES
    for check in openssl:
        assert check["check"]["found"], check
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
    harness.assert_delivered_once(
        f"nothing was checked, as {program}", "syslog", settle=0, tag=" hyperi-tls:"
    )


def assert_a_tag_cannot_start_a_line(name: str, marker: str) -> None:
    """Log under a tag with a newline, as any local user can, and require one line."""
    logged = harness.exec_in(name, f"logger -t \"$(printf 'a\\n<133>b')\" {marker}")
    assert logged.returncode == 0, logged.stderr
    # rsyslog's escape-cc writes the byte in decimal.
    harness.assert_delivered_once(marker, "syslog", tag=" a#010<133>b")


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    harness.skip_if_foreign_arch(distro)
    marker = harness.marker(distro)
    compliance = not distro.get("eol")
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        harness.converge(distro, {"hyperi_audit_compliance": compliance})

        rules = harness.read_file(name, harness.RULES_PATH)
        assert "Level medium, overlays: none." in rules
        assert rules.rstrip().endswith("-e 2")
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert harness.RECEIVER_ADDRESS in forwarder
        assert 'port="12201"' in forwarder or ":12201" in forwarder

        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, marker)
        harness.assert_delivered_once(marker)
        if compliance:
            assert "-F dir=/opt/hyperi-tls" in rules
            assert_shared_cases_pass(name)
            assert_reports_compliance(name)
        # On EL journald owns /dev/log, and a container runs no journald.
        if distro["family"] != "el":
            assert_a_tag_cannot_start_a_line(name, harness.marker(distro, "TAG"))
    finally:
        harness.teardown_uut(distro)
