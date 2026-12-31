"""Plain TCP forwarding on every distro in the matrix, the TLS check included.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Each current distro then runs the TLS check on
its own python3. Distros run one at a time, so the shared receiver log stays
unambiguous. On Ubuntu 24.04 the host's own config can't change the tags of the
audit stream and the TLS records, and only a line logged on the host is kept from
using one. On Rocky 9 journald runs, and can't pass the audit tag on.
"""

import json
import re
from collections.abc import Mapping

import pytest

import harness

CHECK = "runuser -u hyperi-tls -- /usr/bin/python3 -I /usr/lib/hyperi-tls/tls_check.py"
RECORDS = "/var/log/hyperi-tls/records.ndjson"
AXES = {"tls.versions", "tls.ciphers", "tls.groups", "tls.signatures"}


def run_check(name: str) -> list[dict]:
    """Run one scan as the check's account and return the records it added."""
    harness.exec_in(
        name, "test -s /etc/machine-id || printf '%032d\\n' 7 > /etc/machine-id"
    )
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
    contract = harness.HERE.parent / "shared/compliance"
    harness.run(["docker", "cp", str(contract), f"{name}:/tmp/contract"])
    harness.run(["docker", "cp", str(harness.HERE / "judge_cases.py"), f"{name}:/tmp/"])
    ran = harness.exec_in(
        name,
        "/usr/bin/python3 -I -B /tmp/judge_cases.py /usr/lib/hyperi-tls /tmp/contract",
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr


def assert_reports_compliance(name: str) -> None:
    """Scan twice, then require the records at the receiver and a refusal."""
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

    program = "/usr/lib/hyperi-tls/tls_judge.py"
    harness.exec_in(name, f"chmod o+w {program}")
    refused = harness.exec_in(name, CHECK)
    assert refused.returncode == 1
    assert program in refused.stderr
    # Every host words it the same, so match the whole record with its scan's id.
    line = harness.read_file(name, RECORDS).splitlines()[-1]
    assert f"nothing was checked, as {program}" in line
    harness.assert_delivered_once(line, "syslog", settle=0, tag=" hyperi-tls:")


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    marker = harness.marker(distro)
    # Only this one of the legacy job is new enough, and it tests the old Ansible too.
    compliance = not distro.get("eol") or distro["id"] == "ubuntu-20.04"
    # The old Ansible puts the ids on, and the other tests cover them on the new one.
    labels = bool(distro.get("eol"))
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        # Some distros ship this rule, which turns syscall auditing off. EL 10's image
        # has no rules.d until the role runs.
        stock = "/etc/audit/rules.d/audit.rules"
        off = ["-a task,never", "-A never,task"]
        seeded = "\\n".join(["# kept", *off, "-b 1024"])
        seed = f"[ ! -e {stock} ] || printf -- '\\n{seeded}\\n' >> {stock}"
        assert harness.exec_in(name, seed).returncode == 0
        before = harness.exec_in(name, f"cat {stock}").stdout.splitlines()
        assert set(off) <= set(before) or distro["id"] == "rocky-10"
        find_loader = "command -v augenrules && command -v auditctl"
        found = harness.exec_in(name, find_loader).returncode == 0
        assert found is (distro["id"] != "rocky-10")
        settings = {
            "hyperi_linux_profiles": ["tls-check"] if compliance else [],
            "hyperi_attack_labels": labels,
        }
        ran = harness.converge(distro, settings)
        said = " ".join(ran.stdout.split())
        if before:
            assert "Reboot this host. It had -a task,never" in said
            after = harness.read_file(name, stock).splitlines()
            # Commented out, so a removal can put it back where it was.
            assert after == [
                f"# hyperi_audit: {x}" if x.strip() in off else x for x in before
            ]
        assert harness.exec_in(name, find_loader).returncode == 0

        rules = harness.read_file(name, harness.RULES_PATH)
        state, key = ("on", r"T\d{4}[\w.]*_root_tmp") if labels else ("off", "root_tmp")
        assert f"Level medium, overlays: none, ATT&CK labels {state}." in rules
        assert re.search(rf" -k {key}\n", rules)
        assert " -F path=/etc/rsyslog.d -F perm=wa -k " in rules
        assert rules.rstrip().endswith("-e 2")
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert harness.RECEIVER_ADDRESS in forwarder
        assert 'port="12201"' in forwarder
        # The rest of the matrix sets its own, and keeps it.
        unset = distro["family"] == "suse"
        assert ("workdirectory" in forwarder.lower()) is unset
        if unset:
            made = harness.exec_in(name, "stat -c '%U %a' /var/lib/rsyslog").stdout
            assert made == "root 700\n"

        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, marker)
        line = harness.assert_delivered_once(marker)
        # local0, at notice or info.
        sent = r"<13[34]>\w{3} [ \d]\d [\d:]{8} \S+ hyperi-auditd: type=SYSCALL "
        assert re.match(sent, line), line
        look = (
            harness.HERE.parent / "ansible/roles/hyperi_linux/files/receiver_ports.sh"
        )
        harness.run(["docker", "cp", str(look), f"{name}:/tmp/look.sh"])
        held = harness.exec_in(name, "sh /tmp/look.sh 12201 12205 2>/dev/null")
        assert (held.returncode, held.stdout) == (0, "")
        if compliance:
            assert "-F dir=/usr/lib/hyperi-tls" in rules
            assert_shared_cases_pass(name)
            assert_reports_compliance(name)
        harness.assert_a_tag_cannot_start_a_line(distro)
    finally:
        harness.teardown_uut(distro)


def test_the_hosts_own_config_cannot_move_the_audit_tag(receiver: str) -> None:
    """The host has a forward template, an address and a TCP listener of its own."""
    distro = next(d for d in harness.DISTROS if d["id"] == "ubuntu-24.04")
    site = r"""module(load="imtcp")
input(type="imtcp" port="10514")
template(name="site" type="string" string="<%PRI%>%TIMESTAMP% %HOSTNAME% %msg%\n")
$ActionForwardDefaultTemplate site"""
    audit, local, looped, hosted, named, relayed = (
        harness.marker(distro, kind)
        for kind in ("SITE", "LOCAL", "LOOPED", "HOSTED", "NAMED", "RELAYED")
    )
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        script = f"cat > /etc/rsyslog.d/00-site.conf <<'EOT'\n{site}\nEOT"
        assert harness.exec_in(name, script).returncode == 0
        # A drop-in comes after rsyslog.conf has loaded imuxsock.
        address, late = "$LocalHostIPIF eth0", "/etc/rsyslog.d/00-address.conf"
        harness.exec_in(name, f"echo '{address}' > {late}")
        stopped = harness.converge(distro, check=False)
        assert stopped.returncode != 0
        assert f"{late} sets $LocalHostIPIF too late" in " ".join(
            stopped.stdout.split()
        )
        early = f"rm {late} && sed -i '1i {address}' /etc/rsyslog.conf"
        assert harness.exec_in(name, early).returncode == 0
        harness.converge(distro, {"hyperi_linux_profiles": ["tls-check"]})
        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, audit)
        harness.assert_delivered_once(audit)
        record = json.dumps(run_check(name)[-1], separators=(",", ":"))
        harness.assert_delivered_once(record, "syslog", tag=" hyperi-tls:")

        harness.log_raw(distro, f"hyperi-auditd: {local}")
        old, new = "Jan  1 00:00:00 relay hyperi-auditd:", "1 2026-01-01T00:00:00Z"
        for source, host, line in (
            (name, "127.0.0.1", f"{old} type=USER {looped}"),
            # RFC 5424 takes any text without a space as the host name.
            (name, "127.0.0.1", f"{new} hyperi-auditd: app - - - {hosted}"),
            (name, "127.0.0.1", f"{new} hyperi-auditd01 app - - - {named}"),
            (harness.RECEIVER_NAME, name, f"{old} type=USER {relayed}"),
        ):
            send = f"bash -c \"echo '<13>{line}' > /dev/tcp/{host}/10514\""
            assert harness.exec_in(source, send).returncode == 0
        harness.assert_delivered_once(named, "syslog", tag=" hyperi-auditd01 app")
        harness.assert_delivered_once(relayed, "syslog")
        received = harness.receiver_log()
        assert local not in received
        assert looped not in received
        assert hosted not in received
    finally:
        harness.teardown_uut(distro)


def test_a_journal_line_cannot_take_the_audit_tag(receiver: str) -> None:
    """The journal takes any identifier, and rsyslog sends 32 characters of it."""
    distro = next(d for d in harness.DISTROS if d["id"] == "rocky-9")
    plain, tagged, blank = (
        harness.marker(distro, kind) for kind in ("PLAIN", "TAGGED", "BLANK")
    )
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        harness.converge(distro)
        harness.ensure_audit_log(name)
        start = """mkdir -p /run/systemd/journal /run/log/journal
        /usr/lib/systemd/systemd-journald > /dev/null 2>&1 &
        for i in $(seq 60); do
          [ -S /run/systemd/journal/socket ] && exit 0
          sleep 0.5
        done
        exit 1"""
        assert harness.exec_in(name, start).returncode == 0
        harness.start_rsyslog(name)
        for identifier, text in (
            ("hyperi-auditd", tagged),
            (" " * 33, blank),
            ("app", plain),
        ):
            harness.log_to_journal(distro, identifier, f"hyperi-auditd: {text}")
        harness.assert_delivered_once(plain, "syslog", tag=" app[")
        received = harness.receiver_log()
        assert tagged not in received
        assert blank not in received
    finally:
        harness.teardown_uut(distro)
