"""Plain TCP forwarding on every distro in the matrix.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Distros run one at a time, so the shared
receiver log stays unambiguous. On Leap 16.1 a work directory the host sets has
to exist, and is kept. On Ubuntu 24.04 the host's own config can't change the
audit stream's tag, and only a line logged on the host is kept from using it.
On Rocky 9 journald runs, and can't pass that tag on.
"""

import re
from collections.abc import Mapping

import pytest

import harness


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    marker = harness.marker(distro)
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        # Old EL hosts have rules with ids, and keep the ids.
        labelled = bool(distro["family"] == "el" and distro.get("eol"))
        if labelled:
            old = "-w /x -p wa -k T1059_old"
            harness.exec_in(name, f"echo '{old}' > {harness.RULES_PATH}")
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
        said = " ".join(harness.converge(distro).stdout.split())
        if before:
            assert "Reboot this host. It had -a task,never" in said
            after = harness.read_file(name, stock).splitlines()
            assert after == [line for line in before if line.strip() not in off]
        assert harness.exec_in(name, find_loader).returncode == 0

        rules = harness.read_file(name, harness.RULES_PATH)
        state, key = ("on", "T1059_root_tmp") if labelled else ("off", "root_tmp")
        assert f"Level medium, overlays: none, ATT&CK labels {state}." in rules
        assert f" -k {key}\n" in rules
        assert " -F dir=/etc/rsyslog.d " in rules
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
        harness.converge(distro)
        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, audit)
        harness.assert_delivered_once(audit)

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
        assert harness.exec_in(name, "test -e /var/lib/rsyslog").returncode != 0
    finally:
        harness.teardown_uut(distro)


# The policy a host with SELinux on already has, and its images don't.
_SELINUX_POLICY = {
    "rocky-9": "dnf -q -y install selinux-policy-targeted",
    "amazonlinux-2027": "dnf -q -y install selinux-policy-targeted",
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
        install = _SELINUX_POLICY[distro["id"]]
        policy = harness.exec_in(name, f"{install} || {{ sleep 10; {install}; }}")
        assert policy.returncode == 0, policy.stderr
        # A directory the host already has keeps its owner and mode.
        own = "mkdir -p /var/lib/rsyslog && cd /var/lib/rsyslog && chown 65534 ."
        harness.exec_in(name, f"{own} && chmod 750 .")
        # An extra var wins over what the role reads from the container.
        unknown = {
            "hyperi_audit_selinux_enabled": True,
            "hyperi_audit_selinux_watch": {"stat": {"exists": False}},
        }
        harness.converge(distro, unknown)
        modules = harness.exec_in(name, "semodule -l").stdout
        assert "rsyslog_read_audit_logs" in modules
        # A changed policy is loaded again, here because the host's now knows the
        # watch permission.
        show = (
            "cd /root && rm -f *.cil"
            " && semodule --cil -E rsyslog_read_audit_logs && cat *.cil"
        )
        cil = harness.exec_in(name, show).stdout
        for kind in ("dir", "file"):
            allowed = rf"allow syslogd_t auditd_log_t \({kind} \([^)]*\bread\b"
            assert re.search(allowed, cil), cil
        assert "watch" not in cil
        known = unknown | {"hyperi_audit_selinux_watch": {"stat": {"exists": True}}}
        harness.converge(distro, known)
        assert harness.exec_in(name, show).stdout.count("watch") == 2
        again = harness.converge(distro, known).stdout
        built = re.search(r"Compile the policy module\].*\n(\w+):", again)
        assert built
        assert built[1] == "skipping"
        # It needs the exact version of the policy the host has, so a host ahead
        # of its repository can't install it.
        devel = harness.exec_in(name, "rpm -q selinux-policy-devel")
        assert devel.returncode != 0
        listed = "semanage port -l | sed -n 's/^syslogd_port_t *tcp *//p'"
        ports = harness.exec_in(name, listed).stdout.strip().split(", ")
        assert {"12201", "12205"} <= set(ports)
        kept = harness.exec_in(name, "stat -c '%u %a' /var/lib/rsyslog").stdout
        assert kept == "65534 750\n"
    finally:
        harness.teardown_uut(distro)


# What auditctl -s prints, and whether audit-rules.service then loads the rules.
_LOCK_STATES = {
    "echo enabled 0": True,
    "echo enabled 1": True,
    "echo enabled 2": False,
    "echo enabled=2": False,
    "exit 1": True,
}


def test_the_rules_unit_skips_its_load_on_a_locked_kernel(network: str) -> None:
    distro = next(d for d in harness.DISTROS if d["id"] == "opensuse-leap-16.1")
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        harness.converge(distro)
        condition = (
            "sed -n 's/^ExecCondition=//p'"
            " /etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf"
        )
        assert harness.exec_in(name, condition).stdout.strip()
        for says, loads in _LOCK_STATES.items():
            stub = f"mkdir -p /stub && printf '#!/bin/sh\\n{says}\\n' > /stub/auditctl"
            harness.exec_in(name, f"{stub} && chmod +x /stub/auditctl")
            check = f"{condition} | PATH=/stub:$PATH sh"
            got = harness.exec_in(name, check).returncode
            assert (got == 0) is loads, says
        # The kernel's own rules decide whether a reboot is due, not the file.
        stock = "/etc/audit/rules.d/audit.rules"
        for holds, asks in {"-a never,task": True, "No rules": False}.items():
            says = f'case $1 in -s) echo enabled 2;; -l) echo "{holds}";; esac'
            stub = f"printf '#!/bin/sh\\n{says}\\n' > /usr/sbin/auditctl"
            seed = f"echo '-a task,never' >> {stock}; rm -f /run/hyperi-audit-reboot"
            assert harness.exec_in(name, f"{stub}; {seed}").returncode == 0
            said = " ".join(harness.converge(distro).stdout.split())
            assert ("Its locked kernel has -a task,never" in said) is asks, holds
            assert ("Reboot this host" in said) is asks, holds
    finally:
        harness.teardown_uut(distro)
