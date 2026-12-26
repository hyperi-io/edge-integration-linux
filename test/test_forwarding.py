"""Plain TCP forwarding on every distro in the matrix.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Distros run one at a time, so the shared
receiver log stays unambiguous. On Leap 16.1 a work directory the host sets has
to exist, and is kept.
"""

import re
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
        # SUSE and Amazon Linux 2023 ship this rule, which turns syscall auditing off.
        stock = "/etc/audit/rules.d/audit.rules"
        off = ["-a task,never", "-A never,task"]
        seeded = "\\n".join(["# kept", *off, "-b 1024"])
        harness.exec_in(name, f"printf -- '\\n{seeded}\\n' >> {stock}")
        before = harness.read_file(name, stock).splitlines()
        assert {"# kept", *off, "-b 1024"} <= set(before)
        said = " ".join(harness.converge(distro).stdout.split())
        assert "Reboot this host. It had -a task,never" in said
        after = harness.read_file(name, stock).splitlines()
        assert after == [line for line in before if line.strip() not in off]

        rules = harness.read_file(name, harness.RULES_PATH)
        state, key = ("on", "T1059_root_tmp") if labelled else ("off", "root_tmp")
        assert f"Level medium, overlays: none, ATT&CK labels {state}." in rules
        assert f" -k {key}\n" in rules
        assert " -F dir=/etc/rsyslog.d " in rules
        assert rules.rstrip().endswith("-e 2")
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert harness.RECEIVER_ADDRESS in forwarder
        assert 'port="12201"' in forwarder or ":12201" in forwarder
        # The rest of the matrix sets its own, and keeps it.
        unset = distro["family"] == "suse" or distro["id"] == "oraclelinux-6"
        assert ("workdirectory" in forwarder.lower()) is unset
        if unset and distro["family"] == "suse":
            made = harness.exec_in(name, "stat -c '%U %a' /var/lib/rsyslog").stdout
            assert made == "root 700\n"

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
        assert harness.exec_in(name, "test -e /var/lib/rsyslog").returncode != 0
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
