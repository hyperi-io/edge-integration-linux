"""What the role reads from a host and sets up on it, apart from the forwarding.

rsyslog's work directory, the SELinux policy and the audit 4 rules unit, each on
the distros that have them.
"""

import re
from collections.abc import Mapping

import pytest

import harness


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


# The policy a host with SELinux on already has and its images don't, with what a dry
# run needs and can't install.
_SELINUX_POLICY = {
    "rocky-9": "dnf -q -y install selinux-policy-targeted",
    "amazonlinux-2027": "dnf -q -y install selinux-policy-targeted python3-libdnf5",
    "opensuse-leap-16.1": "zypper -n -q install selinux-policy-targeted findutils",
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
        # The policy tools aren't there yet, and a dry run still reaches the end.
        harness.converge(distro, unknown, dry_run=True)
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
        known = unknown | {
            "hyperi_audit_selinux_watch": {"stat": {"exists": True}},
            "hyperi_audit_cloud_copy": True,
            "hyperi_audit_cloudwatch_address": "127.0.0.1",
        }
        harness.converge(distro, known)
        assert harness.exec_in(name, show).stdout.count("watch") == 2
        harness.converge(distro, known, dry_run=True)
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
        assert {"1514", "12201", "12205"} <= set(ports)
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


# The config the role writes in or edits. A removal puts all of it back.
_HOST_CONFIG = (
    "cd / && find etc/audit etc/rsyslog.conf etc/rsyslog.d etc/systemd/system"
    " etc/tmpfiles.d -type f ! -name audit.rules.prev -exec md5sum {} + | sort -k2;"
    " ls -d var/lib/rsyslog; getent passwd hyperi-tls; getent group hyperi-tls"
)


# The oldest Python and audit, one of each family, and openSUSE sets no work directory.
@pytest.mark.parametrize(
    "distro",
    [
        d
        for d in harness.DISTROS
        if d["id"] in ("oraclelinux-7", "rocky-9", "debian-13", "opensuse-leap-16.1")
    ],
    ids=lambda d: d["id"],
)
def test_a_removal_puts_the_host_back(distro: Mapping, network: str) -> None:
    absent = {"hyperi_audit_state": "absent"}
    settings = {"hyperi_audit_compliance": distro["id"] != "oraclelinux-7"}
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        stock = "/etc/audit/rules.d/audit.rules"
        # Two of them, with a line of the host's own after each, and a comment that
        # starts as the role's mark does.
        own = ("-b 1024", "-f 1", "# hyperi_audit: ours")
        for line in ("-a task,never", own[0], "-A never,task", *own[1:]):
            harness.exec_in(name, f"echo '{line}' >> {stock}")
        harness.exec_in(name, "sed -i '/^freq/d' /etc/audit/auditd.conf")
        # openSUSE's image has no find.
        harness.exec_in(name, "command -v find || zypper -n install findutils")
        # A deploy merges the rules, and so does a removal.
        harness.exec_in(name, "augenrules")
        before = harness.exec_in(name, _HOST_CONFIG).stdout
        assert "auditd.conf" in before

        harness.converge(distro, settings)
        deployed = harness.exec_in(name, _HOST_CONFIG).stdout
        assert deployed != before
        # rsyslog has records to send, and the host reads a file of its own.
        work = "/var/lib/rsyslog /var/spool/rsyslog"
        ours = "imfile-state:1 hyperi_audit.00000001"
        harness.exec_in(
            name,
            f"for d in {work}; do cd $d || continue;"
            f" echo /var/log/audit/audit.log | tee {ours};"
            " echo /var/log/site.log > imfile-state:2; done",
        )
        harness.converge(distro, absent, dry_run=True)
        assert harness.exec_in(name, _HOST_CONFIG).stdout == deployed
        assert harness.exec_in(name, "test -e /var/lib/hyperi_audit").returncode == 0

        # A list the role would refuse doesn't stop a removal.
        said = harness.converge(distro, absent | {"hyperi_audit_profiles": "x"}).stdout
        assert "hyperi_audit.00000001" in said
        # It keeps the records, and the position a later deploy reads on from.
        kept = {"hyperi_audit.00000001", "imfile-state:1", "imfile-state:2"}
        assert kept <= set(harness.exec_in(name, f"ls {work}").stdout.split())
        made = "var/lib/rsyslog\n"
        now = harness.exec_in(name, _HOST_CONFIG).stdout
        assert now.replace(made, "") == before.replace(made, "")
        ours = "find / -xdev -name '*hyperi*' -not -name hyperi_audit.00000001"
        assert harness.exec_in(name, ours).stdout == ""
        again = harness.converge(distro, absent).stdout
        assert re.search(r"changed=0 .*failed=0", again), again

        # With every record sent the positions go too. A package's own removal takes
        # these two files, and the rest still goes.
        for folder in work.split():
            harness.exec_in(name, f"rm -f {folder}/hyperi_* {folder}/imfile-*")
        if made not in before:
            harness.exec_in(name, "rmdir /var/lib/rsyslog")
        harness.converge(distro, settings)
        state = "echo /var/log/audit/audit.log > /var/lib/rsyslog/imfile-state:1"
        harness.exec_in(name, f"mkdir -p /var/lib/rsyslog; {state}")
        site = "/var/lib/rsyslog/imfile-state:2"
        if made in before:
            harness.exec_in(name, f"echo /var/log/site.log > {site}")
        harness.exec_in(name, "rm /etc/audit/auditd.conf /usr/sbin/rsyslogd")
        # SELinux is off here, where the tool can be there with no policy to list.
        tool = "/usr/sbin/semodule"
        stub = f"printf '#!/bin/sh\\nexit 1\\n' > {tool} && chmod +x {tool}"
        assert harness.exec_in(name, stub).returncode == 0
        harness.converge(distro, absent)
        now = harness.exec_in(name, _HOST_CONFIG).stdout.splitlines()
        assert now == [
            line for line in before.splitlines() if "etc/audit/auditd.conf" not in line
        ]
        left = harness.exec_in(name, "ls /var/lib/rsyslog/imfile*").stdout
        assert left == (f"{site}\n" if made in before else "")
        assert harness.exec_in(name, "find / -xdev -name '*hyperi*'").stdout == ""
    finally:
        harness.teardown_uut(distro)
