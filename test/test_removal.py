"""A removal puts the host back, and takes off what the role installed."""

import difflib
import re
from collections.abc import Mapping

import pytest

import harness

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
    absent = {"hyperi_linux_state": "absent"}
    checked = distro["id"] != "oraclelinux-7"
    settings = {"hyperi_linux_profiles": ["tls-check"] if checked else []}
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
        spool = "/var/spool/rsyslog"
        work = f"/var/lib/rsyslog {spool}"
        ours = "imfile-state:1 hyperi_audit.00000001"
        harness.exec_in(
            name,
            f"for d in {work}; do cd $d || continue;"
            f" echo /var/log/audit/audit.log | tee {ours};"
            " echo /var/log/site.log > imfile-state:2; done;"
            # Ubuntu's rsyslog runs as an account that owns its folder.
            f" cd {spool} && chown -R daemon . || true",
        )
        harness.converge(distro, absent, dry_run=True)
        assert harness.exec_in(name, _HOST_CONFIG).stdout == deployed
        assert harness.exec_in(name, "test -e /var/lib/hyperi_audit").returncode == 0

        if distro["id"] == "debian-13":
            # Another program is installing a package.
            lock = "/var/lib/dpkg/lock-frontend"
            hold = (
                f"import fcntl, time; held = open('{lock}', 'a');"
                " fcntl.lockf(held, fcntl.LOCK_EX);"
                " open('/run/held', 'w'); time.sleep(600)"
            )
            run = f'nohup python3 -c "{hold}" > /dev/null 2>&1 & echo $!'
            holder = harness.exec_in(name, run).stdout.strip()
            wait = "timeout 30 sh -c 'until test -e /run/held; do sleep 0.2; done'"
            assert harness.exec_in(name, wait).returncode == 0
            held = harness.converge(distro, absent, check=False)
            assert held.returncode != 0
            assert "Could not get lock" in held.stdout
            assert harness.exec_in(name, _HOST_CONFIG).stdout == deployed
            harness.exec_in(name, f"kill {holder}")

        # A list the role would refuse doesn't stop a removal.
        said = harness.converge(distro, absent | {"hyperi_linux_profiles": "x"}).stdout
        assert "hyperi_audit.00000001" in said
        # It keeps the records, and the position a later deploy reads on from.
        kept = {"hyperi_audit.00000001", "imfile-state:1", "imfile-state:2"}
        assert kept <= set(harness.exec_in(name, f"ls {work}").stdout.split())
        queued = "hyperi_audit.00000001"
        owners = f"stat -c '%U %a' $(ls -d {work.replace(' ', f'/{queued} ')}/{queued})"
        found = harness.exec_in(name, f"{owners} 2> /dev/null").stdout.splitlines()
        assert set(found) == {"root 600"}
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
            harness.exec_in(name, f"rm -f {folder}/imfile-*")
        harness.exec_in(name, "rm -f /var/lib/rsyslog/hyperi_*")
        if made not in before:
            harness.exec_in(name, "rmdir /var/lib/rsyslog")
        harness.converge(distro, settings)
        # rsyslog's own account can read what was kept.
        mine = f"[ ! -d {spool} ] || stat -c %U {spool}/{queued} || echo gone"
        assert harness.exec_in(name, mine).stdout in ("daemon\n", "")
        harness.exec_in(name, f"rm -f {spool}/hyperi_*")
        state = "echo /var/log/audit/audit.log > /var/lib/rsyslog/imfile-state:1"
        harness.exec_in(name, f"mkdir -p /var/lib/rsyslog; {state}")
        there = "test -e /var/lib/rsyslog/imfile-state:1"
        if distro["id"] == "debian-13":
            # With forwarding off the position can be another input's.
            harness.converge(distro, settings | {"hyperi_forward": False})
            harness.converge(distro, absent)
            assert harness.exec_in(name, there).returncode == 0
            # What a removal leaves when it stops once the forwarder has gone.
            note = "/var/lib/hyperi_audit/had-forwarder"
            harness.exec_in(name, f"mkdir /var/lib/hyperi_audit && touch {note}")
            harness.converge(distro, absent)
            assert harness.exec_in(name, there).returncode != 0
            # That file kept the first removal from deleting the folder.
            harness.exec_in(name, "rmdir /var/lib/rsyslog")
            harness.converge(distro, settings)
            harness.exec_in(name, state)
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

        # A purge after a removal deletes what that one kept. The host had auditd
        # before the role, so its log stays.
        log = "/var/log/audit/audit.log"
        harness.exec_in(name, f"mkdir -p /var/lib/rsyslog {log.rpartition('/')[0]}")
        site = "/var/lib/rsyslog/hyperi_audit_archive.00000001"
        harness.exec_in(name, f"touch {log} {site} /var/lib/rsyslog/{queued}")
        harness.converge(distro, absent | {"hyperi_linux_purge": True})
        held = harness.exec_in(name, "find / -xdev -name '*hyperi*'").stdout
        assert held == f"{site}\n"
        assert harness.exec_in(name, f"test -e {log}").returncode == 0
    finally:
        harness.teardown_uut(distro)


# Every package, account and file. A package manager keeps books, caches and backups.
_HOST = (
    "cd / && if command -v dpkg-query > /dev/null;"
    " then dpkg-query -W -f '${Package} ${db:Status-Status}\\n'; else rpm -qa; fi"
    " | sort;"
    " getent passwd; getent group;"
    " find etc usr opt root srv var -xdev ! -type d ! -path '*/__pycache__*'"
    " ! -path 'root/.ansible*' ! -path 'var/cache/*' ! -path 'var/log/*'"
    " ! -path 'var/tmp/*'"
    " ! -path 'var/lib/apt/*' ! -path 'var/lib/dpkg/*' ! -path '*/lib/*/rpm/*'"
    " ! -path 'var/lib/rpm/*' ! -path 'var/lib/dnf/*' | sort"
)


@pytest.mark.parametrize(
    "distro",
    [
        d
        for d in harness.DISTROS
        if d["id"] in ("ubuntu-26.04", "rocky-9", "opensuse-leap-16.1")
    ],
    ids=lambda d: d["id"],
)
def test_a_removal_takes_off_what_the_role_installed(
    distro: Mapping, network: str
) -> None:
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        off = {
            # Any Ubuntu host has these, and their accounts outlive them.
            "deb": "apt-get update -q && apt-get install -y systemd systemd-resolved"
            " systemd-timesyncd dbus cron"
            " && apt-get purge -y --autoremove auditd rsyslog",
            # The first install on a fresh host takes the distro's signing key.
            "el": "dnf remove -y audit rsyslog && rm -rf /etc/audit"
            " && { rpm -e --allmatches gpg-pubkey || true; }",
            "suse": "zypper -n install findutils && zypper -n remove -u audit rsyslog"
            " && rm -rf /etc/audit",
        }
        taken = harness.exec_in(name, off[distro["family"]])
        assert taken.returncode == 0, taken.stdout + taken.stderr
        assert harness.exec_in(name, "test -e /usr/sbin/rsyslogd").returncode != 0
        # needrestart runs from a hook like this. In mode l it restarts nothing.
        hook = 'DPkg::Post-Invoke {"echo mode=$NEEDRESTART_MODE >> /var/log/modes";};'
        apt = "/etc/apt/apt.conf.d"
        put = f"[ ! -d {apt} ] || echo '{hook}' > {apt}/99modes"
        assert harness.exec_in(name, put).returncode == 0
        before = harness.exec_in(name, _HOST).stdout.splitlines()

        log = "/var/log/audit"
        for purge in (False, True):
            harness.converge(distro)
            assert harness.exec_in(name, "test -e /usr/sbin/rsyslogd").returncode == 0
            if distro["family"] == "deb":
                modes = harness.read_file(name, "/var/log/modes").split()
                assert {*modes} == {"mode=l"}
            harness.exec_in(name, f"mkdir -p {log} && echo kept >> {log}/audit.log")
            gone = {"hyperi_linux_state": "absent", "hyperi_linux_purge": purge}
            harness.converge(distro, gone)
            now = harness.exec_in(name, _HOST).stdout.splitlines()
            changed = [x for x in difflib.ndiff(before, now) if x[0] in "+-"]
            keys = [x for x in changed if x.startswith("+ gpg-pubkey-")]
            assert bool(keys) is (distro["family"] == "el")
            assert changed == keys, "\n".join(changed)
            held = harness.exec_in(name, f"tail -n 1 {log}/audit.log").stdout
            assert held == ("" if purge else "kept\n")
            assert (harness.exec_in(name, f"test -e {log}").returncode != 0) is purge
    finally:
        harness.teardown_uut(distro)
