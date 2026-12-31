"""What the role reads from a host and sets up on it, apart from the forwarding.

rsyslog's work directory, the SELinux policy, the audit 4 rules unit and the kernel's
boot line, each on the distros that have them.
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
            "hyperi_linux_selinux_enabled": True,
            "hyperi_linux_selinux_watch": {"stat": {"exists": False}},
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
            "hyperi_linux_selinux_watch": {"stat": {"exists": True}},
            "hyperi_linux_cloud_copy": True,
            "hyperi_linux_cloudwatch_address": "127.0.0.1",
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
        # The removal can take semanage away, so this reads what the tools write.
        # openSUSE has it under /etc.
        active = (
            "cd /var/lib/selinux/targeted/active || cd /etc/selinux/targeted/active"
        )
        store = f"{{ {active}; }} && {{ cat ports.local; ls modules/400; true; }}"
        ours = ("tcp 12201 ", "tcp 12205 ", "rsyslog_read_audit_logs")
        held = harness.exec_in(name, store).stdout
        assert not [x for x in ours if x not in held], held
        kept = harness.exec_in(name, "stat -c '%u %a' /var/lib/rsyslog").stdout
        assert kept == "65534 750\n"
        harness.converge(distro, unknown | {"hyperi_linux_state": "absent"})
        left = harness.exec_in(name, store)
        assert left.returncode == 0, left.stderr
        assert not [x for x in ours if x in left.stdout], left.stdout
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


_BOOT_SCRIPT = harness.HERE.parent / "ansible/roles/hyperi_linux/files/boot_audit.sh"
_BOOT_FILES = (
    "find /boot /etc/default /etc/kernel -type f"
    " -exec md5sum {} + -exec stat -c '%a %n' {} + 2> /dev/null | sort"
)


def _boot(name: str, want: str, *more: str) -> str:
    """Run the boot line script in a container and return the word it ends on."""
    said = harness.exec_in(name, " ".join(["sh /boot_audit.sh", want, "/note", *more]))
    assert said.returncode == 0, said.stderr
    return said.stdout.strip()


def _booted(name: str) -> bool:
    """Return True where the host under the container booted with audit on."""
    line = harness.read_file(name, "/proc/cmdline").split()
    return "audit=1" in line or "audit=on" in line


def _write(name: str, path: str, text: str) -> None:
    done = harness.exec_in(
        name,
        f"mkdir -p {path.rpartition('/')[0]}/ && cat > {path} << 'EOS'\n{text}EOS\n"
        f"chmod +x {path}",
    )
    assert done.returncode == 0, done.stderr


def _pretend_a_host(name: str) -> None:
    _write(name, "/boot_audit.sh", _BOOT_SCRIPT.read_text(encoding="utf-8"))
    stub = "#!/bin/sh\n[ -e /is-a-container ]\n"
    _write(name, "/usr/local/bin/systemd-detect-virt", stub)


# EL 8 has one set of options for every kernel, which its cloud image keeps where a BIOS
# boot can't read it. EL 9 has them with each kernel.
@pytest.mark.parametrize("distro_id", ["rocky-8", "rocky-9"])
def test_grubby_sets_every_copy_of_the_boot_line(distro_id: str, network: str) -> None:
    distro = next(d for d in harness.DISTROS if d["id"] == distro_id)
    shared = distro_id == "rocky-8"
    menu = "/boot/grub2/grub.cfg"
    kept = "/etc/kernel/cmdline"
    install = "dnf -q -y install grubby grub2-tools-minimal"
    listed = f"grubby --info=ALL | grep '^args='; grep kernelopts= {menu}"
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        _pretend_a_host(name)
        made = harness.exec_in(
            name,
            f"{{ {install} || {{ sleep 10; {install}; }}; }}"
            f" && mkdir -p /boot/grub2 && rm -f /boot/grub2/grubenv {kept}"
            " && grub2-editenv /boot/grub2/grubenv create && touch /boot/vmlinuz-{1,2}"
            f" && ln -sf {menu} /etc/grub2.cfg",
        )
        assert made.returncode == 0, made.stderr
        for n in (1, 2):
            options = "$kernelopts" if shared else f"root=UUID=1 ro quiet n={n}"
            entry = f"title {n}\nversion {n}\nlinux /vmlinuz-{n}\noptions {options}\n"
            _write(name, f"/boot/loader/entries/{n}.conf", entry)
        _write(name, menu, '  set kernelopts="root=UUID=1 ro quiet "\n')
        if shared:
            value = "'kernelopts=root=UUID=1 ro quiet'"
            harness.exec_in(name, f"grub2-editenv /boot/grub2/grubenv set {value}")
        before = harness.exec_in(name, _BOOT_FILES).stdout
        had = harness.exec_in(name, listed).stdout.splitlines()
        assert len(had) == 3, had
        assert _boot(name, "on", "dry") == "added"
        assert harness.exec_in(name, _BOOT_FILES).stdout == before
        assert harness.exec_in(name, "test -e /note").returncode != 0

        assert _boot(name, "on") == "added"
        has = harness.exec_in(name, listed).stdout.splitlines()
        for was, now in zip(had, has, strict=True):
            options = now.replace('"', " ").split()
            assert options.count("audit=1") == 1
            options.remove("audit=1")
            assert options == was.replace('"', " ").split()
        assert " audit=1" in harness.read_file(name, kept)
        assert _boot(name, "on") in ("on", "waiting")

        if not shared:
            # As where a site writes an entry of its own over the role's.
            harness.exec_in(name, "sed -i 's/ audit=1//' /boot/loader/entries/1.conf")
            assert _boot(name, "on") == "added"
        assert _boot(name, "off", "dry") == "removed"
        assert harness.exec_in(name, listed).stdout.count("audit=1") == 3
        assert _boot(name, "off") == "removed"
        assert harness.exec_in(name, _BOOT_FILES).stdout == before
        assert _boot(name, "off") == ""

        # A file the role made and someone has changed since is theirs.
        assert _boot(name, "on") == "added"
        harness.exec_in(name, f"sed -i 's/$/ theirs=1/' {kept}")
        assert _boot(name, "off") == "removed"
        assert harness.read_file(name, kept).split()[-1] == "theirs=1"
        assert " audit=1" not in harness.read_file(name, kept)

        # The site's own file stays, and the note stays while the option does.
        _write(name, kept, "root=UUID=1 ro\n")
        assert _boot(name, "on") == "added"
        harness.exec_in(name, "mv /usr/sbin/grubby /gone")
        assert _boot(name, "off") == "left"
        harness.exec_in(name, "mv /gone /usr/sbin/grubby")
        assert _boot(name, "off") == "removed"
        assert harness.read_file(name, kept).split() == ["root=UUID=1", "ro"]
    finally:
        harness.teardown_uut(distro)


# Menus as the distros' own tools write them, with another system's kernel at the end.
_MKCONFIG = """#!/bin/sh
[ ! -e /broken ] || {{ echo no space left >&2; exit 1; }}
. /etc/default/grub
for f in /etc/default/grub.d/*.cfg; do [ ! -e "$f" ] || . "$f"; done
{out}
cat > "$out" << EOM
### BEGIN /etc/grub.d/10_linux ###
  linux /vmlinuz-1 root=UUID=1 ro $GRUB_CMDLINE_LINUX
  linux /vmlinuz-1 root=UUID=1 ro single $GRUB_CMDLINE_LINUX
### END /etc/grub.d/10_linux ###
  linux /other root=UUID=2 quiet
EOM
"""
# Two lines, a quote in a quote and a comment, which a pattern would trip on.
_ODD = """GRUB_CMDLINE_LINUX='quiet'
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX a=\\"b\\"" # audit=1 later"""


@pytest.mark.parametrize(
    ("site", "then", "did"),
    [
        ('GRUB_CMDLINE_LINUX="quiet"', ":", "added"),
        (_ODD, ":", "added"),
        ('GRUB_CMDLINE_LINUX="quiet audit=0"', ":", "site"),
        ("GRUB_CMDLINE_LINUX='audit=1 quiet'", ":", "waiting"),
        # Set, and not yet in the menu.
        (
            'GRUB_CMDLINE_LINUX="quiet"',
            "echo GRUB_CMDLINE_LINUX=audit=1 >> /etc/default/grub",
            "pending",
        ),
        # The tool fails, and everything goes back.
        ('GRUB_CMDLINE_LINUX="quiet"', "touch /broken", "failed"),
        # A later file sets the line afresh.
        (
            'GRUB_CMDLINE_LINUX="quiet"',
            "echo GRUB_CMDLINE_LINUX=quiet > /etc/default/grub.d/zz.cfg",
            "lost",
        ),
        ('GRUB_CMDLINE_LINUX="quiet"', "touch /is-a-container", "none"),
        ('GRUB_CMDLINE_LINUX="quiet"', "chmod -x /etc/grub.d/10_linux", "none"),
        ('GRUB_CMDLINE_LINUX="quiet"', "touch /etc/kernel/proxmox-boot-uuids", "none"),
    ],
)
@pytest.mark.parametrize(
    ("tool", "menu"),
    [
        ("update-grub", "/boot/grub/grub.cfg"),
        ("grub2-mkconfig", "/boot/grub2/grub.cfg"),
    ],
)
def test_the_boot_line_is_the_sites_first(
    tool: str, menu: str, site: str, then: str, did: str, network: str
) -> None:
    distro = next(d for d in harness.DISTROS if d["id"] == "debian-13")
    out = {
        "update-grub": f"out={menu}",
        "grub2-mkconfig": '[ "$1" = -o ] || exit 2; out=$2',
    }[tool]
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        _pretend_a_host(name)
        _write(name, f"/usr/local/bin/{tool}", _MKCONFIG.format(out=out))
        _write(name, "/etc/default/grub", f"{site}\n")
        made = harness.exec_in(
            name,
            f"mkdir -p {menu.rpartition('/')[0]} /etc/kernel /etc/default/grub.d"
            " && install -D /dev/null /etc/grub.d/10_linux"
            f" && {tool} -o {menu} && {then}",
        )
        assert made.returncode == 0, made.stderr
        before = harness.exec_in(name, _BOOT_FILES).stdout
        was = harness.read_file(name, menu).splitlines()
        booted = _booted(name)
        seen = "on" if booted and did in ("waiting", "pending", "none") else did
        assert _boot(name, "on") == seen
        changed = harness.exec_in(name, _BOOT_FILES).stdout != before
        assert changed == (did == "added")
        if did == "added":
            was[1:3] = [f"{line} audit=1" for line in was[1:3]]
            assert harness.read_file(name, menu).splitlines() == was
            # The host has restarted since, and still came up without it.
            harness.exec_in(name, "touch -d 1971-01-01 /note")
            assert _boot(name, "on") == ("on" if booted else "ignored")
            assert _boot(name, "off", "dry") == "removed"
            harness.exec_in(name, "touch /broken")
            assert _boot(name, "off") == "left"
            harness.exec_in(name, "rm /broken")
            # The menu still has it, and what the menu is made from doesn't.
            assert _boot(name, "on") == "added"
            # A file the site has made since stays, whatever runs after it.
            _write(name, "/etc/kernel/cmdline", "root=UUID=1 ro\n")
            _boot(name, "on")
            harness.exec_in(name, "sed -i.was 's/^tool .*/tool grubby/' /note")
            assert [_boot(name, want) for want in ("on", "off")] == ["left", "left"]
            harness.exec_in(name, "mv /note.was /note")
        assert _boot(name, "off") == ("removed" if did == "added" else "")
        if did == "added":
            assert harness.exec_in(name, "rm /etc/kernel/cmdline").returncode == 0
        assert harness.exec_in(name, _BOOT_FILES).stdout == before
    finally:
        harness.teardown_uut(distro)


def test_a_containers_boot_line_is_its_hosts(network: str) -> None:
    distro = next(d for d in harness.DISTROS if d["id"] == "debian-13")
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        said = " ".join(harness.converge(distro).stdout.split())
        assert ("The role can't put audit=1" in said) != _booted(name)
        note = harness.exec_in(name, "test -e /var/lib/hyperi_audit/boot-audit")
        assert note.returncode != 0
    finally:
        harness.teardown_uut(distro)
