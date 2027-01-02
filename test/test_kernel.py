"""The rendered rulesets on a real kernel: every rule loads, and the keys fire.

These load audit rules into the running kernel through sudo, so they run only
with HYPERI_AUDIT_KERNEL_TESTS=1: the kernel job in CI, or a lab VM.
"""

import json
import os
import platform
import pwd
import re
import shlex
import subprocess
import tempfile
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

import harness
import ruleset

pytestmark = [
    pytest.mark.kernel,
    pytest.mark.skipif(
        os.environ.get("HYPERI_AUDIT_KERNEL_TESTS") != "1",
        reason="loads audit rules into the host kernel (HYPERI_AUDIT_KERNEL_TESTS=1)",
    ),
]

LEVELS = ("low", "medium", "high")
OVERLAYS: list[str] = ruleset.variables()["hyperi_linux_overlays"]
COMBOS = [
    *([level] for level in LEVELS),
    *(["low", x] for x in OVERLAYS),
    ["high", *OVERLAYS],
]
# What each trigger runs under: a level, or every profile at once.
FIRED = {**{level: [level] for level in LEVELS}, "everything": ["high", *OVERLAYS]}

LOGIN_UID = os.getuid()
LOGIN_USER = os.environ.get("USER", "runner")
SELINUX = Path("/sys/fs/selinux/enforce").exists()

# Each has a rule only where its folder is there when the ruleset is rendered.
SETUP = (
    "mkdir -p ~/.kube ~/.ssh ~/.claude ~/.vscode-server/extensions; "
    "mkdir -p ~/.config/systemd/user; touch ~/.kube/config ~/.npmrc; "
    "test -e ~/.ssh/id_ecdsa || ssh-keygen -q -t ecdsa -N '' -f ~/.ssh/id_ecdsa"
)
# The role makes these at boot, as a rule on a socket needs its folder.
RUNTIME_DIRS = ("/run/containerd", "/run/crio", "/run/podman")

CONNECT = (
    "python3 -c 'import socket; s = socket.socket(); "
    's.bind(("127.0.0.1", 0)); s.listen(); '
    "socket.create_connection(s.getsockname())'"
)
# The call returns before the connection is made, as nginx's and curl's do.
CONNECT_LATER = CONNECT.replace(
    "socket.create_connection(s.getsockname())",
    "c = socket.socket(); c.setblocking(False); c.connect_ex(s.getsockname())",
)
UNIX_CONNECT = (
    'sudo python3 -c \'import os, socket; p = "/run/podman/podman.sock"; '
    "there = os.path.exists(p); s = socket.socket(socket.AF_UNIX); "
    "there or (s.bind(p), s.listen()); "
    "socket.socket(socket.AF_UNIX).connect(p); there or os.remove(p)'"
)
NGINX = "/usr/sbin/nginx"
POSTGRES = "/var/lib/pgsql" if SELINUX else "/var/lib/postgresql"
PTRACE = "python3 -c 'import ctypes; ctypes.CDLL(None).ptrace({}, 0, 0, 0)'"
PROBE = "/usr/local/bin/hyperi-probe"
# personality(-1) by the 32-bit way in, which a 64-bit program on x86 can take as well:
# push rbx, mov eax 136, mov ebx -1, int 0x80, pop rbx, ret.
IN_32_BIT = (
    "python3 -c 'import ctypes, mmap; m = mmap.mmap(-1, 4096, prot=7); "
    'm.write(bytes.fromhex("53b888000000bbffffffffcd805bc3")); '
    "ctypes.CFUNCTYPE(None)(ctypes.addressof(ctypes.c_char.from_buffer(m)))()'"
)
# Ubuntu's 6.8 kernel matches no rule on an AppArmor label, so the role names none.
LABELS = SELINUX or not platform.release().startswith("6.8.")
# Two modes, as systemd-tmpfiles leaves a file alone whose mode is right.
TMPFILES = "; ".join(
    f"echo f /var/log/wtmp {mode} root utmp | {{0}}systemd-tmpfiles --create -"
    for mode in ("0660", "0664")
)
# If dpkg fails, the file made by hand logs and the silent case fails.
PACKAGE = (
    "d=$(mktemp -d); mkdir -p $d/p/DEBIAN $d/p/usr/bin; "
    "printf 'Package: hyperi-probe\nVersion: 1\nArchitecture: all\n"
    "Maintainer: x\nDescription: x\n' > $d/p/DEBIAN/control; "
    "cp /usr/bin/true $d/p/usr/bin/hyperi-probe; dpkg-deb -b $d/p $d/x.deb; "
    "dpkg -i $d/x.deb && dpkg -r hyperi-probe || "
    "{ touch /usr/bin/hyperi-failed; rm /usr/bin/hyperi-failed; }; rm -r $d"
)
# It fails, as the folder isn't there.
PLAIN_MOUNT = (
    "python3 -c 'import ctypes; "
    'ctypes.CDLL(None).mount(b"none", b"/hyperi-none", b"tmpfs", 0, None)\''
)
ULP = 'socket.socket().setsockopt(6, 31, b"tls")'
IMAGE = "docker.io/library/busybox:1.37"
# Under SELinux only a container runtime can give a command a container's label.
PODMAN = f"podman run --rm --network none --cap-add SYS_ADMIN {IMAGE} {{}}"
APPARMOR = (
    "printf 'profile hyperi-probe flags=(complain) {{}}' > /run/hyperi-probe; "
    "apparmor_parser -r /run/hyperi-probe; "
    "aa-exec -p hyperi-probe -- {}; apparmor_parser -R /run/hyperi-probe; "
    "rm /run/hyperi-probe"
)
CONFINED = PODMAN if SELINUX else APPARMOR
CONFINER = "/usr/bin/podman" if SELINUX else "/usr/bin/aa-exec"
# AppArmor can refuse nsenter the namespace's file, and it stops before the call. This
# one fails and still logs. The container's image has no Python.
SETNS = (
    "nsenter -t 1 -m true"
    if SELINUX
    else "python3 -c 'import ctypes; ctypes.CDLL(None).setns(-1, 0)'"
)


def account(*names: str) -> str:
    """Return the first of these accounts the host has."""
    have = {entry.pw_name for entry in pwd.getpwall()}
    return next((name for name in names if name in have), names[0])


def probe_file(path: str) -> str:
    """Return a script that writes a file as root, and removes it if it was new."""
    new = f"touch {path}; rm {path}"
    return f"sudo sh -c 'if test -e {path}; then touch {path}; else {new}; fi'"


@dataclass(frozen=True, slots=True)
class Detection:
    """A trigger and the levels whose rules catch it.

    Attributes:
        key: The key that has to log it.
        levels: The levels it logs at, and everything for all profiles at once. It has
            to stay silent at the rest.
        script: What to run.
        login: The login id it runs with, or None for a service.
        user: The account it runs as.
        needs: A path without which the host can't run the trigger.
        can: Whether this host's kernel can log it.
    """

    key: str
    levels: str
    script: str
    login: int | None = LOGIN_UID
    user: str = LOGIN_USER
    needs: str = "/"
    can: bool = True


ALL = "low medium high everything"
FROM_MEDIUM = "medium high everything"
HIGH = "high everything"
# SELinux has a label for a privileged container, so no rule goes by the call alone.
UNLABELLED = "" if SELINUX else ALL
DETECTIONS = [
    Detection("systemd", ALL, probe_file("/etc/systemd/system/hyperi-probe.service")),
    Detection(
        "systemd",
        ALL,
        "cd ~/.config/systemd/user; touch probe.service; rm probe.service",
    ),
    Detection(
        "specialfiles",
        ALL,
        "mknod /tmp/hyperi-probe-disk b 7 0; rm /tmp/hyperi-probe-disk",
        login=None,
        user="root",
    ),
    Detection("cron", ALL, probe_file("/etc/cron.d/hyperi-probe")),
    Detection("rclocal", ALL, probe_file("/etc/rc.local")),
    Detection("pam", ALL, probe_file("/etc/pam.d/hyperi-probe")),
    Detection("etc_write", ALL, probe_file("/etc/hyperi-probe")),
    Detection("shadow", ALL, "sudo head -c1 /etc/shadow"),
    Detection(
        "devshm_exec",
        ALL,
        "cp /usr/bin/true /dev/shm/hp; /dev/shm/hp; rm -f /dev/shm/hp",
    ),
    Detection(
        "clock",
        ALL,
        "sudo python3 -c 'import time; "
        "time.clock_settime(time.CLOCK_REALTIME, time.time())'",
    ),
    # Reading the clock's settings is the same call as changing them.
    Detection(
        "clock",
        ALL,
        "python3 -c 'import ctypes; "
        "ctypes.CDLL(None).clock_adjtime(0, ctypes.create_string_buffer(512))'",
    ),
    Detection(
        "raw_socket", ALL, "sudo python3 -c 'import socket; socket.socket(17, 2)'"
    ),
    Detection("time", HIGH, "touch -d 2001-01-01 /tmp/hyperi-probe-time"),
    # The kernel goes by how a file is opened, so none of these has to write a byte.
    Detection("program_change", ALL, f"sudo cp /usr/bin/true {PROBE}; sudo rm {PROBE}"),
    Detection("program_change", ALL, "sudo sh -c ': >> /usr/bin/getent'"),
    Detection("program_change", ALL, "sudo touch -r /usr/bin/getent /usr/bin/getent"),
    Detection("program_change", ALL, probe_file("/usr/local/lib/libhyperi-probe.so")),
    Detection("program_change", "", "ls /usr/bin /usr/local/lib"),
    Detection("program_change", "", PACKAGE, user="root", needs="/usr/bin/dpkg-deb"),
    Detection("session", ALL, probe_file("/var/log/wtmp")),
    Detection("session", ALL, probe_file("/var/log/btmp")),
    Detection("session", ALL, probe_file("/var/lib/wtmpdb/wtmp.db")),
    Detection("session", ALL, TMPFILES.format("sudo ")),
    # compliance logs every program that writes one.
    Detection("session", "everything", TMPFILES.format(""), login=None, user="root"),
    Detection("login", ALL, probe_file("/var/log/lastlog")),
    Detection("login", ALL, probe_file("/var/lib/lastlog/lastlog2.db")),
    # ATTACH is one of the five requests that change another process, TRACEME isn't.
    Detection("ptrace", ALL, PTRACE.format(16)),
    Detection("ptrace", "", PTRACE.format(0)),
    Detection("connect4", HIGH, CONNECT),
    Detection("connect4", HIGH, CONNECT_LATER),
    Detection(
        "shell_connect", FROM_MEDIUM, "bash -c 'exec 3<>/dev/tcp/127.0.0.1/22' || true"
    ),
    Detection("runtime_sock", ALL, UNIX_CONNECT),
    # The kernel makes these entries again once it has dropped them from its cache.
    Detection(
        "sysctl_config",
        ALL,
        "sudo sh -c 'echo 2 > /proc/sys/vm/drop_caches; "
        "cat /proc/sys/kernel/sysrq | tee /proc/sys/kernel/sysrq'",
    ),
    Detection("runtime_binary", ALL, probe_file("/usr/bin/crun")),
    Detection("ssh_binary", ALL, "sudo touch /usr/bin/ssh-keygen"),
    Detection("cred_read", ALL, "head -c1 ~/.kube/config"),
    Detection(
        "tunnel",
        ALL,
        "sudo cp /usr/bin/true /usr/local/bin/chisel; chisel; "
        "sudo rm /usr/local/bin/chisel",
    ),
    Detection("ktls", ALL, f"python3 -c 'import socket; {ULP}'"),
    Detection("sudo", ALL, "sudo true"),
    # A setuid program no watch names, and passwd, whose watch has to keep its key.
    Detection(
        "setuid_exec",
        ALL,
        "sudo install -m 4755 /usr/bin/true /usr/bin/hyperi-probe; "
        "hyperi-probe; sudo rm /usr/bin/hyperi-probe",
    ),
    Detection("passwd", ALL, "passwd --help"),
    Detection("admin_exec", FROM_MEDIUM, "sudo /usr/bin/true"),
    Detection("root_exec", FROM_MEDIUM, "/usr/bin/true", login=0, user="root"),
    # A system account's login id, as a login by root or a person has a narrower rule.
    Detection("priv_ctx_exec", HIGH, "/usr/bin/true", login=1, user="root"),
    Detection("service_shell", ALL, "bash -c true", login=None, user="nobody"),
    Detection("service_shell", "", "bash -c true", login=None, user="root"),
    Detection(
        "container_escape",
        ALL,
        CONFINED.format("unshare -m true"),
        login=None,
        user="root",
        needs=CONFINER,
    ),
    # Elsewhere the two that go by the call alone stand in for it.
    Detection(
        "container_escape",
        ALL,
        f"podman run --rm --network none --privileged {IMAGE} unshare -m true",
        login=None,
        user="root",
        needs=CONFINER,
        can=SELINUX,
    ),
    # The rules that go by the call alone leave this one out.
    Detection(
        "container_escape",
        ALL,
        CONFINED.format(SETNS),
        login=None,
        user="root",
        needs=CONFINER,
        can=LABELS,
    ),
    # A privileged container has the host's own label, so these look like one.
    Detection(
        "container_escape", UNLABELLED, "unshare -m true", login=None, user="root"
    ),
    Detection("container_escape", UNLABELLED, PLAIN_MOUNT, login=None, user="root"),
    Detection(
        "setuid_set",
        ALL,
        "python3 -c 'import os, tempfile; f = tempfile.mkstemp()[1]; "
        "os.chmod(f, 0o4755); os.remove(f)'",
    ),
    Detection(
        "mount",
        ALL,
        'd=$(mktemp -d); sudo mount -t tmpfs hp "$d"; sudo umount "$d"; rmdir "$d"',
    ),
    Detection("namespace", ALL, "unshare --user true"),
    Detection("32bit-abi", ALL, IN_32_BIT, can=platform.machine() == "x86_64"),
    Detection("namespace", FROM_MEDIUM, "sudo nsenter -t 1 -m true"),
    Detection("chroot", FROM_MEDIUM, "sudo chroot / /usr/bin/true"),
    Detection("boot", FROM_MEDIUM, probe_file("/boot/hyperi-probe")),
    Detection("sysctl_exec", FROM_MEDIUM, "sudo sysctl -n kernel.ostype"),
    Detection("ssh_keys", ALL, "touch ~/.ssh/authorized_keys"),
    Detection("shellprofile", HIGH, "touch ~/.profile"),
    Detection("perm_mod", HIGH, "touch /tmp/hp-mode; chmod 600 /tmp/hp-mode"),
    Detection("filedel", HIGH, "touch /tmp/hp-gone; rm /tmp/hp-gone"),
    Detection(
        "power_abuse",
        HIGH,
        "sudo install -d -o nobody /home/hyperi-probe; sudo ls /home/hyperi-probe; "
        "sudo rmdir /home/hyperi-probe",
    ),
    Detection("denied", HIGH, "cat /etc/sudoers"),
    Detection("denied", HIGH, "touch /etc/services", needs="/etc/services"),
    Detection(
        "setid_fail",
        HIGH,
        "python3 -c 'import ctypes; ctypes.CDLL(None).setuid(0)'",
    ),
    # python3 is a symlink on every target, so this proves the role resolved it.
    Detection("python", HIGH, "python3 -c 0"),
    Detection("session_exec", HIGH, "/usr/bin/basename x"),
    # The overlays, against the services a host has.
    Detection(
        "webshell",
        "everything",
        "id",
        login=None,
        user=account("www-data", "nginx"),
        needs=NGINX,
    ),
    Detection(
        "service_exec",
        "everything",
        "id",
        login=None,
        user="postgres",
        needs=POSTGRES,
    ),
    Detection(
        "service_config",
        "everything",
        probe_file("/etc/nginx/conf.d/hyperi-probe"),
        needs="/etc/nginx/conf.d",
    ),
    Detection(
        "service_binary", "everything", "sudo touch /usr/sbin/nginx", needs=NGINX
    ),
    Detection("service_tool", "everything", "sudo nginx -v", needs=NGINX),
    Detection(
        "service_secret",
        "everything",
        "sudo head -c1 /etc/ssh/ssh_host_ed25519_key",
        needs="/etc/ssh/ssh_host_ed25519_key",
    ),
    Detection("privileged", "everything", "chfn --help", needs="/usr/bin/chfn"),
    Detection("cred_read", "everything", "head -c1 ~/.npmrc"),
    # A build runner is a service, so its jobs have no login id.
    Detection("cred_read", "everything", "head -c1 ~/.npmrc", login=None),
    Detection("cred_read", "everything", "head -c1 ~/.ssh/id_ecdsa"),
    Detection("cred_read", "everything", "ssh-keygen -y -f ~/.ssh/id_ecdsa"),
    Detection("autorun", "everything", "touch ~/.claude/settings.json"),
    Detection(
        "extension", "everything", "touch ~/.vscode-server/extensions/extensions.json"
    ),
    Detection("connect4", "everything", CONNECT, login=None, user="nobody"),
    Detection(
        "container_exec",
        "everything",
        CONFINED.format("true"),
        login=None,
        user="root",
        needs=CONFINER,
        can=LABELS,
    ),
]

SHARED = json.loads((harness.HERE / "triggers.json").read_text(encoding="utf-8"))


def from_row(row: Mapping) -> Detection:
    """Return a row of triggers.json as a trigger. All profiles at once log it too."""
    who = row.get("as", "root")
    commands = [shlex.join(x) for x in (*row["do"], *row.get("undo", ()))]
    return Detection(
        row["expect"][0],
        " ".join([*row["levels"], "everything"]),
        "; ".join(commands),
        login=None if who == "service" else LOGIN_UID,
        user=LOGIN_USER if who == "account" else "root",
    )


def release() -> set[str]:
    """Return this host's release as a row can name it, such as rocky and rocky-9.9."""
    if not Path("/etc/os-release").exists():
        return set()
    here = platform.freedesktop_os_release()
    return {here["ID"], f"{here['ID']}-{here.get('VERSION_ID', '')}"}


DETECTIONS += [
    from_row(row)
    for row in SHARED["rows"]
    if not (named := row.get("needs", {}).get("os_releases")) or release() & set(named)
]

PATH_FIELD = re.compile(r"(?:^-w |-F (?:path|dir|exe)=)(\S+)")


def sudo(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run a command as root through sudo."""
    return harness.run(["sudo", *args], check=check, timeout=120)


def render(folder: Path) -> None:
    """Render every ruleset the tests load, in one run of Ansible.

    The combinations have the longer keys, and the ones that triggers run under the
    plain. More than two profiles at once have containers on too.
    """
    named = {
        **{"-".join(x): (x, True) for x in COMBOS},
        **{f"det-{name}": (profiles, False) for name, profiles in FIRED.items()},
    }
    variables = {
        "rulesets": [
            {
                "out": str(folder / f"{name}.rules"),
                "profiles": profiles,
                "containers": len(profiles) > 2,
                "labels": labels,
            }
            for name, (profiles, labels) in named.items()
        ],
        "lsm": "selinux" if SELINUX else "apparmor" if LABELS else "",
    }
    harness.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "render.yml",
            "-e",
            json.dumps(variables),
        ],
        cwd=harness.HERE,
        env=harness.ansible_env(),
    )


def explained(rule: str, error: str) -> bool:
    """Return True when this host lacks what the rule refers to.

    Expected on some distros: a watch whose directory is missing here, an SELinux
    field without SELinux, or an AppArmor profile that isn't loaded. The role drops
    syscall names this auditctl does not know, so an unknown one is a failure.
    """
    if "Syscall name unknown" in error:
        return False
    if "subj_type=" in rule and not SELINUX:
        return True
    if role := re.search(r"subj_role=(\S+)", rule):
        loaded = "/sys/kernel/security/apparmor/profiles"
        return sudo("grep", "-qw", role[1], loaded, check=False).returncode != 0
    m = PATH_FIELD.search(rule)
    if not m:
        return False
    target = Path(m.group(1).rstrip("/"))
    return not (target if "-F dir=" in rule else target.parent).exists()


def load_unlocked(path: Path) -> str:
    """Load a ruleset without its final -e 2, and return what auditctl said."""
    # Its line numbers have to stay the file's own.
    text = path.read_text(encoding="utf-8")
    sudo("auditctl", "-D")
    with tempfile.NamedTemporaryFile(
        "w", suffix=".rules", encoding="utf-8"
    ) as unlocked:
        unlocked.write(text.replace("\n-e 2", "\n## -e 2"))
        unlocked.flush()
        done = sudo("auditctl", "-R", unlocked.name, check=False)
    return done.stdout + done.stderr


@pytest.fixture(scope="module")
def workdir() -> Iterator[Path]:
    """A scratch directory with the rulesets, and a clean kernel ruleset afterwards."""
    harness.run(["sh", "-c", SETUP])
    sudo("mkdir", "-p", *RUNTIME_DIRS)
    try:
        for command in SHARED["setup"]:
            harness.run(["sudo", *command], cwd=harness.HERE)
        with tempfile.TemporaryDirectory(prefix="hyperi-kernel-") as d:
            render(Path(d))
            yield Path(d)
    finally:
        sudo("auditctl", "-D", check=False)
        for command in SHARED["cleanup"]:
            sudo(*command, check=False)


def rejected(path: Path) -> list[str]:
    """Load a ruleset and return each rule the kernel turned down, with why.

    With -i in the file auditctl carries on past an error, and names the line.
    """
    sudo("auditctl", "-D")
    lines = path.read_text(encoding="utf-8").splitlines()
    said = load_unlocked(path)
    held = sudo("auditctl", "-l").stdout.splitlines()
    sudo("auditctl", "-D")
    out, before = [], ""
    for line in said.splitlines():
        if found := re.search(r"error in line (\d+)", line):
            out.append(f"{lines[int(found[1]) - 1]}\n    {before}")
        else:
            before = line.strip()
    asked = sum(line.startswith(("-a ", "-w ")) for line in lines)
    loaded = sum(line.startswith(("-a ", "-w ")) for line in held)
    assert loaded >= asked - len(out), f"{loaded} of {asked} loaded: {said}"
    return out


@pytest.mark.parametrize("profiles", COMBOS, ids="+".join)
def test_every_rule_loads(profiles: list[str], workdir: Path) -> None:
    path = workdir / f"{'-'.join(profiles)}.rules"
    assert re.search(r"-k T\d{4}", path.read_text(encoding="utf-8"))
    bad = [x for x in rejected(path) if not explained(*x.split("\n", 1))]
    assert not bad, "rules the kernel rejected:\n" + "\n".join(bad)


@pytest.mark.parametrize("profile", LEVELS)
def test_reference_file_loads(profile: str) -> None:
    """Check a rules/ file loads standalone.

    A syscall some host lacks has a line of its own, so only a one-syscall line
    may fail on an unknown name. A merged line holds only portable names. Kernels
    such as Rocky 9's turn down a mute for a program the host doesn't have, which
    costs no detection.
    """
    path = harness.HERE.parent / "rules" / f"hyperi-audit-{profile}.rules"
    bad = []
    for entry in rejected(path):
        rule, why = entry.split("\n", 1)
        lone = "Syscall name unknown" in why and rule.count(" -S ") == 1
        program = re.search(r"-F exe=(\S+)", rule)
        mute = rule.startswith("-a never") and program and not Path(program[1]).exists()
        if not lone and not mute and not explained(rule, why):
            bad.append(entry)
    assert not bad, "rules the kernel rejected:\n" + "\n".join(bad)


def audit_log() -> list[str]:
    """Return the audit log's lines, the rotated files first."""
    out = sudo("sh", "-c", "ls -tr /var/log/audit/audit.log* | xargs cat").stdout
    return out.splitlines()


def settle() -> None:
    """Wait until auditd has written every event the kernel queued so far.

    The marker joins the same queue, so once it is in the log, so is the rest.
    """
    # A full backlog drops a marker, and a rotation moves it to another file.
    for _ in range(3):
        marker = f"hyperi_settle_{time.monotonic_ns()}"
        sudo("auditctl", "-m", marker)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            log = sudo("grep", "-q", marker, "/var/log/audit/audit.log", check=False)
            if log.returncode == 0:
                return
            time.sleep(0.2)
    pytest.fail("none of three markers reached the audit log in 30 s")


def lost() -> int:
    """Return how many events the kernel has dropped since boot."""
    out = sudo("auditctl", "-s", check=False).stdout
    m = re.search(r"^lost (\d+)", out, re.MULTILINE)
    return int(m.group(1)) if m else 0


def keys(line: str) -> set[str]:
    """Return the keys in a record. Two come as hex, with a 0x01 between them."""
    if m := re.search(r'\bkey="([^"]+)"', line):
        return {m[1]}
    if m := re.search(r"\bkey=([0-9A-F]{2,})\b", line):
        return set(bytes.fromhex(m[1]).decode().split("\x01"))
    return set()


def trigger(detection: Detection, marker: str) -> str:
    """Run a trigger with the login id and account it names, and return its output.

    A unit starts with no login id, and the kernel lets one be set just once. The
    markers come from the unit, as a sudo of our own would log rules too.
    """
    login = ""
    if detection.login is not None:
        login = f"echo {detection.login} > /proc/self/loginuid; "
    # runuser, as sudo from root would log rules of its own.
    quoted = shlex.quote(detection.script)
    script = (
        f"auditctl -m {marker}_from; "
        f"( {login}exec runuser -u {detection.user} -- sh -c {quoted} ); "
        f"auditctl -m {marker}_to"
    )
    home = f"HOME={Path.home() if detection.user == LOGIN_USER else '/'}"
    unit = ("systemd-run", "--quiet", "--wait", "--pipe", "--collect", "-E", home)
    ran = sudo(*unit, "sh", "-c", script, check=False)
    return ran.stdout + ran.stderr


@dataclass(frozen=True, slots=True)
class Fired:
    """What each trigger logged under one ruleset.

    Attributes:
        name: A level, or everything for all profiles at once.
        logged: The keys logged between a trigger's two markers, where both arrived.
        said: What each trigger printed.
        held: The rules the kernel held.
        dropped: How many events the kernel lost during the run.
    """

    name: str
    logged: dict[Detection, set[str]]
    said: dict[Detection, str]
    held: list[str]
    dropped: int


def fire_all(name: str) -> Fired:
    """Fire every trigger this host can run, and again where its markers were dropped.

    A kernel booted without audit=1 empties its queue, uncounted, when auditd stops
    reading for half a second.
    """
    held = sudo("auditctl", "-l", check=False).stdout.splitlines()
    before = lost()
    said, logged = {}, {}
    for _ in range(3):
        run = f"hyperi_mark_{time.monotonic_ns()}"
        for i, detection in enumerate(DETECTIONS):
            there = detection.can and Path(detection.needs).exists()
            if there and detection not in logged:
                said[detection] = trigger(detection, f"{run}_{i}")
        settle()
        logged |= read_marked(run)
        if logged.keys() == said.keys():
            break
    return Fired(name, logged, said, held, lost() - before)


def read_marked(run: str) -> dict[Detection, set[str]]:
    """Return the keys logged between each trigger's two markers.

    The kernel numbers an event as it happens. Another process can add a key between
    two markers.
    """
    serials, seen = {}, {}
    for line in audit_log():
        serial = re.search(r"msg=audit\([\d.]+:(\d+)\)", line)
        if not serial:
            continue
        if found := re.search(rf"{run}_(\d+_(?:from|to))\b", line):
            # The numbers start again at boot, so an older boot's go.
            if not serials:
                seen.clear()
            serials[found[1]] = int(serial[1])
        # The markers are auditctl as well, which has a rule of its own.
        elif (
            re.match(r"(?:node=\S+ )?type=SYSCALL ", line)
            and ' comm="auditctl" ' not in line
        ):
            seen[int(serial[1])] = keys(line)
    logged = {}
    for i, detection in enumerate(DETECTIONS):
        if {f"{i}_from", f"{i}_to"} <= serials.keys():
            own = range(serials[f"{i}_from"], serials[f"{i}_to"])
            logged[detection] = set().union(*(seen.get(n, set()) for n in own))
    return logged


@pytest.fixture(scope="module", params=FIRED)
def fired(request: pytest.FixtureRequest, workdir: Path) -> Fired:
    """Every trigger, run under a level or under every profile at once."""
    path = workdir / f"det-{request.param}.rules"
    load_unlocked(path)
    return fire_all(request.param)


@pytest.mark.parametrize("detection", DETECTIONS, ids=lambda d: d.key)
def test_detection(detection: Detection, fired: Fired) -> None:
    if not detection.can:
        pytest.skip("this kernel can't log it")
    if detection not in fired.said:
        # CI installs everything a trigger needs.
        (pytest.fail if os.environ.get("CI") else pytest.skip)(f"no {detection.needs}")
    print(fired.said[detection])
    marks = f"no markers in the log, {fired.dropped} events lost in the run"
    assert detection in fired.logged, marks
    logged = fired.logged[detection]
    if fired.name in detection.levels.split():
        named = re.compile(rf"(?:-k |key=){re.escape(detection.key)}(?=\s|$)")
        assert detection.key in logged, (
            f"{detection.key} did not fire at {fired.name}, it logged {logged}. "
            f"{fired.dropped} events lost in the run. "
            f"Loaded: {[line for line in fired.held if named.search(line)]}"
        )
    else:
        assert detection.key not in logged, f"{detection.key} fired at {fired.name}"


def test_semantics_probes() -> None:
    probe = sudo("bash", str(harness.HERE / "lab" / "semantics.sh"))
    out = probe.stdout + probe.stderr
    expected = {
        "E1": "true=1 false=1",
        "E2": "true=0 false=1",
        "E3": "true=0 false=1",
        "E3b": "true=1",
        "E4": "true=0",
        "E5": "cat=0 head=1",
        "E6": "daemon_true=1",
        "E7": "read=0 touch=1",
    }
    for case, text in expected.items():
        line = next((x for x in out.splitlines() if x.startswith(case + " ")), "")
        assert text in line, f"{case}: {line or 'missing'}\n{out}"
