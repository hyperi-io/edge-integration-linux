"""The whole role on a real host: services restart, rules load, the TLS check runs.

This deploys to the machine it runs on and leaves its audit rules locked until
reboot, so it runs in a disposable VM, with HYPERI_AUDIT_DEPLOY_TESTS=1. Only
test_arrival.py runs after it, as that needs the locked rules.
The tests run in order, each on the host the one before left.
"""

import contextlib
import json
import os
import pwd
import re
import socket
import socketserver
import struct
import threading
import time
from collections.abc import Generator, Iterator, Mapping

import pytest

import harness

pytestmark = [
    pytest.mark.kernel,
    pytest.mark.skipif(
        os.environ.get("HYPERI_AUDIT_DEPLOY_TESTS") != "1",
        reason="deploys to this host (HYPERI_AUDIT_DEPLOY_TESTS=1)",
    ),
]

STATE = "/var/lib/hyperi_audit"
STAMP = f"{STATE}/applied.json"
NO_CA = {
    "hyperi_receiver_transport": "tls",
    "hyperi_receiver_tls_ca_file": "/etc/rsyslog.d/none.pem",
    "hyperi_receiver_tls_server_name": "receiver.example",
}
RECORDS = "/var/log/hyperi-tls/records.ndjson"
CHECK = "hyperi-tls.service"
TIMER = "hyperi-tls.timer"
# The host's own files that the role edits.
EDITED = (
    "/etc/audit/auditd.conf",
    "/etc/rsyslog.conf",
    "/etc/audit/rules.d/audit.rules",
)
MENU = "/boot/grub/grub.cfg"
# What the unit takes away from the check, as systemd says it.
SANDBOX = {
    "User": "hyperi-tls",
    "NoNewPrivileges": "yes",
    "CapabilityBoundingSet": "",
    "PrivateNetwork": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "MemoryDenyWriteExecute": "yes",
    "PrivateDevices": "yes",
    "MemoryMax": "268435456",
    "TasksMax": "8",
    "TimeoutStartUSec": "1min",
    "LimitFSIZE": "16777216",
    "LimitCORE": "0",
    "ReadWritePaths": "/var/log/hyperi-tls",
}


def sudo(*args: str, check: bool = True) -> str:
    """Run a command as root and return its output."""
    return harness.run(["sudo", *args], timeout=120, check=check).stdout


def scan() -> None:
    """Run the check's unit, and show its own words when it fails."""
    done = harness.run(["sudo", "systemctl", "start", CHECK], timeout=120, check=False)
    said = sudo("journalctl", "-u", CHECK, "-n", "40", "-o", "cat", "--no-pager")
    assert done.returncode == 0, said


def deploy(
    state: str = "present",
    compliance: bool = True,
    dry_run: bool = False,
    profile: str = "cnsa2",
    check: bool = True,
    forward: bool = True,
    restart: bool = True,
    settings: Mapping[str, object] | None = None,
) -> str:
    """Run the fleet play on this host, services included, and return its output."""
    variables = {
        "hyperi_hosts": "localhost",
        "hyperi_linux_state": state,
        "hyperi_receiver_address": "127.0.0.1",
        "hyperi_receiver_port_audit": "12201",
        "hyperi_linux_profiles": [
            *("postgresql", "web", "medium"),
            *(["tls-check"] if compliance else []),
        ],
        "hyperi_tls_check_profile": profile,
        "hyperi_forward": forward,
        "hyperi_linux_start_services": restart,
        **(settings or {}),
    }
    return harness.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "-c",
            "local",
            "hyperi.linux.fleet",
            "-e",
            json.dumps(variables),
            *(["--check"] if dry_run else []),
        ],
        check=check,
        cwd=harness.HERE,
        env=harness.ansible_env(),
    ).stdout


def pid(unit: str) -> str:
    """Return a running service's main pid."""
    return sudo("systemctl", "show", "-p", "MainPID", "--value", unit).strip()


def condition_met() -> str:
    """Return whether systemd ran the check when last asked, as yes or no."""
    shown = sudo("systemctl", "show", "-p", "ConditionResult", "--value", CHECK)
    return shown.strip()


@contextlib.contextmanager
def listen(port: int) -> Generator[list[str]]:
    """Collect every line that arrives on a port."""
    lines: list[str] = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            lines.extend(line.decode("utf-8", "replace") for line in self.rfile)

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with Server(("127.0.0.1", port), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield lines
        server.shutdown()


@pytest.fixture(scope="module")
def received() -> Iterator[list[str]]:
    """Return the syslog lines that arrive, with a listener on the audit port too."""
    with listen(12201), listen(12205) as lines:
        yield lines


@pytest.fixture(scope="module")
def originals() -> dict[str, str]:
    """Return the host's own config files as they were before the first deploy."""
    return {path: sudo("cat", path) for path in EDITED}


def wait_for(lines: list[str], text: str, timeout: int = 60) -> str:
    """Return the first line with text in it, once it has arrived."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = next((line for line in list(lines) if text in line), None)
        if found:
            return found
        time.sleep(0.5)
    raise AssertionError(f"{text} never arrived, last of {len(lines)}: {lines[-3:]}")


def log_natively(tag: str, message: str) -> None:
    """Log to journald as this user, in the protocol that takes any byte in a tag."""
    entry = b"PRIORITY=5\n"
    for key, value in (("SYSLOG_IDENTIFIER", tag), ("MESSAGE", message)):
        data = value.encode()
        entry += key.encode() + b"\n" + struct.pack("<Q", len(data)) + data + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
        journal.sendto(entry, "/run/systemd/journal/socket")


def test_a_removal_takes_the_rules_out_of_an_open_kernel(
    originals: dict[str, str],
) -> None:
    rules = "/etc/audit/rules.d"
    # A site's own rules with no -D, which fail when they load twice.
    sudo("sed", "-i", "/^-D/d", f"{rules}/audit.rules")
    for name, path in (("hyperi-audit", "/etc/hyperi-old"), ("site", "/etc/site")):
        rule = f"-w {path} -p wa -k {name}"
        sudo("sh", "-c", f"echo '{rule}' > {rules}/{name}.rules")
    sudo("auditctl", "-D")
    sudo("augenrules", "--load")
    assert "/etc/hyperi-old" in sudo("auditctl", "-l")
    before = pid("rsyslog")
    deploy(state="absent")
    held = sudo("auditctl", "-l")
    assert "/etc/site" in held
    assert "/etc/hyperi-old" not in held
    assert "hyperi" not in sudo("cat", "/etc/audit/audit.rules")
    assert pid("auditd") != "0"
    assert pid("rsyslog") == before, "it had no forwarder to take out"
    sudo("rm", f"{rules}/site.rules")
    stock = originals[EDITED[2]]
    sudo("python3", "-c", f"open({EDITED[2]!r}, 'w').write({stock!r})")
    sudo("auditctl", "-D")
    sudo("augenrules", "--load")


def test_a_removal_follows_a_first_deploy_that_failed(
    originals: dict[str, str],
) -> None:
    for _ in range(2):
        said = " ".join(deploy(check=False, settings=NO_CA).split())
        assert "none.pem' could not be accessed" in said, said[-3000:]
        assert "This host had no config that worked, so the new one stays" in said
        assert "applied.json" not in sudo("ls", STATE)
        # What a run that is cut off before the receiver check leaves.
        sudo("sh", "-c", f"echo '{{}}' > {STAMP}")
    # It stopped at the forwarder, so auditd.conf has no note of the role's values.
    assert "auditd-conf.json" not in sudo("ls", STATE)
    deploy(state="absent")
    assert not os.path.exists(harness.FORWARDER_PATH)
    assert sudo("cat", "/etc/audit/auditd.conf") == originals["/etc/audit/auditd.conf"]


def test_first_deploy_locks_the_rules_and_restarts_rsyslog(
    received: list[str], originals: dict[str, str]
) -> None:
    assert "enabled 2" not in sudo("auditctl", "-s"), "the kernel is already locked"
    # Some distros ship this. With it loaded no syscall is audited.
    sudo("sh", "-c", "echo '-a task,never' >> /etc/audit/rules.d/audit.rules")
    sudo("augenrules", "--load")
    assert "never,task" in sudo("auditctl", "-l")
    before = pid("rsyslog"), pid("auditd")
    assert before[0] != "0", "rsyslog has to run before the deploy"
    deploy(dry_run=True)
    assert (pid("rsyslog"), pid("auditd")) == before
    assert not os.path.exists("/usr/lib/hyperi-tls")
    kernels = re.findall(r"(?m)^\s*linux\s.*", sudo("cat", MENU))
    assert kernels
    assert not any("audit=" in line for line in kernels), kernels
    said = deploy()
    assert "Reboot this host" in said
    assert "boots with audit=1 from its next reboot" in " ".join(said.split())
    now = re.findall(r"(?m)^\s*linux\s.*", sudo("cat", MENU))
    # Each kernel has the options it had and one more.
    for was, line in zip(kernels, now, strict=True):
        assert sorted(line.split()) == sorted([*was.split(), "audit=1"])
    assert "enabled 2" in sudo("auditctl", "-s")
    # The role counts the rules the kernel holds, and warns when some are missing.
    assert "Kernel holds" in said
    assert "WARNING: Kernel holds" not in said
    rules = sudo("auditctl", "-l")
    assert "key=root_tmp" in rules
    # nginx and PostgreSQL are on this host, with accounts of their own.
    for user, key in (("www-data", "webshell"), ("postgres", "service_exec")):
        uid = pwd.getpwnam(user).pw_uid
        assert f"-S execve,execveat -F euid={uid} -F key={key}" in rules
    for path, key in (
        ("/etc/nginx/conf.d", "service_config"),
        ("/usr/sbin/nginx", "service_binary"),
        ("/etc/postgresql", "service_config"),
        ("/var/lib/postgresql", "service_secret"),
    ):
        rule = rf"{path}(/\S*)?( -[Fp] [^\n]*)? (-F key=|-k ){key}"
        assert re.search(rule, rules), path
    for top in ("/usr/lib", "/etc", "/var/lib", "/var/log"):
        assert f"dir={top}/hyperi-tls" in rules
    assert "never,task" not in rules
    probe = f"/etc/sudoers.d/zz-probe-{os.getpid()}"
    deadline = time.monotonic() + 30
    while f'name="{probe}"' not in sudo("cat", "/var/log/audit/audit.log"):
        assert time.monotonic() < deadline, f"no record of {probe}"
        sudo("touch", probe)
        sudo("rm", probe)
        time.sleep(1)
    after = pid("rsyslog"), pid("auditd")
    assert "0" not in after
    assert after[0] != before[0], "rsyslog did not restart"
    assert after[1] != before[1], "auditd did not restart"
    assert json.loads(sudo("cat", STAMP)).keys() == {"auditd", "rsyslog"}
    assert sudo("systemctl", "is-active", TIMER).strip() == "active"
    assert sudo("systemctl", "is-enabled", TIMER).strip() == "enabled"
    hourly = sudo("systemctl", "show", "-p", "TimersCalendar", "--value", TIMER)
    assert "OnCalendar=*-*-* *:00:00" in hourly
    # The deploy runs the check. The tests below start each scan themselves, once
    # that one is over.
    wait_for(received, "by HyperI started")
    sudo("systemctl", "stop", TIMER)
    scan()


def test_the_check_refuses_a_folder_another_account_can_write(
    received: list[str],
) -> None:
    sudo("chmod", "o+w", "/usr/lib/hyperi-tls")
    start = ["sudo", "systemctl", "start", CHECK]
    try:
        assert harness.run(start, timeout=120, check=False).returncode != 0
    finally:
        sudo("chmod", "go-w", "/usr/lib/hyperi-tls")
        sudo("systemctl", "reset-failed", CHECK, check=False)
    sudo("journalctl", "--sync")
    why = (
        "/usr/lib/hyperi-tls can be changed by an account that is not an administrator"
    )
    assert f"not run: {why}" in sudo(
        "journalctl", "-t", "hyperi-compliance", "-o", "cat", "--no-pager"
    )
    assert " hyperi-tls: {" in wait_for(received, f"nothing was checked, as {why}")


def test_the_check_runs_in_its_sandbox_and_its_records_arrive(
    received: list[str],
) -> None:
    before = sudo("cat", RECORDS)
    scan()
    assert len(sudo("cat", RECORDS)) > len(before)
    for name, value in SANDBOX.items():
        shown = sudo("systemctl", "show", "-p", name, "--value", CHECK).strip()
        assert shown == value, name
    # systemd lists every call the group holds.
    calls = sudo("systemctl", "show", "-p", "SystemCallFilter", "--value", CHECK)
    assert "openat" in calls.split()
    assert "ptrace" not in calls.split()
    # The timer can have run a scan of its own at the deploy.
    written = [json.loads(line) for line in sudo("cat", RECORDS).splitlines()]
    assert any("by HyperI started" in record["message"] for record in written)
    checks = [record["compliance"] for record in written if "compliance" in record]
    assert any(check["status_id"] == 3 for check in checks)
    libraries = {record["target"]["id"] for record in written if "target" in record}
    assert libraries == {"os-openssl", "os-gnutls"}
    assert not [
        record
        for record in written
        if "target" in record and record["compliance"]["status_id"] == 0
    ]
    for record in written:
        line = json.dumps(record, separators=(",", ":"))
        assert " hyperi-tls: {" in wait_for(received, line)


@pytest.mark.parametrize(
    ("name", "tag"),
    [
        ("plain", "hyperi-tls"),
        ("upper", "HYPERI-TLS"),
        ("pid", "hyperi-tls[1]"),
        ("space", " hyperi-tls"),
        ("tab", "\thyperi-tls"),
    ],
)
def test_the_receiver_never_gets_a_forged_record(
    received: list[str], name: str, tag: str
) -> None:
    log_natively(tag, f"FORGED-{name}")
    log_natively("someone", f"AFTER-{name}")
    wait_for(received, f"AFTER-{name}")
    assert not [line for line in received if f"FORGED-{name}" in line]


def test_a_tag_cannot_start_a_line_of_its_own(received: list[str]) -> None:
    forged = "\n<133>Dec 25 14:00:00 web9"
    log_natively(f"a{forged}", f"hyperi-tls: NEW-LINE{forged} hyperi-tls: {{}}")
    assert wait_for(received, "NEW-LINE").startswith("<13>")
    assert not [line for line in received if line.startswith("<133>Dec 25 14:00:00")]


@pytest.mark.parametrize(
    ("account", "read", "write"),
    [("hyperi-tls", True, True), ("syslog", True, False), ("nobody", False, False)],
    ids=["hyperi-tls", "syslog", "nobody"],
)
def test_no_account_can_put_another_file_where_rsyslog_reads(
    account: str, read: bool, write: bool
) -> None:
    folder = os.path.dirname(RECORDS)

    def can(script: str) -> bool:
        cmd = ["sudo", "runuser", "-u", account, "--", "sh", "-c", script]
        return harness.run(cmd, check=False).returncode == 0

    assert can(f"cat {RECORDS}") is read
    assert can(f"true >> {RECORDS}") is write
    assert not can(f"mv {RECORDS} {folder}/moved")
    assert not can(f"ln -sfn /etc/shadow {RECORDS}")
    assert not can(f"rm -f {RECORDS}")
    assert not can(f"touch {folder}/new")


def test_rotation_loses_no_record(received: list[str]) -> None:
    pad = f'seq -f \'{{"pad":%.0f,"x":"{"x" * 600}"}}\' 1 2000 >> {RECORDS}'
    sudo("runuser", "-u", "hyperi-tls", "--", "sh", "-c", pad)
    sudo("logrotate", "--verbose", "/etc/logrotate.conf")
    scan()
    assert sudo("ls", f"{RECORDS}.1").strip()
    (summary,) = sudo("cat", RECORDS).splitlines()
    wait_for(received, summary)
    wait_for(received, '{"pad":2000,')
    # sudo logs the command above, which has the text of a record in it.
    found = (re.search(r' hyperi-tls: {"pad":(\d+)', line) for line in received)
    assert sorted(int(x[1]) for x in found if x) == list(range(1, 2001))


def test_lost_records_come_back_at_boot(received: list[str]) -> None:
    folder = os.path.dirname(RECORDS)
    sudo("rm", "-r", folder)
    sudo("systemd-tmpfiles", "--create", "/etc/tmpfiles.d/hyperi-tls.conf")
    owners = sudo("stat", "-c", "%U:%G %a", folder, RECORDS).splitlines()
    assert owners == ["root:hyperi-tls 750", "hyperi-tls:hyperi-tls 640"]
    sudo("systemctl", "restart", "rsyslog")
    scan()
    wait_for(received, sudo("cat", RECORDS).splitlines()[-1])


def test_the_check_stays_quiet_where_hyperi_agent_runs() -> None:
    before = sudo("cat", RECORDS)
    sudo("systemd-run", "--unit=hyperi-agent", "sleep", "120")
    scan()
    assert condition_met() == "no"
    assert sudo("cat", RECORDS) == before
    sudo("systemctl", "stop", "hyperi-agent")
    scan()
    assert condition_met() == "yes"


def test_repeat_deploy_on_a_locked_kernel_restarts_nothing() -> None:
    assert "enabled 2" in sudo("auditctl", "-s"), "needs the first deploy"
    sudo("systemctl", "start", TIMER)
    before = pid("rsyslog"), pid("auditd")
    said = " ".join(deploy().split())
    assert "Reboot this host. It had" in said
    assert re.search(r"changed=0 .*failed=0", said), said
    assert (pid("rsyslog"), pid("auditd")) == before


def test_changes_apply_on_a_locked_kernel() -> None:
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", "/etc/audit/auditd.conf")
    before = pid("auditd")
    deploy()
    assert pid("auditd") not in ("0", before), "auditd did not restart"
    assert "freq = 200" in sudo("cat", "/etc/audit/auditd.conf")
    stock = "/etc/audit/rules.d/audit.rules"
    sudo("sh", "-c", f"echo '-a task,never' >> {stock}")
    # As after a reboot: the kernel holds the rules without that one.
    sudo("rm", "/var/run/hyperi-audit-reboot")
    assert "Reboot this host" not in deploy()
    assert "\n-a task,never" not in sudo("cat", stock)


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        # Another level writes auditd.conf before this one stops.
        (
            {
                "hyperi_receiver_port_audit": "12299",
                "hyperi_linux_profiles": ["low", "tls-check"],
            },
            "rsyslog holds no connection to 127.0.0.1, port 12299",
        ),
        # This one stops before the role reaches auditd, and has the TLS check off.
        (
            NO_CA | {"hyperi_linux_profiles": ["medium"]},
            "'/etc/rsyslog.d/none.pem' could not be accessed: No such file",
        ),
        (
            {"hyperi_linux_arrival_check": str(harness.HERE / "arrival_fails.yml")},
            "The receiver never got the probe",
        ),
    ],
    ids=["no-answer", "no-ca-file", "no-arrival"],
)
def test_a_deploy_that_fails_gets_the_old_config_back(
    settings: dict[str, object], reason: str
) -> None:
    files = (harness.FORWARDER_PATH, "/etc/audit/auditd.conf", STAMP)
    config = (*files, f"{STATE}/auditd-conf.json")
    kept = sudo("cat", *config)
    # A deploy that never finished: a copy of the good config, and a file since changed.
    sudo("mkdir", f"{STATE}/last")
    sudo("cp", "-p", *config, "/etc/audit/rules.d/hyperi-audit.rules", f"{STATE}/last")
    sudo("sh", "-c", f"echo '# half written' >> {harness.FORWARDER_PATH}")
    # Another program's connection to that port isn't rsyslog's.
    with (
        socket.create_server(("::1", 12299), family=socket.AF_INET6),
        socket.create_connection(("::1", 12299)),
    ):
        said = " ".join(deploy(check=False, settings=settings).split())
    assert "The deploy failed" in said, said[-3000:]
    assert reason in said.split("The deploy failed")[1], said[-3000:]
    assert "failed=1" in said, said[-3000:]
    assert "The config that worked before is back" in said
    assert sudo("cat", *config) == kept
    assert "last" not in sudo("ls", STATE)
    assert "0" not in (pid("rsyslog"), pid("auditd"))
    assert "changed=0" in deploy()


def test_a_deploy_with_another_profile_runs_the_check(received: list[str]) -> None:
    # Starting a stopped timer would run the check by itself.
    assert sudo("systemctl", "is-active", TIMER).strip() == "active"
    deploy(profile="cnsa2-strict")
    assert " hyperi-tls: {" in wait_for(received, "TLS check, cnsa2-strict:")


def test_turning_the_check_off_removes_it_from_a_running_host() -> None:
    deploy(compliance=False)
    assert sudo("systemctl", "is-active", TIMER, check=False).strip() == "inactive"
    assert "hyperi-tls" not in sudo("systemctl", "list-unit-files", "--no-pager")
    for path in (
        "/usr/lib/hyperi-tls",
        "/etc/hyperi-tls",
        "/var/lib/hyperi-tls",
        "/etc/logrotate.d/hyperi-tls",
        "/etc/tmpfiles.d/hyperi-tls.conf",
    ):
        assert not os.path.exists(path)


def test_a_site_file_that_turns_auditing_off_stops_the_deploy() -> None:
    rules = "/etc/audit/rules.d"
    sudo("mkdir", "-p", f"{rules}/old")
    # augenrules loads a link and skips a folder.
    for path in ("/etc/audit/site.txt", f"{rules}/old/10-old.rules"):
        sudo("sh", "-c", f"echo '-a never,task' > {path}")
    assert "has -a task,never" not in deploy()
    sudo("ln", "-s", "/etc/audit/site.txt", f"{rules}/00-site.rules")
    # What the role would put right if it got that far.
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", "/etc/audit/auditd.conf")
    sudo("sh", "-c", f"echo '-a task,never' >> {rules}/audit.rules")
    sudo("rm", "/etc/rsyslog.d/99-hyperi-rsyslog.conf")
    said = deploy(check=False)
    assert f"{rules}/00-site.rules has -a task,never" in " ".join(said.split())
    assert "failed=1" in said
    assert "changed=0" in said
    assert "freq = 100" in sudo("cat", "/etc/audit/auditd.conf")
    assert "\n-a task,never" in sudo("cat", f"{rules}/audit.rules")


def test_a_removal_leaves_the_host_as_it_was(originals: dict[str, str]) -> None:
    rules = "/etc/audit/rules.d"
    sudo("rm", "-r", f"{rules}/00-site.rules", f"{rules}/old", "/etc/audit/site.txt")
    deploy()
    # rsyslog sends on, as nothing restarts it once the forwarder's file has gone.
    deploy(forward=False, restart=False)
    # The site's own value since the deploy.
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", EDITED[0])
    before = pid("rsyslog"), pid("auditd")
    said = " ".join(deploy(state="absent").split())
    assert "since the deploy, so left alone: freq" in said
    assert "Reboot this host. Its kernel is locked" in said
    assert "The receiver never took the records in" not in said
    assert "without the role's audit=1 from its next reboot" in said
    assert "audit=1" not in sudo("cat", MENU)
    after = pid("rsyslog"), pid("auditd")
    assert "0" not in after
    assert after[0] != before[0], "rsyslog did not restart"
    assert after[1] != before[1], "auditd did not restart"
    # Three of the tests above each added that line.
    stock = originals[EDITED[2]] + "-a task,never\n" * 3
    assert [sudo("cat", path) for path in EDITED] == [
        re.sub(r"(?m)^freq = \d+$", "freq = 100", originals[EDITED[0]]),
        originals[EDITED[1]],
        stock,
    ]
    places = ("/etc", "/usr/lib", "/var/lib", "/var/log", "/run")
    named = ("-name", "*hyperi[-_]*", "-not", "-path", "/var/lib/rsyslog/*")
    # On a locked kernel auditd can't start again without the first, so the next boot
    # deletes both.
    waits = [
        "/etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf",
        "/etc/tmpfiles.d/hyperi-audit-removed.conf",
    ]
    unit = os.path.exists("/usr/lib/systemd/system/audit-rules.service")
    left = sudo("find", *places, *named).splitlines()
    due = "/run/hyperi-audit-reboot"
    assert sorted(left) == [*(waits if unit else []), due]
    assert "changed=0" in deploy(state="absent")
    # Some releases of augenrules write nothing while the kernel is locked. The next
    # boot runs it on an open one, which this stub of auditctl stands in for.
    name, step = ("audit-rules", "ExecStart") if unit else ("auditd", "ExecStartPost")
    runs = sudo("systemctl", "show", "-p", step, "--value", name)
    assert re.search(r"argv\[\]=\S*/augenrules --load ;", runs), runs
    stub = "echo 'echo enabled 1' > $d/auditctl; chmod +x $d/auditctl"
    merge = f"{stub}; PATH=$d:$PATH augenrules"
    sudo("sh", "-ec", f"d=$(mktemp -d); trap 'rm -r $d' EXIT; {merge}")
    merged = sudo("cat", "/etc/audit/audit.rules")
    assert "root_tmp" not in merged
    assert "\n-a task,never" in merged, "the host's own rules went too"
