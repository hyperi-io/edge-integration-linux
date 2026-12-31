"""The half of the audit bench that runs in the lab VM as root. bench.py drives it.

Standard library only, for the Python of the oldest distro the lab benches (3.9).
"""

import argparse
import gzip
import json
import os
import re
import shutil
import struct
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

WORK = Path("/var/lib/auditbench")
AUDIT_LOG = Path("/var/log/audit/audit.log")
MARK = "HYPERI-BENCH-MARK"
CLOCK = WORK / "clock"
STATIC_PORT, PROXY_PORT = 8008, 8009
NO_RULES = ("none", "none-again")
TICK = os.sysconf("SC_CLK_TCK")
SOURCE_FILES = 150
TREE_FILES = 2000

DEBIAN = "auditd rsyslog nginx postgresql valkey-server gcc libc6-dev make"
EL = """audit rsyslog nginx postgresql-server gcc make
checkpolicy policycoreutils-python-utils"""

NGINX = f"""
server {{
  listen {STATIC_PORT} reuseport;
  root /var/www/bench;
  keepalive_requests 1000000;
}}
server {{
  listen {PROXY_PORT} reuseport;
  keepalive_requests 1000000;
  location / {{ proxy_pass http://127.0.0.1:{STATIC_PORT}; }}
}}
"""

SOURCE = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int f%(n)d(int a) {
  char b[64];
  snprintf(b, sizeof b, "%%d", a);
  return atoi(b) + %(n)d;
}
"""

MAKEFILE = """OBJS = $(patsubst %.c,%.o,$(wildcard *.c))
lib.a: $(OBJS)
\tar rcs $@ $(OBJS)
%.o: %.c
\tcc -O1 -c -o $@ $<
"""


def run(*args: str, check: bool = True) -> str:
    """Run a command and return its output."""
    done = subprocess.run(
        args, check=False, capture_output=True, encoding="utf-8", errors="replace"
    )
    if check and done.returncode:
        raise SystemExit(f"{' '.join(args)}: {done.stdout}{done.stderr}")
    return done.stdout


def install() -> None:
    """Install the servers and tools the workloads use."""
    if shutil.which("apt-get"):
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        run("apt-get", "update", "-q")
        run("apt-get", "install", "-y", "-q", *DEBIAN.split())
        return
    run("dnf", "install", "-y", "-q", *EL.split())
    # Rocky 9 has Valkey from 9.6 on, and Redis before it.
    if subprocess.run(["dnf", "install", "-y", "-q", "valkey"], check=False).returncode:
        run("dnf", "install", "-y", "-q", "redis")


def set_address(mac: str, address: str) -> None:
    """Give the bench NIC its address."""
    for nic in Path("/sys/class/net").iterdir():
        if (nic / "address").read_text(encoding="utf-8").strip() == mac:
            if shutil.which("nmcli"):
                # NetworkManager takes away an address it didn't set.
                run("nmcli", "device", "set", nic.name, "managed", "no")
            run("ip", "addr", "replace", f"{address}/24", "dev", nic.name)
            run("ip", "link", "set", nic.name, "up")
            return
    raise SystemExit(f"no NIC has {mac}: boot the VM with lab.py up --bench")


def set_up_nginx() -> None:
    """Serve one small file, and proxy to it with a new connection for each request."""
    root = Path("/var/www/bench")
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text("x" * 1024, encoding="utf-8")
    Path("/etc/nginx/conf.d/bench.conf").write_text(NGINX, encoding="utf-8")
    if shutil.which("restorecon"):
        run("restorecon", "-R", "/var/www")
        run("setsebool", "httpd_can_network_connect", "on")
    run("systemctl", "restart", "nginx")


def set_up_postgres() -> None:
    """Start PostgreSQL with room for the data set in memory."""
    if Path("/usr/bin/postgresql-setup").exists():
        run("postgresql-setup", "--initdb", check=False)
        run("systemctl", "enable", "--now", "postgresql")
    conf = run("runuser", "-u", "postgres", "--", "psql", "-Atc", "show config_file")
    hba = run("runuser", "-u", "postgres", "--", "psql", "-Atc", "show hba_file")
    with Path(conf.strip()).open("a", encoding="utf-8") as file:
        file.write("\nlisten_addresses = '*'\nshared_buffers = 1GB\n")
    with Path(hba.strip()).open("a", encoding="utf-8") as file:
        file.write("\nhost all all 10.99.0.0/24 trust\n")
    run("systemctl", "restart", "postgresql")


def set_up_valkey() -> None:
    """Start Valkey, or Redis, without saving to disk."""
    server = shutil.which("valkey-server") or shutil.which("redis-server")
    if not server:
        raise SystemExit("neither valkey-server nor redis-server is installed")
    for unit in ("valkey-server", "valkey", "redis", "bench-kv"):
        run("systemctl", "disable", "--now", unit, check=False)
    (WORK / "kv").mkdir(exist_ok=True)
    run("systemctl", "reset-failed", "bench-kv", check=False)
    run(
        "systemd-run", "--unit", "bench-kv", server, "--bind", "10.99.0.2",
        "--protected-mode", "no", "--save", "", "--dir", str(WORK / "kv"),
    )  # fmt: skip


def write_trees(user: str) -> None:
    """Write the sources the build compiles and the archive the file job unpacks."""
    source, tree = WORK / "src", WORK / "tree"
    for folder in (source, tree):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    for n in range(SOURCE_FILES):
        (source / f"f{n}.c").write_text(SOURCE % {"n": n}, encoding="utf-8")
    (source / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    for n in range(TREE_FILES):
        folder = tree / f"d{n % 50}"
        folder.mkdir(exist_ok=True)
        (folder / f"f{n}").write_text("x" * 2048, encoding="utf-8")
    run("tar", "-C", str(WORK), "-cf", str(WORK / "tree.tar"), "tree")
    run("cc", "-O2", "-o", str(WORK / "syscalls"), str(WORK / "bench.c"))
    run("chown", "-R", user, str(WORK))


def sample_rules(names: tuple[str, ...]) -> str:
    """Return the named files of the audit package's sample rules, joined."""
    roots = [
        Path("/usr/share/audit-rules"),
        Path("/usr/share/audit/sample-rules"),
        Path("/usr/share/doc/auditd/examples/audit-rules"),
        Path("/usr/share/doc/audit/rules"),
    ]
    out = []
    for name in names:
        found = [p for r in roots for p in r.glob(f"{name}*") if p.is_file()]
        if not found:
            raise SystemExit(f"the audit package has no {name}")
        opener = gzip.open if found[0].suffix == ".gz" else open
        with opener(found[0], "rt", encoding="utf-8") as file:
            out.append(file.read())
    return "\n".join(out)


def wait_until(done: Callable[[], bool], what: str) -> None:
    """Poll done() for up to 60 seconds, then exit naming what it waited for."""
    end = time.monotonic() + 60
    while not done():
        if time.monotonic() > end:
            raise SystemExit(f"gave up waiting for {what}")
        time.sleep(0.2)


def cmd_setup(args: argparse.Namespace) -> None:
    """Set up the VM's network and the servers the workloads use."""
    WORK.mkdir(parents=True, exist_ok=True)
    install()
    run("systemctl", "enable", "--now", "auditd")
    set_address(args.mac, args.address)
    write_trees(args.user)
    set_up_nginx()
    set_up_postgres()
    set_up_valkey()
    (WORK / "rules").mkdir(exist_ok=True)
    (WORK / "rules/stig.rules").write_text(
        sample_rules(("10-base-config.rules", "30-stig.rules")), encoding="utf-8"
    )


def cmd_host(args: argparse.Namespace) -> None:
    """Print what the role's settings depend on."""
    version = re.search(r"version (\S+)", run("ausearch", "-v"))
    if not version:
        raise SystemExit("ausearch -v printed no version")
    family = "Debian" if shutil.which("apt-get") else "RedHat"
    release = Path("/etc/os-release").read_text(encoding="utf-8")
    names = dict(re.findall(r'(?m)^(ID|VERSION_ID)="?([^"\n]+)', release))
    facts = {
        "os": f"{names['ID']}-{names['VERSION_ID']}",
        "audit": version[1],
        "family": family,
        "kernel": os.uname().release,
        "cpu": re.findall(r"model name\s*: (.*)", Path("/proc/cpuinfo").read_text())[0],
    }
    print(json.dumps(facts))


def cmd_forward(args: argparse.Namespace) -> None:
    """Ship both streams the way the role does."""
    conf = Path("/etc/rsyslog.d/99-hyperi-rsyslog.conf")
    if args.state == "off":
        conf.unlink(missing_ok=True)
        run("systemctl", "restart", "rsyslog")
        return
    shutil.copy(WORK / "forward.conf", conf)
    if shutil.which("semanage"):
        policy = str(WORK / "rsyslog_read_audit_logs")
        run("checkmodule", "-M", "-m", "-o", f"{policy}.mod", f"{policy}.te")
        run("semodule_package", "-o", f"{policy}.pp", "-m", f"{policy}.mod")
        run("semodule", "-i", f"{policy}.pp")
        for port in ("12201", "12205"):
            run(
                "semanage",
                "port",
                "-a",
                "-t",
                "syslogd_port_t",
                "-p",
                "tcp",
                port,
                check=False,
            )
    run("systemctl", "restart", "rsyslog")
    wait_until(reads_the_log, "rsyslog to open the audit log")


def reads_the_log() -> bool:
    """Return whether rsyslog has the audit log open, which SELinux can refuse."""
    pid = process_ids().get("rsyslogd")
    files = Path(f"/proc/{pid}/fd").glob("*") if pid else []
    try:
        return any(os.readlink(x) == str(AUDIT_LOG) for x in files)
    except OSError:
        return False  # A file rsyslog closed in between.


def cmd_conf(args: argparse.Namespace) -> None:
    """Set auditd.conf values from KEY=VALUE pairs and restart the daemon."""
    path = Path("/etc/audit/auditd.conf")
    text = path.read_text(encoding="utf-8").rstrip("\n") + "\n"
    for pair in args.pairs:
        key, value = pair.split("=", 1)
        text = re.sub(rf"(?m)^\s*{re.escape(key)}\s*=.*\n?", "", text)
        text += f"{key} = {value}\n"
    path.write_text(text, encoding="utf-8")
    # systemd refuses to restart auditd on EL, so the daemon goes by its own signal.
    old = process_ids().get("auditd")
    run("auditctl", "--signal", "stop", check=False)
    wait_until(lambda: process_ids().get("auditd") != old or not old, "auditd to stop")
    run("systemctl", "start", "auditd")
    wait_until(lambda: "auditd" in process_ids(), "auditd to start")


def nowhere(rule: str) -> bool:
    """Return True for a rule on a folder or a program this VM lacks."""
    program = re.search(r"-F exe!?=(\S+)", rule)
    if program and not Path(program[1]).exists():
        return True
    path = re.search(r"(?:^-w |-F (?:path|dir)=)(\S+)", rule)
    if not path:
        return False
    folder = path[1].endswith("/") or "-F dir=" in rule
    return not (Path(path[1]) if folder else Path(path[1]).parent).exists()


def cmd_load(args: argparse.Namespace) -> None:
    """Load a ruleset without its final lock, and print what the kernel took.

    Raises:
        SystemExit: The kernel refused a rule for more than a missing folder, so the
            figures would be for fewer rules than a host has.
    """
    run("auditctl", "-D")
    # A ruleset leaves its limits behind, and these are what `none` should have.
    run("auditctl", "-b", "8192")
    run("auditctl", "--backlog_wait_time", "0")
    run("auditctl", "-r", "0")
    run("auditctl", "-e", "1")
    refused = []
    if args.rules not in NO_RULES:
        lines = (WORK / f"rules/{args.rules}.rules").read_text(encoding="utf-8")
        kept = [x for x in lines.splitlines() if not re.match(r"\s*-e\s+2", x)]
        kept.insert(0, "-i")
        loaded = WORK / "loaded.rules"
        loaded.write_text("\n".join(kept) + "\n", encoding="utf-8")
        done = subprocess.run(
            ["auditctl", "-R", str(loaded)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
        )
        refused = [
            kept[int(n) - 1] for n in re.findall(r"error in line (\d+)", done.stdout)
        ]
        # The kernel holds a repeated rule already.
        if wrong := [x for x in refused if not nowhere(x) and kept.count(x) == 1]:
            raise SystemExit(f"{args.rules}: the kernel refused {wrong}")
    if args.backlog:
        run("auditctl", "-b", args.backlog)
    rules = [x for x in run("auditctl", "-l").splitlines() if x.startswith("-")]
    if not rules and args.rules not in NO_RULES:
        raise SystemExit(f"the kernel took no rule of {args.rules}")
    print(json.dumps({"rules": len(rules), "refused": refused}))


def process_ids() -> dict[str, int]:
    """Return the pid of each process that handles audit records."""
    found: dict[str, int] = {}
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            name = (proc / "comm").read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if name in ("auditd", "kauditd", "rsyslogd"):
            found[name] = int(proc.name)
    return found


def cpu_seconds(pid: int) -> float:
    """Return the CPU time a process has used."""
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    fields = stat.rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def daemon_cpu() -> dict[str, float]:
    """Return the CPU time of each process that handles audit records."""
    return {name: cpu_seconds(pid) for name, pid in process_ids().items()}


def audit_status() -> dict[str, int]:
    """Return the kernel's audit counters."""
    out = {}
    for line in run("auditctl", "-s").splitlines():
        match = re.match(r"(\w+)[ =](\d+)", line)
        if match:
            out[match[1]] = int(match[2])
    return out


def settle(limit: float = 60) -> None:
    """Wait until the backlog is empty and the daemons have gone quiet."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        before = daemon_cpu()
        time.sleep(0.3)
        used = sum(daemon_cpu().values()) - sum(before.values())
        if audit_status().get("backlog", 0) == 0 and used <= 1 / TICK:
            return
    raise SystemExit(f"auditd and rsyslog were still busy after {limit:.0f} seconds")


def event_serial() -> int:
    """Return the serial number of an event logged now."""
    mark = f"{MARK}-{time.monotonic_ns()}"
    run("auditctl", "-m", mark)
    pattern = re.compile(rb"msg=audit\([\d.]+:(\d+)\).*" + mark.encode())
    for _ in range(50):
        with AUDIT_LOG.open("rb") as file:
            file.seek(max(0, AUDIT_LOG.stat().st_size - 65536))
            found = pattern.search(file.read())
        if found:
            return int(found[1])
        time.sleep(0.05)
    raise SystemExit("auditd never logged the marker")


def cmd_clock(args: argparse.Namespace) -> None:
    """Start recording each CPU's clock speed, or stop."""
    watcher = f"syscalls {CLOCK}"
    run("pkill", "-f", watcher, check=False)
    wait_until(lambda: not run("pgrep", "-f", watcher, check=False), "the old clock")
    CLOCK.unlink(missing_ok=True)
    if args.state == "off":
        return
    subprocess.Popen(
        [str(WORK / "syscalls"), str(CLOCK)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    wait_until(lambda: CLOCK.exists() and clock_samples()[1] > 0, "the clock")


def clock_samples() -> tuple[float, float]:
    """Return the sum of the GHz seen so far on every CPU, and how many samples."""
    cells = struct.iter_unpack("dd", CLOCK.read_bytes())
    pairs = [x for x in cells if x[1]]
    return sum(x[0] for x in pairs), sum(x[1] for x in pairs)


def cmd_stats(args: argparse.Namespace) -> None:
    """Print the counters a run is measured between."""
    settle()
    fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()
    ticks = [int(x) for x in fields[1:9]]
    print(
        json.dumps(
            {
                "serial": event_serial(),
                "lost": audit_status()["lost"],
                # Idle, waiting for a disk, and what the host took.
                "busy": (sum(ticks) - ticks[3] - ticks[4] - ticks[7]) / TICK,
                "daemons": daemon_cpu(),
                "clock": clock_samples(),
            }
        )
    )


def cmd_job(args: argparse.Namespace) -> None:
    """Run a job as the login user, and print the seconds it took."""
    os.chdir(WORK / "src" if args.job == "build" else WORK)
    start = time.monotonic()
    if args.job == "build":
        run("make", "-s", "-j2")
    else:
        run("tar", "-xf", "tree.tar", "--one-top-level=out")
        run("chmod", "-R", "g+w", "out")
        run("mv", "out", "gone")
        run("rm", "-rf", "gone")
    took = time.monotonic() - start
    if args.job == "build":
        for built in [*Path().glob("*.o"), Path("lib.a")]:
            built.unlink()
    print(json.dumps({"seconds": took}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    setup = sub.add_parser("setup")
    setup.add_argument("--mac", required=True)
    setup.add_argument("--address", required=True)
    setup.add_argument("--user", required=True)
    setup.set_defaults(fn=cmd_setup)
    conf = sub.add_parser("conf")
    conf.add_argument("pairs", nargs="+")
    conf.set_defaults(fn=cmd_conf)
    sub.add_parser("host").set_defaults(fn=cmd_host)
    forward = sub.add_parser("forward")
    forward.add_argument("state", choices=["on", "off"])
    forward.set_defaults(fn=cmd_forward)
    load = sub.add_parser("load")
    load.add_argument("rules")
    load.add_argument("--backlog")
    load.set_defaults(fn=cmd_load)
    clock = sub.add_parser("clock")
    clock.add_argument("state", choices=["on", "off"])
    clock.set_defaults(fn=cmd_clock)
    sub.add_parser("stats").set_defaults(fn=cmd_stats)
    job = sub.add_parser("job")
    job.add_argument("job", choices=["build", "files"])
    job.set_defaults(fn=cmd_job)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
