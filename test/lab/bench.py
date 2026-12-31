"""Bench what each audit ruleset costs a working server, in a lab VM.

Run it on the KVM host, from test/, against a VM booted with `lab.py up --bench`:

    uv run --locked python lab/bench.py debian-13 --out results.jsonl

The VM has two cores of its own, which the server, auditd and rsyslog share. The
clients run outside it on other cores. Each round loads every ruleset once, in a
random order, and each run is compared with the cheaper of that round's two runs with
no rules.
"""

import argparse
import csv
import io
import json
import random
import re
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import lab

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ruleset

BASELINE = "none"
# A second run with no rules: how far two equal runs differ.
REPEAT = "none-again"
VM_DIR = "/var/lib/auditbench"
LOAD_IMAGE = "auditlab-load:local"
LOAD = "auditlab-load"
# Prints which of the paths on stdin a host has, and what each is.
FIND = """
import glob, json, os, sys
found = {y for x in json.load(sys.stdin) for y in glob.glob(x)}
print(json.dumps({x: "d" if os.path.isdir(x) else "f" for x in found}))
"""
# Prints where each path on stdin leads: its target, its names, and if it is a link.
RESOLVE = """
import json, os, sys
out = {}
for path in json.load(sys.stdin):
    real = os.path.realpath(path)
    there = os.path.exists(real)
    names = os.stat(real).st_nlink if there else 1
    out[path] = [real, names, os.path.islink(path), there]
print(json.dumps(out))
"""
PORTS = {"static": 8008, "proxy": 8009}

# The profiles behind each ruleset the role can write.
OVERLAYS: list[str] = ruleset.variables()["hyperi_audit_overlays"]
LEVELS: list[str] = ruleset.variables()["hyperi_audit_levels"]
RULESETS = {level: [level] for level in LEVELS} | {
    f"{level}-{overlay}": [level, overlay] for level in LEVELS for overlay in OVERLAYS
}

# The bench needs a package manager it knows and Python 3.9.
CHOICES = [x for x in lab.DISTROS if not x.startswith(("opensuse", "rocky-8"))]

# What the flood changes from the role's settings: auditd.conf values, `-b` as backlog,
# or `forwarder=off`.
FLOOD_VARIANTS: dict[str, list[str]] = {
    "role": [],
    "freq-50": ["freq=50"],
    "freq-1000": ["freq=1000"],
    "flush-none": ["flush=none"],
    "flush-incremental": ["flush=incremental"],
    "flush-data": ["flush=data"],
    "raw": ["log_format=RAW"],
    "boost-0": ["priority_boost=0"],
    "boost-2": ["priority_boost=2"],
    "boost-8": ["priority_boost=8"],
    "backlog-16384": ["backlog=16384"],
    "backlog-32768": ["backlog=32768"],
    "backlog-65536": ["backlog=65536"],
    "no-forwarder": ["forwarder=off"],
}


def lsm(distro: str) -> str:
    """Return the security module a distro's image runs."""
    return "selinux" if distro.startswith("rocky") else "apparmor"


DOCKER = ["docker", *(["--context", lab.CONTEXT] if lab.CONTEXT else [])]

type Result = dict[str, float]
type Workload = Callable[["Bench"], Result]


def sh(argv: Sequence[str], *, stdin: str | None = None) -> str:
    """Run a command and return its output, or exit with what it said."""
    done = subprocess.run(
        argv,
        check=False,
        capture_output=True,
        input=stdin,
        encoding="utf-8",
        errors="replace",
    )
    if done.returncode:
        sys.exit(f"{' '.join(argv)[:300]}\n{done.stdout}{done.stderr}")
    return done.stdout


def last_json(text: str) -> dict:
    """Return the JSON object on a command's last line."""
    return json.loads(text.strip().splitlines()[-1])


def auditd_conf(version: str, family: str) -> list[str]:
    """Return the KEY=VALUE pairs the role sets in auditd.conf at medium."""
    settings = ruleset.variables()["hyperi_audit_auditd_conf"]
    facts = {
        "hyperi_audit_effective_level": "medium",
        "hyperi_audit_auditd_version": version,
        "ansible_facts": {"os_family": family},
    }
    environment = ruleset.templates()
    return [
        f"{key}={environment.from_string(value).render(facts)}"
        for key, value in settings.items()
    ]


def selinux_policy() -> str:
    """Render the policy that lets rsyslog read the audit log."""
    template = ruleset.templates().get_template("rsyslog_read_audit_logs.te.j2")
    return template.render(hyperi_audit_selinux_watch={"stat": {"exists": True}})


def forwarder() -> str:
    """Render the role's rsyslog config, sending to the load container."""
    template = ruleset.templates().get_template("99-hyperi-rsyslog.j2")
    return template.render(
        ruleset.variables()
        | {
            "ansible_managed": "",
            "hyperi_audit_receiver_address": lab.BENCH_HOST_IP,
            "hyperi_audit_cloud": {},
            "hyperi_audit_send_syslog": True,
            "hyperi_audit_compliance_on": False,
            "hyperi_audit_rsyslog_workdir_set": True,
        }
    )


def extra_rules(folder: Path | None) -> list[Path]:
    """Return a site's own rulesets, or stop where one has a name the bench uses."""
    found = sorted(folder.glob("*.rules")) if folder else []
    taken = {BASELINE, REPEAT, "stig", *RULESETS}
    if clash := sorted(taken & {x.stem for x in found}):
        sys.exit(f"rename {', '.join(clash)} in {folder}: the bench has those names")
    return found


class Bench:
    """One VM under test and the container that loads it."""

    def __init__(self, distro: str, seconds: int, client_cpus: str) -> None:
        """Name the VM and its containers, and make a folder for the ssh socket."""
        self.distro = distro
        self.seconds = seconds
        self.client_cpus = client_cpus
        self.port = lab.lookup(distro).port
        self.load = f"{LOAD}-{distro}"
        self.folder = tempfile.TemporaryDirectory(prefix="auditbench-")
        self.control = self.folder.name

    def close(self) -> None:
        """Stop the clients and the clock, and end the connection.

        The VM may be the part that failed, so it can't hold up the rest.
        """
        lab.docker("rm", "-f", self.load, check=False)
        try:
            self.as_the_role_has_it()
            self.vm("clock", "off")
        except SystemExit as error:
            print(f"left the VM as it is: {error}", file=sys.stderr)
        target = [*lab.ssh_opts(self.port), "-o", f"ControlPath={self.control}/%p"]
        subprocess.run(
            ["ssh", *target, "-O", "exit", "lab@127.0.0.1"],
            check=False,
            capture_output=True,
            timeout=60,
        )
        self.folder.cleanup()

    def ssh(self, *command: str, stdin: str | None = None) -> str:
        """Run a command in the VM as the login user."""
        options = [
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={self.control}/%p",
            "-o", "ControlPersist=120",
        ]  # fmt: skip
        target = [*lab.ssh_opts(self.port), *options, "lab@127.0.0.1"]
        return sh(["ssh", *target, *command], stdin=stdin)

    def vm(self, *command: str) -> str:
        """Run a step of bench_vm.py in the VM as root."""
        return self.ssh("sudo", "python3", f"{VM_DIR}/bench_vm.py", *command)

    def put(self, name: str, text: str) -> None:
        """Write a file into the bench's folder in the VM."""
        self.ssh("sudo", "tee", f"{VM_DIR}/{name}", ">/dev/null", stdin=text)

    def client(self, *command: str) -> str:
        """Run a command in the load container."""
        return sh([*DOCKER, "exec", self.load, *command])

    def pin(self, vcpus: Sequence[int], io_cpus: str) -> None:
        """Give each virtual CPU a core, and everything else QEMU runs the rest."""
        name = lab.container(self.distro)
        # A thread that ends between the two makes grep return an error.
        find = "grep -Hs . /proc/1/task/*/comm || true"
        listing = sh([*DOCKER, "exec", name, "/bin/sh", "-c", find])
        has = len(re.findall(r":CPU \d+/KVM", listing))
        if has != len(vcpus):
            sys.exit(f"{self.distro} has {has} CPUs and --vcpus names {len(vcpus)}")
        for path, comm in re.findall(r"(?m)^(\S+)/comm:(.*)$", listing):
            found = re.match(r"CPU (\d+)/KVM", comm)
            cpus = str(vcpus[int(found[1])]) if found else io_cpus
            # QEMU's worker threads come and go, so one may have gone by now.
            subprocess.run(
                [*DOCKER, "exec", name, "taskset", "-pc", cpus, Path(path).name],
                check=bool(found),
                capture_output=True,
                timeout=60,
            )

    def start_clients(self) -> None:
        """Build and start the load container in the VM container's network."""
        folder = str(Path(__file__).parent)
        dockerfile = f"{folder}/Dockerfile.load"
        sh([*DOCKER, "build", "-q", "-t", LOAD_IMAGE, "-f", dockerfile, folder])
        lab.docker("rm", "-f", self.load, check=False)
        receivers = " & ".join(
            f"socat -u TCP-LISTEN:{port},fork,reuseaddr OPEN:/dev/null"
            for port in (12201, 12205)
        )
        sh(
            [
                *DOCKER, "run", "-d", "--name", self.load, "--label", "auditlab=1",
                "--network", f"container:{lab.container(self.distro)}",
                "--cpuset-cpus", self.client_cpus,
                LOAD_IMAGE, "/bin/sh", "-c", f"{receivers} & wait",
            ]
        )  # fmt: skip

    def syscalls(self) -> dict[str, list[str]]:
        """Return the syscall names the VM's auditctl knows, as the role reads them."""
        return {
            arch: [
                line.split()[1]
                for line in self.ssh("ausyscall", table, "--dump").splitlines()
                if line[:1].isdigit()
            ]
            for arch, table in (("b64", "x86_64"), ("b32", "i386"))
        }

    def host(self) -> Callable[[Sequence[str]], dict[str, object]]:
        """Probe the VM, and return what the role would set there for some profiles."""
        known = ruleset.variables()["hyperi_audit_services"]
        home = ruleset.homes("/home/lab")
        folders = home["hyperi_audit_present_dirs"]
        paths = json.dumps([*ruleset.filters.service_paths(known), *folders])
        find = f"sudo python3 -c {shlex.quote(FIND)}"
        accounts = {
            line.split(":")[0]: line.split(":")[1:]
            for line in self.ssh("getent", "passwd").splitlines()
        }
        present = json.loads(self.ssh(find, stdin=paths))

        def fit(profiles: Sequence[str]) -> dict[str, object]:
            services = ruleset.filters.services_here(known, profiles, present, accounts)
            return home | {
                "hyperi_audit_services_here": services,
                "hyperi_audit_present_dirs": [x for x in folders if x in present],
            }

        return fit

    def resolve(self, draft: str) -> dict[str, object]:
        """Return where a draft ruleset's paths lead, as tasks/host_probe.yml does."""
        filters = ruleset.filters
        execs, exes = filters.exec_paths(draft), filters.exe_paths(draft)
        files = filters.file_paths(draft)
        find = f"sudo python3 -c {shlex.quote(RESOLVE)}"
        paths = json.dumps(sorted({*execs, *exes, *files}))
        found = json.loads(self.ssh(find, stdin=paths))
        links = {
            path: found[path][0] if found[path][2] else path
            for path in files
            if not found[path][0].startswith("/dev/")
        }
        links |= {path: found[path][0] for path in execs}
        links |= {path: found[path][0] for path in exes if found[path][3]}
        return {
            "hyperi_audit_links": links,
            "hyperi_audit_shared": [x for x in execs if found[x][1] > 10],
            "hyperi_audit_absent": [x for x in exes if not found[x][3]],
        }

    def put_rules(self, names: Sequence[str], extra: Path | None) -> dict[str, dict]:
        """Copy the rulesets in, and count the rules each one makes every call check.

        Returns:
            For each ruleset, that count as walked. For a level or overlay also as
            walked_full, on a host with every folder and service.
        """
        tables, fit = self.syscalls(), self.host()
        options = {"lsm": lsm(self.distro), "syscalls": tables}
        texts, counts = {}, {}
        for name, profiles in RULESETS.items():
            if name in names:
                host = fit(profiles)
                draft = ruleset.render(profiles, **options, extra=host)
                facts = host | self.resolve(draft)
                texts[name] = ruleset.render(profiles, **options, extra=facts)
                full = ruleset.render(profiles, lsm=lsm(self.distro))
                counts[name] = {"walked_full": ruleset.walked(full)}
        for path in extra_rules(extra):
            text = path.read_text(encoding="utf-8")
            # The filter takes a -S for each call, and a site's file can have a list.
            text = re.sub(r"(?<=-S )\S+", lambda x: x[0].replace(",", " -S "), text)
            texts[path.stem] = ruleset.filters.fit_syscalls(text, tables)
        for name, text in texts.items():
            self.put(f"rules/{name}.rules", text)
        for name in set(names) - set(texts):
            texts[name] = self.ssh("sudo", "cat", f"{VM_DIR}/rules/{name}.rules")
        return {
            name: counts.get(name, {}) | {"walked": ruleset.walked(text)}
            for name, text in texts.items()
        }

    def load_rules(self, rules: str, *options: str) -> int:
        """Load a ruleset, print each rule the kernel refused, and count the rest."""
        got = last_json(self.vm("load", rules, *options))
        for line in got["refused"]:
            print(f"{rules}: refused {line}", file=sys.stderr)
        return got["rules"]

    def set_up(self) -> None:
        """Install the servers in the VM."""
        here = Path(__file__).parent
        self.ssh("sudo", "mkdir", "-p", f"{VM_DIR}/rules")
        for name in ("bench_vm.py", "bench.c"):
            self.put(name, (here / name).read_text(encoding="utf-8"))
        nic = ["--mac", lab.BENCH_MAC, "--address", lab.BENCH_VM_IP]
        self.vm("setup", *nic, "--user", "lab")
        self.client("pgbench", "-h", lab.BENCH_VM_IP, "-i", "-q", "-s", "20")

    def as_the_role_has_it(self) -> None:
        """Give auditd and rsyslog the role's settings, which the other modes change."""
        host = last_json(self.vm("host"))
        self.role = auditd_conf(host["audit"], host["family"])
        self.put("forward.conf", forwarder())
        self.put("rsyslog_read_audit_logs.te", selinux_policy())
        self.vm("forward", "on")
        self.vm("conf", *self.role)


def web(path: str) -> Workload:
    """Return a workload that asks nginx for one small file."""

    def go(bench: Bench) -> Result:
        url = f"http://{lab.BENCH_VM_IP}:{PORTS[path]}/index.html"
        text = bench.client(
            "oha", "--no-tui", "--output-format", "json",
            "-z", f"{bench.seconds}s", "-c", "64", url,
        )  # fmt: skip
        out = json.loads(text)
        codes = out["statusCodeDistribution"]
        # The requests still open when the time is up.
        cut = {"aborted due to deadline"}
        if set(codes) != {"200"} or set(out["errorDistribution"]) - cut:
            sys.exit(f"{url} answered {codes} and {out['errorDistribution']}")
        return {
            "rate": codes["200"] / out["summary"]["total"],
            "p99_ms": out["latencyPercentiles"]["p99"] * 1000,
            "requests": float(codes["200"]),
        }

    return go


def postgres(script: str) -> Workload:
    """Return a workload that runs one of pgbench's own scripts."""

    def go(bench: Bench) -> Result:
        flags = f"-n -M prepared -c 16 -j 4 -T {bench.seconds} -b {script}"
        text = bench.client(
            "/bin/sh", "-c",
            "cd /tmp && rm -f pgb.* && "
            f"pgbench -h {lab.BENCH_VM_IP} {flags} -l --log-prefix=pgb"
            " && cat pgb.* | cut -d' ' -f3 | sort -n | awk '{a[NR]=$1}"
            ' END {print "p99_us", a[int(NR*0.99)]}\'',
        )  # fmt: skip
        rate = re.search(r"tps = ([\d.]+)", text)
        p99 = re.search(r"p99_us (\d+)", text)
        if not rate or not p99:
            sys.exit(f"pgbench said: {text}")
        return {
            "rate": float(rate[1]),
            "p99_ms": int(p99[1]) / 1000,
            "requests": float(rate[1]) * bench.seconds,
        }

    return go


def key_value(bench: Bench) -> Result:
    """Send Valkey one small request at a time on each connection."""
    requests = 100_000 * bench.seconds
    text = bench.client(
        "valkey-benchmark", "-h", lab.BENCH_VM_IP, "-t", "get", "-c", "200",
        "--threads", "6", "-n", str(requests), "--csv",
    )  # fmt: skip
    row = next(csv.DictReader(io.StringIO(text)))
    return {
        "rate": float(row["rps"]),
        "p99_ms": float(row["p99_latency_ms"]),
        "requests": float(requests),
    }


# How often one run of the bench does a job. CPU is for one, the event count for all.
JOB_RUNS = 3


def job(name: str) -> Workload:
    """Return a workload that a login session runs in the VM."""

    def go(bench: Bench) -> Result:
        runs = [
            last_json(bench.ssh("python3", f"{VM_DIR}/bench_vm.py", "job", name))
            for _ in range(JOB_RUNS)
        ]
        median = statistics.median(x["seconds"] for x in runs)
        return {"rate": 1 / median, "requests": float(len(runs))}

    return go


def syscalls(bench: Bench) -> Result:
    """Time single system calls, in nanoseconds each."""
    lines = bench.ssh(f"{VM_DIR}/syscalls").splitlines()
    return {name: float(value) for name, value in (x.split() for x in lines)}


WORKLOADS: dict[str, Workload] = {
    "syscalls": syscalls,
    "web-static": web("static"),
    "web-proxy": web("proxy"),
    "pg-read": postgres("select-only"),
    "pg-write": postgres("tpcb-like"),
    "key-value": key_value,
    "build": job("build"),
    "files": job("files"),
}


def measure(bench: Bench, workload: str) -> dict[str, Any]:
    """Run a workload, and return its result with what audit did meanwhile."""
    before = last_json(bench.vm("stats"))
    start = time.monotonic()
    if workload.startswith("flood-"):
        rate = workload.removeprefix("flood-")
        sent = bench.ssh(f"{VM_DIR}/syscalls", rate, str(bench.seconds))
        result = {"sent": float(sent)}
    else:
        result = WORKLOADS[workload](bench)
    wall = time.monotonic() - start
    after = last_json(bench.vm("stats"))
    daemons = {
        name: round(used - before["daemons"].get(name, 0), 2)
        for name, used in after["daemons"].items()
    }
    busy = after["busy"] - before["busy"]
    ghz, samples = (b - a for a, b in zip(before["clock"], after["clock"], strict=True))
    # Heat moves the host's clock between runs, and cycles don't move with it.
    clock = ghz / samples
    if workload == "syscalls":
        result = {name: value * clock for name, value in result.items()}
    if requests := result.pop("requests", None):
        result["kcycles"] = 1e6 * clock * busy / requests
    return result | {
        "events": after["serial"] - before["serial"] - 1,
        "lost": after["lost"] - before["lost"],
        "busy": round(busy, 2),
        "ghz": round(clock, 3),
        "daemons": daemons,
        "elapsed": round(wall, 2),
    }


def changes(rows: Iterable[Mapping], rules: str, workload: str, key: str) -> list:
    """Return the percent change from the cheaper of the round's runs with no rules."""
    runs = {
        (x["round"], x["rules"]): x[key]
        for x in rows
        if x["workload"] == workload and key in x
    }
    out = []
    for (turn, name), value in runs.items():
        bare = [runs[turn, x] for x in (BASELINE, REPEAT) if (turn, x) in runs]
        if name == rules and bare:
            out.append(100 * (value / min(bare) - 1))
    return out


def report(rows: Sequence[Mapping]) -> str:
    """Return a Markdown table of each ruleset's median change per workload."""
    names = [x for x in dict.fromkeys(r["rules"] for r in rows) if x != BASELINE]
    names.sort(key=[REPEAT, "stig", *RULESETS, *names].index)
    out = [f"| Workload | {' | '.join(names)} |", "|---" * (len(names) + 1) + "|"]
    for workload in WORKLOADS:
        keys = {k for r in rows if r["workload"] == workload for k in r}
        for key in sorted(keys & {"kcycles", "p99_ms", "getppid", "open_close"}):
            cells = []
            for rules in names:
                found = changes(rows, rules, workload, key)
                if not found:
                    cells.append("-")
                    continue
                low, high = min(found), max(found)
                middle = statistics.median(found)
                cells.append(f"{middle:+.1f}% ({low:+.0f} to {high:+.0f})")
            out.append(f"| {workload} {key} | {' | '.join(cells)} |")
    return "\n".join(out)


def flood(bench: Bench, args: argparse.Namespace) -> None:
    """Send audited events at each rate under each setting, and record what is lost."""
    role = bench.role
    with args.out.open("x", encoding="utf-8") as out:
        for turn in range(args.rounds):
            for variant in args.variants:
                changed = dict(x.split("=") for x in FLOOD_VARIANTS[variant])
                backlog = changed.pop("backlog", None)
                options = ("--backlog", backlog) if backlog else ()
                bench.vm("forward", changed.pop("forwarder", "on"))
                bench.vm("conf", *role, *(f"{k}={v}" for k, v in changed.items()))
                bench.load_rules(args.rules[0], *options)
                for rate in args.rates:
                    row: dict[str, Any] = {
                        "distro": args.distro,
                        "date": datetime.now(UTC).date().isoformat(),
                        "round": turn,
                        "variant": variant,
                        "rate": rate,
                    } | measure(bench, f"flood-{rate}")
                    if row["events"] + row["lost"] < row["sent"] / 2:
                        sys.exit(f"{args.rules[0]} has no rule for the flood's connect")
                    out.write(json.dumps(row) + "\n")
                    out.flush()


def everyday(bench: Bench, args: argparse.Namespace) -> None:
    """Count the events of everyday jobs under each ruleset."""
    script = Path(__file__).parent / "everyday.py"
    bench.put("everyday.py", script.read_text(encoding="utf-8"))
    # Under systemd it has no login id, as a service hasn't.
    unit = "sudo systemd-run --quiet --pipe --wait python3"
    # The jobs' folders have to be there before the rules that watch them.
    bench.ssh(f"{unit} {VM_DIR}/everyday.py {args.everyday}")
    names = [*args.rules, *(x.stem for x in extra_rules(args.extra))]
    bench.put_rules(names, args.extra)
    # A rotation in the middle of a job would hide its events.
    bench.vm("conf", *bench.role, "max_log_file=800")
    said = bench.ssh(f"{unit} {VM_DIR}/everyday.py {args.everyday} {' '.join(names)}")
    host = last_json(bench.vm("host"))
    facts = {"distro": host["os"], "date": datetime.now(UTC).date().isoformat()}
    with args.out.open("x", encoding="utf-8") as out:
        for line in said.splitlines():
            out.write(json.dumps(facts | json.loads(line)) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distro", choices=CHOICES)
    parser.add_argument("--out", type=Path, required=True, help="a new file")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=5, help="length of one run")
    parser.add_argument("--rules", nargs="+", default=["stig", *LEVELS])
    parser.add_argument(
        "--workloads", nargs="+", choices=WORKLOADS, default=list(WORKLOADS)
    )
    parser.add_argument("--vcpus", type=int, nargs="+", default=[0, 2])
    parser.add_argument("--io-cpus", default="10-11")
    parser.add_argument("--client-cpus", default="4-9")
    parser.add_argument("--setup", action="store_true", help="set the VM up first")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--extra", type=Path, help="a folder of .rules files to bench by their names"
    )
    parser.add_argument(
        "--flood", action="store_true", help="bench auditd.conf instead"
    )
    parser.add_argument(
        "--everyday",
        choices=["server", "developer"],
        help="count events instead, on Debian or Ubuntu",
    )
    parser.add_argument(
        "--variants", nargs="+", choices=FLOOD_VARIANTS, default=list(FLOOD_VARIANTS)
    )
    parser.add_argument(
        "--rates", type=int, nargs="+", default=[5000, 10000, 20000, 40000]
    )
    args = parser.parse_args()
    if args.out.exists():
        parser.error(f"{args.out} is there: two runs in one file mix their rounds up")
    if args.everyday and args.distro.startswith("rocky"):
        parser.error("--everyday runs Debian's commands")

    bench = Bench(args.distro, args.seconds, args.client_cpus)
    try:
        bench.start_clients()
        bench.pin(args.vcpus, args.io_cpus)
        if args.setup:
            bench.set_up()
        bench.as_the_role_has_it()
        if args.everyday:
            everyday(bench, args)
        elif args.flood:
            bench.put_rules(args.rules[:1], args.extra)
            bench.vm("clock", "on")
            flood(bench, args)
        else:
            servers(bench, args)
    finally:
        bench.close()
    return 0


def servers(bench: Bench, args: argparse.Namespace) -> None:
    """Run every workload under each ruleset, and print the table."""
    names = [*args.rules, *(x.stem for x in extra_rules(args.extra))]
    walked = bench.put_rules(names, args.extra)
    bench.vm("clock", "on")
    bench.load_rules(BASELINE)
    for workload in args.workloads:
        WORKLOADS[workload](bench)  # caches and clocks settle before the first round
    host = last_json(bench.vm("host"))
    facts = {
        "distro": args.distro,
        "kernel": host["kernel"],
        "cpu": host["cpu"],
        "date": datetime.now(UTC).date().isoformat(),
    }
    order = random.Random(args.seed)  # noqa: S311 - the order of the runs
    rows = []
    with args.out.open("x", encoding="utf-8") as out:
        for turn in range(args.rounds):
            rulesets = [BASELINE, REPEAT, *names]
            order.shuffle(rulesets)
            for rules in rulesets:
                loaded = bench.load_rules(rules)
                for workload in args.workloads:
                    row = (
                        facts
                        | {
                            "round": turn,
                            "rules": rules,
                            "loaded": loaded,
                            "workload": workload,
                        }
                        | walked.get(rules, {"walked": 0})
                        | measure(bench, workload)
                    )
                    rows.append(row)
                    out.write(json.dumps(row) + "\n")
                    out.flush()
            print(f"round {turn + 1} of {args.rounds} done", flush=True)
    bench.load_rules(BASELINE)
    print(report(rows))


if __name__ == "__main__":
    sys.exit(main())
