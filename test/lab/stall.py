"""Pause auditd while events are made, and count the ones that never reach its log.

A stalled disk does the same to it. Run it as root in a lab VM with auditd running and
no rules locked, once as the VM boots and once with audit=1 on its boot line.
"""

import re
import subprocess
import time
from pathlib import Path

LOGS = Path("/var/log/audit")
FILE = Path("/etc/hostname")
KEY = "stallprobe"
BURST = 3000


def sh(*command: str) -> str:
    """Run a command and return its output."""
    done = subprocess.run(
        command, check=True, capture_output=True, encoding="utf-8", errors="replace"
    )
    return done.stdout


def lost() -> int:
    """Return the kernel's count of dropped records."""
    found = re.search(r"^lost (\d+)", sh("auditctl", "-s"), re.MULTILINE)
    if not found:
        raise SystemExit("auditctl -s has no count of lost records")
    return int(found[1])


def arrived(since: float) -> int:
    """Return how many of the probe's events are in the log."""
    found = set()
    event = re.compile(rf"type=SYSCALL msg=audit\(([\d.]+):(\d+)\).*{KEY}")
    for path in LOGS.glob("audit.log*"):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if (match := event.search(line)) and float(match[1]) >= since:
                found.add(match[2])
    return len(found)


def stall(seconds: float) -> dict[str, float]:
    """Pause auditd for a burst of events, and count what came of them."""
    # The kernel stamps an event with a clock up to 10 ms behind this one.
    before, since = lost(), time.time()
    time.sleep(0.05)
    pid = sh("pidof", "auditd").split()[0]
    start, made = time.monotonic(), 0
    sh("kill", "-STOP", pid)
    try:
        # Events keep coming in on a host that is in use, so a few follow the burst.
        while made < BURST or time.monotonic() - start < seconds:
            FILE.read_bytes()
            made += 1
            if made > BURST:
                time.sleep(0.1)
    finally:
        sh("kill", "-CONT", pid)
    count, same = -1, 0
    while same < 3:
        # The kernel sends the records it held when another one comes in.
        for _ in range(4):
            sh("auditctl", "-m", "nudge")
            time.sleep(0.5)
        now = arrived(since)
        same = same + 1 if now == count else 0
        count = now
    return {"paused": seconds, "made": made, "arrived": count, "lost": lost() - before}


def main() -> None:
    print(Path("/proc/cmdline").read_text(encoding="utf-8").strip())
    sh("auditctl", "-D")
    sh("auditctl", "-b", "65536")
    rule = f"-a always,exit -F path={FILE} -F perm=r -k {KEY}"
    sh("auditctl", *rule.split())
    sh("auditctl", "-e", "1")
    try:
        if not stall(0)["arrived"]:
            raise SystemExit("no read was logged. Was it booted with -a task,never?")
        for seconds in (1, 2, 5):
            print(stall(seconds), flush=True)
    finally:
        sh("auditctl", "-D")


if __name__ == "__main__":
    main()
