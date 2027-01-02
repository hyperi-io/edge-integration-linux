"""Count the events everyday work logs under each ruleset. bench.py runs it.

It runs in the lab VM as root with no login id, so a job that signs in by ssh is a
person's and any other is a service's.
Standard library only, for the Python of the oldest distro the lab benches (3.9).
"""

import argparse
import json
import os
import re
import subprocess
import time
from collections import Counter
from pathlib import Path

WORK = Path("/var/lib/auditbench")
LOG = Path("/var/log/audit/audit.log")
CRON = Path("/etc/cron.d/everyday")
IMAGE = "docker.io/library/busybox:1.37"
CODE_SERVER = "4.151.0"
CODE_SERVER_SHA256 = "e1b6f213383e0c5021ee5652a68769b99879fbdcc01cc0eac01a16967143be01"
EXTENSION = "redhat.vscode-yaml"
NPM = "express@5.3.0 typescript@7.1.2 esbuild@0.28.2 jest@30.5.2"

# A job that installs into a folder takes a new one, or the next ruleset would count the
# old one being deleted.
SCRIPTS = {
    "admin": """set -e; sudo systemctl status ssh; sudo journalctl -n 20; ls -la /etc
df -h; ps aux; grep -r root /etc/passwd; cat /etc/os-release
sudo cp /etc/motd /etc/motd.bak; sudo rm /etc/motd.bak
sudo systemctl restart cron; uptime; free -m""",
    "ansible": """for i in $(seq 40); do
  sudo -H -n -u root /bin/sh -c "echo BECOME-SUCCESS; /usr/bin/python3 -c pass"
done""",
    "dbadmin": "sudo -u postgres sh -c 'psql -c \"select 1\"; ls /tmp; id; date'",
    "checks": """for i in 1 2 3 4 5; do
  sh -c 'df | tail -1'; systemctl is-active nginx
  curl -so /dev/null 127.0.0.1:8009/index.html
done""",
    "fetch": """curl -s -o /dev/null -w '%{http_code}\\n' \\
  '127.0.0.1:8009/index.html?[1-200]' > /dev/shm/codes
test "$(grep -c 200 /dev/shm/codes)" = 200""",
    "cronjob": """df > /dev/null; ps ax > /dev/null; ls /var/log > /dev/null
date > /run/cron-ran""",
    "dev-setup": f"""set -e
git config --global user.name dev; git config --global user.email dev@example.com
git config --global init.defaultBranch main
mkdir -p ~/.kube ~/.aws ~/.docker ~/.claude ~/.cursor ~/.config/gh ~/.ssh
for f in .kube/config .aws/credentials .docker/config.json .git-credentials \\
  .claude/settings.json .config/gh/hosts.yml; do
  test -s ~/$f || echo '{{}}' > ~/$f
done
printf 'fund=false\\naudit=false\\n' > ~/.npmrc
test -f ~/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
grep -qf ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys || \\
  cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys
ssh-keyscan 127.0.0.1 > ~/.ssh/known_hosts 2>/dev/null
rm -rf ~/bare.git ~/seed ~/w ~/app ~/fresh* ~/venv*
git init -q --bare ~/bare.git; git clone -q ~/bare.git ~/seed; cd ~/seed
for i in $(seq 200); do echo "line $i" > file$i.txt; done
git add -A; git commit -qm seed; git push -q origin main
git clone -q 127.0.0.1:bare.git ~/w
mkdir ~/app; cd ~/app; npm init -y > /dev/null; npm install {NPM} > /dev/null 2>&1
echo 'const n: number = 1; console.log(n)' > one.ts
echo 'test("adds", () => expect(1 + 1).toBe(2))' > one.test.js
cat > serve.js <<'EOF'
require("express")().get("/", (q, r) => r.send("ok")).listen(3111)
setTimeout(process.exit, 30000)
EOF
python3 -m venv ~/venv; ~/venv/bin/pip -q install pytest==9.2.0
echo 'def test_one(): assert 1' > ~/app/test_one.py
printf 'FROM {IMAGE}\\nRUN echo built > /built\\n' > ~/app/Containerfile
podman pull -q {IMAGE} > /dev/null""",
    "dev-git": """set -e; cd ~/w; git checkout -q -B topic origin/main
for i in $(seq 10); do echo $i >> file$i.txt; git add -A; git commit -qm "$i"; done
git commit -q --amend -m last; git push -qf origin topic; git log --oneline | cat""",
    "dev-fetch": "set -e; cd ~/w; for i in $(seq 10); do git fetch -q; done",
    "dev-npm": f"""set -e; mkdir ~/fresh$$; cd ~/fresh$$
npm init -y > /dev/null; npm install --prefer-offline {NPM}""",
    "dev-test": """set -e; cd ~/app
for i in 1 2 3 4 5; do npx tsc --noEmit one.ts; npx jest one.test.js; done
for i in 1 2 3 4 5; do ~/venv/bin/pytest -q test_one.py; done""",
    "dev-serve": """set -e; cd ~/app; for i in 1 2 3 4 5; do
  node serve.js & sleep 1
  curl -s --retry 20 --retry-delay 1 --retry-connrefused '127.0.0.1:3111/?[1-20]' \\
    > /dev/null; kill $!
  wait $! || true
done""",
    "dev-venv": """set -e; python3 -m venv ~/venv$$
~/venv$$/bin/pip -q install requests==2.34.2""",
    "dev-container": f"""set -e; cd ~/app; podman build -q -t dev -f Containerfile .
podman run --rm -v ~/app:/src:ro dev ls /src/one.ts; podman rmi -f dev > /dev/null
podman image exists {IMAGE}""",
    "dev-agent": """cd ~/w; for i in $(seq 25); do
  bash -c 'grep -rn "line 7" . | head -5; git status --short'
  bash -c 'sed -n 1,20p file1.txt; cat file2.txt | wc -l'
done""",
    "dev-extension": f"""set -e; code-server --uninstall-extension {EXTENSION} || true
code-server --install-extension {EXTENSION}""",
}


def ssh(user: str, command: str) -> str:
    """Return a command that runs in a real login."""
    options = "-q -o StrictHostKeyChecking=accept-new"
    return f"ssh {options} {user}@127.0.0.1 {command!r}"


def script(name: str) -> str:
    """Return a job's script, as a command."""
    return f"sh {WORK}/everyday-{name}.sh"


FILES = f"python3 {WORK}/bench_vm.py job files"
BUILD = f"python3 {WORK}/bench_vm.py job build"
APT = "apt-get -y install --reinstall tzdata less nano"
SERVER = {
    "idle, 1 minute": "sleep 60",
    # This returns after the job's first run, so one run is counted.
    "a root cron job of 4 commands": (
        "timeout 90 sh -c 'until test -s /run/cron-ran; do sleep 0.5; done'"
    ),
    "ssh login": ssh("lab", "true"),
    "what a person's first login adds": "systemctl start user@$(id -u lab)",
    "admin session, 12 commands": ssh("lab", script("admin")),
    "the same admin session as root": ssh("root", script("admin")),
    "psql and 3 commands as postgres": ssh("lab", script("dbadmin")),
    "40 sudo calls as Ansible makes them": ssh("lab", script("ansible")),
    "3 packages reinstalled by a person": ssh("lab", f"sudo {APT}"),
    "3 packages reinstalled by the system": APT,
    "log rotation": "logrotate -f /etc/logrotate.conf",
    "3 services restarted": "systemctl restart cron rsyslog systemd-timesyncd",
    "5 rounds of monitoring checks": f"setpriv --reuid=nobody {script('checks')}",
    "200 proxied requests": script("fetch"),
    "2,000 home files backed up with sudo": ssh(
        "lab", "sudo tar -cf /var/tmp/h.tar /home/other"
    ),
    "150 files built by a person": ssh("lab", BUILD),
    "2,000 files unpacked and deleted by a person": ssh("lab", FILES),
    "2,000 files unpacked and deleted as root": ssh("root", FILES),
    "strace of one ls": ssh("lab", "sudo strace -f -o /dev/null ls -lR /etc/ssh"),
    "container started by a service": f"podman run -d --name every {IMAGE} sleep 900",
    "container health check": "podman exec every true",
    "container started by a person": ssh("lab", f"sudo podman run --rm {IMAGE} true"),
}
DEVELOPER = {
    "10 commits and a forced push": ssh("lab", script("dev-git")),
    "10 fetches over ssh": ssh("lab", script("dev-fetch")),
    "npm install of 4 packages": ssh("lab", script("dev-npm")),
    "5 type checks and 10 test runs": ssh("lab", script("dev-test")),
    "dev server restarted 5 times": ssh("lab", script("dev-serve")),
    "Python environment and 1 package": ssh("lab", script("dev-venv")),
    "container built and run on a folder": ssh("lab", script("dev-container")),
    "50 shell commands by an AI agent": ssh("lab", script("dev-agent")),
    "editor extension reinstalled": ssh("lab", script("dev-extension")),
}
GROUPS = {"server": SERVER, "developer": DEVELOPER}


def sh(command: str) -> str:
    """Run a shell line, stop on a failure and return its output."""
    done = subprocess.run(["/bin/sh", "-c", command], check=False, capture_output=True)
    if done.returncode:
        said = (done.stdout + done.stderr).decode("utf-8", "replace")
        raise SystemExit(f"{command}: exit {done.returncode}: {said[-600:]}")
    return done.stdout.decode("utf-8", "replace")


def sign_in() -> None:
    """Let root sign in by ssh as lab and as root."""
    own = "/root/.ssh/id_ed25519"
    sh(f"test -f {own} || ssh-keygen -q -t ed25519 -N '' -f {own}")
    for keys in ("/home/lab/.ssh/authorized_keys", "/root/.ssh/authorized_keys"):
        sh(f"grep -qf {own}.pub {keys} || cat {own}.pub >> {keys}")


def install(packages: str) -> None:
    sh(f"DEBIAN_FRONTEND=noninteractive apt-get install -y -q {packages}")


def keep_managers() -> None:
    """Keep each account's own systemd running, which would start and stop in a job.

    Podman asks it for a cgroup too. One already running has no message bus until it
    starts again.
    """
    for user in ("lab", "root"):
        sh(f"loginctl enable-linger {user}; systemctl restart user@$(id -u {user})")


def set_up_server() -> None:
    """Make the files the server jobs read, and load the container's kernel modules."""
    install("cron logrotate strace podman uidmap slirp4netns dbus-user-session curl")
    sh("mkdir -p /home/other; cd /home/other; for i in $(seq 2000); do echo x>$i; done")
    sh("chown -R nobody /home/other; podman rm -f every > /dev/null 2>&1 || true")
    sh(f"podman run --rm {IMAGE} true")


def set_up_developer() -> None:
    """Install a developer's tools, and the repo and project the jobs work in."""
    install("git nodejs npm python3-venv curl")
    install("podman uidmap slirp4netns dbus-user-session")
    here = Path("/usr/bin/code-server")
    if not here.exists() or not sh(f"{here} --version").startswith(CODE_SERVER):
        name = f"code-server_{CODE_SERVER}_amd64.deb"
        place = "https://github.com/coder/code-server/releases/download"
        sh(f"curl -fsSLo /var/tmp/{name} {place}/v{CODE_SERVER}/{name}")
        sh(f"echo '{CODE_SERVER_SHA256}  /var/tmp/{name}' | sha256sum -c")
        sh(f"dpkg -i /var/tmp/{name}")
    sh(ssh("lab", script("dev-setup")))
    sh(ssh("lab", script("dev-extension")))


def lost() -> int:
    """Return the kernel's count of dropped records."""
    found = re.search(r"^lost (\d+)", sh("auditctl -s"), re.MULTILINE)
    if not found:
        raise SystemExit("auditctl -s has no count of lost records")
    return int(found[1])


def name(records: list[str]) -> str:
    """Return the first key of an event, or its record type where no rule logged it."""
    for line in records:
        if found := re.search(r"type=SYSCALL .* key=(\S+)", line):
            raw = found[1].strip('"')
            # Two keys come as hex, with no quotes.
            if re.fullmatch(r"([0-9A-F]{2})+", found[1]):
                raw = bytes.fromhex(raw).decode().split("\x01")[0]
            if raw != "(null)":
                return raw
    kind = re.search(r"type=(\S+)", records[0])
    return kind[1] if kind else "unknown"


def events(text: bytes) -> list[list[str]]:
    """Return each event's records, without those of the counter itself.

    An event cut by the first mark starts with a record that only follows others. An
    enriched record has a 0x1D in it, which splitlines would end a line at.
    """
    found: dict[str, list[str]] = {}
    for line in text.decode("utf-8", "replace").split("\n"):
        if serial := re.search(r"msg=audit\(([\d.]+:\d+)\)", line):
            found.setdefault(serial[1], []).append(line)
    own = re.compile(rf' pid={os.getpid()} | comm="auditctl" |hyperi-count')
    rest = re.compile(r"type=(CWD|PATH|EXECVE|PROCTITLE|SOCKADDR) ")
    whole = [x for x in found.values() if not rest.search(x[0])]
    return [x for x in whole if not any(map(own.search, x))]


def mark(start: int) -> tuple[int, bytes]:
    """Write a mark, then return where it ends and the log from start up to it."""
    stamp = f"hyperi-count-{time.monotonic_ns()}".encode()
    sh(f"auditctl -m {stamp.decode()}")
    for _ in range(300):
        with LOG.open("rb") as log:
            log.seek(start)
            text = log.read()
        at = text.find(b"\n", text.find(stamp)) if stamp in text else -1
        if at >= 0:
            return start + at + 1, text[: at + 1]
        time.sleep(0.2)
    raise SystemExit("the mark never reached the log")


def count(command: str) -> dict:
    """Run one job and count its events."""
    start, _ = mark(LOG.stat().st_size)
    dropped = lost()
    sh(command)
    # A login's last records come after its command has returned.
    time.sleep(2)
    _, text = mark(start)
    logged = events(text)
    return {
        "events": len(logged),
        "kb": round(sum(len(x.encode()) + 1 for y in logged for x in y) / 1024),
        "lost": lost() - dropped,
        "keys": dict(Counter(map(name, logged)).most_common()),
    }


def count_cron() -> dict:
    """Count one run of a cron job, made well before the minute it runs at."""
    ran = Path("/run/cron-ran")
    ran.unlink(missing_ok=True)
    while not 5 < time.time() % 60 < 50:
        time.sleep(1)
    try:
        CRON.write_text(f"* * * * * root {script('cronjob')}\n", encoding="utf-8")
        time.sleep(2)
        return count(SERVER["a root cron job of 4 commands"])
    finally:
        CRON.unlink(missing_ok=True)


def stop_schedules() -> None:
    """Stop the VM's own timers and cron jobs, which would log events in any job.

    A reinstalled package can start its timer again, so this runs for each ruleset.
    """
    sh("systemctl stop '*.timer' apt-daily.service apt-daily-upgrade.service")
    sh("rm -f /etc/crontab /etc/cron.d/*")


def set_up(group: str) -> None:
    """Make everything a group's jobs need, and the folders some rules watch."""
    for title, text in SCRIPTS.items():
        (WORK / f"everyday-{title}.sh").write_text(text + "\n", encoding="utf-8")
    sign_in()
    install("libpam-systemd dbus-user-session")
    keep_managers()
    {"server": set_up_server, "developer": set_up_developer}[group]()


def main() -> None:
    """Load each ruleset named and run every job of a group under it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=GROUPS)
    parser.add_argument(
        "rules",
        nargs="*",
        help="rulesets to run the jobs under, or leave out to set up and stop",
    )
    args = parser.parse_args()
    if not args.rules:
        set_up(args.group)
    for rules in args.rules:
        stop_schedules()
        sh(f"python3 {WORK}/bench_vm.py load {rules}")
        for job, command in GROUPS[args.group].items():
            if "first login" in job:
                sh("systemctl stop user@$(id -u lab)")
                time.sleep(2)
            row = {"group": args.group, "rules": rules, "job": job}
            counted = count_cron() if "cron job" in job else count(command)
            print(json.dumps(row | counted), flush=True)
        if args.group == "server":
            sh("podman rm -f every")


if __name__ == "__main__":
    main()
