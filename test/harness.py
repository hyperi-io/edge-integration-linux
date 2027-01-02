"""Helpers for the Docker test harness.

One syslog receiver (conftest.py) spans the run. Each distro in matrix.yml is
baked, started, converged with the role in config-only mode, checked and torn
down, one at a time.
"""

import json
import os
import re
import subprocess
import time
import uuid
import warnings
from collections.abc import Mapping
from pathlib import Path

import yaml

HERE = Path(__file__).parent
_MATRIX = yaml.safe_load((HERE / "matrix.yml").read_text(encoding="utf-8"))
RECEIVER_IMAGE: str = _MATRIX["receiver_image"]
NETWORK: str = _MATRIX["network"]
DISTROS: list[dict] = _MATRIX["distros"]

RECEIVER_NAME = "hyperi-audit-receiver"
RECEIVER_LOG = "/var/log/hyperi-received/received.log"
RECEIVER_ADDRESS = RECEIVER_NAME  # resolvable container name on NETWORK
AUDIT_LOG = "/var/log/audit/audit.log"
RULES_PATH = "/etc/audit/rules.d/hyperi-audit.rules"
FORWARDER_PATH = "/etc/rsyslog.d/99-hyperi-rsyslog.conf"

# hyperi-ci's Docker Hub pull-through prefix, set only on runners that reach it.
DOCKERHUB_MIRROR = os.environ.get("HYPERCI_DOCKERHUB_MIRROR", "").rstrip("/")

# The controller docs/deploying-to-legacy-targets.md gives for hosts whose Python is
# older than current ansible-core drives.
LEGACY_PLAYBOOK = [
    "uvx",
    "--python",
    "3.10",
    "--from",
    "ansible==5.10",
    "ansible-playbook",
]

# rsyslogd -N1 exits non-zero on benign warnings, so checks key on these instead.
CONFIG_PROBLEMS = (
    "error",
    "could not load",
    "not found",
    "more than once",
    "already in this config",
    "no working or state file directory",
    "can not be accessed",
)


def run(
    cmd: list[str],
    check: bool = True,
    timeout: int = 900,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command and capture its output.

    Args:
        cmd: The argv to run.
        check: Raise when the command exits non-zero.
        timeout: Seconds before the command is killed.
        cwd: Working directory.
        env: Full environment for the child.

    Returns:
        The completed process, stdout and stderr decoded as UTF-8.

    Raises:
        RuntimeError: ``check`` is set and the command failed, or it ran past
            ``timeout``. The message carries both output streams.
    """
    # errors="replace": EOL distros' package managers emit non-UTF-8 bytes.
    try:
        p = subprocess.run(
            cmd,
            timeout=timeout,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        # The exception holds bytes even in text mode, and its message neither stream.
        out, err = (
            (s if isinstance(s, bytes) else b"").decode("utf-8", "replace")
            for s in (e.stdout, e.stderr)
        )
        raise RuntimeError(
            f"command timed out after {timeout} s: {' '.join(cmd)}\n"
            f"--- stdout ---\n{out}\n--- stderr ---\n{err}"
        ) from e
    if check and p.returncode != 0:
        raise RuntimeError(
            f"command failed ({p.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{p.stdout}\n--- stderr ---\n{p.stderr}"
        )
    return p


def hub_image(ref: str) -> str:
    """Return a Docker Hub image reference routed through the mirror, if set."""
    repo = ref.split("@")[0].split(":")[0]
    # A dot before the first slash is another registry's host name.
    if not DOCKERHUB_MIRROR or "." in repo.split("/")[0]:
        return ref
    name = ref if "/" in repo else f"library/{ref}"
    return f"{DOCKERHUB_MIRROR}/{name}"


def harness_image(distro: Mapping) -> str:
    """Return the baked image tag for a matrix entry."""
    return f"hyperi-harness-{distro['id']}"


def uut_name(distro: Mapping) -> str:
    """Return the container name for a matrix entry."""
    return f"hyperi-uut-{distro['id']}"


def marker(distro: Mapping, kind: str = "MARKER") -> str:
    """Return a run-unique string to seed into audit.log."""
    slug = distro["id"].replace(".", "_").replace("-", "_")
    return f"HYPERI_HARNESS_{kind}_{slug}_{uuid.uuid4().hex[:8]}"


def _receiver_base() -> str:
    dockerfile = (HERE / "receiver" / "Dockerfile").read_text(encoding="utf-8")
    for line in dockerfile.splitlines():
        if line.startswith("ARG BASE="):
            return line.split("=", 1)[1]
    raise RuntimeError("test/receiver/Dockerfile has no ARG BASE= default")


def run_and_pull(cmd: list[str], timeout: int = 900) -> None:
    """Run what pulls an image, and try twice more where the registry answers a 5xx."""
    for wait in (20, 60, 0):
        try:
            run(cmd, timeout=timeout)
            return
        except RuntimeError as e:
            failed = re.search(r"unexpected status from .*: 5\d\d ", str(e))
            if not wait or not failed:
                raise
        time.sleep(wait)


def _build(*args: str) -> None:
    run_and_pull(["docker", "build", *args])


def build_receiver() -> None:
    """Build the receiver image, through the mirror when one is set."""
    base_args = ["--build-arg", f"BASE={hub_image(_receiver_base())}"]
    _build(
        "-t",
        RECEIVER_IMAGE,
        *(base_args if DOCKERHUB_MIRROR else []),
        str(HERE / "receiver"),
    )


def bake(distro: Mapping) -> None:
    """Build the per-distro image with python3, rsyslog and audit installed."""
    # EOL EL ships yum rather than dnf.
    if distro["family"] == "el" and distro.get("eol"):
        df_name = "Dockerfile.el-yum"
    else:
        df_name = f"Dockerfile.{distro['family']}"
    _build(
        "-t",
        harness_image(distro),
        "--build-arg",
        f"BASE={hub_image(distro['base'])}",
        "-f",
        str(HERE / "images" / df_name),
        str(HERE / "images"),
    )


def start_uut(distro: Mapping) -> str:
    """Start the baked image idle on the harness network.

    Returns:
        The container name.
    """
    name = uut_name(distro)
    run(["docker", "rm", "-f", name], check=False)
    run(
        [
            "docker",
            "run",
            "-d",
            "--init",
            # Root on a host can see rsyslog's connections whoever it runs as.
            "--cap-add=SYS_PTRACE",
            "--name",
            name,
            "--network",
            NETWORK,
            harness_image(distro),
            "tail",
            "-f",
            "/dev/null",
        ]
    )
    return name


def ansible_env(*, legacy: bool = False) -> dict[str, str]:
    # A developer's own Ansible settings change what the tests read.
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE_")}
    env["ANSIBLE_CONFIG"] = str(HERE / "ansible.cfg")
    collections = HERE / "collections"
    if legacy:
        # An empty path, so the legacy Ansible loads its own bundled collections
        # rather than the current ones ansible.cfg names.
        collections = HERE / "collections-legacy"
        collections.mkdir(exist_ok=True)
    # HERE has ansible_collections/hyperi/linux, a link to this repo's own.
    env["ANSIBLE_COLLECTIONS_PATH"] = f"{collections}:{HERE}"
    return env


def converge(
    distro: Mapping,
    extra_vars: Mapping[str, object] | None = None,
    check: bool = True,
    dry_run: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Apply the role in config-only mode over the community.docker connection.

    Args:
        distro: The matrix entry to converge.
        extra_vars: Role variables, passed as one JSON document so lists keep
            their type. The receiver defaults to the harness receiver.
        check: Raise when the play fails. Off for tests that expect a failure.
        dry_run: Pass --check, so nothing changes.

    Returns:
        The completed ansible-playbook process.
    """
    name = uut_name(distro)
    variables: dict[str, object] = {
        "ansible_connection": "community.docker.docker",
        "ansible_user": "root",
        "ansible_host": name,
        "hyperi_receiver_address": RECEIVER_ADDRESS,
    }
    if distro.get("python"):
        variables["ansible_python_interpreter"] = distro["python"]
    variables |= extra_vars or {}
    legacy = bool(distro.get("eol") or distro.get("legacy"))
    playbook = LEGACY_PLAYBOOK if legacy else ["ansible-playbook"]
    cmd = [*playbook, "-i", f"{name},", "converge.yml", "-e", json.dumps(variables)]
    if dry_run:
        cmd.append("--check")
    try:
        ran = run(cmd, check=check, cwd=HERE, env=ansible_env(legacy=legacy))
    except RuntimeError as e:
        # zypper waits on a stalled server without a word to Ansible.
        if distro["family"] == "suse":
            e.add_note(exec_in(name, "tail -n 40 /var/log/zypper.log").stdout)
        raise
    if not legacy:
        for line in ran.stderr.splitlines():
            if "DEPRECATION WARNING" in line:
                warnings.warn(line, stacklevel=2)
    return ran


def exec_in(name: str, script: str) -> subprocess.CompletedProcess[str]:
    """Run a shell script in the container, without raising on failure."""
    return run(["docker", "exec", name, "sh", "-c", script], check=False)


def read_file(name: str, path: str) -> str:
    """Return a file from the container, asserting it exists."""
    got = run(["docker", "exec", name, "cat", path], check=False)
    assert got.returncode == 0, f"{path} not deployed:\n{got.stderr}"
    return got.stdout


def assert_rsyslog_config_valid(name: str) -> None:
    """Parse the deployed rsyslog config with ``rsyslogd -N1``, without starting it.

    A missing output module, a malformed action or a drop-in included twice
    shows up here, where a substring check on the file would pass.
    """
    r = run(["docker", "exec", name, "rsyslogd", "-N1"], check=False)
    output = r.stdout + r.stderr
    assert not any(p in output.lower() for p in CONFIG_PROBLEMS), (
        f"rsyslogd -N1 reported a config problem (rc={r.returncode}):\n{output}"
    )


def ensure_audit_log(name: str) -> None:
    """Create an empty audit.log for imfile to follow."""
    run(
        [
            "docker",
            "exec",
            name,
            "sh",
            "-c",
            f"mkdir -p /var/log/audit && touch {AUDIT_LOG}",
        ]
    )


def start_rsyslog(name: str) -> None:
    """Start rsyslogd by hand: the role's service tasks are off in test mode.

    EL reads local logs from journald, which a container doesn't run,
    so rsyslog gets its own /dev/log there.
    """
    devlog = 'input(type="imuxsock" Socket="/dev/log")'
    journal = '^[^#]*SysSock.Use="off"|^[$]OmitLocalLogging on'
    script = f"""if grep -Eqi '{journal}' /etc/rsyslog.conf
    then echo '{devlog}' > /etc/rsyslog.d/00-devlog.conf; fi"""
    written = exec_in(name, script)
    assert written.returncode == 0, written.stderr
    run(["docker", "exec", "-d", name, "rsyslogd"])
    time.sleep(2)


def stop_rsyslog(name: str) -> None:
    """Stop rsyslogd and wait until it's gone."""
    script = """pid=$(cat /run/rsyslogd.pid) && kill "$pid" || exit 1
    for i in $(seq 100); do [ -e "/proc/$pid" ] || exit 0; sleep .1; done; exit 1"""
    stopped = exec_in(name, script)
    assert stopped.returncode == 0, stopped.stderr


def seed_marker(name: str, marker_text: str) -> None:
    """Append an audit record carrying the marker to the container's audit.log."""
    line = (
        "type=SYSCALL msg=audit(1600000000.000:1): arch=c000003e syscall=2 "
        f'success=yes exit=0 comm="hyperi-test" key="{marker_text}"'
    )
    run(["docker", "exec", name, "sh", "-c", f"printf '%s\\n' '{line}' >> {AUDIT_LOG}"])


def receiver_log() -> str:
    """Return everything the receiver has written so far."""
    # rsyslog makes the file with the first line.
    script = f"[ ! -e {RECEIVER_LOG} ] || cat {RECEIVER_LOG}"
    return run(["docker", "exec", RECEIVER_NAME, "sh", "-c", script]).stdout


def assert_delivered_once(
    marker_text: str,
    listener: str = "audit",
    timeout: int = 60,
    interval: int = 3,
    settle: int = 6,
    tag: str = " hyperi-auditd: type=",
) -> str:
    """Wait for the marker at the receiver, then require one copy on the listener.

    A second copy, or one on another listener, means the audit stream also
    reached the general catch-all, or rsyslog loaded the drop-in twice. The
    settle wait gives a late duplicate time to arrive.

    Args:
        marker_text: The run-unique marker seeded into audit.log.
        listener: The receiver input the marker must arrive on.
        timeout: Seconds to wait for the first copy.
        interval: Seconds between polls.
        settle: Seconds to wait after the first copy before counting.
        tag: Text the line must have, by default the audit stream's tag.

    Returns:
        The line, after the listener's name.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and marker_text not in receiver_log():
        time.sleep(interval)
    time.sleep(settle)
    received = receiver_log().splitlines()
    lines = [x for x in received if marker_text in x]
    assert len(lines) == 1, (
        f"marker {marker_text} arrived {len(lines)} times, expected exactly 1\n"
        + "\n".join(lines or ["the last lines received:", *received[-10:]])
    )
    assert lines[0].startswith(f"{listener} "), (
        f"marker arrived on the wrong listener, expected {listener}: {lines[0]}"
    )
    assert tag in lines[0], f"marker lost its tag, expected {tag}: {lines[0]}"
    return lines[0][len(listener) + 1 :]


def log_raw(distro: Mapping, line: str) -> None:
    """Write one line, tag first, to /dev/log. logger can't send a NUL."""
    _send(distro, "/dev/log", f"<13>Jan  1 00:00:00 {line}")


def log_to_journal(distro: Mapping, identifier: str, message: str) -> None:
    """Write one line to journald under any identifier."""
    fields = {"MESSAGE": message, "PRIORITY": 5, "SYSLOG_IDENTIFIER": identifier}
    record = "".join(f"{key}={value}\n" for key, value in fields.items())
    _send(distro, "/run/systemd/journal/socket", record)


def _send(distro: Mapping, path: str, record: str) -> None:
    # SUSE 15 has python3.11 alone.
    python = "$(command -v python3 || command -v python3.11)"
    script = f"""{python} - <<'EOT'
import socket
log = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
log.sendto({record.encode()!r}, "{path}")
EOT"""
    logged = exec_in(uut_name(distro), script)
    assert logged.returncode == 0, logged.stderr


def assert_a_tag_cannot_start_a_line(
    distro: Mapping, listener: str = "syslog", stamp: str = r"\w{3} [ \d]\d [\d:]{8}"
) -> None:
    """Log under plain and hostile tags, and require one line for each.

    Two tags have a newline. Another has a NUL, past which rsyslog can read its
    own memory. No line may arrive under a tag the role reserves.

    Args:
        distro: The matrix entry of a running container.
        listener: The receiver input the line must arrive on.
        stamp: What the line's timestamp must match.
    """
    # rsyslog cuts a tag at 32 characters. An older one puts a space for a newline, and
    # for a NUL ends the tag or repeats its last three characters. 8.2608 escapes both.
    tags = {
        "plain": ("plain: ", "plain: "),
        "none": (" ", " "),
        "agent": ("hyperi-agent: ", "hyperi-agent: "),
        "text": ("plain: hyperi-auditd: ", "plain: hyperi-auditd: "),
        "nul": (f"nul\0{'b' * 8}: ", "nul(?: | bb: |#000b{8}: )"),
        "first": ("\0plain: ", "(?: in: |#000plain: )"),
    }
    for start in ("a", "daemon"):
        cut = 32 - len(f"{start}\n<133>")
        tag = f"{start}\n<133>{'b' * 40}: "
        spaced, escaped = f" <133>b{{{cut}}}", f"#012<133>b{{{cut - 3}}}"
        tags[start] = (tag, f"{start}(?:{spaced}|{escaped}) .*")
    reserved = marker(distro, "TAG_reserved")
    for tag in (
        "hyperi-auditd",
        "HYPERI-auditd[1]",
        "hyperi-tls",
        "HYPERI-tls[1]",
        "\x01hyperi-auditd",
        "\x01 hyperi-auditd",
        " hyperi-auditd",
        f"hyperi-auditd\n<133>{'b' * 40}",
        # Six NULs and a letter make the text start at the h.
        "\0\0\0\0\0\0Zhyperi-auditd[12]",
    ):
        log_raw(distro, f"{tag}: {reserved}")
    texts = {name: marker(distro, f"TAG_{name}") for name in tags}
    for name, (tag, _) in tags.items():
        log_raw(distro, f"{tag}{texts[name]}")
    # rsyslog has sent the reserved lines by the time these arrive. One wait for a
    # late duplicate covers every line.
    for text in texts.values():
        assert_delivered_once(text, listener, settle=0, tag="")
    time.sleep(6)
    for name, (_, arrives) in tags.items():
        text = texts[name]
        line = assert_delivered_once(text, listener, settle=0, tag="")
        wanted = rf"<13>{stamp} \S+ {arrives}{text}"
        assert re.fullmatch(wanted, line), f"expected {wanted}: {line}"
    # A newer rsyslog sends the control characters as #001 and #000 in the tag.
    forged = rf"{listener} <\d+>{stamp} \S+ \s*hyperi-(auditd|tls).*{reserved}"
    received = receiver_log()
    assert not re.search(forged, received, re.IGNORECASE), received[-2000:]


def assert_not_delivered(marker_text: str, wait: int = 20) -> None:
    """Require the marker never reaches the receiver within the wait."""
    time.sleep(wait)
    assert marker_text not in receiver_log(), f"marker {marker_text} was delivered"


def install_receiver_ca(name: str, dest_dir: str = "/etc/hyperi-test") -> str:
    """Copy the receiver's CA certificate into a container and return its path."""
    ca = run(["docker", "exec", RECEIVER_NAME, "cat", "/etc/hyperi-tls/ca.pem"]).stdout
    path = f"{dest_dir}/ca.pem"
    subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            name,
            "sh",
            "-c",
            f"mkdir -p {dest_dir} && cat > {path}",
        ],
        input=ca,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=60,
    )
    return path


def trust_ca(name: str, ca: str) -> None:
    """Put a CA on the list the container's distro trusts."""
    script = f"""
    for d in /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors\
        /etc/pki/trust/anchors; do [ ! -d $d ] || cp {ca} $d/hyperi-test.crt; done
    command -v update-ca-trust || exec update-ca-certificates
    update-ca-trust"""
    said = exec_in(name, script)
    assert said.returncode == 0, said.stdout + said.stderr


def teardown_uut(distro: Mapping) -> None:
    """Remove the container under test."""
    run(["docker", "rm", "-f", uut_name(distro)], check=False)
