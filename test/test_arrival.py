"""Events made on a real host arrive at a real receiver, once each.

hyperi-agent's cases and checker in shared/tests/arrival, against its dfe-receiver and
against an rsyslog server over each transport. Like test_deploy.py it deploys to the
machine it runs on, and it uses the audit rules that one left locked in the kernel.
"""

import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import harness
from test_deploy import deploy, sudo

pytestmark = [
    pytest.mark.kernel,
    pytest.mark.skipif(
        os.environ.get("HYPERI_AUDIT_DEPLOY_TESTS") != "1",
        reason="deploys to this host (HYPERI_AUDIT_DEPLOY_TESTS=1)",
    ),
]

ARRIVAL = harness.HERE.parent / "shared/tests/arrival"
COMPOSE = ["docker", "compose", "-f", str(ARRIVAL / "compose.yaml")]
TOPIC = [
    *("exec", "-T", "kafka", "/opt/kafka/bin/kafka-console-consumer.sh"),
    *("--bootstrap-server", "localhost:9092", "--topic", "main_land"),
    *("--from-beginning", "--timeout-ms", "5000"),
]
LINES = 200
# Ubuntu's AppArmor profile lets rsyslog read a key from nowhere else.
CERTS = "/etc/rsyslog.d/hyperi-test"
CLIENT = {
    "hyperi_receiver_tls_client_cert_file": f"{CERTS}/client.pem",
    "hyperi_receiver_tls_client_key_file": f"{CERTS}/client.key",
}
# Each transport's port on the rsyslog receiver, for each stream.
PORTS = {
    "tcp": (12201, 12205),
    "tls": (6514, 6514),
    "relp": (20514, 20514),
    "relp-tls": (20515, 20515),
}


def forward(transport: str, ports: tuple[int, int], **settings: str) -> None:
    """Deploy the role to this host with a receiver on the loopback address."""
    receiver = {
        "hyperi_receiver_transport": transport,
        "hyperi_receiver_port_audit": ports[0],
        "hyperi_receiver_port_syslog": ports[1],
    }
    deploy(compliance=False, settings=receiver | settings)


def arrived(step: str, marker: str, *more: str) -> subprocess.CompletedProcess[str]:
    """Run hyperi-agent's checker for this host."""
    script = [sys.executable, str(ARRIVAL / "arrived.py"), step, "--os", "linux"]
    host = ["--level", "medium", "--have", "audit", "--lines", str(LINES)]
    return harness.run([*script, *host, "--marker", marker, *more], check=False)


def make_events(folder: Path) -> str:
    """Make every event of the cases on this host, and return the run's marker."""
    marker = f"run{secrets.token_hex(4)}"
    # One script under one sudo, which logs each command it runs.
    script = folder / "plan.sh"
    script.write_text(arrived("plan", marker).stdout, encoding="utf-8")
    sudo("sh", str(script))
    return marker


def assert_arrived(
    read: Callable[[], str], marker: str, folder: Path, *more: str
) -> None:
    """Wait until every event is at the receiver, then look again for a late copy."""
    taken = folder / "arrived.txt"
    deadline = time.monotonic() + 90
    while True:
        taken.write_text(read(), encoding="utf-8")
        done = arrived("check", marker, *more, str(taken))
        if done.returncode == 0 or time.monotonic() > deadline:
            break
        time.sleep(3)
    time.sleep(5)
    taken.write_text(read(), encoding="utf-8")
    done = arrived("check", marker, *more, str(taken))
    assert done.returncode == 0, done.stderr


@pytest.fixture(scope="module")
def dfe_receiver() -> Iterator[Callable[[], str]]:
    """Start hyperi-agent's dfe-receiver, and return what reads its topic."""
    try:
        harness.run_and_pull([*COMPOSE, "up", "-d", "--wait", "receiver"], timeout=300)
        yield lambda: harness.run([*COMPOSE, *TOPIC], check=False).stdout
    finally:
        harness.run([*COMPOSE, "down", "-v"], check=False)


@pytest.fixture(scope="module")
def rsyslog_receiver() -> Iterator[Callable[[], str]]:
    """Start the harness's rsyslog server, with its certificates on this host."""
    name = harness.RECEIVER_NAME
    ports = sorted({port for pair in PORTS.values() for port in pair})
    shown = [f"-p=127.0.0.1:{port}:{port}" for port in ports]
    try:
        # The other receiver has the same ports until its fixture ends.
        harness.run([*COMPOSE, "down", "-v"], check=False)
        harness.build_receiver()
        harness.run(["docker", "rm", "-f", name], check=False)
        image = harness.RECEIVER_IMAGE
        harness.run(["docker", "run", "-d", "--name", name, *shown, image])
        sudo("mkdir", "-p", CERTS)
        for file in ("ca.pem", "client.pem", "client.key"):
            sudo("docker", "cp", f"{name}:/etc/hyperi-tls/{file}", f"{CERTS}/{file}")
        # Ubuntu's rsyslog runs as this account.
        sudo("chown", "-R", "syslog", CERTS)
        yield harness.receiver_log
    finally:
        harness.run(["docker", "rm", "-f", name], check=False)


def test_each_event_reaches_dfe_receiver_once(
    dfe_receiver: Callable[[], str], tmp_path: Path
) -> None:
    forward("tcp", (12201, 12205))
    assert_arrived(dfe_receiver, make_events(tmp_path), tmp_path)


def test_events_of_an_outage_reach_dfe_receiver(
    dfe_receiver: Callable[[], str], tmp_path: Path
) -> None:
    forward("tcp", (12201, 12205))
    harness.run([*COMPOSE, "stop", "receiver"])
    # TCP has no acknowledgement, so the first line after a receiver stops can be lost.
    sudo("sh", "-c", "logger gone; touch /etc/cron.d/gone; rm /etc/cron.d/gone")
    time.sleep(5)
    marker = make_events(tmp_path)
    harness.run([*COMPOSE, "start", "receiver"])
    assert_arrived(dfe_receiver, marker, tmp_path, "--outage")


@pytest.mark.parametrize("transport", PORTS)
def test_each_event_reaches_rsyslog_once(
    transport: str, rsyslog_receiver: Callable[[], str], tmp_path: Path
) -> None:
    settings = {}
    if transport.endswith("tls"):
        settings = {
            "hyperi_receiver_tls_ca_file": f"{CERTS}/ca.pem",
            "hyperi_receiver_tls_server_name": harness.RECEIVER_NAME,
        }
    if transport == "relp-tls":
        settings |= CLIENT
    forward(transport, PORTS[transport], **settings)
    assert_arrived(rsyslog_receiver, make_events(tmp_path), tmp_path)


def test_a_relp_tls_receiver_with_another_name_is_turned_down(
    rsyslog_receiver: Callable[[], str],
) -> None:
    port = PORTS["relp-tls"][0]
    settings = CLIENT | {
        "hyperi_receiver_transport": "relp-tls",
        "hyperi_receiver_port_audit": port,
        "hyperi_receiver_port_syslog": port,
        "hyperi_receiver_tls_ca_file": f"{CERTS}/ca.pem",
        "hyperi_receiver_tls_server_name": "wrong.example",
    }
    said = " ".join(deploy(compliance=False, check=False, settings=settings).split())
    assert f"rsyslog holds no connection to 127.0.0.1, port {port}" in said, said[
        -3000:
    ]


def test_relp_loses_nothing_in_an_outage(
    rsyslog_receiver: Callable[[], str], tmp_path: Path
) -> None:
    forward("relp", PORTS["relp"])
    harness.run(["docker", "stop", harness.RECEIVER_NAME])
    marker = make_events(tmp_path)
    harness.run(["docker", "start", harness.RECEIVER_NAME])
    assert_arrived(rsyslog_receiver, marker, tmp_path, "--outage")
