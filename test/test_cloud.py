"""Sending to the cloud provider's own log service, with each service faked.

No cloud account is used. Azure's and Google's agents are a listener on loopback, and
AWS is a stub metadata service and a stub ``aws`` command.
"""

import re
import time
from collections.abc import Iterator, Mapping

import pytest

import harness

AZURE = "/etc/rsyslog.d/10-azuremonitoragent-omfwd.conf"
GOOGLE = "/etc/google-cloud-ops-agent/config.yaml"
AWS = "/usr/local/bin/aws"
ENDPOINT = "vpce-0abc.syslog-logs.eu-west-1.vpce.amazonaws.com"
NOT_SET = {"collector_address": ""}

# The listener appends each line it gets on 28330 to /tmp/agent.log.
_AGENT = """import socketserver
class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            with open("/tmp/agent.log", "ab") as log:
                log.write(line)
socketserver.ThreadingTCPServer(("127.0.0.1", 28330), Agent).serve_forever()
"""

_METADATA = """import http.server
PAGES = {
    "/latest/api/token": "a-token",
    "/latest/meta-data/mac": "0e:00:00:00:00:01",
    "/latest/meta-data/placement/region": "eu-west-1",
    "/latest/meta-data/network/interfaces/macs/0e:00:00:00:00:01/vpc-id": "vpc-0abc",
}
class Metadata(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        known = self.headers.get("X-aws-ec2-metadata-token") == "a-token"
        self.send_response(200 if known or self.command == "PUT" else 401)
        self.end_headers()
        self.wfile.write(PAGES[self.path].encode())
    do_PUT = do_GET
http.server.HTTPServer(("127.0.0.1", 8169), Metadata).serve_forever()
"""


@pytest.fixture(scope="module", autouse=True)
def fakes(representative: tuple[Mapping, str]) -> None:
    """Start the agent's listener and the metadata service once."""
    _, name = representative
    for script in (_AGENT, _METADATA):
        harness.run(["docker", "exec", "-d", name, "python3", "-c", script])
    time.sleep(1)


@pytest.fixture(autouse=True)
def clean(representative: tuple[Mapping, str]) -> Iterator[None]:
    """Leave no fake cloud behind for the next test."""
    yield
    _, name = representative
    harness.exec_in(name, f"rm -f {AZURE} {GOOGLE} {AWS} {harness.FORWARDER_PATH}")


def _write(name: str, path: str, text: str) -> None:
    script = f"mkdir -p $(dirname {path}) && cat > {path} <<'EOT'\n{text}\nEOT"
    assert harness.exec_in(name, script).returncode == 0


def _agent(name: str, path: str) -> None:
    text = {
        AZURE: '*.* action(type="omfwd"\ntarget="127.0.0.1" Port="28330")',
        GOOGLE: """logging:
  receivers:
    files: {type: files, include_paths: [/var/log/x]}
    udp: {type: syslog, transport_protocol: udp, listen_port: 5141}
    ours: {type: syslog, transport_protocol: tcp, listen_port: 28330}""",
    }[path]
    _write(name, path, text)


def _targets(name: str) -> list[tuple[str, str]]:
    """Return each action's target and port, in the forwarder's order."""
    forwarder = harness.read_file(name, harness.FORWARDER_PATH)
    return re.findall(r'^\s*action\(.*target="(\S+)" port="(\d+)"', forwarder, re.M)


@pytest.mark.parametrize("path", [AZURE, GOOGLE], ids=["azure", "google"])
def test_an_agent_gets_the_audit_stream_where_no_receiver_is_set(
    path: str, representative: tuple[Mapping, str]
) -> None:
    distro, name = representative
    _agent(name, path)
    tls = NOT_SET | {"hyperi_audit_transport": "syslog-tls"}
    stopped = harness.converge(distro, extra_vars=tls, check=False)
    assert "takes tcp here" in " ".join(stopped.stdout.split())
    harness.converge(distro, extra_vars=NOT_SET, dry_run=True)
    said = harness.converge(distro, extra_vars=NOT_SET).stdout
    assert "audit -> 127.0.0.1:28330" in said
    assert "syslog ->" not in said
    # The agent collects the syslog stream by itself.
    assert _targets(name) == [("127.0.0.1", "28330")]
    harness.assert_rsyslog_config_valid(name)


def test_a_copy_goes_to_the_agent_beside_the_receiver(
    representative: tuple[Mapping, str], receiver: str
) -> None:
    distro, name = representative
    _agent(name, AZURE)
    on = {"hyperi_audit_cloud_copy": True, "hyperi_audit_compliance": True}
    harness.converge(distro, extra_vars=on)
    host = harness.RECEIVER_ADDRESS
    agent = ("127.0.0.1", "28330")
    # The agent collects the syslog stream itself, so it gets the audit stream and the
    # TLS check's records.
    tls_records = [(host, "12205"), agent]
    assert _targets(name) == [(host, "12205"), (host, "12201"), agent, *tls_records]
    # Its own forwarding rule would send the test's syslog lines to the listener.
    harness.exec_in(name, f"rm {AZURE}")
    marker = harness.marker(distro, "CLOUD")
    harness.ensure_audit_log(name)
    harness.start_rsyslog(name)
    harness.seed_marker(name, marker)
    harness.assert_delivered_once(marker)
    copied = harness.exec_in(name, f"grep -a {marker} /tmp/agent.log").stdout
    assert len(copied.splitlines()) == 1, copied
    assert " hyperi-auditd: type=" in copied
    harness.exec_in(name, "pkill rsyslogd || kill $(cat /run/rsyslogd.pid)")


def test_a_receiver_alone_sends_nothing_to_the_cloud(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    _agent(name, AZURE)
    harness.converge(distro)
    assert {host for host, _ in _targets(name)} == {harness.RECEIVER_ADDRESS}


@pytest.mark.parametrize(
    ("answer", "extra_vars", "port"),
    [
        (f'["{ENDPOINT}"]', {}, "1514"),
        (
            f'["{ENDPOINT}"]',
            {"hyperi_audit_transport": "syslog-tls", "hyperi_audit_tls_mode": "server"},
            "6514",
        ),
        ("[]", {"hyperi_audit_cloudwatch_address": ENDPOINT}, "1514"),
    ],
    ids=["looked-up", "tls", "named"],
)
def test_cloudwatch_gets_both_streams(
    answer: str,
    extra_vars: dict[str, object],
    port: str,
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    _aws(name, answer)
    ca = {"hyperi_audit_tls_ca_file": harness.install_receiver_ca(name)}
    harness.converge(distro, extra_vars=_ON_AWS | ca | extra_vars, dry_run=True)
    harness.converge(distro, extra_vars=_ON_AWS | ca | extra_vars)
    assert _targets(name) == [(ENDPOINT, port)] * 2
    if port == "6514":
        # The real endpoint's certificate has this name and a wildcard, which the
        # GnuTLS driver doesn't match.
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        peers = re.findall(r'PermittedPeers="([^"]*)"', forwarder)
        assert peers == ["syslog-logs.eu-west-1.amazonaws.com"] * 2
    harness.assert_rsyslog_config_valid(name)


_ON_AWS = NOT_SET | {
    "hyperi_audit_on_aws": True,
    "hyperi_audit_metadata_url": "http://127.0.0.1:8169/latest",
}


def _aws(name: str, answer: str) -> None:
    """Fake an aws command that answers only for this VPC and region."""
    asked = "Values=com.amazonaws.eu-west-1.syslog-logs Name=vpc-id,Values=vpc-0abc"
    _write(
        name,
        AWS,
        f"""#!/bin/sh
case "$*" in *"{asked}"*) echo '{answer}' ;; *) exit 1 ;; esac""",
    )
    assert harness.exec_in(name, f"chmod +x {AWS}").returncode == 0


@pytest.mark.parametrize(
    ("answer", "extra_vars", "message"),
    [
        (None, _ON_AWS, "Could not look up the CloudWatch Logs syslog endpoint"),
        ("[]", _ON_AWS, "set hyperi_audit_cloudwatch_address"),
        (f'["{ENDPOINT}", "x"]', _ON_AWS, "set hyperi_audit_cloudwatch_address"),
        (
            f'["{ENDPOINT}"]',
            _ON_AWS | {"hyperi_audit_transport": "relp"},
            "CloudWatch Logs takes tcp or syslog-tls here",
        ),
        (f'["{ENDPOINT}"]', _ON_AWS | {"hyperi_audit_port_audit": 12201}, "out of -e"),
        (None, NOT_SET, "receiver address is not set"),
        (None, {"hyperi_audit_cloud_copy": True}, "hyperi_audit_cloud_copy is on and"),
        (None, {"hyperi_audit_cloud_copy": "x"}, "must be true or false"),
        (
            None,
            NOT_SET | {"hyperi_audit_cloudwatch_address": 'a" port="1'},
            "hyperi_audit_receiver_address must be a host name",
        ),
    ],
    ids=[
        "no-aws",
        "none",
        "two",
        "relp",
        "port",
        "no-cloud",
        "copy",
        "switch",
        "quote",
    ],
)
def test_a_run_with_nowhere_to_send_stops(
    answer: str | None,
    extra_vars: dict[str, object],
    message: str,
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    if answer:
        _aws(name, answer)
    ran = harness.converge(distro, extra_vars=extra_vars, check=False)
    assert ran.returncode != 0
    assert message in " ".join(ran.stdout.split()), ran.stdout[-3000:]
    assert harness.exec_in(name, f"test -e {harness.FORWARDER_PATH}").returncode != 0
