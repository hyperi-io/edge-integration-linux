"""Sending to the cloud provider's own log service, with each service faked.

No cloud account is used. Azure's and Google's agents are a listener on loopback, and
AWS is a stub metadata service and a line in the hosts file.
"""

import re
from collections.abc import Iterator, Mapping

import pytest

import harness

AZURE = "/etc/rsyslog.d/10-azuremonitoragent-omfwd.conf"
GOOGLE = "/etc/google-cloud-ops-agent/config.yaml"
ENDPOINT = "vpce-0abc.syslog-logs.eu-west-1.vpce.amazonaws.com"
SERVICE = "syslog-logs.eu-west-1.amazonaws.com"
NOT_SET = {"collector_address": ""}
# The first runs under the pinned Ansible, the second has the OpenSSL driver alone.
_OTHERS = [d for d in harness.DISTROS if d["id"] in ("rocky-8", "amazonlinux-2023")]
_ON_AWS = NOT_SET | {
    "hyperi_audit_on_aws": True,
    "hyperi_audit_metadata_url": "http://127.0.0.1:8169/latest",
}
_TLS = {"hyperi_audit_transport": "syslog-tls", "hyperi_audit_tls_mode": "server"}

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
    "/latest/meta-data/placement/region": "eu-west-1",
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
    _start_fakes(representative[1])


def _start_fakes(name: str) -> None:
    for script in (_AGENT, _METADATA):
        harness.run(["docker", "exec", "-d", name, "python3", "-c", script])
    for port in (28330, 8169):
        up = f"import socket; socket.create_connection(('127.0.0.1', {port}))"
        wait = (
            f'for i in $(seq 50); do python3 -c "{up}" && exit; sleep .2; done; exit 1'
        )
        assert harness.exec_in(name, wait).returncode == 0


@pytest.fixture(autouse=True)
def clean(representative: tuple[Mapping, str]) -> Iterator[None]:
    """Leave no fake cloud behind for the next test."""
    yield
    _, name = representative
    harness.exec_in(name, f"rm -f {AZURE} {GOOGLE} {harness.FORWARDER_PATH}")
    # Docker mounts the hosts file, so it can only be written in place.
    harness.exec_in(name, f'h=$(grep -v {SERVICE} /etc/hosts); echo "$h" > /etc/hosts')


def _write(name: str, path: str, text: str) -> None:
    script = f"mkdir -p $(dirname {path}) && cat > {path} <<'EOT'\n{text}\nEOT"
    assert harness.exec_in(name, script).returncode == 0


def _agent(name: str, path: str) -> None:
    text = {
        AZURE: '# Port="1"\n*.* action(type="omfwd"\ntarget="127.0.0.1" Port="28330")',
        GOOGLE: """logging:
  receivers:
    files: {type: files, include_paths: [/var/log/x]}
    udp: {type: syslog, transport_protocol: udp, listen_port: 5141}
    ours: {type: syslog, transport_protocol: tcp, listen_port: 28330}
  service:
    pipelines:
      ours: {receivers: [udp, ours]}""",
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
    said = harness.converge(distro, extra_vars=NOT_SET).stdout
    harness.converge(distro, extra_vars=NOT_SET, dry_run=True)
    cloud = "Azure Monitor" if path == AZURE else "Google Cloud Logging"
    assert f"{cloud}, audit -> 127.0.0.1:28330" in said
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
    # The copy has a queue of its own, so it can arrive after the receiver's.
    find = f"grep -a {marker} /tmp/agent.log && exit; sleep .2"
    copied = harness.exec_in(name, f"for i in $(seq 100); do {find}; done").stdout
    assert len(copied.splitlines()) == 1, copied
    assert " hyperi-auditd: type=" in copied
    harness.exec_in(name, "pkill rsyslogd || kill $(cat /run/rsyslogd.pid)")


def test_a_copy_to_cloudwatch_is_plain_tcp_beside_a_tls_receiver(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    copy = {
        "hyperi_audit_cloud_copy": True,
        "hyperi_audit_cloudwatch_address": ENDPOINT,
        "hyperi_audit_transport": "syslog-tls",
    }
    # An address the user set wins over an agent on the host.
    _agent(name, AZURE)
    harness.converge(distro, extra_vars=copy)
    host = harness.RECEIVER_ADDRESS
    cloud = (ENDPOINT, "1514")
    assert _targets(name) == [(host, "12205"), cloud, (host, "12201"), cloud]
    forwarder = harness.read_file(name, harness.FORWARDER_PATH)
    actions = re.findall(r"^ *action\(.*", forwarder, re.M)
    for action in actions:
        assert ('StreamDriver="ptcp"' in action) == (ENDPOINT in action)
        # Neither side waits on the other's full queue.
        assert 'queue.timeoutEnqueue="0"' in action
    harness.assert_rsyslog_config_valid(name)


@pytest.mark.parametrize("distro", _OTHERS, ids=lambda d: d["id"])
def test_another_distro_finds_each_service(distro: Mapping, network: str) -> None:
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        _start_fakes(name)
        _endpoint(name)
        harness.converge(distro, extra_vars=_ON_AWS)
        assert _targets(name) == [(SERVICE, "1514")] * 2
        _agent(name, GOOGLE)
        harness.converge(distro, extra_vars=NOT_SET)
        assert _targets(name) == [("127.0.0.1", "28330")]
        copy = {"hyperi_audit_cloud_copy": True, "hyperi_audit_transport": "syslog-tls"}
        harness.converge(distro, extra_vars=copy)
        assert _targets(name)[-1] == ("127.0.0.1", "28330")
        harness.assert_rsyslog_config_valid(name)
    finally:
        harness.teardown_uut(distro)


def test_a_receiver_alone_sends_nothing_to_the_cloud(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    _agent(name, AZURE)
    harness.converge(distro)
    assert {host for host, _ in _targets(name)} == {harness.RECEIVER_ADDRESS}
    assert "timeoutEnqueue" not in harness.read_file(name, harness.FORWARDER_PATH)


@pytest.mark.parametrize(
    ("extra_vars", "target", "port"),
    [
        ({}, SERVICE, "1514"),
        ({"hyperi_audit_cloudwatch_address": ENDPOINT}, ENDPOINT, "1514"),
        (_TLS | {"hyperi_audit_cloudwatch_address": ENDPOINT}, ENDPOINT, "6514"),
    ],
    ids=["looked-up", "named", "tls"],
)
def test_cloudwatch_gets_both_streams(
    extra_vars: dict[str, object],
    target: str,
    port: str,
    representative: tuple[Mapping, str],
    receiver: str,
) -> None:
    distro, name = representative
    if target == SERVICE:
        _endpoint(name)
    ca = {"hyperi_audit_tls_ca_file": harness.install_receiver_ca(name)}
    harness.converge(distro, extra_vars=_ON_AWS | ca | extra_vars)
    harness.converge(distro, extra_vars=_ON_AWS | ca | extra_vars, dry_run=True)
    assert _targets(name) == [(target, port)] * 2
    if port == "6514":
        # The real endpoint's certificate has this name and a wildcard, which the
        # GnuTLS driver doesn't match.
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        peers = re.findall(r'PermittedPeers="([^"]*)"', forwarder)
        assert peers == [SERVICE] * 2
    harness.assert_rsyslog_config_valid(name)


def _endpoint(name: str) -> None:
    """Resolve the service's name, as a VPC with an endpoint does."""
    said = harness.exec_in(name, f"echo 127.0.0.1 {SERVICE} {SERVICE}. >> /etc/hosts")
    assert said.returncode == 0


@pytest.mark.parametrize(
    ("endpoint", "extra_vars", "message"),
    [
        (False, _ON_AWS, "that failed: Look up the endpoint's name"),
        (
            True,
            _ON_AWS | {"hyperi_audit_transport": "relp"},
            "CloudWatch Logs takes tcp or syslog-tls here",
        ),
        (True, _ON_AWS | {"hyperi_audit_port_audit": 12201}, "out of -e"),
        (False, NOT_SET, "receiver address is not set"),
        (True, _ON_AWS | {"hyperi_audit_receiver_address": ""}, "out of -e"),
        (False, {"hyperi_audit_cloud_copy": True}, "hyperi_audit_cloud_copy is on and"),
        (False, {"hyperi_audit_cloud_copy": "x"}, "must be true or false"),
        (
            False,
            NOT_SET | {"hyperi_audit_cloudwatch_address": 'a" port="1'},
            "hyperi_audit_cloudwatch_address must be a host name",
        ),
    ],
    ids=[
        "no-endpoint",
        "relp",
        "port",
        "empty",
        "no-cloud",
        "copy",
        "switch",
        "quote",
    ],
)
def test_a_run_with_nowhere_to_send_stops(
    endpoint: bool,
    extra_vars: dict[str, object],
    message: str,
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    if endpoint:
        _endpoint(name)
    ran = harness.converge(distro, extra_vars=extra_vars, check=False)
    assert ran.returncode != 0
    assert message in " ".join(ran.stdout.split()), ran.stdout[-3000:]
    assert harness.exec_in(name, f"test -e {harness.FORWARDER_PATH}").returncode != 0
