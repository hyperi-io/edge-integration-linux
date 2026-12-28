"""The opt-in transports on one distro per packaging family.

Every case checks the role installs the driver package and emits an action
`rsyslogd -N1` accepts. Plain RELP delivers end to end. Syslog over TLS in
server mode delivers when the receiver's certificate names the expected peer,
and is refused when it does not. Anon mode is config-only: current crypto
policies disable its anon-DH ciphers.
"""

from collections.abc import Mapping

import pytest

import harness

_FAMILY_IDS = ("debian-13", "ubuntu-24.04", "rocky-9", "opensuse-leap-16.1")
_DISTROS = [d for d in harness.DISTROS if d["id"] in _FAMILY_IDS]

# transport, port, strings the forwarder must contain, strings it must not,
# and whether a marker is delivered end to end.
_CASES = [
    ("relp", "20514", ['type="omrelp"', 'port="20514"'], ['tls="on"'], True),
    ("relp-tls", "20514", ['type="omrelp"', 'tls="on"'], [], False),
    (
        "syslog-tls",
        "6514",
        ['StreamDriver="gtls"', 'port="6514"', 'StreamDriverAuthMode="anon"'],
        [],
        False,
    ),
]


# Amazon Linux 2023 and later package the OpenSSL driver alone, and no RELP module.
_OSSL_IDS = ("amazonlinux-2023", "amazonlinux-2027")
_OSSL = [d for d in harness.DISTROS if d["id"] in _OSSL_IDS]
_OSSL_CASES = [
    (d, "syslog-tls", "6514", ['StreamDriver="ossl"'], ['"gtls"'], False) for d in _OSSL
]


@pytest.mark.parametrize(
    ("distro", "transport", "port", "present", "absent", "deliver"),
    [(d, *case) for d in _DISTROS for case in _CASES] + _OSSL_CASES,
    ids=[f"{d['id']}-{case[0]}" for d in _DISTROS for case in _CASES]
    + [f"{d['id']}-{case[0]}" for d, *case in _OSSL_CASES],
)
def test_transport(
    distro: Mapping,
    transport: str,
    port: str,
    present: list[str],
    absent: list[str],
    deliver: bool,
    receiver: str,
) -> None:
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        harness.converge(
            distro,
            extra_vars={
                "hyperi_audit_transport": transport,
                "hyperi_audit_tls_mode": "anon",
                "hyperi_audit_port_audit": port,
                "hyperi_audit_port_syslog": port,
                "hyperi_audit_compliance": True,
            },
        )

        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        for text in present:
            assert text in forwarder, f"{transport}: missing {text}:\n{forwarder}"
        for text in absent:
            assert text not in forwarder, f"{transport}: has {text}:\n{forwarder}"

        harness.ensure_audit_log(name)
        harness.assert_rsyslog_config_valid(name)
        if deliver:
            marker = harness.marker(distro, kind=transport.upper().replace("-", "_"))
            harness.start_rsyslog(name)
            harness.seed_marker(name, marker)
            harness.assert_delivered_once(marker, listener="relp")
            harness.assert_a_tag_cannot_start_a_line(
                distro, "relp", r"\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-][\d:]{5})"
            )
    finally:
        harness.teardown_uut(distro)


@pytest.mark.parametrize("transport", ["relp", "relp-tls"])
@pytest.mark.parametrize("distro", _OSSL, ids=lambda d: d["id"])
def test_relp_stops_where_the_distro_has_no_module(
    distro: Mapping, transport: str, network: str
) -> None:
    try:
        harness.bake(distro)
        harness.start_uut(distro)
        relp = {"hyperi_audit_transport": transport, "hyperi_audit_tls_mode": "anon"}
        ran = harness.converge(distro, extra_vars=relp, check=False)
        assert ran.returncode != 0
        said = " ".join(ran.stdout.split())
        assert f"Amazon {distro['id'][-4:]} has no RELP module" in said, said[-3000:]
        assert "TASK [hyperi_audit : Install" not in ran.stdout
    finally:
        harness.teardown_uut(distro)


# The receiver's certificate names hyperi-audit-receiver, signed by its own CA.
_PEER_CASES = [(d, "", True) for d in _DISTROS + _OSSL if d["id"] != "ubuntu-24.04"] + [
    (d, "wrong.example", False)
    for d in _DISTROS + _OSSL
    if d["id"] in ("debian-13", "amazonlinux-2023")
]


@pytest.mark.parametrize(
    ("distro", "peer", "delivered"),
    _PEER_CASES,
    ids=[f"{d['id']}-{'wrong-peer' if p else 'right-peer'}" for d, p, _ in _PEER_CASES],
)
def test_tls_server_mode_checks_the_peer(
    distro: Mapping, peer: str, delivered: bool, receiver: str
) -> None:
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        extra_vars = {
            "hyperi_audit_transport": "syslog-tls",
            "hyperi_audit_tls_mode": "server",
            "hyperi_audit_tls_ca_file": harness.install_receiver_ca(name),
            "hyperi_audit_port_audit": "6514",
            "hyperi_audit_port_syslog": "6514",
        }
        if peer:
            extra_vars["hyperi_audit_tls_permitted_peer"] = peer
        harness.converge(distro, extra_vars=extra_vars)
        harness.ensure_audit_log(name)
        harness.assert_rsyslog_config_valid(name)
        marker = harness.marker(distro, kind="TLS_PEER")
        harness.start_rsyslog(name)
        harness.seed_marker(name, marker)
        if delivered:
            harness.assert_delivered_once(marker, listener="tls")
            harness.assert_a_tag_cannot_start_a_line(distro, "tls")
        else:
            harness.assert_not_delivered(marker)
            running = harness.exec_in(name, "grep -qx rsyslogd /proc/[0-9]*/comm")
            assert running.returncode == 0
    finally:
        harness.teardown_uut(distro)
