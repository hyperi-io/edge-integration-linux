"""The TLS check's role settings, on one representative distro."""

import json
from collections.abc import Mapping

import pytest

import harness

ON = {"hyperi_audit_compliance": True}
SITE_PROFILE = {
    "schema": 1,
    "name": "site-web",
    "version": "1",
    "extends": "cnsa2",
    "groups": {"allow": "x25519"},
}
INSTALLED = (
    "ls -d /opt/hyperi-tls /etc/hyperi-tls /var/lib/hyperi-tls"
    " /etc/systemd/system/hyperi-tls.* 2>/dev/null"
)


def assert_absent(name: str) -> None:
    """Require no trace of the check beyond its account and records."""
    assert harness.exec_in(name, INSTALLED).stdout == ""
    assert "hyperi-tls" not in harness.read_file(name, harness.FORWARDER_PATH)
    assert "hyperi-tls" not in harness.read_file(name, harness.RULES_PATH)


def test_off_by_default_and_a_dry_run_installs_nothing(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro)
    assert_absent(name)
    harness.converge(distro, ON, dry_run=True)
    assert_absent(name)


def test_a_site_profile_is_installed_and_turning_it_off_removes_it(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro, ON | {"hyperi_audit_compliance_profile": SITE_PROFILE})
    config = json.loads(harness.read_file(name, "/etc/hyperi-tls/config.json"))
    assert config["profile"] == SITE_PROFILE
    assert config["version"].count(".") == 2
    harness.converge(distro)
    assert_absent(name)


@pytest.mark.parametrize(
    ("profile", "says"),
    [
        (SITE_PROFILE | {"groups": {"allow": "x25591"}}, "x25591 is not a known name"),
        ("cnsa2; reboot", "hyperi_audit_compliance_profile a profile's name"),
    ],
    ids=["wrong-group", "not-a-name"],
)
def test_a_profile_that_cannot_be_used_fails_the_deploy(
    representative: tuple[Mapping, str], profile: object, says: str
) -> None:
    distro, _ = representative
    ran = harness.converge(
        distro, ON | {"hyperi_audit_compliance_profile": profile}, check=False
    )
    assert ran.returncode != 0
    assert says in ran.stdout
