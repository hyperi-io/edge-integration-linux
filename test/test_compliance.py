"""The TLS check's role settings, on one representative distro."""

import json
from collections.abc import Mapping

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
    " /etc/logrotate.d/hyperi-tls /etc/tmpfiles.d/hyperi-tls.conf"
    " /etc/systemd/system/hyperi-tls.* 2>/dev/null"
)
LEFT = (
    "getent passwd hyperi-tls; getent group hyperi-tls;"
    " ls -d /var/log/hyperi-tls 2>/dev/null"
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
    # A site's own folder of the same name stays.
    harness.exec_in(name, "mkdir /etc/hyperi-tls && touch /etc/hyperi-tls/site.pem")
    harness.converge(distro)
    left = harness.exec_in(name, INSTALLED + "; ls /etc/hyperi-tls").stdout
    assert left.split() == ["/etc/hyperi-tls", "site.pem"]
    harness.exec_in(name, "rm /etc/hyperi-tls/site.pem; rmdir /etc/hyperi-tls")
    assert_absent(name)
    harness.converge(distro, ON, dry_run=True)
    assert_absent(name)
    assert harness.exec_in(name, LEFT).stdout == ""


def test_a_site_profile_is_installed_and_turning_it_off_removes_it(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    harness.converge(distro, ON | {"hyperi_audit_compliance_profile": SITE_PROFILE})
    config = json.loads(harness.read_file(name, "/etc/hyperi-tls/config.json"))
    assert config["profile"] == SITE_PROFILE
    assert config["version"].count(".") == 2
    account = harness.exec_in(name, "getent passwd hyperi-tls").stdout.strip()
    assert account.endswith(":/nonexistent:/sbin/nologin")

    # A profile that can't be used leaves the one that works.
    wrong = SITE_PROFILE | {"groups": {"allow": "x25591"}}
    ran = harness.converge(
        distro, ON | {"hyperi_audit_compliance_profile": wrong}, check=False
    )
    assert ran.returncode != 0
    assert "x25591 is not a known name" in ran.stdout
    assert json.loads(harness.read_file(name, "/etc/hyperi-tls/config.json")) == config

    # Nothing would send the records.
    harness.converge(distro, ON | {"hyperi_audit_forward": False})
    assert harness.exec_in(name, INSTALLED).stdout == ""


def test_a_deploy_that_stopped_part_way_is_removed(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    profile = {"hyperi_audit_compliance_profile": "cnsa3"}
    ran = harness.converge(distro, ON | profile, check=False)
    assert ran.returncode != 0
    assert "no built-in profile is named cnsa3" in ran.stdout
    assert "/opt/hyperi-tls" in harness.exec_in(name, INSTALLED).stdout
    harness.converge(distro)
    assert_absent(name)


def test_a_profile_name_that_is_not_a_name_fails_the_deploy(
    representative: tuple[Mapping, str],
) -> None:
    distro, _ = representative
    ran = harness.converge(
        distro, ON | {"hyperi_audit_compliance_profile": "cnsa2; reboot"}, check=False
    )
    assert ran.returncode != 0
    assert "hyperi_audit_compliance_profile a profile's name" in ran.stdout
