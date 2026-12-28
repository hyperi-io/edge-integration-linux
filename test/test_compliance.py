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
    "ls -d /usr/lib/hyperi-tls /etc/hyperi-tls /var/lib/hyperi-tls"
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
    # Folders of the same name on a host that never had the check aren't ours.
    folders = "/etc/hyperi-tls /usr/lib/hyperi-tls/compliance /var/lib/hyperi-tls"
    theirs = (
        "/etc/hyperi-tls/config.json /usr/lib/hyperi-tls/compliance/compliance.json"
        " /etc/systemd/system/hyperi-tls.timer"
    )
    harness.exec_in(name, f"mkdir -p {folders}; touch {theirs}")
    harness.converge(distro)
    assert harness.exec_in(name, f"ls -d {folders} {theirs}").returncode == 0
    harness.exec_in(name, f"rm {theirs}; rmdir {folders} /usr/lib/hyperi-tls")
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

    # A dry run gets to the end on a host that has the check, and changes nothing.
    harness.converge(distro, ON, dry_run=True)
    assert json.loads(harness.read_file(name, "/etc/hyperi-tls/config.json")) == config

    # A profile that can't be used leaves the one that works.
    wrong = SITE_PROFILE | {"groups": {"allow": "x25591"}}
    for dry_run in (True, False):
        ran = harness.converge(
            distro,
            ON | {"hyperi_audit_compliance_profile": wrong},
            check=False,
            dry_run=dry_run,
        )
        assert ran.returncode != 0
        assert "x25591 is not a known name" in ran.stdout
    assert json.loads(harness.read_file(name, "/etc/hyperi-tls/config.json")) == config

    # Nothing would send the records.
    harness.converge(distro, ON | {"hyperi_audit_forward": False})
    assert harness.exec_in(name, INSTALLED).stdout == ""
    assert "hyperi-tls" not in harness.read_file(name, harness.RULES_PATH)

    harness.converge(distro, ON)
    assert "hyperi-tls" in harness.read_file(name, harness.FORWARDER_PATH)
    harness.converge(distro)
    assert_absent(name)


def test_a_deploy_that_stopped_part_way_is_removed(
    representative: tuple[Mapping, str],
) -> None:
    distro, name = representative
    # An administrator can keep a folder on another disk.
    link, disk = "/var/lib/hyperi-tls", "/srv/hyperi-tls"
    harness.exec_in(name, f"mkdir -p {disk}; ln -s {disk} {link}")
    profile = {"hyperi_audit_compliance_profile": "cnsa3"}
    ran = harness.converge(distro, ON | profile, check=False)
    assert ran.returncode != 0
    assert "no built-in profile is named cnsa3" in ran.stdout
    assert "/usr/lib/hyperi-tls" in harness.exec_in(name, INSTALLED).stdout
    theirs = "/etc/hyperi-tls/site.pem /usr/lib/hyperi-tls/compliance/site.json"
    harness.exec_in(name, f"touch {theirs}")
    harness.converge(distro)
    left = harness.exec_in(
        name, f"find /etc/hyperi-tls /usr/lib/hyperi-tls {link}"
    ).stdout
    assert set(left.split()) == {
        "/etc/hyperi-tls",
        "/usr/lib/hyperi-tls",
        "/usr/lib/hyperi-tls/compliance",
        link,
        *theirs.split(),
    }
    folders = "/etc/hyperi-tls /usr/lib/hyperi-tls/compliance /usr/lib/hyperi-tls"
    harness.exec_in(name, f"rm {theirs} {link}; rmdir {folders} {disk}")
    assert_absent(name)


@pytest.mark.parametrize(
    ("link", "target"),
    [
        ("/var/log/hyperi-tls/records.ndjson", "/etc/shadow"),
        ("/var/log/hyperi-tls", "/etc"),
    ],
    ids=["records", "folder"],
)
def test_a_deploy_stops_at_a_link_in_place_of_the_records(
    representative: tuple[Mapping, str], link: str, target: str
) -> None:
    distro, name = representative
    look = f"stat -c '%U:%G %a' {target}; sha256sum {target} 2>/dev/null"
    before = harness.exec_in(name, look).stdout
    harness.exec_in(name, f"mkdir -p /var/log/hyperi-tls; rm -rf {link}")
    harness.exec_in(name, f"ln -s {target} {link}")
    ran = harness.converge(distro, ON, check=False)
    harness.exec_in(name, "rm -rf /var/log/hyperi-tls")
    assert ran.returncode != 0
    assert "is link" in ran.stdout or "exists as a link" in ran.stdout
    assert harness.exec_in(name, look).stdout == before != ""
    # What it made before it stopped goes with the check.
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
