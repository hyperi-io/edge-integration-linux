"""Plain TCP forwarding on every distro in the matrix.

The role converges, the rsyslog config parses, and a seeded audit.log marker
reaches the receiver exactly once. Distros run one at a time, so the shared
receiver log stays unambiguous.
"""

from collections.abc import Mapping

import pytest

import harness


def assert_a_tag_cannot_start_a_line(name: str, marker: str) -> None:
    """Log under a tag with a newline, as any local user can, and require one line."""
    logged = harness.exec_in(name, f"logger -t \"$(printf 'a\\n<133>b')\" {marker}")
    assert logged.returncode == 0, logged.stderr
    # rsyslog's escape-cc writes the byte in decimal.
    harness.assert_delivered_once(marker, "syslog", tag=" a#010<133>b")


@pytest.mark.parametrize("distro", harness.DISTROS, ids=lambda d: d["id"])
def test_audit_forwarding(distro: Mapping, receiver: str) -> None:
    harness.skip_if_foreign_arch(distro)
    marker = harness.marker(distro)
    try:
        harness.bake(distro)
        name = harness.start_uut(distro)
        harness.converge(distro)

        rules = harness.read_file(name, harness.RULES_PATH)
        assert "Level medium, overlays: none." in rules
        assert rules.rstrip().endswith("-e 2")
        forwarder = harness.read_file(name, harness.FORWARDER_PATH)
        assert harness.RECEIVER_ADDRESS in forwarder
        assert 'port="12201"' in forwarder or ":12201" in forwarder

        harness.ensure_audit_log(name)
        harness.start_rsyslog(name)
        harness.assert_rsyslog_config_valid(name)
        harness.seed_marker(name, marker)
        harness.assert_delivered_once(marker)
        # On EL journald owns /dev/log, and a container runs no journald.
        if distro["family"] != "el":
            assert_a_tag_cannot_start_a_line(name, harness.marker(distro, "TAG"))
    finally:
        harness.teardown_uut(distro)
