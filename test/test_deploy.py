"""The whole role on a real host: services restart, rules load, the kernel locks.

This deploys to the machine it runs on and leaves its audit rules locked until
reboot, so it runs last, in a disposable VM, with HYPERI_AUDIT_DEPLOY_TESTS=1.
The tests run in order, each on the host the one before left.
"""

import json
import os

import pytest

import harness

pytestmark = [
    pytest.mark.kernel,
    pytest.mark.skipif(
        os.environ.get("HYPERI_AUDIT_DEPLOY_TESTS") != "1",
        reason="deploys to this host (HYPERI_AUDIT_DEPLOY_TESTS=1)",
    ),
]

STAMP = "/var/lib/hyperi_audit/applied.json"


def sudo(*args: str) -> str:
    """Run a command as root and return its output."""
    return harness.run(["sudo", *args], timeout=120).stdout


def deploy() -> str:
    """Apply site.yml to this host, services included, and return the play's output."""
    # Nothing listens on the receiver address: rsyslog queues and the role succeeds.
    variables = {"hyperi_audit_receiver_address": "127.0.0.1"}
    return harness.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "-c",
            "local",
            "../site.yml",
            "-e",
            json.dumps(variables),
        ],
        cwd=harness.HERE,
        env=harness.ansible_env(),
    ).stdout


def pid(unit: str) -> str:
    """Return a running service's main pid."""
    return sudo("systemctl", "show", "-p", "MainPID", "--value", unit).strip()


def test_first_deploy_locks_the_rules_and_restarts_rsyslog() -> None:
    assert "enabled 2" not in sudo("auditctl", "-s"), "the kernel is already locked"
    before = pid("rsyslog"), pid("auditd")
    assert before[0] != "0", "rsyslog has to run before the deploy"
    said = deploy()
    assert "enabled 2" in sudo("auditctl", "-s")
    # The role counts the rules the kernel holds, and warns when some are missing.
    assert "Kernel holds" in said
    assert "WARNING: Kernel holds" not in said
    assert "key=T1059_root_tmp" in sudo("auditctl", "-l")
    after = pid("rsyslog"), pid("auditd")
    assert "0" not in after
    assert after[0] != before[0], "rsyslog did not restart"
    assert after[1] != before[1], "auditd did not restart"
    assert json.loads(sudo("cat", STAMP)).keys() == {"auditd", "rsyslog"}


def test_repeat_deploy_on_a_locked_kernel_restarts_nothing() -> None:
    assert "enabled 2" in sudo("auditctl", "-s"), "needs the first deploy"
    before = pid("rsyslog"), pid("auditd")
    deploy()
    assert (pid("rsyslog"), pid("auditd")) == before


def test_a_changed_auditd_conf_applies_on_a_locked_kernel() -> None:
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", "/etc/audit/auditd.conf")
    before = pid("auditd")
    deploy()
    assert pid("auditd") not in ("0", before), "auditd did not restart"
    assert "freq = 200" in sudo("cat", "/etc/audit/auditd.conf")
