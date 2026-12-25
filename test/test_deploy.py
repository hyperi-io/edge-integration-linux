"""The whole role on a real host: services restart, rules load, the kernel locks.

This deploys to the machine it runs on and leaves its audit rules locked until
reboot, so it runs last, in a disposable VM, with HYPERI_AUDIT_KERNEL_TESTS=1.
"""

import json
import os

import pytest

import harness

pytestmark = [
    pytest.mark.kernel,
    pytest.mark.skipif(
        os.environ.get("HYPERI_AUDIT_KERNEL_TESTS") != "1",
        reason="deploys to this host (HYPERI_AUDIT_KERNEL_TESTS=1)",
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


def rsyslog_pid() -> str:
    """Return the running rsyslog's main pid."""
    return sudo("systemctl", "show", "-p", "MainPID", "--value", "rsyslog").strip()


def test_first_deploy_locks_the_rules_and_restarts_rsyslog() -> None:
    assert "enabled 2" not in sudo("auditctl", "-s"), "the kernel is already locked"
    before = rsyslog_pid()
    deploy()
    assert "enabled 2" in sudo("auditctl", "-s")
    assert "key=T1059_root_tmp" in sudo("auditctl", "-l")
    assert rsyslog_pid() not in ("0", before), "rsyslog did not restart"
    assert json.loads(sudo("cat", STAMP)).keys() == {"auditd", "rsyslog"}


def test_repeat_deploy_on_a_locked_kernel_restarts_nothing() -> None:
    assert "enabled 2" in sudo("auditctl", "-s"), "needs the first deploy"
    before = rsyslog_pid()
    deploy()
    assert rsyslog_pid() == before
