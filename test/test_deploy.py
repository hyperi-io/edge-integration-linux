"""The whole role on a real host: services restart, rules load, the kernel locks.

This deploys to the machine it runs on and leaves its audit rules locked until
reboot, so it runs last, in a disposable VM, with HYPERI_AUDIT_DEPLOY_TESTS=1.
The tests run in order, each on the host the one before left.
"""

import json
import os
import time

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


def deploy(check: bool = True) -> str:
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
        check=check,
        cwd=harness.HERE,
        env=harness.ansible_env(),
    ).stdout


def pid(unit: str) -> str:
    """Return a running service's main pid."""
    return sudo("systemctl", "show", "-p", "MainPID", "--value", unit).strip()


def test_first_deploy_locks_the_rules_and_restarts_rsyslog() -> None:
    assert "enabled 2" not in sudo("auditctl", "-s"), "the kernel is already locked"
    # What SUSE and Amazon Linux 2023 ship. With it loaded no syscall is audited.
    sudo("sh", "-c", "echo '-a task,never' >> /etc/audit/rules.d/audit.rules")
    sudo("augenrules", "--load")
    assert "never,task" in sudo("auditctl", "-l")
    before = pid("rsyslog"), pid("auditd")
    assert before[0] != "0", "rsyslog has to run before the deploy"
    said = deploy()
    assert "Reboot this host" in said
    assert "enabled 2" in sudo("auditctl", "-s")
    # The role counts the rules the kernel holds, and warns when some are missing.
    assert "Kernel holds" in said
    assert "WARNING: Kernel holds" not in said
    rules = sudo("auditctl", "-l")
    assert "key=root_tmp" in rules
    assert "never,task" not in rules
    probe = f"/etc/sudoers.d/zz-probe-{os.getpid()}"
    deadline = time.monotonic() + 30
    while f'name="{probe}"' not in sudo("cat", "/var/log/audit/audit.log"):
        assert time.monotonic() < deadline, f"no record of {probe}"
        sudo("touch", probe)
        sudo("rm", probe)
        time.sleep(1)
    after = pid("rsyslog"), pid("auditd")
    assert "0" not in after
    assert after[0] != before[0], "rsyslog did not restart"
    assert after[1] != before[1], "auditd did not restart"
    assert json.loads(sudo("cat", STAMP)).keys() == {"auditd", "rsyslog"}


def test_repeat_deploy_on_a_locked_kernel_restarts_nothing() -> None:
    assert "enabled 2" in sudo("auditctl", "-s"), "needs the first deploy"
    before = pid("rsyslog"), pid("auditd")
    assert "Reboot this host. It had" in " ".join(deploy().split())
    assert (pid("rsyslog"), pid("auditd")) == before


def test_changes_apply_on_a_locked_kernel() -> None:
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", "/etc/audit/auditd.conf")
    before = pid("auditd")
    deploy()
    assert pid("auditd") not in ("0", before), "auditd did not restart"
    assert "freq = 200" in sudo("cat", "/etc/audit/auditd.conf")
    stock = "/etc/audit/rules.d/audit.rules"
    sudo("sh", "-c", f"echo '-a task,never' >> {stock}")
    # As after a reboot: the kernel holds the rules without that one.
    sudo("rm", "/var/run/hyperi-audit-reboot")
    assert "Reboot this host" not in deploy()
    assert "-a task,never" not in sudo("cat", stock)


def test_a_site_file_that_turns_auditing_off_stops_the_deploy() -> None:
    rules = "/etc/audit/rules.d"
    sudo("mkdir", "-p", f"{rules}/old")
    # augenrules loads a link and skips a folder.
    for path in ("/etc/audit/site.txt", f"{rules}/old/10-old.rules"):
        sudo("sh", "-c", f"echo '-a never,task' > {path}")
    assert "has -a task,never" not in deploy()
    sudo("ln", "-s", "/etc/audit/site.txt", f"{rules}/00-site.rules")
    # What the role would put right if it got that far.
    sudo("sed", "-i", "s/^freq = 200/freq = 100/", "/etc/audit/auditd.conf")
    sudo("sh", "-c", f"echo '-a task,never' >> {rules}/audit.rules")
    sudo("rm", "/etc/rsyslog.d/99-hyperi-rsyslog.conf")
    said = deploy(check=False)
    assert f"{rules}/00-site.rules has -a task,never" in " ".join(said.split())
    assert "failed=1" in said
    assert "changed=0" in said
    assert "freq = 100" in sudo("cat", "/etc/audit/auditd.conf")
    assert "-a task,never" in sudo("cat", f"{rules}/audit.rules")
