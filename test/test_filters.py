"""What the role works out about a host, with no container.

The audit keys' names, which rules a host can't hold, and whether its rsyslog
config sets a work directory, or its address too late.
"""

import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

import harness

_REPO = Path(__file__).resolve().parent.parent
_PLUGIN = _REPO / "roles/hyperi_audit/filter_plugins/hyperi_audit.py"
_spec = importlib.util.spec_from_file_location("hyperi_audit_filters", _PLUGIN)
assert _spec is not None
assert _spec.loader is not None
filters = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(filters)

SUDO = "-w /etc/sudoers -p wa -k sudo"
NET = "-w /etc/sysconfig/network -p wa -k net"
SNAP = "-a always,exit -F dir=/var/lib/snapd -k snap"
SEMANAGE = "-a always,exit -F path=/usr/sbin/semanage -F perm=x -k se"
SELINUX = "-a always,exit -S execve -F subj_type=x_t -k sel"
REPEAT = "-w /etc/sudoers   -p wa -k sudo"
RULES = "\n".join(
    [
        "-b 8192",
        "# -w /etc/commented -p wa -k nope",
        SUDO,
        NET,
        SNAP,
        SEMANAGE,
        SELINUX,
        "-a always,exit -F arch=b64 -S mount -k mount",
        REPEAT,
        "-e 2",
    ]
)


@pytest.mark.parametrize(
    ("keys", "labelled"),
    [
        ("-k root_tmp", "-k T1059_root_tmp"),
        ("-k sniff", "-k T1040_T1049_sniff"),
        # SigmaHQ matches this one whole.
        ("-k curl -k susp_activity", "-k T1105_curl -k susp_activity"),
        ("-F key=root_tmp", "-F key=T1059_root_tmp"),
        ("-F key=32bit-abi", "-F key=32bit-abi"),
        ("-k a_key_with_no_row", "-k a_key_with_no_row"),
    ],
)
def test_a_key_starts_with_its_techniques_with_labels_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keys: str, labelled: str
) -> None:
    rows = [
        {"key": "root_tmp", "label": ["T1059"]},
        {"key": "sniff", "label": ["T1040", "T1049"]},
        {"key": "curl", "label": ["T1105"]},
        {"key": "susp_activity", "label": ["T1105"], "literal": True},
        {"key": "32bit-abi", "label": []},
    ]
    shared = {"rules": [row | {"source": "audit-key"} for row in rows]}
    file = tmp_path / "linux.json"
    file.write_text(json.dumps(shared), encoding="utf-8")
    monkeypatch.setattr(filters, "_LABELS", file)
    text = f"# -w /x -k root_tmp\n-w /etc/x -p wa {keys}\n-e 2\n"
    named = f"# -w /x -k root_tmp\n-w /etc/x -p wa {labelled}\n-e 2\n"
    assert filters.label_keys(text, labels=False) == text
    assert filters.label_keys(text, labels=True) == named


def test_the_keys_that_log_are_the_ones_in_the_shared_list() -> None:
    template = _REPO / "roles/hyperi_audit/templates/hyperi-audit.rules.j2"
    lines = template.read_text(encoding="utf-8").splitlines()
    pattern = r"(?:-k |-F key=|wdir\([^,]+, '\w+', ')([\w.-]+)"
    # A never rule's key is never logged.
    logging = [x for x in lines if not x.startswith(("#", "-a never,"))]
    keys = {key for line in logging for key in re.findall(pattern, line)}
    assert len(keys) > 100
    shared = json.loads(filters._LABELS.read_text(encoding="utf-8"))["rules"]
    rows = {row["key"] for row in shared if row["source"] == "audit-key"}
    # A renamed key leaves a row behind, and searches on it find nothing.
    assert not sorted(rows - keys), "no rule has these keys"
    missing = sorted(keys - rows)
    assert not missing, "add each to hyperi-agent's rules/labels/linux.json"


def test_the_shared_files_workflow_is_the_pinned_one() -> None:
    name = "workflows/shared-files.yml"
    pinned = _REPO / "shared/rules/workflow/shared-files.yml"
    assert (_REPO / ".github" / name).read_bytes() == pinned.read_bytes()


def test_rule_dirs_lists_each_needed_directory_once_in_order() -> None:
    assert filters.rule_dirs(RULES) == [
        "/etc",
        "/etc/sysconfig",
        "/var/lib/snapd",
        "/usr/sbin",
    ]


@pytest.mark.parametrize(
    ("present", "selinux", "expected"),
    [
        (
            ["/etc", "/etc/sysconfig", "/var/lib/snapd", "/usr/sbin"],
            True,
            [f"{REPEAT} (repeats an earlier rule)"],
        ),
        (
            ["/etc", "/usr/sbin"],
            False,
            [
                f"{NET} (no /etc/sysconfig)",
                f"{SNAP} (no /var/lib/snapd)",
                f"{SELINUX} (no SELinux)",
                f"{REPEAT} (repeats an earlier rule)",
            ],
        ),
        (
            [],
            True,
            [
                f"{SUDO} (no /etc)",
                f"{NET} (no /etc/sysconfig)",
                f"{SNAP} (no /var/lib/snapd)",
                f"{SEMANAGE} (no /usr/sbin)",
                f"{REPEAT} (repeats an earlier rule)",
            ],
        ),
    ],
    ids=["all-present", "debian-like", "nothing-present"],
)
def test_unloadable_names_each_rule_the_host_cannot_hold(
    present: list[str], selinux: bool, expected: list[str]
) -> None:
    assert filters.unloadable(RULES, present, selinux) == expected


@pytest.mark.parametrize(
    "text",
    ["", "-b 8192\n-e 2", "# only comments\n", "-a always,exit -S mount -k m"],
    ids=["empty", "control-lines", "comments", "no-paths"],
)
def test_rulesets_without_path_rules_need_nothing(text: str) -> None:
    assert filters.rule_dirs(text) == []
    assert filters.unloadable(text, [], selinux=False) == []


X64 = {"b64": ["mount", "openat", "unlink"], "b32": ["mount"]}
INSMOD = "-a always,exit -F path=/sbin/insmod -F perm=x -k mod"
RMMOD = "-a always,exit -F path=/sbin/rmmod -F perm=x -k mod"
KMOD = "-a always,exit -F path=/usr/bin/kmod -F perm=x -k mod"


@pytest.mark.parametrize(
    ("rule", "fitted"),
    [
        (
            "-a always,exit -F arch=b64 -S mount -S open -S openat -k m",
            "-a always,exit -F arch=b64 -S mount -S openat -k m",
        ),
        (
            "-a always,exit -F arch=b32 -S openat -S unlink -k m",
            "## no such syscall here: openat unlink",
        ),
        (
            "-a always,exit -F arch=b64 -S unlinkat -S unlink -k m",
            "-a always,exit -F arch=b64 -S unlink -k m",
        ),
        (f"{INSMOD}\n{RMMOD}\n{SUDO}", f"{KMOD}\n{SUDO}"),
        ("-w /sbin/insmod -p x -k mod\n", "-w /usr/bin/kmod -p x -k mod\n"),
        ("-w /sbin/insmod -p wa -k mod", "-w /sbin/insmod -p wa -k mod"),
    ],
    ids=[
        "one-missing",
        "all-missing",
        "shared-prefix",
        "same-target",
        "watch",
        "write",
    ],
)
def test_a_ruleset_is_fitted_to_the_host(rule: str, fitted: str) -> None:
    links = dict.fromkeys(["/sbin/insmod", "/sbin/rmmod"], "/usr/bin/kmod")
    assert filters.fit_syscalls(rule, X64, links) == fitted
    # A host whose tables could not be read keeps every syscall.
    if " -S " in rule:
        assert filters.fit_syscalls(rule, {}) == rule


def test_exec_paths_lists_each_watched_program_once() -> None:
    text = "\n".join(
        [INSMOD, SUDO, "-w /sbin/rmmod -p x -k mod", INSMOD, "# -w /bin/off -p x"]
    )
    assert filters.exec_paths(text) == ["/sbin/insmod", "/sbin/rmmod"]


@pytest.mark.parametrize(
    ("name", "line", "is_set"),
    [
        ("rsyslog.conf", "$WorkDirectory /var/spool/rsyslog", True),
        ("rsyslog.conf", "$WorkDirectory\t/data", True),
        ("rsyslog.conf", 'global(workDirectory="/data")', True),
        ("rsyslog.conf", 'global(\n\tworkDirectory = "/data"\n)', True),
        ("rsyslog.conf", 'global(a="#" workDirectory="/data")', True),
        ("rsyslog.conf", 'template(string=" workDirectory=x")', False),
        ("rsyslog.conf", "#$WorkDirectory /data", False),
        ("rsyslog.conf", "  # $WorkDirectory /data", False),
        ("rsyslog.conf", '/* global(workDirectory="/data") */', False),
        ("rsyslog.conf", '/* a site */ global(workDirectory="/data")', True),
        ("rsyslog.conf", '/** x **/ a /* global(workDirectory="/data") */', False),
        ("rsyslog.conf", 'input(file="/a") global(workDirectory="/data")', True),
        ("rsyslog.conf", 'global(myWorkDirectory="/data")', False),
        ("rsyslog.conf", "$WorkDirectoryMax /data", False),
        ("rsyslog.conf", "*.info /var/log/messages # no WorkDirectory here", False),
        ("rsyslog.d/10-site.conf", "$workdirectory /data", True),
        ("rsyslog.d/10-site.conf.bak", "$WorkDirectory /data", False),
        ("rsyslog.d/.10-site.conf", "$WorkDirectory /data", False),
        ("rsyslog.d/off/10-site.conf", "$WorkDirectory /data", False),
        ("rsyslog.d/99-hyperi-rsyslog.conf", "$WorkDirectory /data", False),
    ],
)
def test_the_hosts_own_work_directory_is_found(
    name: str, line: str, is_set: bool, tmp_path: Path
) -> None:
    (tmp_path / "rsyslog.d/off").mkdir(parents=True)
    (tmp_path / "rsyslog.conf").touch()
    (tmp_path / "rsyslog.d/50-gone.conf").symlink_to(tmp_path / "gone")
    (tmp_path / name).write_text(f"{line}\n", encoding="utf-8")
    assert _sets_a_work_directory(tmp_path) is is_set


def test_a_work_directory_behind_a_symlink_is_found(tmp_path: Path) -> None:
    (tmp_path / "rsyslog.d").mkdir()
    (tmp_path / "rsyslog.conf").touch()
    (tmp_path / "managed").write_text("$WorkDirectory /data\n", encoding="utf-8")
    (tmp_path / "rsyslog.d/10-site.conf").symlink_to(tmp_path / "managed")
    assert _sets_a_work_directory(tmp_path)


_LOAD = 'module(load="imuxsock")'
_ADDRESS = "$LocalHostIPIF eth0"


@pytest.mark.parametrize(
    ("main", "drop_in", "found"),
    [
        (_LOAD, _ADDRESS, "rsyslog.d/10-site.conf"),
        ("$ModLoad imuxsock.so", "  $localhostipif\teth0", "rsyslog.d/10-site.conf"),
        (f"{_LOAD}\n{_ADDRESS}", "", "rsyslog.conf"),
        (f"{_ADDRESS}\n{_LOAD}", "", ""),
        (_LOAD, f"# {_ADDRESS}", ""),
        (f"#{_LOAD}\n{_ADDRESS}", "", ""),
        (f"{_ADDRESS}\n{_LOAD}", '$inputname == "imuxsock"', ""),
        (_LOAD, "", ""),
        ("", _ADDRESS, "rsyslog.d/10-site.conf"),
    ],
)
def test_an_address_set_after_the_log_socket_is_found(
    main: str, drop_in: str, found: str, tmp_path: Path
) -> None:
    (tmp_path / "rsyslog.d").mkdir()
    (tmp_path / "rsyslog.conf").write_text(f"{main}\n", encoding="utf-8")
    site = tmp_path / "rsyslog.d/10-site.conf"
    site.write_text(f"{drop_in}\n", encoding="utf-8")
    said = _run_on("hyperi_audit_late_address", tmp_path)
    assert said == (f"{tmp_path / found}\n" if found else "")


def _sets_a_work_directory(etc: Path) -> bool:
    return bool(_run_on("hyperi_audit_workdir", etc))


def _run_on(register: str, etc: Path) -> str:
    """Run a command of the role's on a copy of /etc, and return what it printed."""
    tasks = _REPO / "roles/hyperi_audit/tasks/rsyslog.yml"
    argv = next(
        t["ansible.builtin.command"]["argv"]
        for t in yaml.safe_load(tasks.read_text(encoding="utf-8"))
        if t.get("register") == register
    )
    return harness.run([re.sub(r"^/etc\b", str(etc), arg) for arg in argv]).stdout


def _receiver(**settings: object) -> dict[str, object]:
    return {"type": "syslog", "listen_port": 5140} | settings


@pytest.mark.parametrize(
    ("receiver", "ports"),
    [
        (_receiver(), [5140]),
        (_receiver(transport_protocol="tcp", listen_host="127.0.0.1"), [5140]),
        (_receiver(transport_protocol="udp"), []),
        (_receiver(listen_host="10.0.0.4"), []),
        (_receiver(listen_port='5140" x="'), []),
        ({"type": "tcp", "listen_port": 5170}, []),
    ],
    ids=["bare", "loopback", "udp", "other-address", "not-a-port", "not-syslog"],
)
def test_only_a_syslog_receiver_on_loopback_gives_a_port(
    receiver: dict[str, object], ports: list[int]
) -> None:
    pipelines = {"empty": None, "ours": {"receivers": ["null", "in"]}}
    receivers = {"null": None, "in": receiver}
    logging = {"receivers": receivers, "service": {"pipelines": pipelines}}
    assert filters.ops_agent_ports(yaml.safe_dump({"logging": logging})) == ports


@pytest.mark.parametrize(
    "config",
    [
        "",
        "logging:",
        "logging: {receivers: {in: {type: syslog, listen_port: 5140}}}",
        "logging: {receivers: , service: {pipelines: }}",
        "logging: [",
        "[logging]",
        "logging: {receivers: [in], service: {pipelines: {ours: {receivers: 1}}}}",
    ],
    ids=[
        "empty",
        "no-logging",
        "no-pipeline",
        "nulls",
        "not-yaml",
        "a-list",
        "wrong-types",
    ],
)
def test_a_config_with_no_receiver_in_use_gives_no_port(config: str) -> None:
    assert filters.ops_agent_ports(config) == []
