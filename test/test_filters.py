"""What the role works out about a host, with no container.

The audit keys' names, which rules a host can't hold, and whether its rsyslog
config sets a work directory, or its address too late.
"""

import json
import os
import re
import subprocess
from pathlib import Path
from typing import cast

import pytest
import yaml
from jinja2.nativetypes import NativeEnvironment

import harness
import ruleset
from ruleset import filters, variables

_REPO = Path(__file__).resolve().parent.parent
_OVERLAYS: list[str] = variables()["hyperi_linux_overlays"]
_WATCH_DIRS: list[str] = variables()["hyperi_linux_watch_dirs"]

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
    template = _REPO / "ansible/roles/hyperi_linux/templates/hyperi-audit.rules.j2"
    lines = template.read_text(encoding="utf-8").splitlines()
    pattern = (
        r"(?:-k |-F key=|wdir\([^,]+, '\w+', '|(?:folder|flat)\([^,]+, ')([\w.-]+)"
    )
    # A never rule's key is never logged.
    logging = [x for x in lines if not x.startswith(("#", "-a never,"))]
    keys = {key for line in logging for key in re.findall(pattern, line)}
    keys -= {"cred_own"}
    web = {"overlays": ["web"], "uids": [33]}
    keys |= set(filters.account_keys([web], [990]).values())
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
    ("kernel", "apparmor", "selinux", "goes_by"),
    [
        ("6.8.0-163-generic", "enabled", False, ""),
        ("6.8.12-4-pve", "enabled", False, ""),
        ("6.17.0-44-generic", "enabled", False, "apparmor"),
        ("6.80.0-1-generic", "enabled", False, "apparmor"),
        ("6.12.122+deb13-amd64", "disabled", False, ""),
        ("6.8.0-163-generic", "disabled", True, "selinux"),
    ],
)
def test_ubuntus_faulty_kernel_gets_no_rule_on_a_label(
    kernel: str, apparmor: str, selinux: bool, goes_by: str
) -> None:
    tasks = yaml.safe_load(
        (ruleset.ROLE / "tasks/auditd.yml").read_text(encoding="utf-8")
    )
    facts = [x.get("ansible.builtin.set_fact", {}) for x in tasks]
    said = next(x["hyperi_linux_lsm"] for x in facts if "hyperi_linux_lsm" in x)
    jinja = ruleset.templates().overlay()
    jinja.tests["match"] = lambda value, pattern: bool(re.match(pattern, value))
    here = {"kernel": kernel, "apparmor": {"status": apparmor}}
    made = jinja.from_string(said).render(
        ansible_facts=here, hyperi_linux_selinux_enabled=selinux
    )
    assert made.strip() == goes_by


@pytest.mark.parametrize(
    ("profiles", "lsm", "host", "pattern", "there"),
    [
        (["low"], "", {}, "a3&0x8000", True),
        (["low"], "", {"hyperi_linux_runs_containers": False}, "a3&0x8000", False),
        (["low"], "selinux", {"family": "Debian"}, "exe!=/usr/bin/dpkg", True),
        (["low"], "", {"family": "RedHat"}, "exe!=/usr/bin/rpm", True),
        # systemd-executor does this, and compliance takes nothing away from a level.
        (
            ["low", "compliance"],
            "",
            {},
            "-S unshare -F auid=unset -F exe=/usr/lib/systemd/systemd ",
            False,
        ),
    ],
    ids=["runtime", "no-runtime", "debian-selinux", "rpm-and-dpkg", "compliance"],
)
def test_the_rules_follow_what_the_host_is(
    profiles: list[str], lsm: str, host: dict[str, object], pattern: str, there: bool
) -> None:
    # Each has dpkg, rpm and systemd-executor.
    absent = ["/usr/bin/dnf5", "/usr/bin/tdnf"]
    extra = {
        "hyperi_linux_absent": absent,
        "ansible_facts": {"os_family": host.get("family", "")},
    }
    text = ruleset.render(profiles, lsm=lsm, extra=extra | host)
    assert (pattern in text) == there


@pytest.mark.parametrize("profiles", [["low"], ["medium"], ["high", *_OVERLAYS]])
def test_no_folder_rule_takes_the_events_of_a_file_rule_below_it(
    profiles: list[str],
) -> None:
    """Hold an order RHEL 9's kernel needs.

    When the file of a rule with exe= is made or removed, it looks that program up
    inside the same call, which then matches a dir= rule on the program's folder.
    """
    everywhere = {"hyperi_linux_present_dirs": _WATCH_DIRS}
    folders: list[tuple[str, str]] = []
    wrong = []
    for line in ruleset.render(profiles, lsm="selinux", extra=everywhere).splitlines():
        key = line.rpartition("-k ")[2]
        if folder := re.search(r"^-a .*-F dir=(\S+)", line):
            folders.append((f"{folder[1]}/", key))
        elif program := re.search(r"^-a .*-F path=.*-F exe!?=(\S+)", line):
            above = {k for d, k in folders if program[1].startswith(d)}
            wrong += [f"{x} takes {line}" for x in above - {key}]
    assert not wrong


def test_a_rule_needs_the_apparmor_profile_it_names() -> None:
    skip = "-a never,exit -S mount -F subj_role=runc -k skip"
    rest = "-a always,exit -S mount -F subj_role!=unconfined -k container_escape"
    text = f"{skip}\n{rest}"
    assert filters.unloadable(text, [], selinux=False, profiles=["runc"]) == []
    assert filters.unloadable(text, [], selinux=False, profiles=["crun"]) == [
        f"{skip} (no AppArmor profile runc)"
    ]


@pytest.mark.parametrize(
    "text",
    ["", "-b 8192\n-e 2", "# only comments\n", "-a always,exit -S mount -k m"],
    ids=["empty", "control-lines", "comments", "no-paths"],
)
def test_rulesets_without_path_rules_need_nothing(text: str) -> None:
    assert filters.rule_dirs(text) == []
    assert filters.unloadable(text, [], selinux=False) == []


@pytest.mark.parametrize(
    ("rule", "fitted"),
    [
        ("-a never,exit -F exe=/bin/su -k m", "-a never,exit -F exe=/usr/bin/su -k m"),
        ("-a never,exit -F exe=/bin/no -k m", "## no /bin/no here"),
        ("-a always,exit -S bpf -F exe!=/bin/no -k m", "-a always,exit -S bpf -k m"),
    ],
    ids=["link", "absent-mute", "absent-exception"],
)
def test_a_rule_names_only_programs_that_are_here(rule: str, fitted: str) -> None:
    links = {"/bin/su": "/usr/bin/su"}
    assert filters.fit_syscalls(rule, {}, links, absent=["/bin/no"]) == fitted


def test_an_exception_becomes_a_mute_in_a_file_for_any_host() -> None:
    rule = "-a always,exit -S bpf -F exe!=/bin/x -k m"
    assert filters.split_syscalls(rule, ["bpf"]).splitlines() == [
        "-a never,exit -S bpf -F exe=/bin/x -k m",
        "-a always,exit -S bpf -k m",
    ]


NGINX = {
    "nginx": {
        "overlays": ["web", "proxy"],
        "config": ["/etc/nginx", "/etc/nginx/*.conf"],
        "secrets": [
            {"path": "/etc/nginx/key", "readers": ["/usr/sbin/nginx", "/bin/no"]},
            {"path": "/etc/nginx/users"},
        ],
        "tools": ["/usr/sbin/nginx"],
        "accounts": ["www-data", "nginx", "root"],
    },
    "haproxy": {"overlays": ["proxy"], "config": ["/etc/haproxy"]},
}
HERE = {
    "/etc/nginx": "d",
    "/etc/nginx/a.conf": "f",
    "/etc/nginx/key": "f",
    "/etc/nginx/users": "f",
    "/etc/nginx/sub/b.conf": "f",
    "/usr/sbin/nginx": "f",
}
PASSWD = {"root": ["x", "0"], "www-data": ["x", "33"], "proxy": ["x", "13"]}


@pytest.mark.parametrize(
    ("profiles", "overlays"),
    [
        (["low", "web"], ["web"]),
        (["proxy"], ["proxy"]),
        (["nginx"], ["web", "proxy"]),
        (["nginx", "web"], ["web", "proxy"]),
    ],
    ids="+".join,
)
def test_a_service_is_fitted_to_the_host(
    profiles: list[str], overlays: list[str]
) -> None:
    assert filters.services_here(NGINX, profiles, HERE, PASSWD) == [
        {
            "name": "nginx",
            "overlays": overlays,
            "config": ["/etc/nginx/a.conf"],
            "config_folders": ["/etc/nginx"],
            "programs": [],
            "program_folders": [],
            "secrets": [
                {
                    "path": "/etc/nginx/key",
                    "folder": False,
                    "readers": ["/usr/sbin/nginx"],
                },
                {
                    "path": "/etc/nginx/users",
                    "folder": False,
                    "readers": [],
                },
            ],
            "tools": ["/usr/sbin/nginx"],
            "uids": [33],
        }
    ]


def test_a_service_that_starts_programs_keeps_its_account_quiet() -> None:
    (nginx,) = filters.services_here(NGINX, ["web"], HERE, PASSWD, quiet=["nginx"])
    assert nginx["uids"] == []


def test_a_service_nothing_asked_for_or_not_here_is_left_out() -> None:
    assert filters.services_here(NGINX, ["low"], HERE, PASSWD) == []
    assert filters.services_here(NGINX, ["haproxy"], HERE, PASSWD) == []
    out = filters.services_here(NGINX, ["web"], HERE, PASSWD, leave_out=["nginx"])
    assert out == []
    # Debian has www-data and a folder for private keys with no web server.
    for here in ({}, {"/etc/nginx/key": "f"}):
        assert filters.services_here(NGINX, ["web"], here, PASSWD) == []


def test_a_service_of_secrets_alone_is_here_with_its_secret() -> None:
    sshd = {"sshd": {"overlays": ["jump"], "secrets": [{"path": "/etc/nginx/key"}]}}
    (found,) = filters.services_here(sshd, ["jump"], HERE, PASSWD)
    assert [x["path"] for x in cast("list[dict]", found["secrets"])] == [
        "/etc/nginx/key"
    ]
    assert filters.services_here(sshd, ["jump"], {}, PASSWD) == []


def test_the_record_has_the_line_a_deploy_changes() -> None:
    text = "# freq = 1\nfreq = 50\n freq=100\nflush = data\n"
    assert filters.conf_lines(text, ["freq", "flush", "num_logs"]) == {
        "freq": " freq=100",
        "flush": "flush = data",
        "num_logs": "",
    }


def test_a_setting_the_site_changed_since_is_known() -> None:
    text = "freq = 100\nflush=incremental_async\n"
    written = {"freq": 200, "flush": "incremental_async", "num_logs": 5}
    assert filters.conf_changed(text, written) == ["freq", "num_logs"]


def test_an_account_has_one_key_whoever_names_it() -> None:
    proxy = {"overlays": ["proxy"], "uids": [33, 13]}
    web = {"overlays": ["web"], "uids": [33]}
    keys = {33: "webshell", 13: "service_exec", 990: "service_exec"}
    assert filters.account_keys([proxy, web], [33, 990]) == keys
    assert filters.account_keys([], [33]) == {33: "service_exec"}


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
        (
            "-w /sbin/insmod -p wa -k mod",
            "-w /sbin/insmod -p wa -k mod\n-w /usr/bin/kmod -p wa -k mod",
        ),
        (
            "-w /sbin/reboot -p x -k power",
            "## /sbin/reboot is one of many commands in one file",
        ),
        ("-w /bin/systemctl -p x -k sd", "-w /usr/bin/systemctl -p x -k sd"),
        (
            "-w /usr/bin/shred -p x -k shred",
            "## /usr/bin/shred is one of many commands in one file",
        ),
        ("-w /usr/bin/shred -p wa -k shred", "-w /usr/bin/shred -p wa -k shred"),
        (
            "-w /sbin/insmod -p wa -k mod\n" * 2,
            "-w /sbin/insmod -p wa -k mod\n-w /usr/bin/kmod -p wa -k mod\n",
        ),
        (
            "-w /etc/x -p wa -k one\n-w /etc/x -p wa -k two\n",
            "-w /etc/x -p wa -k one\n",
        ),
        (
            "-w /bin/nc -p x -k nc -k susp\n-w /bin/ncat -p x -k ncat -k susp\n",
            "-w /usr/bin/ncat -p x -k nc -k susp -k ncat\n",
        ),
        (
            "-a always,exit -F perm=r -F dir=/data -k d",
            "-a always,exit -F perm=r -F dir=/mnt/disk -k d",
        ),
    ],
    ids=[
        "one-missing",
        "all-missing",
        "shared-prefix",
        "same-target",
        "watch",
        "write",
        "a-name-for-systemctl",
        "systemctl",
        "hard-linked",
        "hard-linked-write",
        "one-link-twice",
        "one-key-stays-one",
        "a-pair-takes-another",
        "folder",
    ],
)
def test_a_ruleset_is_fitted_to_the_host(rule: str, fitted: str) -> None:
    links = dict.fromkeys(["/sbin/insmod", "/sbin/rmmod"], "/usr/bin/kmod")
    links |= dict.fromkeys(["/bin/systemctl", "/sbin/reboot"], "/usr/bin/systemctl")
    links |= dict.fromkeys(["/bin/nc", "/bin/ncat"], "/usr/bin/ncat")
    links["/data"] = "/mnt/disk"
    shared = ["/usr/bin/shred"]
    assert filters.fit_syscalls(rule, X64, links, shared) == fitted
    # A host whose tables could not be read keeps every syscall.
    if " -S " in rule:
        assert filters.fit_syscalls(rule, {}) == rule


def test_exec_paths_lists_each_watched_program_once() -> None:
    text = "\n".join(
        [INSMOD, SUDO, "-w /sbin/rmmod -p x -k mod", INSMOD, "# -w /bin/off -p x"]
    )
    assert filters.exec_paths(text) == ["/sbin/insmod", "/sbin/rmmod"]
    assert filters.file_paths(text) == ["/etc/sudoers"]


def test_the_role_follows_the_links_it_should(tmp_path: Path) -> None:
    """The role's own shell look-up, then the filter that reads it."""
    tool, core = tmp_path / "tool", tmp_path / "core"
    tool.write_text("", encoding="utf-8")
    core.write_text("", encoding="utf-8")
    for n in range(10):
        (tmp_path / f"core-{n}").hardlink_to(core)
    (tmp_path / "log").symlink_to(tool)
    (tmp_path / "history").symlink_to("/dev/null")
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    (tmp_path / "odd name").write_text("", encoding="utf-8")
    (tmp_path / "odd").symlink_to(tmp_path / "odd name")
    # An account's link to root's file.
    (tmp_path / "aimed").symlink_to("/etc/passwd")
    at = {x: f"{tmp_path}/{x}" for x in ("log", "history", "loop", "odd", "aimed")}
    text = "\n".join(
        [
            *(f"-w {path} -p wa -k f" for path in at.values()),
            *(f"-w {tmp_path}/{x} -p x -k x" for x in ("core", "none")),
            f"-w {at['log']} -p x -k x",
            f"-a never,exit -F exe={at['log']} -k e",
            f"-a never,exit -F exe={tmp_path}/none -k e",
        ]
    )
    known = ruleset.variables()
    script, odd = known["hyperi_linux_resolve"], known["hyperi_linux_odd_path"]
    asked = ["sh", "-c", script, "sh", odd, *filters.paths(text)]
    out = subprocess.run(asked, capture_output=True, encoding="utf-8", check=True)
    facts = filters.resolved(text, out.stdout.splitlines())
    kept = {at[x]: at[x] for x in ("history", "loop", "odd")}
    if os.getuid():
        kept[at["aimed"]] = at["aimed"]
    same = {x: x for x in (str(core), f"{tmp_path}/none")}
    aimed = {at["aimed"]: "/etc/passwd"} | {at["log"]: str(tool)}
    assert facts["links"] == aimed | same | kept
    assert facts["shared"] == [str(core)]
    assert facts["absent"] == [f"{tmp_path}/none"]


@pytest.mark.parametrize(
    ("name", "line", "is_set"),
    [
        ("rsyslog.conf", "$WorkDirectory /var/spool/rsyslog", True),
        ("rsyslog.conf", "$WorkDirectory\t/data", True),
        ("rsyslog.conf", "$WorkDirectory /data/", True),
        ("rsyslog.conf", "$WorkDirectory /data # the big disk", True),
        ("rsyslog.conf", 'global(workDirectory="/data")', True),
        ("rsyslog.conf", 'global(\n\tworkDirectory = "/data"\n)', True),
        ("rsyslog.conf", 'global(a="#" workDirectory="/data")', True),
        ("rsyslog.conf", 'template(string=" workDirectory=x")', False),
        ("rsyslog.conf", 'template(string=" workDirectory=/srv/other")', False),
        ("rsyslog.conf", "/* a site */ $WorkDirectory /data", True),
        ("rsyslog.conf", "#$WorkDirectory /data", False),
        ("rsyslog.conf", "  # $WorkDirectory /data", False),
        ("rsyslog.conf", '/* global(workDirectory="/data") */', False),
        ("rsyslog.conf", '/* a site */ global(workDirectory="/data")', True),
        ("rsyslog.conf", '/** x **/ a /* global(workDirectory="/data") */', False),
        ("rsyslog.conf", 'input(file="/a") global(workDirectory="/data")', True),
        ("rsyslog.conf", 'global(myWorkDirectory="/data")', False),
        ("rsyslog.conf", "$WorkDirectoryMax /data", False),
        ("rsyslog.conf", 'set $!workdirectory = "/data";', False),
        ("rsyslog.conf", 'set $.workdirectory = "/data";', False),
        ("rsyslog.conf", 'global(/*c*/workDirectory="/data")', True),
        ("rsyslog.conf", 'global(workDirectory=\n"/data")', True),
        ("rsyslog.conf", '/*\nglobal(workDirectory="/data")\n*/', False),
        ("rsyslog.conf", 'template(string="\\"") global(workDirectory="/data")', True),
        ("rsyslog.conf", "$IncludeConfig /x/*.conf\n$WorkDirectory /data", True),
        ("rsyslog.conf", ':msg, contains, "/*"\n$WorkDirectory /data', True),
        ("rsyslog.conf", 'if $workdirectory == "/data" then stop', False),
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
    folder = ["/var/spool/rsyslog"] if "spool" in line else ["/data"]
    assert _work_directories("rsyslog.yml", tmp_path) == (folder if is_set else [])
    # A removal looks for the role's queue there, and the role's own file names one too.
    found = _work_directories("remove.yml", tmp_path)
    assert found == (folder if is_set or "99-hyperi" in name else [])


def test_a_work_directory_behind_a_symlink_is_found(tmp_path: Path) -> None:
    (tmp_path / "rsyslog.d").mkdir()
    (tmp_path / "rsyslog.conf").touch()
    (tmp_path / "managed").write_text("$WorkDirectory /data\n", encoding="utf-8")
    (tmp_path / "rsyslog.d/10-site.conf").symlink_to(tmp_path / "managed")
    # A file with no newline at its end doesn't run into the next.
    (tmp_path / "rsyslog.conf").write_text("*.info /var/log/x", encoding="utf-8")
    assert _work_directories("rsyslog.yml", tmp_path) == ["/data"]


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
    said = _run_on("hyperi_linux_late_address", tmp_path)
    assert said == (f"{tmp_path / found}\n" if found else "")


def _work_directories(file: str, etc: Path) -> list[str]:
    config = _run_on("hyperi_linux_rsyslog_text", etc, file)
    return filters.work_directories(config)


def _run_on(register: str, etc: Path, file: str = "rsyslog.yml") -> str:
    """Run a command of the role's on a copy of /etc, and return what it printed."""
    tasks = _REPO / "ansible/roles/hyperi_linux/tasks" / file
    argv = next(
        t["ansible.builtin.command"]["argv"]
        for t in yaml.safe_load(tasks.read_text(encoding="utf-8"))
        if t.get("register") == register
    )
    if isinstance(argv, str):
        argv = NativeEnvironment().from_string(argv).render(variables())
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
