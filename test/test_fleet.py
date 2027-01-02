"""The fleet play over ten local hosts: the role's main.yml and a stand-in deploy."""

import itertools
import json
import re
import shutil
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

import harness

ROLE_FOLDER = harness.HERE.parent / "ansible/roles/hyperi_linux"
ROLE = """
- name: Write the config and restart
  block:
    - name: Fail as a restart does
      block:
        - name: Fail
          ansible.builtin.fail:
          when: fate | default('') == 'fails'
      always:
        - name: Carry on
          ansible.builtin.meta: noop
  rescue:
    - name: Put the old config back
      ansible.builtin.import_tasks: putback.yml

- name: Lose the connection
  ansible.builtin.ping:
  when: fate | default('') == 'goes'
  vars:
    ansible_connection: ssh
    ansible_host: 127.0.0.1
    ansible_port: 1

- name: Finish
  ansible.builtin.debug:
    msg: "finished {{ inventory_hostname }} {{ says | default('') }}"
"""
# The run's first checks have no facts yet, and the role's own have.
CHECK = """
- name: Check
  ansible.builtin.assert:
    that: fate | default('') != 'unfit' or ansible_facts.os_family is not defined
"""
HOSTS = [f"web{n}" for n in range(9, -1, -1)]
GONE = {"ansible_connection": "ssh", "ansible_host": "127.0.0.1", "ansible_port": 1}


def _fleet(
    folder: Path,
    lost: Mapping[str, Mapping],
    *more: str,
    group: str | None = "linux",
    names: Sequence[str] = HOSTS,
    legacy: bool = False,
) -> tuple[int, list[str], str]:
    """Run the play, and return its exit code, who finished and its output."""
    collection = folder / "ansible_collections/hyperi/linux"
    tasks = collection / "roles/hyperi_linux/tasks"
    for part in ("tasks", "vars"):
        shutil.copytree(ROLE_FOLDER / part, tasks.with_name(part))
    (tasks / "deploy.yml").write_text(ROLE, encoding="utf-8")
    (tasks / "check.yml").write_text(CHECK, encoding="utf-8")
    shutil.copytree(harness.HERE.parent / "ansible/playbooks", collection / "playbooks")
    local = {
        "hyperi_linux_state": "present",
        "hyperi_linux_worked": {"stdout": ""},
        "ansible_become": False,
        "ansible_connection": "local",
        "ansible_python_interpreter": sys.executable,
    }
    inventory = {
        "vars": local,
        "hosts": {name: lost.get(name, {}) for name in [*names, *lost]},
        "children": {group: {"hosts": dict.fromkeys(names)}} if group else {},
    }
    (folder / "hosts.yml").write_text(json.dumps({"all": inventory}), encoding="utf-8")
    (folder / "group_vars").mkdir()
    (folder / "group_vars/ungrouped.yml").write_text("says: loose\n", encoding="utf-8")
    ansible = harness.LEGACY_PLAYBOOK if legacy else ["ansible-playbook"]
    play = [*ansible, "-i", str(folder / "hosts.yml"), "hyperi.linux.fleet"]
    play += ["-e", json.dumps({"hyperi_linux_state_folder": str(folder)})]
    path = {"ANSIBLE_COLLECTIONS_PATH": str(folder)}
    ran = harness.run(
        [*play, *more], check=False, cwd=folder, env=harness.ansible_env() | path
    )
    said = " ".join((ran.stdout + ran.stderr).split())
    return ran.returncode, re.findall(r"finished (\S+)", said), said


# Ten hosts go in batches of 1, 1, 5 and 3, with web7 to web3 in the third.
@pytest.mark.parametrize(
    ("host", "how", "percent", "goes_on"),
    [
        ("web9", {"fate": "fails"}, None, False),
        ("web5", {"fate": "fails"}, None, False),
        ("web5", {"fate": "fails"}, 19, False),
        ("web5", {"fate": "fails"}, 20, True),
        # Ansible's own percentage leaves this one out, and 1 of the 7 so far is 14.3%.
        ("web5", {"fate": "goes"}, 14, False),
        ("web5", {"fate": "goes"}, 15, True),
        # It answers, and then no fact can be gathered. web7 is its batch's first.
        ("web7", {"ansible_python_interpreter": "/nonexistent"}, None, False),
        ("web7", {"ansible_python_interpreter": "/nonexistent"}, 20, True),
        # A setting that is wrong once the host's facts are known.
        ("web5", {"fate": "unfit"}, None, False),
        # The oldest Ansible, whose blocks say less of what failed.
        ("web5", {"fate": "fails", "legacy": True}, None, False),
    ],
)
def test_a_lost_host_stops_the_batches_after_its_own(
    host: str, how: Mapping, percent: int | None, goes_on: bool, tmp_path: Path
) -> None:
    more = [] if percent is None else ["-e", f"hyperi_max_fail_percentage={percent}"]
    legacy = bool(how.get("legacy"))
    code, finished, said = _fleet(tmp_path, {host: how}, *more, legacy=legacy)
    assert code != 0
    if how.get("fate") == "fails":
        reason = "error is further up" if legacy else "Fail: Failed as requested"
        last = said.rpartition("once the other")[2]
        assert reason in last, said[-3000:]
        assert "This host had no config that worked" in last, said[-3000:]
    # The inventory's order, which isn't the names'.
    first = [name for name in ("web9", "web8") if name != host]
    assert finished[:2] == (first if host != "web9" else []), said[-3000:]
    assert host not in finished
    # A host that fails doesn't stop the others of its batch.
    beside = {"web9"}, {"web8"}, {"web7", "web6", "web5", "web4", "web3"}
    batch = next(names for names in beside if host in names)
    assert batch - {host} <= {*finished}, said[-3000:]
    last = {"web2", "web1", "web0"}
    assert last & {*finished} == (last if goes_on else set()), said[-3000:]


@pytest.mark.parametrize("legacy", [False, True])
def test_hosts_in_no_group_keep_their_variables(legacy: bool, tmp_path: Path) -> None:
    picked = ("-e", "hyperi_hosts=ungrouped:!web0")
    lost = {"web5": GONE, "web0": {"hyperi_linux_answers": True}}
    code, finished, said = _fleet(tmp_path, lost, *picked, group=None, legacy=legacy)
    assert code != 0
    # Eight hosts in batches of 1, 1, 4 and 2. A batch's own finish in any order.
    ends = (0, 1, 2, 6, len(finished))
    batches = [{*finished[a:b]} for a, b in itertools.pairwise(ends)]
    expected = [{"web9"}, {"web8"}, {"web7", "web6", "web4", "web3"}, {"web2", "web1"}]
    assert batches == expected, said[-3000:]
    assert said.count("finished web9 loose") == 1
    assert "didn't answer and are as they were: web5\"" in said


@pytest.mark.parametrize("name", ["127.0.0.1", "!fast", "localhost"])
def test_a_host_with_an_odd_name_is_deployed_to(name: str, tmp_path: Path) -> None:
    # Ansible has a localhost of its own when the inventory hasn't.
    implicit = name == "localhost"
    picked = ("-e", "hyperi_hosts=localhost") if implicit else ()
    names = [] if implicit else [name]
    code, finished, said = _fleet(tmp_path, {}, *picked, names=names)
    assert (code, finished) == (0, [name]), said[-3000:]


@pytest.mark.parametrize(
    ("name", "group", "says"),
    [
        ("web3", "web3", "web3 is a group's name as well"),
        ("web3,web4", "linux", "web3,web4 has a comma"),
    ],
)
def test_a_host_whose_name_ansible_reads_as_others_stops_the_run(
    name: str, group: str, says: str, tmp_path: Path
) -> None:
    picked = ("-e", f"hyperi_hosts={group}")
    code, finished, said = _fleet(tmp_path, {}, *picked, names=[name], group=group)
    assert code != 0
    assert not finished
    assert says in said, said[-3000:]


def test_a_group_called_null_is_the_only_one_deployed_to(tmp_path: Path) -> None:
    lost = {"web1": GONE, "outside": {}}
    picked = ("-e", "hyperi_hosts=null")
    names = ["web1", "web0"]
    code, finished, said = _fleet(tmp_path, lost, *picked, names=names, group="null")
    assert code != 0
    assert finished == ["web0"], said[-3000:]


def test_a_run_where_no_host_answers_names_them_all(tmp_path: Path) -> None:
    code, finished, said = _fleet(tmp_path, dict.fromkeys(HOSTS, GONE))
    assert code != 0
    assert not finished
    assert f"as they were: {', '.join(HOSTS)}" in said, said[-3000:]


# A module that fails with what it's given, as dnf and a command do.
FAILS = """#!/usr/bin/python
# WANT_JSON
import json, sys
print(json.dumps({"failed": True, **json.load(open(sys.argv[1]))["result"]}))
"""
FAILURES = {
    "a command": (
        {
            "fails": {
                "result": {"msg": "non-zero return code", "stderr": "no such file"}
            }
        },
        "Try: no such file",
    ),
    "the second of a loop": (
        {
            "ansible.builtin.assert": {
                "that": "item != 'b'",
                "fail_msg": "not {{ item }}",
            },
            "loop": ["a", "b", "c"],
        },
        "Try: not b",
    ),
    "a hidden one": (
        {"fails": {"result": {"msg": "the password"}}, "no_log": True},
        "Try: its output is hidden (no_log)",
    ),
    "one hidden item": (
        {
            "fails": {"result": {"stderr": "the password"}},
            "no_log": "{{ item.private }}",
            "loop": [{"private": True}, {"private": False}],
        },
        "Try: its output is hidden (no_log)",
    ),
    "other types": (
        {"fails": {"result": {"msg": "503", "failures": "1", "results": 2}}},
        "Try: 503. 1",
    ),
    "dnf": (
        {
            "fails": {
                "result": {
                    "msg": "Failed to install some of the specified packages",
                    "failures": ["No package rsyslog-gnutls available."],
                    "results": ["Installed: rsyslog"],
                }
            }
        },
        "Try: Failed to install some of the specified packages. "
        "No package rsyslog-gnutls available.",
    ),
}


@pytest.mark.parametrize("legacy", [False, True])
def test_the_last_message_says_why_a_task_failed(legacy: bool, tmp_path: Path) -> None:
    (tmp_path / "library").mkdir()
    (tmp_path / "library/fails.py").write_text(FAILS, encoding="utf-8")
    say = {"ansible.builtin.debug": {"msg": "<{{ hyperi_linux_what_failed }}>"}}
    play = {
        "hosts": "localhost",
        "gather_facts": False,
        "vars": {"ansible_python_interpreter": sys.executable},
        "vars_files": [str(ROLE_FOLDER / "vars/main.yml")],
        "tasks": [
            {"block": [{"name": "Try", **task}], "rescue": [say]}
            for task, _ in FAILURES.values()
        ],
    }
    (tmp_path / "play.yml").write_text(json.dumps([play]), encoding="utf-8")
    ansible = harness.LEGACY_PLAYBOOK if legacy else ["ansible-playbook"]
    ran = harness.run(
        [*ansible, "-i", "localhost,", "-c", "local", str(tmp_path / "play.yml")],
        check=False,
        env=harness.ansible_env(),
    )
    said = re.findall(r'"msg": "<(.*)>"', ran.stdout)
    assert said == [reason for _, reason in FAILURES.values()], ran.stdout + ran.stderr
