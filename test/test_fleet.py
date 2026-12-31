"""The fleet play's batches, with a role in the real one's place and no container.

Each host is a local connection, and the role here only says it has finished, fails or
loses its connection.
"""

import itertools
import json
import re
import shutil
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

import harness

ROLE = """
- name: Fail
  ansible.builtin.fail:
  when: fate | default('') == 'fails'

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
    tasks.mkdir(parents=True)
    (tasks / "main.yml").write_text(ROLE, encoding="utf-8")
    (tasks / "check.yml").write_text("[]\n", encoding="utf-8")
    shutil.copytree(harness.HERE.parent / "ansible/playbooks", collection / "playbooks")
    local = {
        "ansible_connection": "local",
        "ansible_python_interpreter": sys.executable,
    }
    inventory = {
        "vars": local,
        "hosts": {name: lost.get(name, {}) for name in names},
        "children": {group: {"hosts": dict.fromkeys(names)}} if group else {},
    }
    (folder / "hosts.yml").write_text(json.dumps({"all": inventory}), encoding="utf-8")
    (folder / "group_vars").mkdir()
    (folder / "group_vars/ungrouped.yml").write_text("says: loose\n", encoding="utf-8")
    ansible = harness.LEGACY_PLAYBOOK if legacy else ["ansible-playbook"]
    play = [*ansible, "-i", str(folder / "hosts.yml"), "hyperi.linux.fleet"]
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
        ("web7", {"ansible_python_interpreter": "/nonexistent"}, 20, True),
    ],
)
def test_a_lost_host_stops_the_batches_after_its_own(
    host: str, how: Mapping, percent: int | None, goes_on: bool, tmp_path: Path
) -> None:
    more = [] if percent is None else ["-e", f"hyperi_max_fail_percentage={percent}"]
    code, finished, said = _fleet(tmp_path, {host: how}, *more)
    assert code != 0
    # The inventory's order, which isn't the names'.
    first = [name for name in ("web9", "web8") if name != host]
    assert finished[:2] == (first if host != "web9" else []), said[-3000:]
    assert host not in finished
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


def test_a_host_named_as_a_group_stops_the_run(tmp_path: Path) -> None:
    code, finished, said = _fleet(tmp_path, {}, "-e", "hyperi_hosts=web3", group="web3")
    assert code != 0
    assert not finished
    assert "web3 is a group's name as well" in said, said[-3000:]


def test_a_run_where_no_host_answers_names_them_all(tmp_path: Path) -> None:
    code, finished, said = _fleet(tmp_path, dict.fromkeys(HOSTS, GONE))
    assert code != 0
    assert not finished
    assert f"as they were: {', '.join(HOSTS)}" in said, said[-3000:]
