"""The role's settings: hyperi-agent's cases, the defaults and the argument specs."""

import base64
import json
import re
import subprocess
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

import harness

REPO = harness.HERE.parent
ROLE = REPO / "ansible/roles/hyperi_linux"
SHARED = REPO / "shared/ansible/shared"
CASES = [
    case
    for case in json.loads((SHARED / "cases.json").read_text(encoding="utf-8"))["cases"]
    if case["os"] == "linux"
]
LISTS = ("profiles", "leave_out", "taken_off", "skipped", "replaced")
JOINED = "JOINED {{ hyperi_joined | to_json | b64encode }} END"
PLAY = [
    {
        "hosts": "linux",
        "gather_facts": False,
        "tasks": [
            {
                "ansible.builtin.include_role": {
                    "name": "hyperi.linux.hyperi_linux",
                    "tasks_from": "check",
                    "public": True,
                }
            },
            {"ansible.builtin.debug": {"msg": JOINED}},
        ],
    }
]


TLS = {"hyperi_receiver_transport": "tls"}
CLIENT = {
    "hyperi_receiver_tls_client_cert_file": "/etc/pki/client.pem",
    "hyperi_receiver_tls_client_key_file": "/etc/pki/client.key",
}

# (settings, part of the message the run has to stop with)
INVALID = [
    ({"hyperi_linux_profiles": ["webb"]}, "which is no profile"),
    ({"hyperi_linux_state": "gone"}, "must be one of: present, absent"),
    ({"hyperi_linux_automation_users": ["root"]}, "account names without root"),
    ({"hyperi_linux_automation_users": {"x": 1}}, "account names without root"),
    ({"hyperi_linux_service_accounts": {"x": 1}}, "must be a list of account names"),
    ({"hyperi_linux_service_accounts": ["root"]}, "account names without root"),
    ({"hyperi_linux_service_accounts": None}, "must be a list of account names"),
    ({"hyperi_linux_service_folders": ["srv/app"]}, "must be a list of full paths"),
    ({"hyperi_linux_service_folders": ["/"]}, "must be a list of full paths"),
    ({"hyperi_linux_secret_readers": ["/usr/bin/x\n"]}, "must be a list of full paths"),
    ({"hyperi_linux_user_watch_max": "-1"}, "must be a whole number"),
    ({"hyperi_forward": "maybe"}, "unable to convert to bool"),
    ({"hyperi_tls_check_profile": "../x"}, "must be a profile's name or a mapping"),
    ({"hyperi_receiver_transport": "udp"}, "must be one of: tcp, tls, relp, relp-tls"),
    ({"hyperi_receiver_transport": "relp-tls"}, "relp-tls checks both ends or neither"),
    (
        {
            "hyperi_receiver_transport": "relp-tls",
            "hyperi_receiver_tls_verify": False,
            **CLIENT,
        },
        "relp-tls checks both ends or neither",
    ),
    (
        {**TLS, "hyperi_receiver_tls_client_cert_file": "/etc/pki/client.pem"},
        "hyperi_receiver_tls_client_key_file together, or neither",
    ),
    ({**TLS, "hyperi_receiver_tls_ca_file": "ca.pem"}, "must be an absolute path"),
    (
        {**TLS, "hyperi_receiver_address": "203.0.113.9"},
        "so set hyperi_receiver_tls_server_name",
    ),
    (
        {**TLS, "hyperi_receiver_tls_server_name": 'a" b'},
        "must have no quotes or whitespace",
    ),
    ({"hyperi_receiver_port_audit": "0"}, "must be a TCP port"),
    ({"hyperi_receiver_port_syslog": "70000"}, "must be a TCP port"),
    ({"hyperi_receiver_port_syslog": "12205x"}, "unable to convert to int"),
    ({"hyperi_receiver_address": "a,b"}, "must be a host name or IP address"),
    (
        {"hyperi_receiver_address": "collector.example:6514"},
        "must be a host name or IP address",
    ),
    ({"hyperi_receiver_address": "-r.example"}, "must be a host name or IP"),
    ({"hyperi_linux_arrival_check": "/not/there.yml"}, "the full path of a task file"),
    # A file that is there, by a path Ansible would look for elsewhere.
    ({"hyperi_linux_arrival_check": "play.yml"}, "the full path of a task file"),
]


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _run(
    case: Mapping, folder: Path, *, legacy: bool, play: list = PLAY
) -> tuple[int, str]:
    """Check one case's settings, which needs no host."""
    groups = dict(case.get("groups", {}))
    own = {"hyperi_linux_profiles": case["own"]} if "own" in case else {}
    everyone = {"hyperi_receiver_address": "receiver.example.com"} | groups.pop(
        "all", {}
    )
    children = {
        name: {"hosts": {"host1": None}, "vars": v} for name, v in groups.items()
    }
    inventory = {
        "all": {
            "hosts": {"host1": case.get("host", {}) | own},
            "vars": everyone,
            "children": {"linux": {"hosts": {"host1": None}}} | children,
        }
    }
    folder.mkdir()
    (folder / "hosts.yml").write_text(json.dumps(inventory), encoding="utf-8")
    (folder / "play.yml").write_text(json.dumps(play), encoding="utf-8")
    playbook = harness.LEGACY_PLAYBOOK if legacy else ["ansible-playbook"]
    done = subprocess.run(
        [*playbook, "--check", "-i", "hosts.yml", "play.yml"],
        cwd=folder,
        env=harness.ansible_env(legacy=legacy) | {"ANSIBLE_NOCOLOR": "1"},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    return done.returncode, done.stdout + done.stderr


@pytest.fixture(scope="module", params=[False, True], ids=["newest", "oldest"])
def runs(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, tuple[int, str]]:
    """Run every case on one ansible-core, by the case's name."""
    root = tmp_path_factory.mktemp("cases")

    def one(number: int) -> tuple[int, str]:
        return _run(CASES[number], root / str(number), legacy=request.param)

    # The first alone, so the others find the oldest one in uv's cache.
    first = one(0)
    with ThreadPoolExecutor(4) as pool:
        rest = pool.map(one, range(1, len(CASES)))
        names = [case["name"] for case in CASES]
        return dict(zip(names, [first, *rest], strict=True))


@pytest.fixture(scope="module")
def rejected(tmp_path_factory: pytest.TempPathFactory) -> list[tuple[int, str]]:
    """Run every bad setting on the newest ansible-core, in the order they're listed."""
    root = tmp_path_factory.mktemp("invalid")

    def one(number: int) -> tuple[int, str]:
        case = {"host": INVALID[number][0]}
        return _run(case, root / str(number), legacy=False)

    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, range(len(INVALID))))


@pytest.mark.parametrize(
    "number", range(len(INVALID)), ids=lambda n: str(INVALID[n][0])
)
def test_a_bad_setting_stops_the_run(
    number: int, rejected: list[tuple[int, str]]
) -> None:
    code, output = rejected[number]
    assert code == 2, output
    assert INVALID[number][1] in " ".join(output.split()), output


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_a_host_gets_its_profiles_or_stops(
    case: Mapping, runs: Mapping[str, tuple[int, str]]
) -> None:
    code, output = runs[case["name"]]
    if "error" in case:
        assert code == 2, output
        assert case["error"] in " ".join(output.split())
        return
    assert code == 0, output
    found = re.search(r"JOINED (\S+) END", output)
    assert found, output
    joined = json.loads(base64.b64decode(found[1]))
    wanted = {name: case[name] for name in LISTS if name in case}
    if not {"low", "medium", "high"} & set(wanted["profiles"]):
        wanted["profiles"] = ["medium", *wanted["profiles"]]
    assert {name: joined[name] for name in wanted} == wanted


@pytest.mark.parametrize("legacy", [False, True], ids=["newest", "oldest"])
def test_a_removal_needs_none_of_the_settings(tmp_path: Path, legacy: bool) -> None:
    host = {
        "hyperi_linux_state": "absent",
        "hyperi_linux_profiles": "x",
        "hyperi_receiver_address": "",
        "hyperi_joined": {},
    }
    code, output = _run({"host": host}, tmp_path / "run", legacy=legacy)
    assert code == 0, output


@pytest.mark.parametrize(
    ("name", "good", "wrong"),
    [
        ("hyperi_linux_state", "present", "gone"),
        ("hyperi_receiver_transport", "tcp", "udp"),
    ],
)
def test_a_value_that_is_wrong_once_the_facts_are_in_stops_the_role(
    name: str, good: str, wrong: str, tmp_path: Path
) -> None:
    value = f"{{{{ '{wrong}' if ansible_facts.os_family is defined else '{good}' }}}}"
    role = {"ansible.builtin.include_role": {"name": "hyperi.linux.hyperi_linux"}}
    play = [{"hosts": "linux", "gather_facts": False, "tasks": [role]}]
    host = {name: value, "ansible_connection": "local"}
    code, output = _run({"host": host}, tmp_path / "run", legacy=False, play=play)
    assert code == 2, output
    assert f"{name} must be one of: {good}" in " ".join(output.split()), output


@pytest.mark.parametrize("legacy", [False, True], ids=["newest", "oldest"])
@pytest.mark.parametrize(
    ("holds", "says"),
    [
        ("- ansible.builtin.fail:\n  vars:\n    key: !vault |\n      00\n", None),
        ("- ansible.builtin.debug:\n    msg: [!unsafe '{{ x }}']\n", None),
        ("- hosts: [x\n", "hyperi_linux_arrival_check"),
        ("hosts: x\n", "must hold a list of tasks"),
        ("- hosts: all\n  tasks: []\n", "must hold a list of tasks"),
        ("- echo ok\n", "must hold a list of tasks"),
    ],
    ids=["good", "good-in-a-list", "broken", "no-list", "a-play", "no-tasks"],
)
def test_an_arrival_check_is_read_first(
    holds: str, says: str | None, legacy: bool, tmp_path: Path
) -> None:
    tasks = tmp_path / "arrival.yml"
    tasks.write_text(holds, encoding="utf-8")
    host = {"hyperi_linux_arrival_check": str(tasks)}
    code, output = _run({"host": host}, tmp_path / "run", legacy=legacy)
    assert (code == 0) == (says is None), output
    assert (says or "JOINED") in " ".join(output.split()), output


def test_a_removal_checks_its_own_switches(tmp_path: Path) -> None:
    host = {"hyperi_linux_state": "absent", "hyperi_linux_purge": "y"}
    code, output = _run({"host": host}, tmp_path / "run", legacy=False)
    assert code == 2, output
    assert "hyperi_linux_purge must be true or false" in " ".join(output.split())


def test_each_word_of_the_boot_line_script_is_explained() -> None:
    script = (ROLE / "files/boot_audit.sh").read_text(encoding="utf-8")
    says = _load(ROLE / "tasks/boot_audit.yml")[-1]["vars"]["hyperi_linux_boot_says"]
    words = {*re.findall(r"(?:echo |did=)([a-z]+)", script)}
    # `new` goes in the note, and a host that has booted with it needs no message.
    assert words - {"new", "on"} == {*says}


def test_the_argument_specs_and_defaults_agree() -> None:
    specs = _load(ROLE / "meta/argument_specs.yml")["argument_specs"]
    assert specs["main"] == specs["check"]
    options = specs["main"]["options"]
    defaults = _load(ROLE / "defaults/main.yml")
    assert {name: option["default"] for name, option in options.items()} == defaults
