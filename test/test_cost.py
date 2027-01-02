"""No level costs a server more than its cap, or checks more rules than were benched."""

import sys
from pathlib import Path

import pytest

import ruleset

TEST = Path(__file__).resolve().parent
sys.path.insert(0, str(TEST / "lab"))

import bench  # noqa: E402
import bench_docs  # noqa: E402
import bench_vm  # noqa: E402

import lab  # noqa: E402

DATA = {
    path.stem.removeprefix("audit-bench-"): bench_docs.read_tsv(path)
    for path in sorted((bench_docs.DOCS / "data").glob("audit-bench-*.tsv"))
}
CASES = [(distro, level) for distro in DATA for level in bench_docs.CAPS]
AGAIN = "bench it again (test/lab/README.md) and commit the new figures"


@pytest.mark.parametrize(("system", "level"), CASES)
def test_a_level_stays_under_its_cap(system: str, level: str) -> None:
    value, cap, job = bench_docs.closest(DATA[system], level)
    assert value <= cap, f"{level} on {job}"


@pytest.mark.parametrize(("system", "level"), CASES)
def test_a_level_has_no_more_rules_than_were_benched(system: str, level: str) -> None:
    benched = next(x["walked_full"] for x in DATA[system] if x["rules"] == level)
    now = ruleset.walked(ruleset.render([level], lsm=bench.lsm(system)))
    assert now <= int(benched), AGAIN


@pytest.mark.parametrize(("system", "level"), CASES)
def test_a_level_has_the_rules_that_were_benched(system: str, level: str) -> None:
    benched = next(x["checksum"] for x in DATA[system] if x["rules"] == level)
    now = ruleset.checksum(ruleset.render([level], lsm=bench.lsm(system)))
    assert now == benched, AGAIN


def test_the_checksum_is_of_what_a_call_is_checked_against() -> None:
    one = "-a always,exit -F arch=b64 -S openat -F auid>=1000 -k one\n"
    two = "-a always,exit -F arch=b64 -S unlink -F auid>=1000 -k two\n"
    same = one.replace("-k one", "-k longer") + two + "-w /srv/one -p wa -k more\n"
    assert ruleset.checksum(same) == ruleset.checksum(one + two)
    for other in (two + one, one, one + two.replace("unlink", "chmod")):
        assert ruleset.checksum(other) != ruleset.checksum(one + two)


@pytest.mark.parametrize(
    ("rule", "costs"),
    [
        ("-a always,exit -F arch=b64 -S openat -F auid>=1000 -k more", True),
        ("-a always,exit -F arch=b64 -F dir=/srv -F perm=wa -k more", True),
        ("-a never,exit -F arch=b64 -S openat -F exe=/usr/bin/x -k more", True),
        ("-w /srv/one -p wa -k more", False),
        ("-a always,exit -F arch=b64 -F path=/srv/one -F perm=wa -k more", False),
        ("-a always,exclude -F msgtype=CWD", False),
    ],
)
def test_an_added_rule_counts_where_every_call_is_checked(
    rule: str, costs: bool
) -> None:
    text = ruleset.render(["low"])
    assert ruleset.walked(f"{text}\n{rule}\n") == ruleset.walked(text) + costs


def test_both_distros_have_figures() -> None:
    assert set(DATA) == {"debian-13", "rocky-9"}


def test_only_a_missing_folder_explains_a_refused_rule(tmp_path: Path) -> None:
    for rule in (f"-w {tmp_path}/no/file -p wa -k x", f"-w {tmp_path}/no/ -p wa -k x"):
        assert bench_vm.nowhere(rule), rule
    for rule in (f"-w {tmp_path}/file -p wa -k x", "-a always,exit -S nope -k x"):
        assert not bench_vm.nowhere(rule), rule


def test_the_benched_forwarder_sends_to_the_load_container() -> None:
    config = bench.forwarder()
    assert "{{" not in config
    for port in ("12201", "12205"):
        assert f'target="{lab.BENCH_HOST_IP}" port="{port}"' in config
