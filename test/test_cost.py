"""No level costs a server more than its cap, or checks more rules than were benched."""

import sys
from pathlib import Path

import pytest

import ruleset

TEST = Path(__file__).resolve().parent
sys.path.insert(0, str(TEST / "lab"))

import bench  # noqa: E402
import bench_docs  # noqa: E402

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
