"""The TLS judge against the shared cases every reporter has to pass."""

import json
from pathlib import Path

import hyperi_tls_judge as judge
import pytest

from judge_cases import records_of, same

FILES = Path(__file__).resolve().parent.parent / "roles/hyperi_audit/files"
CONTRACT = FILES / "compliance"
CASES = sorted((CONTRACT / "cases").glob("*.json"))


def read(path: Path) -> dict:
    """Return a JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


SHARED = read(CONTRACT / "compliance.json")
SCHEMAS = {
    path.name.split(".")[0]: read(path)
    for path in (CONTRACT / "schema").glob("*.schema.json")
}


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
def test_case_gives_the_shared_records(path: Path) -> None:
    case = read(path)
    want = (case.pop("records"), case.pop("state_after"))
    got = records_of(case, SHARED, SCHEMAS)
    assert got == want
    assert same(got, want)


def test_there_are_cases() -> None:
    assert len(CASES) > 100


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("name\n", {"type": "string", "pattern": "^[a-z]+$"}),
        (True, {"type": "integer"}),
        (True, {"const": 1}),
        ("2026-02-30", {"type": "string", "format": "date"}),
        ({"b": 1}, {"type": "object", "additionalProperties": False}),
        ([], {"type": "array", "minItems": 1}),
        ("a", {"oneOf": [{"type": "string"}, {"enum": ["a"]}]}),
        ("a", {"anyOf": [{"type": "integer"}, {"enum": ["b"]}]}),
        ("a", {"not": {"type": "string"}}),
    ],
    ids=[
        "last-newline",
        "bool-is-no-integer",
        "true-is-not-1",
        "no-such-day",
        "extra-key",
        "too-few",
        "two-of-one-of",
        "none-of-any-of",
        "not",
    ],
)
def test_schema_refuses(value: object, rule: dict) -> None:
    assert list(judge.mistakes(value, rule, rule)) == [()]


def test_schema_keyword_it_does_not_know_is_an_error() -> None:
    with pytest.raises(NotImplementedError, match="multipleOf"):
        judge.fits(4, {"multipleOf": 2}, {})
