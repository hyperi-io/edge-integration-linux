"""Write roles/hyperi_audit/vars/services.yml from hyperi-agent's profile lists.

They are labels.json and services.json in shared/rules/profiles. profile-exceptions.yml
has what this role does differently and why. regenerate-shared.sh runs this.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parent.parent
SHARED = REPO / "shared/rules/profiles"
EXCEPTIONS = REPO / "scripts/profile-exceptions.yml"
OUT = REPO / "roles/hyperi_audit/vars/services.yml"
READ = {"config", "secrets", "readers", "programs", "tools", "accounts"} | {
    "starts_programs_if"
}
FIELDS = {"overlays", "quiet_if"} | (READ - {"readers", "starts_programs_if"})
# What the list says about its own research.
UNREAD = {"catalogue", "checked", "not_in_a_package", "runs_in", "sigma"}
HEAD = """---
# Written by scripts/render_services.py from shared/rules/profiles, with that list's
# names. scripts/profile-exceptions.yml has what this role changes.
"""


def service(row: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shared service's Linux half with the fields the role reads.

    Raises:
        ValueError: If the list has a field this role neither reads nor leaves out.
    """
    linux = row["on"]["linux"]
    if unknown := linux.keys() - READ - UNREAD:
        raise ValueError(
            f"{row['id']} has fields nothing here reads: {sorted(unknown)}"
        )
    quiet = linux.get("starts_programs_if")
    if quiet and quiet.keys() != {"files", "line"}:
        raise ValueError(f"{row['id']}, starts_programs_if: {sorted(quiet)}")
    readers = linux.get("readers", {})
    secrets = [
        {"path": path} | ({"readers": readers[path]} if path in readers else {})
        for path in linux.get("secrets", ())
    ]
    fields = {
        "overlays": row["overlays"],
        "config": linux.get("config"),
        "secrets": secrets,
        "programs": linux.get("programs"),
        "tools": linux.get("tools"),
        "accounts": linux.get("accounts"),
        "quiet_if": quiet,
    }
    return {key: value for key, value in fields.items() if value}


def services(
    shared: Mapping[str, Any], exceptions: Mapping[str, Mapping[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Return every Linux service, with the fields the exceptions replace.

    Raises:
        ValueError: If an exception names a service or a field that isn't there.
    """
    rows = {x["id"]: service(x) for x in shared["services"] if "linux" in x["on"]}
    if unknown := exceptions.keys() - rows.keys():
        raise ValueError(f"{EXCEPTIONS.name} names no service: {sorted(unknown)}")
    for name, ours in exceptions.items():
        if unknown := (ours.keys() - {"set", "why"}) | (ours["set"].keys() - FIELDS):
            raise ValueError(f"{EXCEPTIONS.name}, {name}: no field {sorted(unknown)}")
    return {
        name: rows[name] | exceptions.get(name, {"set": {}})["set"] for name in rows
    }


class _Plain(yaml.SafeDumper):
    """Writes a repeated list out in full, and indents a list under its key."""

    def ignore_aliases(self, data: object) -> bool:
        return True

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
        super().increase_indent(flow, indentless=False)


def overlays(
    shared: Mapping[str, Any], exceptions: Mapping[str, str]
) -> tuple[list[str], list[str]]:
    """Return the overlays this role has, and the ones it hasn't.

    Raises:
        ValueError: If an exception names an overlay that isn't in the list.
    """
    names, others = [], []
    for row in shared["labels"]:
        if name := row.get("overlay"):
            here = "linux" in row.get("os", ["linux"]) and name not in exceptions
            (names if here else others).append(name)
    if unknown := exceptions.keys() - set(others):
        raise ValueError(f"{EXCEPTIONS.name} names no overlay: {sorted(unknown)}")
    return names, others


def read(name: str) -> dict[str, Any]:
    return json.loads((SHARED / f"{name}.json").read_text(encoding="utf-8"))


def render() -> str:
    """Return the text of vars/services.yml."""
    exceptions = yaml.safe_load(EXCEPTIONS.read_text(encoding="utf-8"))
    listed = read("services")
    ours = services(listed, exceptions["services"])
    names, others = overlays(read("labels"), exceptions["overlays"])
    others += [x["id"] for x in listed["services"] if x["id"] not in ours]

    def text(name: str, value: object) -> str:
        body = {name: value}
        return yaml.dump(body, Dumper=_Plain, sort_keys=False, width=1000)

    return "\n".join(
        [
            HEAD + text("hyperi_audit_overlays", names),
            "# Known on other systems, so a fleet's one list can have them.\n"
            + text("hyperi_audit_other_profiles", others),
            "# services_here in filter_plugins/hyperi_audit.py describes each field.\n"
            + text("hyperi_audit_services", ours),
        ]
    )


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8", newline="\n")
