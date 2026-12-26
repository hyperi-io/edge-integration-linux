"""Every ATT&CK id in the audit keys is one MITRE has, or retired with a successor."""

import json
import re
import warnings

import harness

TEMPLATE = harness.HERE.parent / "roles/hyperi_audit/templates/hyperi-audit.rules.j2"
DATA = harness.HERE / "attack/attack.json"


def test_every_attack_id_in_a_key_is_known_or_has_a_successor() -> None:
    keys = TEMPLATE.read_text(encoding="utf-8")
    ids = set(re.findall(r"\b(T\d{4}(?:\.\d{3})?)_\w", keys))
    assert len(ids) > 50
    data = json.loads(DATA.read_text(encoding="utf-8"))
    retired = {i: data["retired"][i]["now"] for i in ids & data["retired"].keys()}
    unknown = sorted(ids - data["techniques"].keys() - retired.keys())
    ended = sorted(i for i, now in retired.items() if not now)
    assert not unknown, f"not in ATT&CK {data['attack_version']}"
    assert not ended, f"retired by ATT&CK {data['attack_version']} with no successor"
    if retired:
        moved = ", ".join(f"{i} is now {retired[i]}" for i in sorted(retired))
        warnings.warn(f"keys hold retired ATT&CK ids: {moved}", stacklevel=1)
