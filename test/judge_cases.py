"""Run every shared case through the judge on the python3 that starts this.

Standard library only, for the oldest python3 a host can have. Takes the folder
with the program and the contract folder.
"""

import glob
import json
import os
import sys


def read(path):
    """Return a JSON file."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def records_of(case, shared, schemas):
    """Return a case's records and the state after it, as one scan gives them."""
    import hyperi_tls_check as check
    import hyperi_tls_judge as judge

    if "untrusted" in case:
        detail = check.refused_detail(case["untrusted"])
        record = check.refused_record(case, "untrusted", detail)
        return [record], case.get("state")
    return judge.run_scan(case, shared, schemas)


def same(got, want):
    """Return whether two values are the same JSON, where true is not 1."""
    return json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True)


def main(program, contract):
    """Print each case that gives other records, and return the exit code."""
    sys.path.insert(0, program)
    shared = read(os.path.join(contract, "compliance.json"))
    schemas = {
        name: read(os.path.join(contract, "schema", name + ".schema.json"))
        for name in ("profile", "checks", "state")
    }
    paths = sorted(glob.glob(os.path.join(contract, "cases", "*.json")))
    wrong = 0
    for path in paths:
        case = read(path)
        want = (case.pop("records"), case.pop("state_after"))
        if not same(records_of(case, shared, schemas), want):
            print("differs:", os.path.basename(path))
            wrong += 1
    print(sys.version.split()[0], len(paths) - wrong, "of", len(paths), "cases")
    return 1 if wrong or not paths else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
