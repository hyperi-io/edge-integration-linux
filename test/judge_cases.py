"""Run every shared case through the judge on the python3 that starts this.

Standard library only, for the oldest python3 a host can have. Takes the folder
with the judge and the contract folder.
"""

import glob
import json
import os
import sys


def read(path):
    """Return a JSON file."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(program, contract):
    """Print each case that gives other records, and return how many did."""
    sys.path.insert(0, program)
    import hyperi_tls_judge as judge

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
        if judge.run_scan(case, shared, schemas) != want:
            print("differs:", os.path.basename(path))
            wrong += 1
    print(sys.version.split()[0], len(paths) - wrong, "of", len(paths), "cases")
    return wrong


if __name__ == "__main__":
    sys.exit(min(main(*sys.argv[1:]), 1))
