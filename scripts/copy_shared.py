"""Copy what the role reads from shared/ into ansible/, all a site needs."""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROLE = REPO / "ansible/roles/hyperi_linux"
COPIES = {
    ROLE / "tasks/profiles.yml": "ansible/shared/profiles.yml",
    ROLE / "files/names.json": "ansible/shared/names.json",
    ROLE / "files/labels.json": "rules/labels/linux.json",
    ROLE / "files/compliance/compliance.json": "compliance/compliance.json",
    ROLE
    / "files/compliance/profile.schema.json": "compliance/schema/profile.schema.json",
    ROLE / "files/compliance/state.schema.json": "compliance/schema/state.schema.json",
}


def main() -> None:
    """Write each copy again."""
    for copy, source in COPIES.items():
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes((REPO / "shared" / source).read_bytes())


if __name__ == "__main__":
    main()
