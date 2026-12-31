#!/usr/bin/env bash
# Write the files made from shared/. shared-files.yml runs this on a new copy.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../test"
uv run --locked python ../scripts/copy_shared.py
uv run --locked python ../scripts/render_services.py
uv run --locked python ../scripts/render_docs.py
uv run --locked ansible-playbook render_reference.yml
