#!/usr/bin/env bash
# Build two files from HEAD: the deploy tarball, edge-integration-linux-<version>.tar.gz,
# and the Ansible collection, hyperi-linux-<version>.tar.gz.
#
# git archive ships tracked files only, so untracked inventories, caches and
# agent files cannot reach a customer, and .gitattributes export-ignore drops
# the tracked development files. Uncommitted changes are not included.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# The newest tag, else the short commit SHA, else a dev version outside git.
VERSION="$(git describe --tags --always 2>/dev/null || true)"
if [[ -z "${VERSION}" ]]; then
    VERSION="0.0.0-dev"
fi

NAME="edge-integration-linux-${VERSION}"

# A collection takes a semantic version alone, so an untagged build is 0.0.0.
NUMBER="${VERSION#v}"
if [[ ! "${NUMBER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    NUMBER="0.0.0"
fi
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
git archive --prefix="${NAME}/" HEAD | tar -x -C "${WORK}"
git show HEAD:ansible/galaxy.yml | sed "s/^version: .*/version: ${NUMBER}/" > "${WORK}/${NAME}/ansible/galaxy.yml"
tar -czf "./${NAME}.tar.gz" --owner=0 --group=0 -C "${WORK}" "${NAME}"

(cd "${WORK}/${NAME}" && mv LICENSE LICENSES NOTICE ansible/)
uv run --locked --project test ansible-galaxy collection build "${WORK}/${NAME}/ansible" --output-path . --force > /dev/null

echo "Built ./${NAME}.tar.gz and ./hyperi-linux-${NUMBER}.tar.gz" >&2
