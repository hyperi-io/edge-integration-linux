# Contributing

Issues and pull requests are welcome at https://github.com/hyperi-io/edge-integration-linux. The last section of this file, [Context](#context), is how to work in the repo without breaking it, so read it before your first change.

## Reporting a problem

Open an issue with the distro and release of the host, the `rsyslogd -v` and `ausearch -v` versions, the variables you set, and the failing task's output. For a ruleset problem, add the key involved and what you ran to trigger it.

## Sending a change

1. Branch from `main`.
2. Run the lint and the harness ([commands](#commands-that-test-a-change)). For a ruleset change, run the kernel tests in a disposable VM too.
3. Write the commit subject as a Conventional Commit: `fix: ...` for a fix, `feat: ...` for a capability a user could not use before, `docs: ...` for docs.
4. Open a pull request against `main`. CI runs the lint, kernel and harness jobs on it, and `main` accepts the merge once lint, both kernel jobs and the current-distro harness pass.

A change to role behaviour updates the docs in the same pull request. Do not edit `CHANGELOG.md`: merging a `fix:` or `feat:` to `main` releases it, and semantic-release writes the changelog entry from the commit, tags the release and attaches the tarball and the collection.

## Context

### What this is

One Ansible role, `ansible/roles/hyperi_linux`, and the tests around it. It installs and configures auditd and rsyslog on Linux hosts, renders an audit ruleset per host from a Jinja template, and points rsyslog at a syslog receiver. It is not a receiver, an audisp plugin or an agent. The receiver is separate software and nothing of ours stays running on the host. The TLS check (off by default) runs each hour and exits ([what runs on the host](docs/tls-check.md#what-runs-on-the-host)).

### Where things live

| Path | Holds |
|---|---|
| `ansible/` | The collection `hyperi.linux`, all a site needs. `playbooks/fleet.yml` is the play. |
| `ansible/roles/hyperi_linux/defaults/main.yml` | The role's settings and their defaults. |
| `ansible/roles/hyperi_linux/vars/main.yml` | The directories the ruleset watches. |
| `ansible/roles/hyperi_linux/tasks/main.yml` | Runs `deploy.yml`, or `remove.yml` where `hyperi_linux_state` is `absent`. |
| `ansible/roles/hyperi_linux/tasks/deploy.yml` | Task order: `validate`, `packages_before`, `install`, `record`, `tls_check` where it's on, `packages_after`, `keep`, `rsyslog`, `auditd`, `selinux`, `merge`, `services` (which includes `restart`), `verify`, `boot_audit`, then `tls_check_off` where it's off. `putback` runs when one from `rsyslog` to `verify` fails. |
| `ansible/roles/hyperi_linux/templates/hyperi-audit.rules.j2` | The ruleset. Its header explains lineage, layers, cost and order. |
| `ansible/roles/hyperi_linux/templates/99-hyperi-rsyslog.j2` | The forwarder. |
| `ansible/roles/hyperi_linux/templates/rsyslog_read_audit_logs.te.j2` | The SELinux policy that lets rsyslog read the audit log. |
| `ansible/roles/hyperi_linux/files/hyperi_tls/` | The TLS check that runs on the host: a reader and a judge, standard library alone, for python3 3.6 and later. |
| `shared/` | Files copied from hyperi-agent and never edited here. `compliance/` has the TLS profiles, schemas and cases. `rules/labels/` has the ATT&CK techniques for each audit key, and `rules/profiles/` the levels, overlays, services and what each should see. `pin.json` has each file's hash. `shared-files.yml` opens a pull request for a new release. |
| `test/` | The Docker harness, the kernel tests and `render.yml` ([test/README.md](https://github.com/hyperi-io/edge-integration-linux/blob/main/test/README.md)). |
| `test/lab/` | Throwaway VMs with a kernel of their own, the syscall benchmark and the rule-order probes. |
| `scripts/regenerate-shared.sh` | Writes `rules/`, the role's service list, `docs/coverage.md` and the overlay table in `docs/configuration.md`. It reads the template, `shared/`, `scripts/profile-exceptions.yml`, `scripts/coverage-intro.md` and `docs/data/coverage.json`. `scripts/copy_shared.py` copies some of `shared/` into `ansible/`, so change those in hyperi-agent. |
| `scripts/profile-exceptions.yml` | Where this role differs from the shared profile lists, and why. |
| `build-tarball.sh` | Builds `edge-integration-linux-<git describe>.tar.gz` and the collection's tarball from `HEAD`. `.gitattributes` keeps development files out of it. |
| `.github/workflows/test-harness.yml` | CI: the lint, kernel and harness jobs. |

### Commands that test a change

Lint, the same tools as CI's lint job, from the repo root:

```sh
(cd test && uv sync --locked --group lint)
env ANSIBLE_COLLECTIONS_PATH="$PWD/test" test/.venv/bin/ansible-lint
(cd test && .venv/bin/ruff format --check . ../ansible ../scripts)
(cd test && .venv/bin/ruff check . ../ansible ../scripts)
(cd test && .venv/bin/ty check . ../ansible ../scripts)
(cd test && uv run --locked --group lint pytest --ignore=test_forwarding.py --ignore=test_host.py --ignore=test_removal.py --ignore=test_compliance.py --ignore=test_transports.py --ignore=test_profiles.py --ignore=test_cloud.py)
uv run shared/scripts/shared_files.py check shared/pin.json
uv run shared/scripts/settings.py --check settings-own.json
uv run shared/scripts/triggers.py test/triggers.json
test/.venv/bin/shellcheck build-tarball.sh scripts/*.sh test/run.sh test/lab/*.sh test/triggers/*.sh ansible/roles/hyperi_linux/files/*.sh
test/.venv/bin/hadolint test/images/Dockerfile.* test/receiver/Dockerfile test/lab/Dockerfile*
test/.venv/bin/actionlint
```

The harness needs Docker and `uv`. It converges the role into a container per distro and checks a seeded audit line reaches a test receiver once:

```sh
test/run.sh -m 'not eol'
```

A passing harness says the config is written and forwards. It never loads a rule, because containers share the host's kernel audit, so it cannot tell you a rule loads or fires. The kernel tests do that, and they load and flush rules in the kernel they run on, so run them in a disposable VM only:

```sh
cd test && env HYPERI_AUDIT_KERNEL_TESTS=1 uv run --locked pytest -m kernel test_kernel.py
```

CI runs them on a GitHub-hosted runner. To read the ruleset a level renders on your machine, `cd test && ansible-playbook -i localhost, render.yml -K -e '{"rulesets": [{"out": "/tmp/medium.rules", "profiles": ["medium"], "containers": false, "labels": false}], "lsm": "apparmor"}'`. Set `lsm` to `selinux` where SELinux is on. Without it the rules that go by a container's label are left out.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Rename, remove or add a key on an existing rule | Leave its keys alone. An ATT&CK id changes in hyperi-agent's list | Keys are the output contract. Searches, alerts and SigmaHQ rules match them literally, and a second key turns both into one hex string. |
| Put a `never` rule below the `always` rule it should silence | Put it above | The first matching rule in load order decides, file watches included. |
| Move the execution rules below the excludes | Keep them at the top | An exclude above them hides a root exec. |
| Scope a session exclude with `auid>=1000` alone | Add `auid!=unset` | Unset is 4294967295, which is over 1000, so the exclude would match every daemon. |
| Write a directory watch as `-w dir/` | Use the `wdir()` macro and add the path to `vars/main.yml` | `-w` costs every syscall, and the render fails on a path missing from that list. |
| Turn `-i` into an auditd version check | Leave `-i` first | It skips what the running kernel does not know, which a version check cannot see. |
| Add an `auditd.conf` value without a version gate | Gate it on `hyperi_linux_auditd_version` | An unknown value stops auditd starting. |
| Trust a passing harness for a ruleset change | Run `test_kernel.py` in a VM | No container loads a rule. |
| Run `test_kernel.py`, `test_deploy.py` or `test_arrival.py` on your workstation | Run it in a VM or let CI run it | The first flushes your kernel's audit rules. The others apply the whole role to your machine and lock the rules until reboot. |

### Where this sits

- Outbound to EdgeStream Hub, HyperI's syslog receiver: the role sends to its syslog listeners, UDP, TCP and TLS, so a transport change here has to match what EdgeStream Hub accepts. RELP waits on EdgeStream Hub adding RELP ingest ([issue #2](https://github.com/hyperi-io/edge-integration-linux/issues/2)).
- Outbound to `hyperi-io/renovate-config`: `renovate.json` extends its preset, so its rules decide how harness dependencies get updated.
- Outbound to hyperi-ci's runner variables: `HYPERCI_RUNNERS` is a JSON map that picks the runner for `lint`, `harness` and the release job. The release job needs it, and so do the other two in a private repo. In a public repo or on a fork's pull request those two fall back to a GitHub-hosted runner. `HYPERCI_DOCKERHUB_MIRROR` can be unset.
- Inbound: deployments take the collection from a release or a clone, and no repo builds on it in code.
