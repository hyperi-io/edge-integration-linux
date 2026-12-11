# Contributing

This guide covers this repository, which is licensed Apache-2.0 or MIT as its LICENSE file says.

Issues and pull requests are welcome at https://github.com/hyperi-io/edge-integration-linux. The last section of this file, [Context](#context), is how to work in the repo without breaking it, so read it before your first change.

## Issues

- Pick the form that fits: bug report, feature request or task. A maintainer triages it, so leave labels alone.
- Search open and closed issues first. Add to an existing one rather than opening a duplicate.
- Security problems never go in a public issue. Follow the [security policy](https://github.com/hyperi-io/.github/blob/main/.github/SECURITY.md).

## Pull requests

1. Open or find the issue first. One issue, one pull request. No drive-by changes alongside it.
2. Fork and branch from `main`. Members of the organisation branch in the repository itself.
3. Name the issue it fixes, as in `Fixes #NNN`.
4. Title it as a Conventional Commit, such as `fix: handle an empty config file`. A squash merge uses the title as the commit subject.
5. The type sets the release. `fix:` ships a patch and `feat:` a minor, and most changes are `fix:`. Leave versions, tags and the changelog alone, because CI writes them.
6. Don't add a dependency unless the issue asked for one.
7. Run the repository's own checks before you push. Repositories with a `.hyperi-ci.yaml` use `hyperi-ci check`. Read the workflow files too, as some repos add their own steps.

In repositories that use hyperi-ci, pull requests from forks skip CI and every check reads as passed. A maintainer runs the full checks before merging.

## Tests

Change the fewest tests that prove the fix, in this order.

1. Run the existing tests and find the one that should have caught it.
2. Amend that test, or add a case to its table.
3. Write a new test only when nothing existing covers the behaviour.

Test the failure cases, not only the happy path: bad input, empty input, the boundary. Test data is made up or scrubbed. No real hostnames, addresses, tokens, customer names or log lines.

## Using AI tools

You can use AI tools here. Most of us do. But a person opens the issue or pull request, and that person answers for every line of it. So leave AI attribution out: no co-author trailer and no tool named in the change. An agent never files, comments or pushes on its own.

Agents get the cause wrong far more often than they get the code wrong. They see a symptom, find something nearby that looks guilty, and fix that. So whether you are a person or an agent, the rules below are the same.

**Reproduce a bug first.** Run it on the latest release or `main`, and write down the version or commit you ran. If you can't reproduce it, say so.

**Write the root cause out step by step.** From the input to the wrong output, one step a line, each pointing at a file and line or a command you ran. "Probably a race in X" is a guess, not a cause.

**Keep facts and guesses apart.** Facts are things you ran or read, with the output. Guesses are labelled as guesses, with how confident you are and what result would prove them wrong.

**Review your own change before anyone else sees it.** Assume it is wrong. Re-read the diff and every caller of every function you changed, then run the checks again. With an agent, start a fresh session for this, so it isn't marking its own homework.

**Don't push straight away.** Open the pull request only once the cause is written out, the checks pass and the review is done. A draft pull request is fine for asking a question.

Pull requests that skip these get closed without review. Not personal. Reviewer time is the scarce part.

## Licence

Your contribution is licensed under this repository's LICENSE, the same terms everyone receives it under. Section D.6 of GitHub's Terms of Service says so for any licence, and section 5 of the Apache License 2.0 says it again for an Apache repository. There is no sign-off and no contributor agreement to sign.

## Reporting a problem

Open an issue with the distro and release of the host, the `rsyslogd -v` and `auditctl -v` versions, the variables you set, and the failing task's output. For a ruleset problem, add the key involved and what you ran to trigger it.

## Sending a change

1. Branch from `main`.
2. Run the lint and the harness ([commands](#commands-that-test-a-change)). For a ruleset change, run the kernel tests in a disposable VM too.
3. Write the commit subject as a Conventional Commit: `fix: ...` for a fix, `feat: ...` for a capability a user could not use before, `docs: ...` for docs.
4. Open a pull request against `main`. CI runs the lint, kernel and harness jobs on it, and `main` accepts the merge once lint, both kernel jobs and the current-distro harness pass.

A change to role behaviour updates the docs in the same pull request. Do not edit `CHANGELOG.md`: merging a `fix:` or `feat:` to `main` releases it, and semantic-release writes the changelog entry from the commit, tags the release and attaches the tarball.

## Context

### What this is

One Ansible role, `roles/hyperi_audit`, and the tests around it. It installs and configures auditd and rsyslog on Linux hosts, renders an audit ruleset per host from a Jinja template, and points rsyslog at a syslog receiver. It is not a receiver, not an audisp plugin and not an agent: nothing of it runs on the host once the play ends, and the receiver is someone else's software.

### Where things live

| Path | Holds |
|---|---|
| `site.yml` | The play: every host in the inventory gets the role. |
| `roles/hyperi_audit/defaults/main.yml` | Every public variable and its default. |
| `roles/hyperi_audit/vars/main.yml` | The directories the ruleset watches. |
| `roles/hyperi_audit/tasks/main.yml` | Task order: `validate`, `install`, `rsyslog`, `auditd`, `selinux`, `services`, which includes `restart`. |
| `roles/hyperi_audit/templates/hyperi-audit.rules.j2` | The ruleset. Its header explains lineage, layers, cost and order. |
| `roles/hyperi_audit/templates/99-hyperi-rsyslog.j2`, `99-hyperi-rsyslog-legacy.j2` | The forwarder, for rsyslog 7 and later and for older rsyslog. |
| `roles/hyperi_audit/files/rsyslog_read_audit_logs.te` | The SELinux policy that lets rsyslog read the audit log. |
| `environments/example` | The inventory template. |
| `test/` | The Docker harness, the kernel tests and `render.yml` ([test/README.md](test/README.md)). |
| `test/lab/` | Throwaway VMs with a kernel of their own, the syscall benchmark and the rule-order probes. |
| `build-tarball.sh` | Builds `edge-integration-linux-<git describe>.tar.gz` from `HEAD`. `.gitattributes` keeps development files out of it. |
| `.github/workflows/test-harness.yml` | CI: the lint, kernel and harness jobs. |

### Commands that test a change

Lint, the same tools as CI's lint job, from the repo root:

```sh
(cd test && uv sync --locked --group lint)
test/.venv/bin/ansible-lint
(cd test && .venv/bin/ruff format --check . && .venv/bin/ruff check . && .venv/bin/ty check)
test/.venv/bin/shellcheck build-tarball.sh test/run.sh test/lab/*.sh
test/.venv/bin/hadolint test/images/Dockerfile.* test/receiver/Dockerfile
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

CI runs them on a GitHub-hosted runner. To read the ruleset a level renders on your machine, `cd test && ansible-playbook -i localhost, render.yml -K -e '{"out": "/tmp/medium.rules", "level": "medium"}'`.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Add a syscall to an existing `-S` list | Give it a line to itself | An unknown syscall makes `auditctl` drop the whole rule, and `-i` hides it. |
| Rename or remove a key | Add a key and keep the old one | Keys are the output contract. Searches, alerts and SigmaHQ rules match them literally. |
| Put a `never` rule below the `always` rule it should silence | Put it above | The first matching rule in load order decides, file watches included. |
| Move the execution rules below the excludes | Keep them at the top | An exclude above them hides a root exec. |
| Scope a session exclude with `auid>=1000` alone | Add `auid!=unset` | Unset is 4294967295, which is over 1000, so the exclude would match every daemon. |
| Write a directory watch as `-w dir/` | Use the `wdir()` macro and add the path to `vars/main.yml` | `-w` costs every syscall, and the render fails on a path missing from that list. |
| Turn `-i` into an auditd version check | Leave `-i` first | It skips what the running kernel does not know, which a version check cannot see. |
| Add an `auditd.conf` value without a version gate | Gate it on `hyperi_audit_auditd_version` | An unknown value stops auditd starting. |
| Trust a passing harness for a ruleset change | Run `test_kernel.py` in a VM | No container loads a rule. |
| Run `test_kernel.py` on your workstation | Run it in a VM or let CI run it | It runs `auditctl -D` through `sudo` on the kernel under it. |

### Where this sits

- Outbound to EdgeStream Hub, HyperI's syslog receiver: the role sends to its syslog listeners, UDP, TCP and TLS, so a transport change here has to match what EdgeStream Hub accepts. RELP waits on EdgeStream Hub adding RELP ingest ([issue #2](https://github.com/hyperi-io/edge-integration-linux/issues/2)).
- Outbound to `hyperi-io/renovate-config`: `renovate.json` extends its preset, so its rules decide how harness dependencies get updated.
- Outbound to hyperi-ci's runner variables: the workflow reads `GH_RUNNER_MODE` and `HYPERCI_DOCKERHUB_MIRROR`, and runs on GitHub-hosted runners when they are unset.
- Inbound: deployments take the role from a clone or the release tarball, and no repo builds on it in code.
