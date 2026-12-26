# Tests

Docker test harness for the hyperi_audit Ansible role.

Two suites test the role, because no single environment can. The Docker harness converges the role on every distro in the matrix and proves the forwarding path, but containers share the host's kernel audit and cannot load a rule. The kernel tests load every rendered ruleset into a disposable VM's kernel, fire the detections and deploy the role to that VM.

## The Docker harness

It needs Docker and [`uv`](https://docs.astral.sh/uv/). `run.sh` syncs the locked Python environment, installs the Ansible collections into `test/collections`, and passes its arguments to pytest:

```sh
./run.sh                      # every distro in matrix.yml
./run.sh -m 'not eol'         # current distros only
./run.sh -k rocky             # a subset
./run.sh 'test_forwarding.py::test_audit_forwarding[ubuntu-24.04]'
```

One rsyslog receiver container runs for the whole session and listens on TCP 12201 and 12205 and RELP 20514. Each distro is baked into an image with `python3`, rsyslog and audit installed, started idle, converged over `docker exec` with `hyperi_audit_start_services: false`, checked and removed. Distros run one at a time, so the receiver's log stays unambiguous.

| File | Checks |
|---|---|
| `test_forwarding.py` | On every distro: the `medium` ruleset lands and ends in `-e 2`, the forwarder names the receiver and port 12201, `rsyslogd -N1` is clean, and a seeded `audit.log` line reaches the receiver exactly once. The forwarder sets a work directory on SUSE and el6 alone. |
| | Each current distro and Ubuntu 20.04 then runs the TLS check on its own `/usr/bin/python3`: all shared cases give the right records, two scans reach the receiver and a program another account can write is rejected. Off EL a forged record doesn't reach the receiver. |
| `test_host.py` | On Leap 16.1: a work directory the host sets has to exist, and is kept. |
| | On Rocky 9 and Leap 16.1: the SELinux policy builds without `selinux-policy-devel`, loads once for each version of it, and both ports are labelled. A dry run reaches the end, with the policy tools and without them. |
| | On Leap 16.1: the condition in the drop-in for `audit-rules.service` fails only when a stub `auditctl` says the kernel is locked. |
| `test_compliance.py` | On one current distro: the TLS check is off by default and a site's own `/etc/hyperi-tls` stays, `--check` reaches the end, a site profile installs, a wrong one fails the deploy and leaves the one before, and turning the check off removes it, part-installed or whole. |
| `test_tls_judge.py`, `test_tls_check.py` | The TLS judge and reader as plain functions, with no container. |
| `test_profiles.py` | On one current distro: each level and overlay deploys the keys it should and none it should not, `collector_address` still names the receiver, and each bad input in `INVALID` fails with the right message. |
| `test_filters.py` | The role's filter plugins as plain functions, with no container: which directories the path rules need, how the rules are fitted to the host's system calls and programs, which rules a host can't hold, and each key's name. It also runs the command that looks for the host's own work directory. `audit-keys.txt` has every key a release has used, and one that goes missing fails. |
| `test_attack.py` | No container: each ATT&CK id in the template is current, or retired with a successor. It lists the retired ones. To update `attack/`, copy the folder unchanged from [hyperi-agent](https://github.com/hyperi-io/hyperi-agent/tree/main/attack). |
| `test_transports.py` | On Debian 13, Ubuntu 24.04, Rocky 9 and Leap 16.1: each of `relp`, `relp-tls` and `syslog-tls` installs its package and passes `rsyslogd -N1`. `relp` is also delivered through the receiver's `imrelp` listener. |

The harness doesn't cover these, and a passing run says nothing about them:

- No rule is loaded, so nothing here shows a rule loads or fires. The kernel tests cover that.
- The service tasks never run, because the containers have no init. `test_deploy.py` covers restarts and the locked-kernel path on Ubuntu alone, and forces neither a stale rules file nor two loads at once. No CI job restarts auditd through the `RefuseManualStop` drop-in on EL, where the unit needs it, or runs `audit-rules.service` with its drop-in.
- auditd never starts, so nothing here shows auditd accepts the `auditd.conf` the role wrote. `test_deploy.py` starts it with that file on Ubuntu alone.
- No container enforces SELinux. The policy module is built and loaded on Rocky 9 and Leap 16.1, and nothing here shows rsyslog reads the audit log under it.
- `anon` and `relp-tls` stop at config validity. `syslog-tls` in `server` mode is delivered.
- On EL 7 and later journald takes local logs, and the containers run none. The checks that a tag can't start a second line and that a TLS record can't be forged skip those distros.

`matrix.yml` lists each distro: `family` (`el`, `deb` or `suse`) picks the bake Dockerfile in `images/`, `eol` marks the best-effort bucket, which converges with the pinned legacy Ansible from [deploying to legacy targets](../docs/deploying-to-legacy-targets.md), `platform: linux/amd64` skips an image on an arm64 host, and `python` points Ansible at another interpreter. Set `HYPERCI_DOCKERHUB_MIRROR` to pull Docker Hub images through a mirror.

## The kernel tests

`test_kernel.py` loads audit rules into the kernel it runs on, through `sudo`, and flushes them after. It skips unless `HYPERI_AUDIT_KERNEL_TESTS=1`, and belongs in a disposable VM with auditd running:

```sh
env HYPERI_AUDIT_KERNEL_TESTS=1 uv run --locked pytest -m kernel test_kernel.py
```

It renders six level and overlay combinations with `render.yml` and loads each rule on its own. A rejection fails the test unless the host lacks what the rule names: a missing path, no SELinux, or a syscall newer than its `auditctl`. It then fires each trigger in `DETECTIONS` at each level, as the login user with a login uid set, and checks each key logs where it should and stays silent where it should not. Last, it runs `lab/semantics.sh` and checks the kernel decides rule order the way the template assumes.

`test_deploy.py` applies `site.yml` to the machine it runs on, services included. Run it after `test_kernel.py`, in a disposable Ubuntu VM with passwordless `sudo`. It leaves the role installed, forwarding to `127.0.0.1`, and the kernel audit locked until reboot:

```sh
env HYPERI_AUDIT_DEPLOY_TESTS=1 uv run --locked pytest -m kernel test_deploy.py
```

A first deploy has to load and lock every rule the host can load, and restart rsyslog and auditd. A repeat deploy has to restart nothing. After a hand edit to `auditd.conf`, a deploy has to put the value back and restart auditd on the locked kernel. With the TLS check on, it checks the deploy runs the check and leaves an hourly timer, the unit runs in its sandbox, rotation loses no record and a boot recreates a lost records file. No other account can change or forge a record, the check's own account can't put a link in the file's place and the check stays quiet beside hyperi-agent. Last, it turns the check off.

## CI

`.github/workflows/test-harness.yml` runs on every pull request and every push to `main`:

| Job | Runs |
|---|---|
| `lint` | `ansible-lint` (production profile), `ruff`, `ty`, `shellcheck`, `hadolint`, `actionlint`, every test file that starts no container, and a load of the release tools (`.github/release/check.mjs`) |
| `kernel` | `test_kernel.py` then `test_deploy.py` on GitHub-hosted Ubuntu runners (disposable VMs) |
| `harness (forwarding)`, `(host)`, `(compliance)`, `(transports)`, `(profiles)` | `./run.sh -m 'not eol'` on that one file |
| `harness (current)` | That every `harness` job above passed, required |
| `harness (eol)` | `./run.sh -m eol`, best-effort and allowed to fail |

`lint` and `harness` take their runner from the org variable `HYPERCI_RUNNERS`. They use its `public` entry when the repo is public or the pull request comes from a fork, and `private` otherwise.

## The lab

`lab/` boots throwaway VMs for work the kernel job cannot do: other kernels, syscall benchmarks and rule-order probes. [lab/README.md](lab/README.md) has the commands.
