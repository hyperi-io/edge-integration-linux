# Tests

Docker test harness for the hyperi_linux Ansible role.

Two suites test the role, because no single environment can. The Docker harness converges the role on every distro in the matrix and proves the forwarding path, but containers share the host's kernel audit and cannot load a rule. The kernel tests load every rendered ruleset into a disposable VM's kernel, fire the detections and deploy the role to that VM.

## The Docker harness

It needs Docker and [`uv`](https://docs.astral.sh/uv/). `run.sh` syncs the locked Python environment, installs the Ansible collections into `test/collections`, and passes its arguments to pytest:

```sh
./run.sh                      # every distro in matrix.yml
./run.sh -m 'not eol'         # current distros only
./run.sh -k rocky             # a subset
./run.sh 'test_forwarding.py::test_audit_forwarding[ubuntu-24.04]'
```

One rsyslog receiver container runs for the whole session and listens on TCP 12201 and 12205, TLS 6514, RELP 20514 and RELP over TLS 20515, which takes the client certificate in its image alone. Each distro is baked into an image with `python3`, rsyslog and audit installed, started idle, converged over `docker exec` with `hyperi_linux_start_services: false`, checked and removed. Distros run one at a time, so the receiver's log stays unambiguous.

| File | Checks |
|---|---|
| `test_forwarding.py` | On every distro: the `medium` ruleset lands and ends in `-e 2`, the forwarder names the receiver and port 12201, `rsyslogd -N1` is clean, and a seeded `audit.log` line reaches the receiver exactly once. A tag with a newline or a NUL in it gives one line, and no line logged on the host arrives under a tag the role reserves. The forwarder sets a work directory on SUSE alone. |
| | Each distro but Oracle Linux 7, Amazon Linux 2 and Ubuntu 18.04 then runs the TLS check on its own `/usr/bin/python3`: all shared cases give the right records, two scans reach the receiver and a program another account can write is rejected. |
| | On Ubuntu 24.04: `$LocalHostIPIF` in a drop-in stops the run. A forward template the host sets leaves the tags of the audit stream and the TLS records alone, a line sent over loopback stays when the audit tag is its tag or its host name, a host named `hyperi-auditd01` still gets through, and one relayed for another host passes. |
| | On Rocky 9: a line sent through journald stays when its identifier is the audit tag, or is blank and its text starts with the tag. |
| `test_host.py` | On Leap 16.1: a work directory the host sets has to exist, and is kept. |
| | On Rocky 9, Amazon Linux 2027 and Leap 16.1: the SELinux policy builds without `selinux-policy-devel`, loads once for each version of it, and both ports are labelled. A dry run reaches the end, with the policy tools and without them. |
| | On Leap 16.1: the condition in the drop-in for `audit-rules.service` fails only when a stub `auditctl` says the kernel is locked. |
| | On Rocky 8 and 9 with the real `grubby`, and on Debian 13 with stand-ins for `update-grub` and `grub2-mkconfig`: `audit=1` lands on every kernel of the system and no other, each option the site had stays, a dry run changes nothing and a removal puts each file back. An `audit=` of the site's own, a tool that fails, a later file that sets the line again, a container and a Proxmox host each leave the boot line alone. A boot loader swapped since is told. |
| `test_fleet.py` | The fleet play over ten local hosts and no container, with the role's own `main.yml` and stand-ins for its settings check and deploy: the batches go in the inventory's order, and a host that fails, drops out or gives no facts stops the run past the percentage and not before. The others of its batch finish. Hosts in no group keep the variables set for them, and a run no host answers names them all. A host with a group's name, or a comma in its own, stops the run. |
| `test_removal.py` | On Oracle Linux 7, Debian 13, Rocky 9 and Leap 16.1: a removal leaves each file of the host's own as it was, names the files of unsent records and changes nothing the second time. A purge after it deletes those files and keeps the host's audit log. |
| | On Ubuntu 26.04, Rocky 9 and Leap 16.1 with no auditd or rsyslog: a removal takes off every package, account and file the role brought bar Rocky's signing key, and the audit log goes only with a purge. |
| `test_compliance.py` | On one current distro: the TLS check is off by default and a site's own `/etc/hyperi-tls` stays, `--check` reaches the end, a site profile installs and a wrong one fails the deploy (`--check` too) and leaves the one before. Turning the check or forwarding off removes it, and turning the check off also removes one that stopped part way. |
| `test_tls_judge.py`, `test_tls_check.py` | The TLS judge and reader as plain functions, with no container. `.gitattributes` must not keep a file the role installs for them out of the release's tarball. |
| `test_settings.py` | A bad setting stops the run, an arrival check that isn't a list of tasks does too, the groups' profile lists join as hyperi-agent's cases say, a removal needs no settings and the argument specs match the defaults. |
| `test_profiles.py` | On one current distro: each level deploys the keys it should and none it should not, and an overlay with no service on the host adds none. The fleet play leaves out a host that doesn't answer, and changes nothing when one host has a bad setting. A host that reports RHEL 6 or a rebuild of it stops the run before any change, and one with rsyslog below 7 before any config is written. |
| `test_filters.py` | The role's filter plugins as plain functions, with no container: which directories the path rules need, how the rules are fitted to the host's system calls and programs, which rules a host can't hold, and each key's name. It also runs the command that looks for the host's own work directory, and the one that looks for `$LocalHostIPIF` set too late. A key that logs needs a row in `shared/rules/labels/linux.json` and each audit key's row needs a rule. `.github/workflows/shared-files.yml` has to equal its pinned copy. |
| `test_transports.py` | On Debian 13, Ubuntu 24.04, Rocky 9 and Leap 16.1: each of `relp`, `relp-tls` and `tls` installs its package and passes `rsyslogd -N1`. Amazon Linux 2023 and 2027 do the same for `tls` with the OpenSSL driver, and stop the run on `relp`. `relp` is also delivered through the receiver's `imrelp` listener. |
| `test_cloud.py` | On one current distro, with each cloud service faked: the config names Azure's and Google's agents for the audit stream and a CloudWatch Logs endpoint for both, and a host with none stops. A copy is delivered to a stand-in agent beside the receiver. Rocky 8 (with the pinned Ansible) and Amazon Linux 2023 find the endpoint and Google's agent, and get a copy beside a TLS receiver. No line goes to a real service. |

The harness doesn't cover these, and a passing run says nothing about them:

- No rule is loaded, so nothing here shows a rule loads or fires. The kernel tests cover that.
- The service tasks never run, because the containers have no init. `test_deploy.py` covers restarts and the locked-kernel path on Ubuntu alone, and forces neither a stale rules file nor two loads at once. No CI job runs SUSE's `update-bootloader` or boots with the changed line, restarts SUSE's journal, or auditd through the `RefuseManualStop` drop-in on EL, where the unit needs it, or waits for `augenrules.service` on SUSE 15.
- auditd never starts, so nothing here shows auditd accepts the `auditd.conf` the role wrote. `test_deploy.py` starts it with that file on Ubuntu alone.
- No container enforces SELinux. The policy module is built and loaded on Rocky 9, Amazon Linux 2027 and Leap 16.1, and nothing here shows rsyslog reads the audit log under it.
- In the Docker harness `relp-tls`, and `tls` with `hyperi_receiver_tls_verify: false`, stop at config validity, and `tls` with the certificate checked is delivered. `test_arrival.py` delivers `relp-tls` with a client certificate, on Ubuntu alone. `rsyslogd -N1` fails a test on an error, and its warnings pass.
- Only the distros in the `test_transports.py` and `test_cloud.py` rows get a TLS or RELP module. On the others a wrong module name would pass.
- On EL journald takes local logs. One test runs it, on Rocky 9, and the other tag checks there go through a socket the test adds. No line is sent over `::1`.

`matrix.yml` lists each distro. `family` (`el`, `deb` or `suse`) picks the bake Dockerfile in `images/`. `eol` marks the best-effort bucket, which converges with the pinned Ansible from [deploying to legacy targets](../docs/deploying-to-legacy-targets.md). `optional` puts a release in the same job with the current Ansible, and `legacy` gives a supported one the pinned Ansible. `python` points Ansible at another interpreter. Set `HYPERCI_DOCKERHUB_MIRROR` to pull Docker Hub images through a mirror.

## The kernel tests

`test_kernel.py` loads audit rules into the kernel it runs on, through `sudo`, and flushes them after. It skips unless `HYPERI_AUDIT_KERNEL_TESTS=1`, and belongs in a disposable VM with auditd running:

```sh
env HYPERI_AUDIT_KERNEL_TESTS=1 uv run --locked pytest -m kernel test_kernel.py
```

It renders each level, each overlay and all of them at once with `render.yml` and loads each file. A rejection fails the test unless the host has no such path, no SELinux or hasn't loaded the AppArmor profile the rule names. It then fires each trigger the host can run, from `triggers.json` and `DETECTIONS`, at each level and with every profile on, as the account and login uid it names, and checks each key logs where it should and stays silent where it should not. Last, it runs `lab/semantics.sh` and checks the kernel decides rule order the way the template assumes.

`test_deploy.py` runs the fleet play on the machine it runs on, services included. Run it after `test_kernel.py`, in a disposable Ubuntu VM with passwordless `sudo`, nginx and PostgreSQL. Its last test removes the role, and the kernel audit stays locked until reboot:

```sh
env HYPERI_AUDIT_DEPLOY_TESTS=1 uv run --locked pytest -m kernel test_deploy.py
```

A first deploy has to load and lock every rule the host can load, and restart rsyslog and auditd. A repeat deploy has to restart nothing. After a hand edit to `auditd.conf`, a deploy has to put the value back and restart auditd on the locked kernel. A host with `-a task,never` has to lose it and record an event, and a site file with that rule has to stop the deploy.

With the TLS check on, the deploy has to run the check and leave an hourly timer, and the unit has to run in its sandbox. Rotation loses no record and `systemd-tmpfiles` puts back a lost records file. `syslog` and `nobody` can't write the records, no account can put a link in the file's place and a line logged under the tag never arrives. The check stays quiet beside hyperi-agent, and turning it off removes it.

`test_arrival.py` comes last, with the same setting, and needs Docker. It makes real events on the machine it runs on and checks each one arrives, at a dfe-receiver over `tcp` and at an rsyslog over all four transports. After an outage, on `tcp` to dfe-receiver and `relp` to rsyslog, one can arrive twice. Otherwise an audit record or a numbered line that arrives twice fails.

## CI

`.github/workflows/test-harness.yml` runs on every pull request and every push to `main`:

| Job | Runs |
|---|---|
| `lint` | `ansible-lint` (production profile), `ruff`, `ty`, `shellcheck`, `hadolint`, `actionlint`, every test file that starts no container, the hash of each file `shared/pin.json` lists, the shared settings and trigger checks, a build of the release's files, a check that `scripts/regenerate-shared.sh` changes nothing, and a load of the release tools (`.github/release/check.mjs`) |
| `kernel` | `test_kernel.py`, `test_deploy.py`, then `test_arrival.py` on GitHub-hosted Ubuntu runners (disposable VMs) |
| `harness (forwarding)`, `(host)`, `(removal)`, `(compliance)`, `(transports)`, `(profiles)`, `(cloud)` | `./run.sh -m 'not eol'` on that one file |
| `harness (current)` | That every `harness` job above passed, required |
| `harness (eol)` | `./run.sh -m eol`, best-effort and allowed to fail |

`lint` and `harness` take their runner from the org variable `HYPERCI_RUNNERS`. They use its `public` entry when the repo is public or the pull request comes from a fork, and `private` otherwise.

## The lab

`lab/` boots throwaway VMs for work the kernel job cannot do: other kernels, syscall benchmarks and rule-order probes. [lab/README.md](lab/README.md) has the commands.
