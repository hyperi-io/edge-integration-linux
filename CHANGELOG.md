# Changelog

All notable changes to this project are recorded in this file. semantic-release writes each entry from the Conventional Commits merged since the release before it, and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.1.5](https://github.com/hyperi-io/edge-integration-linux/compare/v4.1.4...v4.1.5) (2027-01-02)

### Bug Fixes

* **ansible:** stop restarting a host's other services ([22d958d](https://github.com/hyperi-io/edge-integration-linux/commit/22d958da41ff9fe21bd42e15581daaed0a468ede))

## [4.1.4](https://github.com/hyperi-io/edge-integration-linux/compare/v4.1.3...v4.1.4) (2027-01-02)

### Bug Fixes

* **ansible:** align the endpoint role with the other three ([fe6aa0c](https://github.com/hyperi-io/edge-integration-linux/commit/fe6aa0cbc5ecaddfb5ad67e31daf76379cf7eea0))

## Endpoint alignment

hyperi-agent and the Linux, Windows and macOS integrations grew apart over years. Their settings, profiles and plays now have the same names. The old names do nothing, and Ansible doesn't warn about them. A bare `hyperi_profiles` stops the run.

| Before | Now |
|---|---|
| the role `hyperi_audit`, run from `site.yml` | the role `hyperi_linux` in the collection `hyperi.linux`, run with `hyperi.linux.fleet` |
| `environments/` | an inventory of your own, with each host in the group `linux` |
| `hyperi_audit_state` | `hyperi_linux_state`, and `hyperi_linux_purge` |
| `hyperi_audit_profiles`, `hyperi_profiles` | `hyperi_linux_profiles`, or `hyperi_profiles_<group>` for each group |
| `hyperi_audit_containers` | `hyperi_containers` |
| `hyperi_audit_attack_labels` | `hyperi_attack_labels` |
| `hyperi_audit_forward` | `hyperi_forward` |
| `hyperi_audit_receiver_address`, `collector_address` | `hyperi_receiver_address` |
| `hyperi_audit_port_audit`, `hyperi_audit_port_syslog` | `hyperi_receiver_port_audit`, `hyperi_receiver_port_syslog` |
| `hyperi_audit_transport`, with `syslog-tls` | `hyperi_receiver_transport`, with `tls` |
| `hyperi_audit_tls_mode` | `hyperi_receiver_tls_verify`, `true` by default. `anon` is `false`, `server` is `true` and `mutual` is `true` with both client files |
| `hyperi_audit_tls_ca_file` | `hyperi_receiver_tls_ca_file`, empty for the distro's own list |
| `hyperi_audit_tls_client_cert`, `hyperi_audit_tls_client_key` | `hyperi_receiver_tls_client_cert_file`, `hyperi_receiver_tls_client_key_file` |
| `hyperi_audit_tls_permitted_peer` | `hyperi_receiver_tls_server_name` |
| `hyperi_audit_compliance: true` | `tls-check` in the profiles |
| `hyperi_audit_compliance_profile` | `hyperi_tls_check_profile` |
| `TLS compliance` in the title and message of a TLS record | `TLS check`. `compliance.control` is as it was |
| a message on a host that boots without `audit=1` | the role puts it on the boot line where it can, for the next reboot. `hyperi_linux_boot_audit: false` adds nothing, and takes off what the role put there |
| `hyperi_audit_cloud_copy`, `_cloudwatch_address`, `_automation_users`, `_service_accounts`, `_service_folders`, `_secret_readers`, `_user_watch_max`, `_start_services` | the same names, starting `hyperi_linux_` |

## [4.1.3](https://github.com/hyperi-io/edge-integration-linux/compare/v4.1.2...v4.1.3) (2026-12-31)

### Bug Fixes

* **audit:** rebuild the audit levels and overlays ([dc3c04b](https://github.com/hyperi-io/edge-integration-linux/commit/dc3c04b00a159e5990d6a5c748252e2c87c5b898))

## [4.1.2](https://github.com/hyperi-io/edge-integration-linux/compare/v4.1.1...v4.1.2) (2026-12-29)

### Bug Fixes

* **audit:** send to cloud logs when no receiver is set ([4dbeebd](https://github.com/hyperi-io/edge-integration-linux/commit/4dbeebdbe734f7ac19903a2f6475320b72269584))

## [4.1.1](https://github.com/hyperi-io/edge-integration-linux/compare/v4.1.0...v4.1.1) (2026-12-28)

### Bug Fixes

* **audit:** take ATT&CK ids from the list hyperi-agent uses ([2d20656](https://github.com/hyperi-io/edge-integration-linux/commit/2d206561108cb2621fb389bef814a27d56abc2d5))

## [4.1.0](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.17...v4.1.0) (2026-12-28)

### Features

* **compliance:** report the TLS a host offers, off by default ([c63e36c](https://github.com/hyperi-io/edge-integration-linux/commit/c63e36c847a537e46b3765eb2923368b84f13eb8)), closes [#26](https://github.com/hyperi-io/edge-integration-linux/issues/26)

## [4.0.17](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.16...v4.0.17) (2026-12-27)

### Bug Fixes

* **audit:** support six more distro releases ([47cb9f4](https://github.com/hyperi-io/edge-integration-linux/commit/47cb9f443cb5a60768e59a0ab6d774697a4fcc3c))

## [4.0.16](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.15...v4.0.16) (2026-12-27)

### Bug Fixes

* **audit:** install the packages SLES, SUSE and EL 10 need ([c3a7d24](https://github.com/hyperi-io/edge-integration-linux/commit/c3a7d243e3c93d0ea397256215c7c868fbc0e95d))

## [4.0.15](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.14...v4.0.15) (2026-12-27)

### Bug Fixes

* **audit:** give the audit stream its own tag ([92352ad](https://github.com/hyperi-io/edge-integration-linux/commit/92352adaf4e00df592df9957ba59b8af61860430))

## [4.0.14](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.13...v4.0.14) (2026-12-27)

### Bug Fixes

* **security:** keep rsyslog's memory out of the syslog stream ([c44ba0c](https://github.com/hyperi-io/edge-integration-linux/commit/c44ba0c3988ca6b9fb193bb7531eba7fb8dab589))

## [4.0.13](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.12...v4.0.13) (2026-12-27)

### Bug Fixes

* **audit:** drop RHEL and CentOS 6 ([d1ead39](https://github.com/hyperi-io/edge-integration-linux/commit/d1ead3912a3ed74595a87345c68800058b08cf2e))

## [4.0.12](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.11...v4.0.12) (2026-12-27)

### Bug Fixes

* **audit:** make the rules fire on SUSE and Amazon Linux 2023 ([8ec8696](https://github.com/hyperi-io/edge-integration-linux/commit/8ec8696509d0a8624af98aa912302c0692cde2db))

## [4.0.11](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.10...v4.0.11) (2026-12-26)

### Bug Fixes

* **audit:** forward the whole audit log under SELinux ([1da1e17](https://github.com/hyperi-io/edge-integration-linux/commit/1da1e174b7afb087e2778d7997962a7ae23e1f83))

## [4.0.10](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.9...v4.0.10) (2026-12-26)

### Bug Fixes

* **rsyslog:** deploy to SUSE 16 and forward from it ([5a05a59](https://github.com/hyperi-io/edge-integration-linux/commit/5a05a59a7b965f8099739a2ad23b5497b4aee443))

## [4.0.9](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.8...v4.0.9) (2026-12-26)

### Bug Fixes

* **audit:** leave ATT&CK ids out of audit keys by default ([7971ecb](https://github.com/hyperi-io/edge-integration-linux/commit/7971ecb90c177bc60c524f1413f60e1f815252ed))

## [4.0.8](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.7...v4.0.8) (2026-12-25)

### Bug Fixes

* **audit:** finish the first deploy on Ubuntu 24.04 ([89f88dc](https://github.com/hyperi-io/edge-integration-linux/commit/89f88dc87cbc9c15d371a0575a38ed216d4afc71))

## [4.0.7](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.6...v4.0.7) (2026-12-25)

### Bug Fixes

* **security:** replace control characters in a forwarded syslog tag ([5be922c](https://github.com/hyperi-io/edge-integration-linux/commit/5be922c760f65916eabc61059afef8e1f7af78e7))

## [4.0.6](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.5...v4.0.6) (2026-12-10)

### Bug Fixes

* **ci:** select runners from the org map ([d1e0fe2](https://github.com/hyperi-io/edge-integration-linux/commit/d1e0fe2261b604aab5d21ac124ced14741182156))

## [4.0.5](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.4...v4.0.5) (2026-12-03)

### Bug Fixes

* **audit:** name the rules a host can't hold ([8e7523a](https://github.com/hyperi-io/edge-integration-linux/commit/8e7523a1b99c1edd5f08e19d7eea468654f6e1aa))

## [4.0.4](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.3...v4.0.4) (2026-12-03)

### Bug Fixes

* **el6:** use pinned Ansible for eol CI and fix two el6 bugs ([c34d777](https://github.com/hyperi-io/edge-integration-linux/commit/c34d77701e3e629ba022d55ac115d2c347460f4f))

## [4.0.3](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.2...v4.0.3) (2026-12-03)

### Bug Fixes

* **ci:** run the arm64 kernel leg on public and private repos ([f4d610f](https://github.com/hyperi-io/edge-integration-linux/commit/f4d610f4a74a89305e8ca66f0c6f92e3b8b543f5))

## [4.0.2](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.1...v4.0.2) (2026-11-29)

### Bug Fixes

* make the rsyslog forwarder optional ([a22a4ba](https://github.com/hyperi-io/edge-integration-linux/commit/a22a4ba161b0911a06825407bad2834b25ee81d9))

## [4.0.1](https://github.com/hyperi-io/edge-integration-linux/compare/v4.0.0...v4.0.1) (2026-11-19)

### Bug Fixes

* **test:** wait for auditd before counting kernel events ([27b51e3](https://github.com/hyperi-io/edge-integration-linux/commit/27b51e31fe3462809c7c5d946e879d2c097a5ed3))

## 4.0.0 (2026-11-19)

### Added

- `hyperi_audit_receiver_address` names the receiver for both streams.
- Ruleset levels `low`, `medium` and `high`, each holding the one below it, rendered on each host from one template, `roles/hyperi_audit/templates/hyperi-audit.rules.j2`.
- Overlays in `hyperi_audit_use_cases`: `webserver` logs every command a web server account runs, `edge` drops per-connection logging, `container-host` drops the container runtime's own namespace and mount calls. `hyperi_audit_webserver_users` names the web server accounts.
- Detections for `process_vm_readv` and `process_vm_writev`, `pidfd_getfd`, `userfaultfd`, any exec from `/dev/shm`, any exec from `/tmp` at `high`, `/etc/rc.local`, writes to `/etc/shadow`, `/etc/environment` and `setcap`.
- Optional transports in `hyperi_audit_transport`: `syslog-tls`, `relp` and `relp-tls`, with TLS trust in `hyperi_audit_tls_mode` (`anon`, `server`, `mutual`), certificate paths, a permitted peer name, and configurable ports.
- The run fails before changing the host on a malformed receiver address, port or TLS file path, and after loading rules it logs how many of the merged rules the kernel holds.
- Tests: a Docker harness over every distro in `test/matrix.yml`, a CI kernel job that loads every rendered ruleset and fires the detections, a lint job, and a VM lab with a syscall benchmark and rule-order probes.
- Role defaults and Galaxy metadata, and a Renovate config.
- `rules/hyperi-audit-<profile>.rules`: each profile as a plain rules file for any x64 or arm64 host. A syscall some supported host lacks gets a line of its own, so only that line fails there. CI fails if they drift from the template or a heavier level stops holding the lighter one.
- Detections at `low`: a setuid or setgid bit being set, the new mount API, `reboot(2)`, systemd generator directories, syslog-ng config. At `medium`: `chroot` and `pivot_root` from a session, polkit rules, Kerberos and SSSD config, firewall config and tools, SELinux relabelling tools, `sysctl`, `/boot`, udev rules under `/usr/lib` and `/run`, and each login account's `authorized_keys` (`hyperi_audit_user_watch_max`). At `high`: every command a login session runs, and each login account's `.bashrc` and `.profile`. The `webserver` overlay adds exec from a web root.
- SigmaHQ's `susp_activity` key on the `scp`, `sftp`, `ftp`, `socat`, `rdesktop`, `tshark` and `wireshark` watches.

### Changed

- The role adds `/etc/audit/rules.d/hyperi-audit.rules` beside the host's rules and leaves the distro's rules in place.
- A watched directory that exists is written as `-a always,exit -F perm= -F dir=`, which costs about a quarter of a `-w` watch. With the added detections, the published files cost about the same per syscall as the rules they replace ([rulesets](docs/rulesets.md#the-cost-of-a-rule)).
- The role is renamed `hsaudit` to `hyperi_audit`, with its variables (`hyperi_audit_*`) and deployed paths (`/etc/audit/rules.d/hyperi-audit.rules`, `/etc/rsyslog.d/99-hyperi-rsyslog.conf`).
- Services restart only when their config differs from the last config applied, recorded in `/var/lib/hyperi_audit/applied.json` once a restart succeeds.
- Keys on ATT&CK ids revoked in 2026 move to the current ids, and keep the old key as a second key: `T1562*` to `T1685`, `T1562.012` to `T1685.004`, `T1070.002` to `T1685.006`, `T1099` to `T1070.006`. `auditconfig` and `audittools` gain `T1685.004` keys. `tcpdump`, `tshark` and `wireshark` gain `T1040_sniff`.
- The role fits each `-S` list to the host's syscall table and points exec watches at the real binary, so rules load on arm64 and a symlinked binary's watch fires.
- PAM config and module directories move from `medium` to `low`. `/boot` at `medium` replaces the `high` GRUB config watches.
- The release artefact is `edge-integration-linux-<git describe>.tar.gz`, built by `build-tarball.sh` from the committed tree with `git archive`.
- Licensed under Apache-2.0, with third-party attributions in `NOTICE`.

### Deprecated

- `collector_address`. Use `hyperi_audit_receiver_address`.
- `hyperi_audit_profile_override`. Use `hyperi_audit_level` and `hyperi_audit_use_cases`. `internet` maps to `medium` with the `edge` and `webserver` overlays.

### Removed

- The per-profile rules files `roles/hyperi_audit/files/hyperi-audit-<profile>.rules`, replaced by the template.
- `deploy/`, the per-distro VM deploy scripts, and the per-distro inventories. `environments/example` is the template.
- RHEL and CentOS 5 support, and `rhel5-ansible-prep/`.

### Fixed

Forwarding:

- On Ubuntu the audit stream never forwarded: `log_group = root` left `audit.log` at `0600`, and rsyslog runs as `syslog` in `adm`. Debian and Ubuntu use `adm`.
- A long receiver outage dropped audit records. Each stream has a disk-assisted queue.
- With `server` or `mutual` TLS and no permitted peer, the endpoint accepted any certificate the CA signed. It checks the name, which defaults to the receiver address.
- On el6 the audit stream also went out on the syslog port.
- On EL 8 and later and Amazon Linux, rsyslog parsed the drop-in twice.

Rules:

- el6 never loaded `rules.d`. The role sets `USE_AUGENRULES="yes"`.
- On audit 4 (Debian 13) a restart never reloaded the rules. The role runs `augenrules --load`.
- The message-type excludes never loaded in any release, because an exclude rule takes no key.
- The setuid-exec rule missed most setuid runs, and `fexecve` and `execveat` got past the exec-location rules.
- Escalated execution was not logged: the session excludes sat above the `euid=0` exec rules, and the first match won.

Services:

- `RefuseManualStop` toggling edited the packaged auditd unit and left systemd's loaded state at `no`. A drop-in under `/run` lifts it for the restart.
- Debian and Ubuntu auditd units got `RefuseManualStop` appended under `[Install]`. The role removes it.
- The auditd restart was skipped on every deploy after the first, and a failed run lost its pending restart. The restart is decided from the host's state.
- The role restarted services on every run.

Packaging:

- `environments/example` did not parse.
- `build-tarball.sh` always exited 1.

## [3.0.0] - 2026-07-16

Host-CPU fix and auditd modernisation. `--backlog_wait_time 0` so the kernel
drops on backlog overflow instead of throttling syscalls and stalling the host;
`-i` moved first so directives an older kernel does not know are skipped rather
than aborting the load; new kernel TTPs (eBPF, namespace escape, io_uring,
fileless); multi-profile ruleset restored (low/medium/high + internet profile).

## [2.9.0] - 2025-01-02

MITRE technique IDs on detection keys; non-root high-frequency execve excludes
added during a customer-site performance review.

## [2.7.0] - 2024-11-07

Tiered auditd profiles (low/medium/high) migrated from the PaaS collector line.

## [2.6.0] - 2023-11-08

MITRE merge; virtualisation coverage.

## [2.5.5] - 2023-06-14

US DoD merge.

## [2.5.4] - 2023-03-21

GCHQ merge.

## [2.5.1] - 2022-11-22

Moved ansible module use for SELinix for rsyslog port to shell execution to reduce ansible/python/lib interdepencencies or older/unsupported distro releases  
Rsyslog fixes for RHEL4-6

## [2.5.0] - 2022-11-21

Initial merged release
