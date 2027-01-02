# edge-integration-linux

Linux endpoint audit for EdgeStream Hub and Syslog destinations.

> **Agents are a last resort.** Nobody running IT infrastructure wants yet another agent on every host. So we collect in this order, and drop to the next only where the one before cannot reach:
>
> 1. Agentless: what the platform already sends, set up centrally. Windows Event Forwarding, syslog.
> 2. Platform-native, opinionated and automated: the platform's own logging, configured and deployed by us. Sysmon and the Windows audit policy (edge-integration-windows), auditd and rsyslog (edge-integration-linux), Endpoint Security and the unified log (edge-integration-macos).
> 3. An agent, for what neither reaches: hosts outside a domain, log files, and channels WEF cannot carry, such as DNS server analytic logging. Ours is hyperi-agent. Third-party agents a site already runs, such as Elastic Beats, are taken natively too.

> **Why we build it this way:** "If you want people to do the right thing, make that the easy option"
>
> The best setup is the one you get for free by default. Name a receiver and you get the medium audit rules, from the distro's own packages, added beside whatever the host already has. Encryption is the one step left to you, as it needs a certificate from your site.

[![CI](https://github.com/hyperi-io/edge-integration-linux/actions/workflows/test-harness.yml/badge.svg)](https://github.com/hyperi-io/edge-integration-linux/actions/workflows/test-harness.yml) [![Licence](https://img.shields.io/github/license/hyperi-io/edge-integration-linux)](https://github.com/hyperi-io/edge-integration-linux/blob/main/LICENSE)

## What it does

The `hyperi_linux` role installs and tunes auditd and rsyslog from the host's distro packages, renders an audit ruleset for that host, and forwards two streams to your receiver: audit records on TCP 12201 and everything else rsyslog sees on TCP 12205. It adds its rules beside whatever the host already has, and reaches back to RHEL 7 because the oldest hosts are the ones that most need watching.

- Three cumulative ruleset levels, `low`, `medium` and `high`, with SigmaHQ's keys added where its auditd rules match on them. Keys can also start with a MITRE ATT&CK technique id, where one maps ([how](docs/configuration.md#attck-labels)).
- Overlays for what a host runs, such as a web server, a database or a developer's machine. Name as many as you like and they add up.
- Plain TCP by default, with syslog over TLS, RELP, and RELP over TLS as options.
- A disk-assisted queue per stream, so a receiver outage spools up to 1 GB of records rather than dropping them.
- Nothing installed beyond distro packages unless you turn on the hourly TLS check, and no agent on the host.
- Each level as a plain auditd rules file in [rules/](rules/), for hosts you manage some other way ([how](docs/rulesets.md#using-a-rules-file-on-its-own)).

EdgeStream Hub is HyperI's syslog receiver (https://hyperi-io.github.io/edgestream-hub/). Any receiver that takes syslog over TCP works.

## Quick start

You need Ansible on the machine you deploy from, and SSH access to each host as an account that can `sudo`. Save your hosts and your receiver as `hosts.yml`:

```yaml
all:
  children:
    linux:
      hosts:
        web01.example.com:
  vars:
    hyperi_receiver_address: receiver.example.com
```

Then, from a clone of this repo, see what would change and deploy it:

```sh
ansible-galaxy collection install --force ./ansible
ansible-playbook -i hosts.yml hyperi.linux.fleet -K --check
ansible-playbook -i hosts.yml hyperi.linux.fleet -K
```

[Getting started](docs/getting-started.md) walks one host through it and shows how to check records reach the receiver.

## Configuration

Most deployments set two or three of these. Every variable is in [docs/configuration.md](docs/configuration.md).

| Variable | Default | Sets |
|---|---|---|
| `hyperi_receiver_address` | none | The receiver's host name or IP. With forwarding on, empty sends to a [cloud log service](docs/transport.md#cloud-log-services) where the host has one, else the run stops. |
| `hyperi_linux_profiles` | `[]` | What to log, in place of the [lists of the host's groups](docs/configuration.md#profiles). With neither it's `medium`. Name a level (`low`, `medium` or `high`), overlays such as `web` and `database`, services by name, and `tls-check` for the hourly [TLS check](docs/tls-check.md). |
| `hyperi_receiver_transport` | `tcp` | `tcp`, `tls`, `relp` or `relp-tls`. |
| `hyperi_receiver_port_audit`, `hyperi_receiver_port_syslog` | `12201`, `12205` | The receiver's ports for each stream. |

Read [security considerations](docs/security-considerations.md) before production: the default transport is cleartext, and the role locks the host's audit rules until reboot.

## Documentation

- [docs/README.md](docs/README.md) maps every page.
- The [TLS check](docs/tls-check.md) reports every hour on the TLS a host offers, once you add `tls-check` to the profiles.
- [Architecture](docs/architecture.md) and [rulesets](docs/rulesets.md) explain how it works.
- [Deploying to a fleet](docs/deploying-to-a-fleet.md) and [legacy targets](docs/deploying-to-legacy-targets.md) cover rollout.
- [Supported distributions](docs/supported-distros.md) lists what is tested.
- [CHANGELOG.md](CHANGELOG.md) records each release.

## Getting help

Open an issue at https://github.com/hyperi-io/edge-integration-linux/issues.

## Contributing

Changes are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the lint and test commands, and what to watch for in the ruleset.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
