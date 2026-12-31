# Documentation

The `hyperi_audit` role audits Linux hosts with auditd and forwards audit records and syslog to a syslog receiver. Start with getting started, then go where your question is.

Deploy it:

- [Getting started](getting-started.md): one host, deployed and checked.
- [Deploying to a fleet](deploying-to-a-fleet.md): batched rollout with a forwarding gate.
- [Deploying to legacy targets](deploying-to-legacy-targets.md): hosts whose Python is too old for current Ansible.
- [Uninstall](uninstall.md): taking the role off a host again.
- [Troubleshooting](troubleshooting.md): every failure and warning message, and the path to walk when records do not arrive.

Look it up:

- [Configuration](configuration.md): every variable, what each level and overlay holds, and the `auditd.conf` values.
- [Coverage](coverage.md): what each profile sees, by audit key, ATT&CK technique and the controls that ask for it.
- [Transport](transport.md): TLS, RELP, trust modes, certificates and ports.
- [TLS compliance reports](tls-compliance.md): turning them on, profiles, and what runs on the host.
- [Supported distributions](supported-distros.md): the tested range and its gaps.

Understand it:

- [Architecture](architecture.md): the parts on the host, how records flow, and why it is built this way.
- [Rulesets](rulesets.md): levels and overlays, rule order, the cost of a rule, and how to add one.
- [Performance](performance.md): what each level costs a working server, and how many events auditd can take.
- [How the levels were chosen](how-levels-were-chosen.md): what each rule had to earn, and what you don't see at each level.
- [Containers](containers.md): what auditd sees of them, and why their commands are off by default.
- [Ruleset design notes](ruleset-design-notes.md): why the less obvious rules look the way they do.
- [Ruleset history](ruleset-history.md): where the ruleset came from, and its changelog back to 2021.
- [Security considerations](security-considerations.md): what the role changes on a host and what to protect.
- [Decisions](decisions/README.md): the architecture decision records.

To work on the role itself, read [CONTRIBUTING.md](../CONTRIBUTING.md).
