# edge-integration-linux architecture

edge-integration-linux is one Ansible role, `hyperi_linux`, that turns a Linux host into an audit source: auditd writes kernel audit records to a file, and rsyslog follows that file and forwards it, with the host's syslog, to a syslog receiver such as EdgeStream Hub.

```mermaid
flowchart LR
    accTitle: L3 Components -- edge-integration-linux endpoint
    accDescr: On the endpoint, the kernel audit subsystem passes records to auditd, which writes audit.log. rsyslog reads audit.log and takes syslog from local programs, then forwards both streams to the syslog receiver. The TLS check, off by default, writes records.ndjson, which rsyslog reads too.

    subgraph endpoint["Endpoint"]
        kernel["Kernel audit"]
        auditd["auditd"]
        auditlog[("audit.log")]
        apps["Local programs"]
        tlscheck["TLS check<br/>(off by default)"]
        records[("records.ndjson")]
        rsyslog["rsyslog"]
    end

    receiver["Syslog receiver"]

    kernel --> auditd
    auditd --> auditlog
    auditd ~~~ apps
    apps --> rsyslog
    auditlog --> rsyslog
    tlscheck -.-> records
    records -.-> rsyslog
    rsyslog -->|two streams| receiver

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef ext fill:#EEF0F2,stroke:#6B7280,stroke-width:1px,stroke-dasharray:4 3,color:#1F2937
    classDef group fill:none,stroke:#64748B,stroke-width:1px,stroke-dasharray:2 4
    class auditlog,records store
    class receiver ext
    class endpoint group
```

*Figure 1. L3 Components -- edge-integration-linux endpoint. The syslog receiver is outside the role.* Up: top of edge-integration-linux.

## How data flows

With your own receiver, audit records and syslog leave the host through one rsyslog on two receiver ports. The steps match Figure 1. A [cloud log service](transport.md#cloud-log-services) can take their place or get a copy.

1. Kernel audit matches each syscall and file access against the loaded ruleset and hands matching records to auditd.
2. auditd writes them to `/var/log/audit/audit.log`, named with the host name.
3. rsyslog follows `audit.log` with its `imfile` input, tags each line `hyperi-auditd`, and sends it through a separate ruleset to the audit port, TCP 12201 by default.
4. Everything rsyslog receives from local programs goes to the syslog port, TCP 12205 by default, except lines [the tag filter](security-considerations.md) keeps on the host. The audit lines never reach that catch-all, so each record arrives once.
5. Each stream has a separate disk-assisted queue. While the syslog receiver is unreachable, records spool to rsyslog's work directory, up to 1 GB a stream, survive an rsyslog restart, and retry without limit.

With `tls-check` in the profiles, a systemd timer also runs a short check each hour that writes records to a file, and rsyslog sends that file through a queue of its own to the syslog port, or to the audit port of a cloud agent ([TLS check](tls-check.md)). Any other line logged on the host under `hyperi-tls` stays there, with the check on or off.

The transport is plain TCP unless you pick TLS or RELP ([transport](transport.md)).

## Components

| Part | Role | Page |
|---|---|---|
| Kernel audit | Holds the ruleset the role renders, and drops events rather than block a syscall when its backlog fills. | [rulesets](rulesets.md) |
| auditd | The distro's audit daemon. The role sets nine `auditd.conf` values and loads the rules. | [configuration](configuration.md#auditdconf) |
| audit.log | The file between auditd and rsyslog, readable by rsyslog's group. | [ADR 0001](decisions/0001-auditd-to-file-to-rsyslog-not-audisp.md) |
| Local programs | Anything that logs through syslog on the host. | |
| TLS check | Off by default. A timer runs it each hour. | [TLS check](tls-check.md) |
| records.ndjson | The file between the TLS check and rsyslog. | [TLS check](tls-check.md#what-runs-on-the-host) |
| rsyslog | The distro's rsyslog with one drop-in, `/etc/rsyslog.d/99-hyperi-rsyslog.conf`. | [transport](transport.md) |

## External dependencies

The role installs these distro packages: `rsyslog`, `audit` (`auditd` on Debian and Ubuntu), `audit-rules` and `findutils` where they're missing, the [rsyslog module](transport.md) for a TLS or RELP transport, `ca-certificates` (and `ca-certificates-mozilla` on SUSE) where TLS checks the receiver against the distro's own list, and the SELinux policy tools on SELinux hosts where the role forwards. Turning the [TLS check](tls-check.md#what-runs-on-the-host) on also installs `python3`, `logrotate`, `util-linux`, the package with `useradd` and our own Python program. The role upgrades `rsyslog`, its module and the audit package to the distro's latest release on every run.

The syslog receiver is the one swappable part. Any receiver that takes syslog over TCP works, and EdgeStream Hub is HyperI's (https://hyperi-io.github.io/edgestream-hub/). Ansible runs on a control node and reaches each host over SSH, so the hosts need no agent.

## Deployment variants

The role runs the same tasks on every host in the same order, and each task decides from what it finds on the host.

```mermaid
flowchart LR
    accTitle: L4 Detail -- Role task flow
    accDescr: The role validates its inputs and installs packages and the TLS check where the profiles have it. It writes the rsyslog drop-in, the auditd config and rules and the SELinux policy, restarts what changed and loads the rules, then checks rsyslog is connected to the receiver. When one of those steps fails, the last config that worked goes back where there is one.

    install["Validate, install<br/>packages"] --> write["Write rsyslog,<br/>auditd, SELinux"] --> restart["Restart,<br/>load rules"] --> verify["Check the<br/>connection"]
    verify -. "a step failed" .-> back["Put back the<br/>last config"]

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
```

*Figure 2. L4 Detail -- Role task flow. The SELinux policy is written on SELinux hosts that forward. The restart is skipped when `hyperi_linux_start_services` is false. The connection check is skipped then and when `hyperi_forward` is false. The boot line comes after all that, and a TLS check that's turned off goes last. A removal runs `remove.yml` in place of all this.* Up: [L3 Components -- edge-integration-linux endpoint](architecture.md).

What changes from host to host:

| Host | Gets | Because |
|---|---|---|
| audit below 2.8 or 2.6 | `log_format = RAW`, `flush = incremental` | Older auditd will not start on the newer values |
| No rsyslog work directory set (SUSE) | `/var/lib/rsyslog` as the work directory | The disk queues need one |
| Debian and Ubuntu | `log_group = adm` | rsyslog runs as `syslog` in group `adm` and must read `audit.log` |
| SELinux enabled | A policy module letting rsyslog read the audit log, port labels for the receiver ports, and the policy's own label on `/var/lib/rsyslog` where the role set it | By default `syslogd_t` can't read the log or use the ports, and a directory Ansible makes has a label it can't write |
| `-a task,never` in `audit.rules` (SUSE, Azure Linux and Amazon Linux 2023 and later ship it) | That line commented out | With it loaded the kernel audits no syscall, so no rule fires |
| audit 4 (`audit-rules.service`) | A drop-in that skips the unit's rule load on a locked kernel | SUSE 16's auditd stays stopped when that load fails |
| Kernel locked by `-e 2` | `auditd.conf` changes at restart, new rules at the next reboot | The kernel rejects rule changes until reboot |

## Design considerations

- Both streams are plaintext by default. `tls` or `relp-tls` encrypts what goes to the receiver. A [cloud copy](transport.md#cloud-log-services) is always plain TCP. [Security considerations](security-considerations.md) covers what the role changes on the host.
- The disk-assisted queues hold records through a receiver outage. `--backlog_wait_time 0` trades lost events for a host that never stalls on a full kernel backlog.
- The role fingerprints each service's config, `auditd.conf` and `rules.d` for auditd and `rsyslog.conf`, `rsyslog.d` and the SELinux policy source for rsyslog. It restarts a service when its fingerprint differs from the one in `/var/lib/hyperi_audit/applied.json`, and writes that file only after the restart and rule load succeed. A run that fails part-way is finished by the next one. It then logs how many of the merged rules the kernel holds.
- Every rule costs each syscall it can match, so the ruleset uses the cheapest form each watch allows ([the cost of a rule](rulesets.md#the-cost-of-a-rule)).

## Why it's built this way

- Audit goes auditd to a file to rsyslog, not through audisp. audisp changes shape across the supported range and rsyslog does not ([ADR 0001](decisions/0001-auditd-to-file-to-rsyslog-not-audisp.md)).
- One template with levels and overlays, written beside the distro's rules. One file to review and rules that suit each host ([ADR 0002](decisions/0002-layered-ruleset-and-dir-watch-form.md)). The host keeps its own rules files except for `-a task,never`, which turns syscall auditing off ([ADR 0003](decisions/0003-remove-the-rule-that-stops-syscall-auditing.md)).
- `-i` is a runtime skip, not a version gate. It skips what the running kernel does not know, so a host with old userspace and a newer kernel keeps every rule its kernel supports.
- `auditd.conf` is version-gated. auditd has no skip for an unknown setting and will not start, so those two values follow the probed audit version.
- `-e 2` stays last. It locks the rules, so even root cannot unload them without a reboot.

## Diagram map

- [Figure 1. L3 Components -- edge-integration-linux endpoint](architecture.md)
  - [Figure 2. L4 Detail -- Role task flow](#deployment-variants)
  - [L4 Detail -- Ruleset layers](rulesets.md)
  - [The accepted and rejected transports, ADR 0001](decisions/0001-auditd-to-file-to-rsyslog-not-audisp.md)

## What's next

- [Configuration](configuration.md) for every variable, level and overlay.
- [Rulesets](rulesets.md) for rule order, cost and how to add a rule.
- [Transport](transport.md) for TLS and RELP.
- [CONTRIBUTING.md](../CONTRIBUTING.md#context) for how to work in this repo.
