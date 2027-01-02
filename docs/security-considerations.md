# Security considerations

Read this before you deploy to hosts you care about. The role runs as root, changes how the host audits, and by default sends what it collects in cleartext.

The default transport is plain TCP, to ports 12201 and 12205 on your own receiver. Audit records hold the commands people ran, the files they touched and every privilege change, so anyone on the path can read them and anyone in the path can alter them. On any link you don't control, set `hyperi_receiver_transport: tls` ([transport](transport.md)). With `hyperi_receiver_tls_verify: false` it encrypts but checks nobody, so it stops a passive listener and not an active one. A [cloud copy](transport.md#cloud-log-services) is plain TCP whatever the transport.

The endpoint opens no listening port, the TLS check included. It connects out to the receiver and any cloud copy, and on SELinux hosts the role labels their ports `syslogd_port_t` so rsyslog may do that.

## Forged log lines

Any local user picks the tag and text of what they log. A line in the syslog stream proves nothing about who sent it.

A local user can also connect to the receiver and send any line (audit records included). To stop those connections use `tls` or `relp-tls` with a client certificate, have every listener on the receiver reject a client without a certificate, and keep ordinary users from reading the key. Keep the audit and syslog ports different too where the receiver has both. On one port, as on CloudWatch Logs, a relayed line or one sent straight there can pass as an audit record.

The audit stream goes out under the tag `hyperi-auditd` and the [TLS check's records](tls-check.md) under `hyperi-tls`. The role's forwarder doesn't send any other line logged on the host under a tag that starts with either (upper or lower case), with the TLS check on or off. It counts a line as local when it came through the log socket or the journal, or from a loopback address. The host's own log files still get the line. A line with no program name (its tag is empty or starts with a character such as `[`) stays too where its text starts with one of them. So does one that gives a tag like `hyperi-auditd:` as its host name.

Lines a host relays from other addresses aren't checked, so their audit and TLS records pass. A local user on a relay can send to its listener on the host's own address and that line passes as well. Relayed lines that arrive over loopback (through stunnel or an SSH tunnel) count as the host's own, so the relay forwards no audit or TLS record of theirs. Have the tunnel deliver to another address.

A control character in a tag goes out as a space or as an escape such as `#012`, depending on the rsyslog version. On some versions a NUL ends the tag. rsyslog escapes a control character in the message as it arrives, unless the host's own config turns that off with `$EscapeControlCharactersOnReceive` or `parser.escapeControlCharactersOnReceive`. The role doesn't look for either. Leave both on, or a newline in a message can start a second line at the receiver.

Azure's and Google's agents read the host's syslog themselves, so neither tag proves anything [there](transport.md#cloud-log-services). While an agent is stopped a local user can take its port and read the audit records.

## The role adds rules, and its control lines govern the host

The role writes `/etc/audit/rules.d/hyperi-audit.rules` and leaves the rest of `rules.d` alone, with one exception. It comments out `-a task,never` in `audit.rules` on any distro, even if you added it, because no syscall rule fires while that is loaded. Reboot the host where the role asks you to. A deploy stops when another file has the line.

`augenrules` merges them all and keeps the last `-b`, `-f`, `--backlog_wait_time` and `-e` it reads, which are the role's, because its file sorts after `audit.rules` and every `NN-*.rules`. Those settings then apply to the whole merged ruleset:

- `-e 2` locks every rule on the host until reboot, the distro's included. Any tool that changes audit rules at run time fails from then on.
- `--backlog_wait_time 0` drops records when the kernel backlog is full, rather than stalling every syscall. A flood of events can push records out, and `auditctl -s` counts them under `lost`. A stalled auditd loses records it [doesn't count](#boot-with-audit1).
- `-f 1` logs an audit failure to the kernel log and carries on, so the host doesn't panic over audit. A file that sorts after the role's can set it back to 2.
- Loading the merged set flushes the kernel first, so rules added by hand with `auditctl` and never written to `rules.d` are gone.

The first matching rule in load order decides an event, and the distro's files load before the role's. A broad `never` rule in one of them silences the matching HyperI rules ([rulesets](rulesets.md)).

From the second run on, the kernel is locked by the first run's `-e 2`. The role sees the lock, restarts auditd so the `auditd.conf` changes apply, and leaves the changed rules for the next reboot. A clean run on a locked host therefore does not mean the changed rules are live. Check after the reboot with `auditctl -l` and a known audited action reaching the receiver.

While auditd restarts, the kernel holds records in its backlog, and a busy host can overflow it and lose some. The role restarts only when the config changed or the host is out of step with it, so a repeat run with nothing to change leaves the services running.

## Boot with audit=1

The role puts `audit=1` on the kernel's boot line. Without it a host loses nearly every event it is holding when auditd stops reading for about 2 seconds, and `lost` stays at 0 ([the figures](performance.md#when-auditd-stalls)). Anything that ran before auditd started isn't audited either. The DISA STIGs ask for it as well.

It takes effect at the next reboot, and each run says so until then. The role never reboots a host. `hyperi_linux_boot_audit: false` adds nothing and takes off what an earlier run put there.

| Host | What the role changes |
|---|---|
| RHEL and its rebuilds, Amazon Linux, Azure Linux 4 | Every kernel's options, with `grubby`. On EL 8 the copy in `grub.cfg` as well, which a BIOS boot can read where `grubby`'s can't be. |
| Debian and Ubuntu | Adds `/etc/default/grub.d/99-hyperi-audit.cfg` and runs `update-grub` |
| SUSE with GRUB 2, Azure Linux 3 | Adds a line marked `# hyperi_linux` to the end of `/etc/default/grub`, then writes the GRUB menu again |
| SUSE with another boot loader | Adds it with `update-bootloader` |

We rebooted Debian 13, Ubuntu 24.04 and 26.04, Rocky 8 and 9 and openSUSE Leap 15.6 and 16.1 with it, and again after a removal. We haven't rebooted Amazon Linux, Azure Linux or SUSE with another boot loader.

A boot line that has an `audit=` of its own stays as it is. So does a container, a host whose boot loader isn't here, a GRUB menu made without `/etc/grub.d/10_linux` and a Proxmox host that syncs its kernels with `proxmox-boot-tool`, and the run says so. There add `audit=1` the way your boot loader's docs say, reboot and look for it in `/proc/cmdline`.

`grubby` keeps no record of who set an option. Where you add `audit=1` yourself after the role has, a removal takes it off.

## What else the role changes, and what it needs from you

| Change | What to know |
|---|---|
| Upgrades `rsyslog`, its TLS or RELP module and the audit package to the distro's latest release on every run | A run is a package upgrade for those. The role has Ubuntu's `needrestart` list the other services that use an updated library and restart none. They keep the old one until you restart them. |
| Edits nine values in `/etc/audit/auditd.conf` in place | The first run records the lines the host had in `/var/lib/hyperi_audit/before.json`, for a removal to put back. A host an earlier release deployed has no record ([uninstall](uninstall.md)). |
| Sets `log_group = adm` on Debian and Ubuntu | Every member of `adm` can read `audit.log`. Elsewhere it stays `root`. |
| Writes the rules file `0640` and the rsyslog drop-in `0644`, both owned by root | The drop-in names the receiver and the certificate paths, never key material. |
| Sets rsyslog's work directory to `/var/lib/rsyslog` where the host sets none | Your own queues and `imfile` inputs use it too. It holds unsent audit records. The role creates it `0700` for root and leaves the owner and mode of one that exists. Check who can read yours. |
| Runs `/usr/sbin/rsyslog-service-prepare` on SUSE where rsyslog hasn't started since the last boot | The rsyslog package's own script. It makes a file SUSE's `rsyslog.conf` includes. |
| Loads the SELinux module `rsyslog_read_audit_logs` | It lets `syslogd_t` read the audit log, watch it for new lines and open and search any `var_t` directory. |
| Restarts `systemd-journald` on SUSE where rsyslog came after the journal started | The rsyslog package turns on the journal's forwarding, and a running journal doesn't read that. |
| Runs `restorecon -R` on `/var/lib/rsyslog` on SELinux hosts where the role set it as the work directory | A label set there with `chcon` goes. One set with `semanage fcontext` stays. |
| Orders the service that loads the rules after `apparmor.service`, and has `systemd-tmpfiles` make the socket folder of each container runtime it finds | A rule that names a label or a folder the kernel hasn't got yet is rejected at boot. |
| Adds a drop-in to `audit-rules.service` where audit 4 has it | It skips the rule load once `-e 2` has locked the kernel. Without it a restart of auditd on SUSE 16 fails and leaves auditd stopped. |
| Lifts `RefuseManualStop` for the auditd restart | Through a drop-in under `/run`, removed when the restart ends and gone at reboot. The packaged unit file is not edited. |
| Installs a program, a systemd timer, logrotate and tmpfiles entries and a `hyperi-tls` account and group, where the profiles have `tls-check` and `hyperi_forward` is `true` | On Ubuntu `syslog` joins the group. The program runs as a locked account with no network and no capabilities. Root alone can write the program ([what runs on the host](tls-check.md#what-runs-on-the-host)). |

`hyperi_linux_state: absent` takes the role's files, the packages it added that nothing else needs and its SELinux port labels away, and puts back the settings it recorded. A locked kernel keeps the rules until a reboot ([uninstall](uninstall.md)). Turning the TLS check off removes its program, units and settings, and leaves its account and records.

Use SSH keys for the connection, and keep any `become` password in an `ansible-vault` file or type it at `-K`. Never write `ansible_password` in plain text in an inventory, and keep SSH host key checking on.

Client private keys belong on the endpoint as `0600` root, or `0640` root and the rsyslog group where rsyslog drops privileges (`syslog` on Ubuntu). The role reads the paths and never copies keys.
