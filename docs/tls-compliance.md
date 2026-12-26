# TLS compliance reports

A host can report each hour which TLS versions, ciphers, key exchange groups and signatures its own OpenSSL and GnuTLS offer by default, judged against a profile. It is off until you turn it on:

```yaml
hyperi_audit_compliance: true
hyperi_audit_compliance_profile: cnsa2
```

The host needs systemd 239 or later, rsyslog 8 or later and python3 3.6 or later, or the deploy fails and says which is missing. Every current distro in [supported distributions](supported-distros.md) has them, and Ubuntu 20.04 is the only end-of-life one tested with it.

Expect failures at first. No current distro meets `cnsa2` with its stock settings, as each still offers older versions, ciphers and groups for compatibility. The settings are in `openssl.cnf`, GnuTLS's `/etc/gnutls/config` and, on Red Hat's family, the system crypto policy.

## What it reports

The check loads each library the OS installed, starts a client session into a socket pair inside its own process and reads the ClientHello. That hello lists what a program on this host offers when it sets nothing itself, after `openssl.cnf`, the system crypto policy and the security level have applied. Nothing goes on the network.

It doesn't look at services. An nginx or PostgreSQL with TLS settings of its own can offer more or less than these defaults. Where TLS 1.3 is turned off, the hello names the highest version alone, so an older one the host still offers isn't listed.

A host with two OpenSSLs reports the worse result of the two for each check. openSUSE Leap 15.6 ships OpenSSL 1.1.1 and 3 together.

## When records go

| Record | Sent |
|---|---|
| Summary: how many checks passed, warned and failed | Every hour, at boot and after a deploy that changes the check |
| One for each check on each library | At boot, after a deploy that changes the check, when its result changes, and once a day |
| Product: name, version and web page of this integration | With each full set |

They leave on the syslog port, over the transport you chose, tagged `hyperi-tls`. Each body is one JSON object. Summaries and checks are OCSF Compliance Findings ([schema](../roles/hyperi_audit/files/compliance/schema/record.schema.json)), where `compliance.status_id` holds the result: 1 pass, 2 warning, 3 fail, 0 unknown, 99 not applicable. The product record is an OCSF Application Lifecycle event ([schema](../roles/hyperi_audit/files/compliance/schema/product.schema.json)).

A deploy that installs or changes the check also runs it. To run it yourself and see the summary:

```sh
sudo systemctl start hyperi-tls.service
sudo tail -n 1 /var/log/hyperi-tls/records.ndjson
```

A host where hyperi-agent is running sends nothing, because the agent can make the same report. Its checks are off by default. Turn them on before you rely on it.

## Choosing a profile

`cnsa2` and `cnsa2-strict` are built in. To use your own, give a mapping in place of the name:

```yaml
hyperi_audit_compliance_profile:
  schema: 1
  name: site-web
  version: "1"
  extends: cnsa2
  groups:
    allow: x25519
    until:
      - {name: secp256r1, date: "YYYY-MM-DD"}
```

Put a real date in place of `YYYY-MM-DD`. This passes everything `cnsa2` passes and adds X25519. P-256 passes with a warning up to the date, then fails. You can set [other keys](../roles/hyperi_audit/files/compliance/README.md#profiles) too. A profile with a mistake fails the deploy, names it and leaves the installed one in place.

A profile only judges. It never changes what the host accepts.

## What runs on the host

`hyperi-tls.timer` starts `hyperi-tls.service`, a short Python program, at boot and each hour with up to 10 minutes of random delay. Nothing stays running in between. The unit gives it no network, no capabilities, and write access to its state and records alone.

| Path | Holds | Who can write |
|---|---|---|
| `/opt/hyperi-tls` | The program and the built-in profiles | root |
| `/etc/hyperi-tls/config.json` | The version and your profile | root |
| `/var/lib/hyperi-tls` | The last result of each check, and a hash of what it found | root and `hyperi-tls` |
| `/var/log/hyperi-tls` | The records rsyslog reads | root. `hyperi-tls` can write in the records files and can't add or replace one |

`hyperi-tls` is a locked system account with no shell and no home. On Ubuntu `syslog` joins its group, so rsyslog can read the records. The account can't replace the records file, because rsyslog often runs as root and would send whatever a link there pointed at. Ubuntu's `syslog` account can write `/var/log` and so can swap the whole folder. A deploy that finds a link in its place, or in place of the records file, stops. Swapped at the moment a deploy or logrotate is at work, the folder can still send one new file, `records.ndjson`, to a place of `syslog`'s choosing. `hyperi-tls` can write in that file and `syslog` can't.

Before each run the program checks that root alone can write its files, its units and every folder above them. Otherwise it checks nothing and sends one summary with `compliance.status_code` set to `untrusted`. The summary names the path, and so does `journalctl -t hyperi-compliance`. A run that stops on an error it didn't expect sends one with `error`. The unit fails both times.

logrotate moves the records file aside at 1 MiB and keeps one old file. If rsyslog is stopped at that moment, the records it hadn't read yet are lost. Turning the check off also loses the records not sent yet.

## Trusting the records

Any local user can write a syslog line under any tag. With the check on, the forwarder keeps lines that claim the tag `hyperi-tls` on the host, so in what rsyslog sends, that tag means the records file. This rests on rsyslog escaping control characters, which is its default ([forged log lines](security-considerations.md#forged-log-lines)). A host with the check off sends such lines like any other, so accept these records only from hosts you turned it on for.

A host that relays syslog for others drops their `hyperi-tls` lines too. Leave the check off there, or have those hosts send straight to the receiver.

A local user can also open their own connection to the receiver and send any line they like. `syslog-tls` or `relp-tls` with `hyperi_audit_tls_mode: mutual` closes that, as long as the receiver demands a client certificate and ordinary users can't read the key ([transport](transport.md)). A root user on the host can still write what they like. Audit rules on `/opt/hyperi-tls`, `/etc/hyperi-tls`, `/var/lib/hyperi-tls` and `/var/log/hyperi-tls` record a change to the check's own files, and not a line sent straight to the receiver.

On a host whose audit rules an earlier run locked, those audit rules load at the next reboot.
