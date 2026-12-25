# TLS compliance reports

A host can report each hour which TLS versions, ciphers, key exchange groups and signatures its own OpenSSL and GnuTLS offer by default, judged against a profile. It is off until you turn it on:

```yaml
hyperi_audit_compliance: true
hyperi_audit_compliance_profile: cnsa2
```

The host needs systemd, rsyslog 8 or later and python3 3.6 or later. Every current distro in [supported distributions](supported-distros.md) has them, and the end-of-life ones aren't tested with it.

## What it reports

The check loads each library the OS installed, starts a client session into a socket pair inside its own process and reads the ClientHello. That hello lists what a program on this host offers when it sets nothing itself, after `openssl.cnf`, the system crypto policy and the security level have applied. Nothing goes on the network.

It doesn't look at services. An nginx or PostgreSQL with TLS settings of its own can offer more or less than these defaults.

A host with two OpenSSLs reports the worse result of the two for each check. openSUSE Leap is one.

## When records go

| Record | Sent |
|---|---|
| Summary: how many checks passed, warned and failed | Every hour |
| One for each check on each library | At boot, after a deploy that changes the check, when its result changes, and once a day |
| Product: name, version and web page of this integration | With each full set |

They leave on the syslog port, over the transport you chose, tagged `hyperi-tls`. The body is one JSON object, an OCSF Compliance Finding, described in [record.schema.json](../roles/hyperi_audit/files/compliance/schema/record.schema.json). `compliance.status_id` holds the result: 1 pass, 2 warning, 3 fail, 0 unknown, 99 not applicable.

The first scan runs within about 10 minutes of the deploy. To run one now and see it:

```sh
sudo systemctl start hyperi-tls.service
sudo tail -n 1 /var/log/hyperi-tls/records.ndjson
```

A host where hyperi-agent is running sends nothing, because the agent makes the same report.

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

This passes everything `cnsa2` passes and adds X25519. P-256 passes with a warning up to the date, then fails. The [format](../roles/hyperi_audit/files/compliance/README.md#profiles) has the other keys. A profile with a mistake fails the deploy and names it.

A profile only judges. It never changes what the host accepts.

## What runs on the host

`hyperi-tls.timer` starts `hyperi-tls.service`, a short Python program, at boot and each hour with up to 10 minutes of random delay. Nothing stays running in between. The unit gives it no network, no capabilities, and write access to its state and records alone.

| Path | Holds | Who can write |
|---|---|---|
| `/opt/hyperi-tls` | The program and the built-in profiles | root |
| `/etc/hyperi-tls/config.json` | The version and your profile | root |
| `/var/lib/hyperi-tls` | The last results, as hashes | root and `hyperi-tls` |
| `/var/log/hyperi-tls` | The records rsyslog reads | root and `hyperi-tls` |

`hyperi-tls` is a locked system account with no shell and no home. On Ubuntu `syslog` joins its group, so rsyslog can read the records.

Before each run the program checks that root alone can write its files, its units and every folder above them. Otherwise it checks nothing and sends one summary with the status `untrusted` that names the path, as `journalctl -t hyperi-compliance` does. A run that stops on an error it didn't expect sends a summary with the status `error`, and its unit fails.

The records file moves aside at 1 MiB, and one old file is kept. If rsyslog is stopped at that moment, the records it hadn't read yet are lost.

## Trusting the records

Any local user can write a syslog line under any tag. The forwarder keeps lines that claim the tag `hyperi-tls` on the host, so in what rsyslog sends, that tag means the records file.

That user can also open their own connection to the receiver and send any line they like. `syslog-tls` with `hyperi_audit_tls_mode: mutual` closes that, as long as the receiver demands a client certificate and root alone can read the key ([transport](transport.md)). A root user on the host can still write what they like, and the audit rules on those four folders record it.

On a host whose audit rules an earlier run locked, those audit rules load at the next reboot.
