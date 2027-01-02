# TLS check

A host can report each hour which TLS versions, ciphers, key exchange groups and signatures its own OpenSSL and GnuTLS offer by default, judged against a profile. It is off until you turn it on:

```yaml
hyperi_profiles_all: [medium, tls-check]
hyperi_tls_check_profile: cnsa2
```

The host needs systemd 239 or later, rsyslog 8 or later and python3 3.6 or later, or the deploy fails and says which is missing. With `hyperi_forward: false` the check stays off, because nothing would send its records. Every current distro in [supported distributions](supported-distros.md) has them. Of the end-of-life ones, it's tested on Ubuntu 20.04 and openSUSE Leap 15.6.

Expect failures at first. No current distro meets `cnsa2` with its stock settings, as each still offers older versions, ciphers and groups for compatibility. The settings are in `openssl.cnf`, GnuTLS's `/etc/gnutls/config` and, on Red Hat's family, Amazon Linux and openSUSE, the system crypto policy.

## What it reports

The check loads the OS's own OpenSSL (1.1, 3 or 4) and GnuTLS, starts a client session into a socket pair inside its own process and reads the ClientHello. That hello lists what a program on this host offers when it sets nothing itself, after `openssl.cnf`, the system crypto policy and the security level have applied. Nothing goes on the network.

It doesn't look at services. An nginx or PostgreSQL with TLS settings of its own can offer more or less than these defaults. Where TLS 1.3 is turned off, the hello names the highest version alone. Unless OpenSSL's `MinProtocol` is that same version, a profile that allows it gets status 0 (unknown) for `tls.versions` in place of a pass (1). With TLS 1.3 alone, OpenSSL still lists RSA PKCS#1 signatures for certificates. The report leaves them out, as TLS 1.3 never signs a handshake with them.

To check the settings of nginx, Apache and PostgreSQL use [hyperi-agent](https://github.com/hyperi-io/hyperi-agent).

A host with two OpenSSLs reports the worse result of the two for each check. openSUSE Leap 15.6 ships OpenSSL 1.1.1 and 3 together.

## When records go

| Record | Sent |
|---|---|
| Summary: how many checks passed, warned and failed | Every hour, at boot and after a deploy that changes the check |
| One for each check on each library | At boot, after a deploy that changes the check, when its result or what it found changes, and once a day |
| Product: name, version and web page of this integration | With each full set |

Tagged `hyperi-tls`, they go to your receiver's syslog port over the transport you chose (the audit port where the receiver is Azure's or Google's agent) and to any [cloud log service](transport.md#cloud-log-services) that gets the audit stream. Each body is one JSON object. Summaries and checks are OCSF Compliance Findings ([schema](../shared/compliance/schema/record.schema.json)), where `compliance.status_id` holds the result: 1 pass, 2 warning, 3 fail, 0 unknown, 99 nothing to check. A check that was there before and has gone is a 99 with `compliance.status_code` set to `removed`. The product record is an OCSF Application Lifecycle event ([schema](../shared/compliance/schema/product.schema.json)).

A deploy that installs or changes the check also runs it. To run it yourself and see the summary:

```sh
sudo systemctl start hyperi-tls.service
sudo tail -n 1 /var/log/hyperi-tls/records.ndjson
```

Where the `hyperi-agent` service is running this check sends nothing, because the agent can make the same report. The agent's TLS checks are off by default. Turn them on before you rely on the agent for this.

## Choosing a profile

`cnsa2` and `cnsa2-strict` are built in. Both want TLS 1.3 with AES-256-GCM, MLKEM1024 and ML-DSA-87. `cnsa2` also passes P-384 with a warning until the date in the profile, and `cnsa2-strict` fails it. To use your own, give a mapping in place of the name:

```yaml
hyperi_tls_check_profile:
  schema: 1
  name: site-web
  version: "1"
  extends: cnsa2
  groups:
    allow: x25519
    until:
      - {name: secp256r1, date: "YYYY-MM-DD"}
```

Put a real date in place of `YYYY-MM-DD`. This passes everything `cnsa2` passes and adds X25519. P-256 passes with a warning up to the date, then fails. You can set [other keys](../shared/compliance/profile-rules.md) too. `certificates` does nothing here, as this check reads no certificate. A mistake in a profile fails the deploy with a message that names the mistake, and the installed profile stays. `--check` finds the mistake too, on a host that already has this version of the check.

A profile never changes what the host accepts.

## What runs on the host

`hyperi-tls.timer` starts `hyperi-tls.service`, a short Python program, at boot and each hour with up to 10 minutes of random delay. Nothing stays running in between. The unit gives it no network, no capabilities, and write access to its state, its records and a private `/tmp` alone.

| Path | Holds | Who can write |
|---|---|---|
| `/usr/lib/hyperi-tls` | The program and the built-in profiles | root |
| `/etc/hyperi-tls/config.json` | The version and your profile | root |
| `/var/lib/hyperi-tls` | The last result of each check, and a hash of what it found | root and `hyperi-tls` |
| `/var/log/hyperi-tls` | The records rsyslog reads | root. `hyperi-tls` can write in the records files and can't add or replace one |

`hyperi-tls` is a locked system account with no shell and no home. On Ubuntu `syslog` joins its group, so rsyslog can read the records. Root owns the folder, so the account can't swap the records file for a link. rsyslog often runs as root and would send whatever that link pointed at. Ubuntu's `syslog` account can write `/var/log` and so can swap the whole folder. A deploy that finds a link in its place, or in place of the records file, stops. Swapped at the moment a deploy or logrotate is at work, the folder can still make one new file, `records.ndjson`, in a place `syslog` chooses. `hyperi-tls` can write in that file and `syslog` can't.

Before each run the program checks that root alone can write its files, its units and every folder above them. Otherwise it checks nothing and, where it can still write the records file, sends one summary with `compliance.status_code` set to `untrusted`. The summary names the path, and so does `journalctl -t hyperi-compliance`. A run that stops on an error before it has results sends one with `error`. The unit fails both times. A run systemd stops at 60 seconds or 256 MB sends nothing, so watch for a host whose hourly summary goes missing.

The distro's daily logrotate run moves the records file aside at 1 MiB and keeps one old file. If rsyslog is stopped at that moment, the records it hadn't read yet are lost. Turning the check off also loses the records not sent yet. On a host where logrotate never runs, the file stops at 16 MiB and the check fails from then on.

## Trusting the records

Any local user can write a syslog line under any tag. The forwarder doesn't send a line logged on the host under the tag `hyperi-tls`, so a line of the host's own that arrives under that tag came from the records file. That doesn't hold in Azure's or Google's log service, whose agent reads the host's syslog itself. [Forged log lines](security-considerations.md#forged-log-lines) says how the forwarder tells a local line, what a relay passes on and which rsyslog setting it rests on. Accept these records only from hosts you turned the check on for.

A local user can also open their own connection to the receiver and send any line they like. `tls` or `relp-tls` with a client certificate closes that where every listener on the receiver rejects a client without a certificate and ordinary users can't read the key ([transport](transport.md)). A root user on the host can still write what they like. Audit rules on `/usr/lib/hyperi-tls`, `/etc/hyperi-tls`, `/var/lib/hyperi-tls` and `/var/log/hyperi-tls` record a change to the check's own files under the key `logging`, and not a line sent straight to the receiver. In the last two they skip what the check's own runs write.

On a host whose audit rules an earlier run locked, those audit rules load at the next reboot.
