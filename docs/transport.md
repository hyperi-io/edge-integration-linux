# Transport

Both streams travel as plain TCP syslog unless you pick otherwise. RELP adds acknowledged delivery, TLS adds encryption, and `relp-tls` does both. One variable picks the transport for both streams.

| `hyperi_audit_transport` | rsyslog action | Acknowledged | Encrypted | Package the role installs |
|---|---|---|---|---|
| `tcp` (default) | `omfwd` | no | no | none |
| `syslog-tls` | `omfwd` with the `gtls` driver (`ossl` on Amazon Linux 2023 and later) | no | yes | `rsyslog-gnutls` (`rsyslog-module-gtls` on SUSE, `rsyslog-openssl` on Amazon Linux 2023 and later) |
| `relp` | `omrelp` | yes | no | `rsyslog-relp` (`rsyslog-module-relp` on SUSE) |
| `relp-tls` | `omrelp` with `tls="on"` | yes | yes | `rsyslog-relp` (`rsyslog-module-relp` on SUSE) |

Amazon Linux 2023 and later have no RELP module. The role stops there on `relp` or `relp-tls`. On SLES 15 the two modules come from SUSE's Server Applications module, so turn that on first.

Every transport gets the same disk-assisted queue per stream, so a receiver outage spools records to disk, up to 1 GB a stream. Past that cap rsyslog drops new records. TCP syslog can lose the records in flight when a connection breaks, and RELP resends anything the receiver did not acknowledge.

The queue files and the read position in `audit.log` go in rsyslog's work directory. The role keeps the one set in `/etc/rsyslog.conf` or a `.conf` file in `/etc/rsyslog.d`. Move the setting there if yours is in a file included from elsewhere.

Where it finds none (SUSE sets none) it sets `/var/lib/rsyslog` for the whole of rsyslog. Where that directory is missing the role creates it for root alone. An rsyslog that drops root can't write there. Set a directory of its own first. On SUSE the `imfile` inputs already there send their files once more, because their read positions were in `/` before.

The audit stream goes out in rsyslog's built-in forward format. The syslog stream has the same format with [the control characters in a tag](security-considerations.md) replaced. A default forward template of your own (`$ActionForwardDefaultTemplate`) changes neither.

EdgeStream Hub takes syslog over UDP, TCP and TLS, so use `tcp` or `syslog-tls` with it. RELP ingest is not in EdgeStream Hub yet, tracked in [issue #2](https://github.com/hyperi-io/edge-integration-linux/issues/2). Any rsyslog `imrelp` listener, syslog-ng or other RELP receiver takes `relp` and `relp-tls`.

The role sends audit to `hyperi_audit_port_audit` (default 12201) and syslog to `hyperi_audit_port_syslog` (default 12205). Point each at a listener of its own for the transport you picked, and open both on the receiver first. A receiver can also tell the audit stream by its tag, `hyperi-auditd`, and its facility, `local0`, which [relayed lines can copy](security-considerations.md#forged-log-lines). HyperI's dfe-receiver takes GELF on 12201 and all syslog on one other port. Set both variables to its syslog port when hosts send straight to it. 6514 is the usual syslog over TLS port and 20514 the usual RELP port. On SELinux hosts the role labels any port that has no SELinux type yet as `syslogd_port_t`, so rsyslog can connect out on it.

## The cloud provider's own log service

With no receiver set, the role sends to the cloud provider's log service where it finds one on the host, and stops where it finds none. With a receiver set it sends there alone, unless `hyperi_audit_cloud_copy` is `true`. The run logs which one it picked.

| Cloud | What the role looks for | What it sends |
|---|---|---|
| AWS | A CloudWatch Logs syslog endpoint in the host's VPC ([setting one up](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_Syslog_Setup.html)) | Both streams, to port 1514, or 6514 with `syslog-tls` |
| Azure | `/etc/rsyslog.d/10-azuremonitoragent-omfwd.conf`, which the Azure Monitor Agent writes once a [data collection rule](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog) has syslog | The audit stream. Select facility `local0` in the rule with a minimum level of Notice or below. Azure [removes semicolons](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog#semicolons-get-removed-from-syslog-messages) from each message |
| Google Cloud | A TCP receiver of type `syslog` that a logging pipeline uses (set its `listen_host` to `127.0.0.1`, or other hosts can write to it), in the [Ops Agent's config](https://docs.cloud.google.com/logging/docs/agent/ops-agent/configuration) | The audit stream |

[TLS compliance](tls-compliance.md) records go wherever the audit stream goes. Azure's and Google's agents collect the host's other syslog themselves. Google's reads `/var/log/messages` and `/var/log/syslog` by default, and most distros log `sshd` and `sudo` to `/var/log/secure` or `/var/log/auth.log`, so add that file to its config. The role talks to them on loopback as plain TCP. With no receiver set it stops unless `hyperi_audit_transport` is `tcp`.

On AWS the role looks up `syslog-logs.<region>.amazonaws.com`, which resolves only in a VPC whose endpoint has private DNS on. For an endpoint without it, or one in another VPC, set `hyperi_audit_cloudwatch_address` to the endpoint's own DNS name. CloudTrail takes no syslog.

A copy always goes as plain TCP, whatever transport the receiver uses. On AWS it crosses the VPC unencrypted, so leave the copy off where the audit stream has to be encrypted. The copy has 1 GB queues of its own. When one side is down and its queue is full, that side loses new lines and the other still gets them.

For TLS to CloudWatch Logs set `hyperi_audit_tls_mode` to `server` and `hyperi_audit_tls_ca_file` to the distro's CA bundle. The role expects the service's name in the certificate even where you gave the endpoint's own, because rsyslog's GnuTLS driver doesn't match the wildcard that covers it.

Lines reached a real CloudWatch Logs endpoint from Amazon Linux 2023 with `tcp`, `syslog-tls` and a copy. The Azure and Google paths have run against stand-ins alone.

## TLS trust is set by `hyperi_audit_tls_mode`

The mode decides whether the endpoint checks the receiver's certificate, and whether it presents one of its own.

| Mode | Endpoint checks the receiver | Endpoint presents a certificate | Needs |
|---|---|---|---|
| `anon` (default) | no | no | nothing |
| `server` | yes, against the CA and a name | no | `hyperi_audit_tls_ca_file` |
| `mutual` | yes, against the CA and a name | yes | CA, client certificate and key |

`relp-tls` takes `anon` or `mutual`. librelp negotiates mutual authentication for any authenticated mode, so the role rejects `relp-tls` with `server`.

Under `server` and `mutual` the endpoint accepts a receiver certificate only if the CA signed it and it carries the expected name. That name is `hyperi_audit_tls_permitted_peer`, or the receiver address when that is empty (a [CloudWatch Logs endpoint](#the-cloud-providers-own-log-service) has its own). A receiver addressed by IP needs `hyperi_audit_tls_permitted_peer` set, and the role fails the run without it.

`hyperi_audit_tls_permitted_peer` limits the endpoint's check of the receiver and nothing else. The receiver decides which endpoint certificates it accepts in its config.

`anon` encrypts but authenticates nobody, so an active man-in-the-middle can read the stream. Use it on a path you trust, such as a VPN, and use `server` or `mutual` anywhere else. It also needs anonymous Diffie-Hellman ciphers, which the default crypto policy on RHEL 8 and later disables. There the handshake fails with `No supported cipher suites have been found`.

The role points rsyslog at the certificate paths you give it and never creates, copies or rotates the files. Put them on each endpoint before the role runs, with your config management or your image build.

| File | Variable | Owner and mode |
|---|---|---|
| CA certificate | `hyperi_audit_tls_ca_file` | root, `0644` |
| Client certificate | `hyperi_audit_tls_client_cert` | root, `0644` |
| Client private key | `hyperi_audit_tls_client_key` | `0600` root, or `0640` root and the rsyslog group where rsyslog drops privileges (`syslog` on Ubuntu) |

One client certificate shared by every endpoint gives `mutual` with one file to rotate. Issue one per endpoint when the receiver must tell endpoints apart.

## Examples

Encrypted to EdgeStream Hub over a VPN, with no certificates:

```yaml
all:
  vars:
    hyperi_audit_receiver_address: "esh.example.com"
    hyperi_audit_transport: "syslog-tls"
    hyperi_audit_tls_mode: "anon"
    hyperi_audit_port_audit: "6514"
    hyperi_audit_port_syslog: "6515"
```

Encrypted, checking the receiver's certificate:

```yaml
all:
  vars:
    hyperi_audit_receiver_address: "receiver.example.com"
    hyperi_audit_transport: "syslog-tls"
    hyperi_audit_tls_mode: "server"
    hyperi_audit_tls_ca_file: "/etc/pki/hyperi/ca.pem"
    hyperi_audit_port_audit: "6514"
    hyperi_audit_port_syslog: "6515"
```

Acknowledged and encrypted to a RELP receiver, with a client certificate:

```yaml
all:
  vars:
    hyperi_audit_receiver_address: "relay.example.com"
    hyperi_audit_transport: "relp-tls"
    hyperi_audit_tls_mode: "mutual"
    hyperi_audit_tls_ca_file: "/etc/pki/hyperi/ca.pem"
    hyperi_audit_tls_client_cert: "/etc/pki/hyperi/client.pem"
    hyperi_audit_tls_client_key: "/etc/pki/hyperi/client.key"
    hyperi_audit_port_audit: "20514"
    hyperi_audit_port_syslog: "20515"
```

The rendered config lands in `/etc/rsyslog.d/99-hyperi-rsyslog.conf`. The role runs `rsyslogd -N1` over the whole rsyslog config and fails the run on an error or a missing work directory.
