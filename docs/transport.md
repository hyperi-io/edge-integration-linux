# Transport

Both streams travel as plain TCP syslog unless you pick otherwise. RELP adds acknowledged delivery, TLS adds encryption, and `relp-tls` does both. One variable picks the transport for both streams.

| `hyperi_receiver_transport` | rsyslog action | Acknowledged | Encrypted | Package the role installs |
|---|---|---|---|---|
| `tcp` (default) | `omfwd` | no | no | none |
| `tls` | `omfwd` with the `gtls` driver (`ossl` on Amazon Linux 2023 and later) | no | yes | `rsyslog-gnutls` (`rsyslog-module-gtls` on SUSE, `rsyslog-openssl` on Amazon Linux 2023 and later), and `ca-certificates` where the certificate is checked with no CA file set |
| `relp` | `omrelp` | yes | no | `rsyslog-relp` (`rsyslog-module-relp` on SUSE) |
| `relp-tls` | `omrelp` with `tls="on"` | yes | yes | `rsyslog-relp` (`rsyslog-module-relp` on SUSE), and `ca-certificates` where the certificate is checked with no CA file set |

Amazon Linux 2023 and later have no RELP module. The role stops there on `relp` or `relp-tls`. On SLES 15 the two modules come from SUSE's Server Applications module, so turn that on first.

Every transport gets the same disk-assisted queue per stream, so a receiver outage spools records to disk, up to 1 GB a stream. Past that cap rsyslog drops new records. TCP syslog can lose the records in flight when a connection breaks, and RELP resends anything the receiver did not acknowledge.

The queue files and the read position in `audit.log` go in rsyslog's work directory. The role keeps the one set in `/etc/rsyslog.conf` or a `.conf` file in `/etc/rsyslog.d`. Move the setting there if yours is in a file included from elsewhere.

Where it finds none (SUSE sets none) it sets `/var/lib/rsyslog` for the whole of rsyslog. Where that directory is missing the role creates it for root alone. An rsyslog that drops root can't write there. Set a directory of its own first. On SUSE the `imfile` inputs already there send their files once more, because their read positions were in `/` before.

The audit stream goes out in rsyslog's built-in forward format. The syslog stream has the same format with [the control characters in a tag](security-considerations.md) replaced. A default forward template of your own (`$ActionForwardDefaultTemplate`) changes neither.

Use `tcp` or `tls` with EdgeStream Hub (it takes syslog over UDP, TCP and TLS). RELP ingest is not in EdgeStream Hub yet, tracked in [issue #2](https://github.com/hyperi-io/edge-integration-linux/issues/2). Any rsyslog `imrelp` listener, syslog-ng or other RELP receiver takes `relp` and `relp-tls`.

Your receiver gets audit on `hyperi_receiver_port_audit` (default 12201) and syslog on `hyperi_receiver_port_syslog` (default 12205). Point each at a listener of its own for the transport you picked. Open both on the receiver first. A receiver can also tell the audit stream by its tag (`hyperi-auditd`) and its facility (`local0`). [Relayed lines can copy](security-considerations.md#forged-log-lines) both. HyperI's dfe-receiver takes GELF on 12201 and all syslog on one other port. Set both variables to its syslog port when hosts send straight to it. 6514 is the usual syslog over TLS port and 20514 the usual RELP port. On SELinux hosts the role labels any port that has no SELinux type yet as `syslogd_port_t` to let rsyslog connect out on it.

## Cloud log services

With forwarding on and no receiver set, the role sends to the first of these it finds. It stops if it finds none:

1. the CloudWatch Logs endpoint `hyperi_linux_cloudwatch_address` names
2. an Azure Monitor Agent on the host
3. a Google Cloud Ops Agent on the host
4. on AWS, a CloudWatch Logs syslog endpoint in the host's VPC

With a receiver set it sends there alone unless `hyperi_linux_cloud_copy` is `true`. The run logs the destination. An agent counts whichever cloud the host is in.

| Service | Found by | Gets |
|---|---|---|
| CloudWatch Logs | The [endpoint's](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_Syslog_Setup.html) private DNS name | Both streams |
| Azure Monitor | `/etc/rsyslog.d/10-azuremonitoragent-omfwd.conf` | The audit stream |
| Google Cloud Logging | The [Ops Agent's config](https://docs.cloud.google.com/logging/docs/agent/ops-agent/configuration) | The audit stream |

The role picks a cloud service's port itself: the agent's port on Azure and Google, 1514 on CloudWatch Logs, or 6514 where CloudWatch Logs is the receiver and the transport is `tls`. Each service that gets the audit stream gets the [TLS check](tls-check.md) records too.

On AWS the role reads the region from the instance metadata and looks up `syslog-logs.<region>.amazonaws.com`, which resolves only in a VPC whose endpoint has private DNS on. For any other endpoint set `hyperi_linux_cloudwatch_address` to its DNS name.

For TLS to CloudWatch Logs set `hyperi_receiver_transport` to `tls`. Without it the streams go unencrypted. The certificate's name is `syslog-logs.<region>.amazonaws.com`. The role expects it for that address and for the endpoint's `vpce-` name. Where you reach the endpoint by an IP address or any other name, set `hyperi_receiver_tls_server_name` to that `syslog-logs` name.

Azure's and Google's agents take plain TCP on loopback, so as the receiver they need `hyperi_receiver_transport: tcp`. They collect the host's other syslog themselves:

- The Azure agent takes syslog once a [data collection rule](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog) has it. Select facility `local0` with a minimum level of Notice or below. Azure [removes semicolons](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog#semicolons-get-removed-from-syslog-messages) from each message.
- The Ops Agent needs a TCP receiver of type `syslog` that a logging pipeline uses. Give it a `listen_port`, or the role skips it, and set its `listen_host` to `127.0.0.1`, or other hosts can write to it. By default the agent reads `/var/log/messages` and `/var/log/syslog`. Most distros log `sshd` and `sudo` to `/var/log/secure` or `/var/log/auth.log`. Add that file to its config.

A copy goes as plain TCP whatever the receiver's transport. On AWS it crosses the VPC unencrypted. Leave the copy off where the audit stream has to be encrypted. The copy has 1 GB queues of its own. With a copy on, a full queue on either side drops new lines at once and the other side still gets them.

The Azure and Google paths are untested against the real services.

## TLS checks the receiver's certificate

With `tls` or `relp-tls` the host accepts only a receiver whose certificate comes from a CA it trusts and has the right name, unless `hyperi_receiver_tls_verify` is `false`.

- The CA is `hyperi_receiver_tls_ca_file`. Empty takes the ones the distro trusts. A public certificate needs no setting.
- The name is `hyperi_receiver_tls_server_name`. Empty takes the receiver's address, or the service's name for the `vpce-` name of a [CloudWatch Logs endpoint](#cloud-log-services). The role stops when a receiver set by IP address has no name set.
- Set `hyperi_receiver_tls_client_cert_file` and `hyperi_receiver_tls_client_key_file` where the receiver asks for a certificate from the host. The receiver's own config says which it accepts.
- `relp-tls` checks both ends or neither. With no client certificate librelp checks nobody and doesn't say so. Set the two client files or turn the check off.

`hyperi_receiver_tls_verify: false` encrypts and checks nobody. Somebody between the host and the receiver can then read the stream. Use it only on a path you trust, such as a VPN. It also needs anonymous Diffie-Hellman ciphers, which the default crypto policy on RHEL 8 and later turns off. The handshake fails there with `No supported cipher suites have been found`.

The role points rsyslog at the certificate paths you give it and never creates, copies or rotates the files. Put them on each endpoint before the role runs, with your config management or your image build.

Keep them in a folder under `/etc/rsyslog.d`. From 24.04 Ubuntu's AppArmor profile stops rsyslog reading a client key from anywhere else and a CA from most other folders.

| File | Variable | Owner and mode |
|---|---|---|
| CA certificate | `hyperi_receiver_tls_ca_file` | root, `0644` |
| Client certificate | `hyperi_receiver_tls_client_cert_file` | root, `0644` |
| Client private key | `hyperi_receiver_tls_client_key_file` | `0600` root, or `0640` root and the rsyslog group where rsyslog drops privileges (`syslog` on Ubuntu) |

One client certificate for every host means one certificate and key to rotate. Issue one per host when the receiver must tell hosts apart.

## Examples

Encrypted to EdgeStream Hub over a VPN, with no certificates:

```yaml
all:
  vars:
    hyperi_receiver_address: "esh.example.com"
    hyperi_receiver_transport: "tls"
    hyperi_receiver_tls_verify: false
    hyperi_receiver_port_audit: "6514"
    hyperi_receiver_port_syslog: "6515"
```

Encrypted, with the receiver's certificate from your own CA:

```yaml
all:
  vars:
    hyperi_receiver_address: "receiver.example.com"
    hyperi_receiver_transport: "tls"
    hyperi_receiver_tls_ca_file: "/etc/rsyslog.d/tls/ca.pem"
    hyperi_receiver_port_audit: "6514"
    hyperi_receiver_port_syslog: "6515"
```

Acknowledged and encrypted to a RELP receiver, with a client certificate:

```yaml
all:
  vars:
    hyperi_receiver_address: "relay.example.com"
    hyperi_receiver_transport: "relp-tls"
    hyperi_receiver_tls_ca_file: "/etc/rsyslog.d/tls/ca.pem"
    hyperi_receiver_tls_client_cert_file: "/etc/rsyslog.d/tls/client.pem"
    hyperi_receiver_tls_client_key_file: "/etc/rsyslog.d/tls/client.key"
    hyperi_receiver_port_audit: "20514"
    hyperi_receiver_port_syslog: "20515"
```

Every deploy that starts services checks that rsyslog holds a connection to each port, even one that changed nothing. If it doesn't, the run stops with what rsyslog said and the last config that worked goes back. A host that never had one keeps the new config. Its records wait on disk.

The rendered config lands in `/etc/rsyslog.d/99-hyperi-rsyslog.conf`. The role runs `rsyslogd -N1` over the whole rsyslog config and fails the run on an error or a missing work directory.
