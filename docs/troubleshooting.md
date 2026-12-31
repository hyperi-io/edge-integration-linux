# Troubleshooting

Most failures name themselves: the role checks its inputs before it changes anything, checks the host as it goes, and fails with a message that says what to set. The TLS check's needs and its profile are checked after the packages are installed, and a failure there stops the run before auditd and rsyslog are set up. Find the message below. When a run succeeds and records still do not arrive, walk the path at the end of this page.

| Message contains | Cause | Fix |
|---|---|---|
| `receiver address is not set` | Neither `hyperi_audit_receiver_address` nor `collector_address` is set and the host has no [cloud log service](transport.md#cloud-log-services) to send to. | Set `hyperi_audit_receiver_address` in the inventory, or pass `-e hyperi_audit_receiver_address=<host>`. Or set up a cloud log service as the message says. On AWS a line above it, `Found no CloudWatch Logs syslog endpoint`, names the lookup that failed. |
| `hyperi_audit_cloud_copy is on` | The host has no cloud log service to copy to. | Set one up as the message says, or turn the copy off. |
| `must be a host name or IP address` | The receiver address or `hyperi_audit_cloudwatch_address` isn't one host name or IP address. | Fix the variable the message names: no port, scheme or list. |
| `here: set hyperi_audit_transport` | The cloud log service the role found doesn't take that transport. | Use one the message names, or set a receiver. |
| `out of -e and the role's parameters` | The role found a cloud log service, and an extra variable or a role parameter holds another receiver or port. Both outrank what the role sets. | Remove it, or set `hyperi_audit_receiver_address` to a receiver. |
| `must be true or false` | The switch the message names has another value. | Use `true` or `false`. One message names `hyperi_audit_compliance_profile` as well, so check that too. |
| `hyperi_audit_state must be present or absent` | It has another value. | `present` deploys and `absent` [removes](uninstall.md). |
| `hyperi_audit_user_watch_max must be a whole number` | It has another value. | Use 0 or more. |
| `must be one of` | A transport or TLS mode the role doesn't know. | Use a value from [configuration](configuration.md#role-variables). |
| `are gone` | The inventory still has one of the four settings in the message. The `assertion` line above it says which. | Delete it and use what replaced it ([old and new](configuration.md#deprecated-variables)). |
| `hyperi_audit_profiles must be a list of` | It has a single value, or a name that isn't a level, an overlay or a service the role knows. | Write it as a list, such as `[medium, web]`, and check each name against the message and [services.yml](../roles/hyperi_audit/vars/services.yml). |
| `must be a list of` | Another list setting has a single value, or an entry the role can't use, such as a path that ends in `/`. | Write it as a list, and fix the entry the message names. |
| `can't have root in it` | `hyperi_audit_service_accounts` names `root`. | Take it out. `medium` logs the commands a person runs as root. |
| `must be a TCP port` | A port outside 1 to 65535, or not a number. | Fix the variable the message names. Where it names a cloud service's port, fix that agent's config. |
| `relp-tls does not support tls_mode=server` | librelp negotiates mutual authentication for any authenticated mode. | Use `anon` or `mutual` with `relp-tls`. |
| `has no RELP module` | Amazon Linux 2023 and later don't package one. | Set `hyperi_audit_transport` to `tcp` or `syslog-tls`. |
| `hyperi_audit_tls_ca_file must be set` | `server` and `mutual` check the receiver against a CA. | Point it at the CA file on the endpoint. |
| `must both be set for tls_mode=mutual` | `mutual` needs the endpoint's certificate and key. | Set `hyperi_audit_tls_client_cert` and `hyperi_audit_tls_client_key`. |
| `must be an absolute path` | A TLS file path is relative, or holds quotes or whitespace. | Use an absolute path with neither. |
| `hyperi_audit_tls_permitted_peer must be set` | The receiver is addressed by IP, and the certificate check needs a name. | Set it to the name in the receiver's certificate. |
| `this role supports RHEL and CentOS 7 and later` | The host runs RHEL, CentOS, Oracle Linux or Scientific Linux 6. | Move it to a [supported release](supported-distros.md). |
| `this role needs rsyslog 7 or later` | The host is older than any release the role supports. | Move it to a [supported release](supported-distros.md). |
| `could not parse versions` | `rsyslogd -v` or `ausearch -v` printed something unexpected. | Run both by hand on the host and check the packages installed. |
| `hyperi_audit_compliance must be true or false` | One of the two TLS check settings has a value the role can't use. | Use `true` or `false`, and a profile's name or a mapping ([configuration](configuration.md#role-variables)). |
| `hyperi_audit_compliance needs` | The host's python3, rsyslog or systemd is too old for the TLS check. | Set `hyperi_audit_compliance: false` for that host. |
| `not run:` and `can be changed by an account` | Another account can change that file or folder, so the TLS check won't run with it. The words are in its summary record and in `journalctl -t hyperi-compliance`. | Find out who changed it. Give the path to root, take write access from everyone else and run the role again to write its files afresh. |
| `not run:` and `could not be looked at` | That file is gone, or the check's account can't reach it. | Run the role again. |
| `the check stopped on an error` | The TLS check failed. The words are in its summary record. | Read the error with `journalctl -t hyperi-compliance`. |
| `not run: /etc/machine-id is empty` | The host has no id to report under. | Run `systemd-machine-id-setup`. |
| `is not a key of a profile`, `is not valid`, `is not a known name`, `is there twice`, `no built-in profile is named`, `is not a built-in profile`, `is a built-in profile's` | A mistake in `hyperi_audit_compliance_profile`, which the message names. | Fix it ([the format](../shared/compliance/profile-rules.md)). |
| `has -a task,never` | The file it names has a rule that turns syscall auditing off, so no other rule fires. The run stopped before it changed anything. | Remove that line, run the role again and reboot. |
| `sets $LocalHostIPIF too late` | The directive comes after rsyslog loads imuxsock. rsyslog can then crash when it queues a local line on disk, and the lines still in memory go with it. The run stopped before it wrote the forwarder. It looks in `/etc/rsyslog.conf` and the `.conf` files in `/etc/rsyslog.d` alone. | Move the line to the top of `/etc/rsyslog.conf` and run the role again. |
| `Check the rsyslog config parses` fails | `rsyslogd -N1` found an error in the merged rsyslog config. | Run `rsyslogd -N1` on the host and fix the line it names. A second `$IncludeConfig /etc/rsyslog.d/*.conf` added by hand is the usual one. |
| `can not be accessed` | rsyslog can't open the work directory its config sets. | Create the directory, or give rsyslog access to it. |
| `no working or state file directory` | rsyslog has no work directory it can use. | Set one that exists in `/etc/rsyslog.conf`. |
| `'_AnsiblePathHookFinder' object has no attribute 'find_spec'` | An `ansible-core` 2.12 run on Python 3.12 or later. | Run it with `uvx --python 3.10` ([legacy targets](deploying-to-legacy-targets.md)). |

Warnings do not stop the run, and each one says something you may want to act on:

| Warning | Meaning | Do |
|---|---|---|
| `This host boots without audit=1` | If auditd stalls for about 2 seconds the kernel drops the events it holds and doesn't count them. | Add it to the boot line ([how](security-considerations.md#boot-with-audit1)). |
| `The kernel audit config is locked (enabled=2)` | An earlier run locked the rules. `auditd.conf` changes apply now, and the rules at the next reboot. | Reboot when it suits, then check `auditctl -l`. |
| `Reboot this host. Its kernel is locked` | A removal took the role off, and the kernel keeps its rules until the next boot. | Reboot. |
| `The receiver never took the records in` | A removal found records still queued on disk. | Deploy the role again with the same receiver to send them, or delete the files it names. |
| `There is no /var/lib/hyperi_audit/before.json` | An older release deployed this host, or someone copied the rules there, so a removal can't put back what it had. | Put `auditd.conf` back from config management or a backup, and check the two files the message names. |
| `Restart auditd and rsyslog. hyperi_audit_start_services is false` | A removal restarted nothing. | Restart both when it suits. rsyslog sends until then. |
| `Reboot this host` in a deploy | `-a task,never` turned syscall auditing off here. Processes already running stay unaudited, and a locked kernel audits no syscall at all. Every run says so until the reboot. | Reboot. |
| `none of its services or programs are on this host` | The overlay or service found no config or program it knows, so it added no rules for one. `web` still watches a web root. | Install the service, then run the role again. For one in another place, use `hyperi_audit_service_accounts` and `hyperi_audit_service_folders`. |
| `This host has no account or folder called` | A name in `hyperi_audit_service_accounts`, `hyperi_audit_automation_users` or `hyperi_audit_service_folders` isn't here. | Nothing, where one list serves a fleet. Else fix the name, or run the role again once it's there. |
| `this role has no rules for it` | The name is in hyperi-agent's list for another system, such as `iis`. | Nothing. One list can serve a whole fleet. |
| `A container runtime is installed` | It's there and `hyperi_audit_containers` is `false`. | Leave it, or set it to `true` to log them. |
| `hyperi_audit_containers needs AppArmor or SELinux` | `hyperi_audit_containers` is `true` and the host has neither on. | Turn one on. No rule can tell a container's command from the host's without a label. |
| `WARNING: Kernel holds N of the M rules` | The kernel loaded fewer rules than `augenrules` merged, beyond the ones the line names as unloadable here (a missing directory, no SELinux, an AppArmor profile that isn't loaded, a repeated rule). On el7 the kernel has no filesystem filter and skips `exclude_tracefs` and `exclude_debugfs`, and that is expected. On a current kernel something else kept a rule out. | A locked kernel takes no rule, so on a test host that isn't locked, load the rules one at a time with `auditctl` to find the line it rejects. |
| `the merged ruleset does not end in -e 2` | A file in `rules.d` sorts after `hyperi-audit.rules` and sets `-e` itself. | Rename that file to sort first, or drop its `-e` line. |

When records are not arriving, walk the path from the host outward, as root on the host, and stop at the first check that fails:

1. `systemctl is-active auditd rsyslog` prints `active` twice.
2. `tail -n 3 /var/log/audit/audit.log` shows recent records. If not, auditd is not writing, or the kernel holds no rules (`auditctl -l`).
3. `ls -l /var/log/audit/audit.log` shows a group rsyslog runs in, mode `0640` or wider. On Debian and Ubuntu that is `adm`.
4. `grep -E '^\s*(\$IncludeConfig|include\().*rsyslog\.d/' /etc/rsyslog.conf` finds an uncommented include, so rsyslog reads `/etc/rsyslog.d/99-hyperi-rsyslog.conf`.
5. `rsyslogd -N1` reports no errors.
6. The receiver port answers from the host: `timeout 5 bash -c '</dev/tcp/<receiver>/12201' && echo open`. If not, check firewalls on the path, and on SELinux hosts `semanage port -l | grep 12201`.
7. With a TLS transport, rsyslog's log names any handshake failure. `No supported cipher suites have been found` under `anon` means the host's crypto policy turns off anonymous ciphers: use `server` or `mutual` ([transport](transport.md)).

If all seven pass, rsyslog has what it needs to send. Run `logger hyperi-test` and look for that line at the receiver on the syslog port. With a [cloud log service](transport.md#cloud-log-services) as the receiver, test the target and port in `99-hyperi-rsyslog.conf` in step 6 instead. The role sends an Azure or Google agent no syslog line, so look for an audit record there. If it doesn't arrive, `journalctl -u rsyslog` names a suspended action or a failed connection.
