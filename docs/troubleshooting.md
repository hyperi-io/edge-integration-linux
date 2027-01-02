# Troubleshooting

Most failures name themselves: the role checks its inputs before it changes anything, checks the host as it goes, and fails with a message that says what to set. The TLS check's needs and its profile are checked after the packages are installed, and a failure there stops the run before auditd and rsyslog are set up. Find the message below. When a run succeeds and records still do not arrive, walk the path at the end of this page.

| Message contains | Cause | Fix |
|---|---|---|
| `receiver address is not set` | `hyperi_receiver_address` isn't set and the host has no [cloud log service](transport.md#cloud-log-services) to send to. | Set `hyperi_receiver_address` in the inventory, or pass `-e hyperi_receiver_address=<host>`. Or set up a cloud log service as the message says. On AWS a line above it, `Found no CloudWatch Logs syslog endpoint`, names the lookup that failed. |
| `hyperi_linux_cloud_copy is on` | The host has no cloud log service to copy to. | Set one up as the message says, or turn the copy off. |
| `must be a host name or IP address` | The receiver address or `hyperi_linux_cloudwatch_address` isn't one host name or IP address. | Fix the variable the message names: no port, scheme or list. |
| `here: set hyperi_receiver_transport` | The cloud log service the role found doesn't take that transport. | Use one the message names, or set a receiver. |
| `unable to convert to bool` or `must be true or false` | The switch the message names has another value. | Use `true` or `false`. |
| `unable to convert to int` | A port that isn't a number. | Fix the variable the message names. |
| `hyperi_linux_user_watch_max must be a whole number` | It has another value. | Use 0 or more. |
| `must be one of` | `hyperi_linux_state` or `hyperi_receiver_transport` has a value the role doesn't know. | Use a value from [configuration](configuration.md#role-variables). |
| `needs a group in its name` | A bare `hyperi_profiles`. | Name it after a group, such as `hyperi_profiles_all`. |
| `is in no group` | `hyperi_profiles_<group>` for a group the host isn't in. | Fix the name or put the host in the group. |
| `could be the list of more than one group` | Two of the host's groups turn into the same variable name. | Rename a group. |
| `has to be a list of names` | `hyperi_profiles_<group>`, `hyperi_linux_profiles` or `hyperi_leave_out` is a single value or holds something other than names, or a group's list is empty. | Write it as a list, `[web]`. |
| `takes no level` | `hyperi_leave_out` names a level. | Name a lower level in the group's list. |
| `is in this play and sends for itself` | The play has hyperi-agent's role too, and both would send. | Set `hyperi_forward` to `false`. |
| `which is no profile` | A name in no shared list. | Use `low`, `medium`, `high`, `tls-check`, an [overlay](configuration.md#overlays) or a service in [services.yml](../ansible/roles/hyperi_linux/vars/services.yml). |
| `rsyslog holds no connection to` | Nothing answers there or one end turned the other's certificate down. The message has rsyslog's last lines. | Fix the address, port, firewall or certificate and run again. The records wait on the host's disk. |
| `must be a list of` | Another list setting has a single value, or an entry the role can't use, such as a path that ends in `/` or the account `root`. | Write it as a list and fix the entry the message names. `medium` logs the commands a person runs as root. |
| `must be a TCP port` | A port outside 1 to 65535, or one with a zero in front. | Fix the variable the message names. Where it names a cloud service's port, fix that agent's config. |
| `relp-tls checks both ends or neither` | The certificate check is on with no client files, or off with them. With no client certificate librelp checks nobody. | Set the two client files and leave `hyperi_receiver_tls_verify` on or turn it off and set neither. |
| `has no RELP module` | Amazon Linux 2023 and later don't package one. | Set `hyperi_receiver_transport` to `tcp` or `tls`. |
| `together, or neither` | One of the two client files is set. | Set `hyperi_receiver_tls_client_cert_file` and `hyperi_receiver_tls_client_key_file`. |
| `must be an absolute path` | A TLS file path is relative, or holds quotes or whitespace. | Use an absolute path with neither. |
| `so set hyperi_receiver_tls_server_name` | A certificate has a name and the receiver is set by IP address. | Set it to the name in the receiver's certificate. |
| `must have no quotes or whitespace` | The server name has one. | Take it out. |
| `this role supports RHEL and CentOS 7 and later` | The host runs RHEL, CentOS, Oracle Linux or Scientific Linux 6. | Move it to a [supported release](supported-distros.md). |
| `this role needs rsyslog 7 or later` | The host is older than any release the role supports. | Move it to a [supported release](supported-distros.md). |
| `could not parse versions` | `rsyslogd -v` or `ausearch -v` printed something unexpected. | Run both by hand on the host and check the packages installed. |
| `must be a profile's name or a mapping` | `hyperi_tls_check_profile` is a list, a number or a path. | Use a profile's name or a mapping ([configuration](configuration.md#role-variables)). |
| `tls-check needs` | The host's python3, rsyslog or systemd is too old for the TLS check. | Set `hyperi_leave_out: [tls-check]` for that host. |
| `not run:` and `can be changed by an account` | Another account can change that file or folder, so the TLS check won't run with it. The words are in its summary record and in `journalctl -t hyperi-compliance`. | Find out who changed it. Give the path to root, take write access from everyone else and run the role again to write its files afresh. |
| `not run:` and `could not be looked at` | That file is gone, or the check's account can't reach it. | Run the role again. |
| `the check stopped on an error` | The TLS check failed. The words are in its summary record. | Read the error with `journalctl -t hyperi-compliance`. |
| `not run: /etc/machine-id is empty` | The host has no id to report under. | Run `systemd-machine-id-setup`. |
| `is not a key of a profile`, `is not valid`, `is not a known name`, `is there twice`, `no built-in profile is named`, `is a built-in profile's` | A mistake in `hyperi_tls_check_profile`, which the message names. | Fix it ([the format](../shared/compliance/profile-rules.md)). |
| `has -a task,never` | The file it names has a rule that turns syscall auditing off, so no other rule fires. The run stopped before it changed anything. | Remove that line, run the role again and reboot. |
| `sets $LocalHostIPIF too late` | The directive comes after rsyslog loads imuxsock. rsyslog can then crash when it queues a local line on disk, and the lines still in memory go with it. The run stopped before it wrote the forwarder. It looks in `/etc/rsyslog.conf` and the `.conf` files in `/etc/rsyslog.d` alone. | Move the line to the top of `/etc/rsyslog.conf` and run the role again. |
| `Check the rsyslog config parses` fails | `rsyslogd -N1` found an error in the merged rsyslog config. | Run `rsyslogd -N1` on the host and fix the line it names. A second `$IncludeConfig /etc/rsyslog.d/*.conf` added by hand is the usual one. |
| `could not be accessed: Permission denied` | rsyslog can't read a certificate or key. On Ubuntu its AppArmor profile stops it, whatever the file's mode. | Move the file to a folder under `/etc/rsyslog.d`. |
| `can not be accessed` | rsyslog can't open the work directory its config sets. | Create the directory, or give rsyslog access to it. |
| `no working or state file directory` | rsyslog has no work directory it can use. | Set one that exists in `/etc/rsyslog.conf`. |
| `'_AnsiblePathHookFinder' object has no attribute 'find_spec'` | An `ansible-core` 2.12 run on Python 3.12 or later. | Run it with `uvx --python 3.10` ([legacy targets](deploying-to-legacy-targets.md)). |

Warnings do not stop the run, and each one says something you may want to act on:

| Warning | Meaning | Do |
|---|---|---|
| `This host boots with audit=1 from its next reboot` | The role has put it on the boot line, and the running kernel started without it. | Reboot when it suits. Each run says so until then. |
| `The role can't put audit=1 on this host's boot line` | It's a container, a Proxmox host that uses `proxmox-boot-tool`, or its boot loader isn't one the role knows. | Add it [by hand](security-considerations.md#boot-with-audit1), or set `hyperi_linux_boot_audit: false` to hide the message. |
| `has an audit= of its own that isn't audit=1` | Someone set another value, such as `audit=0`, so the role left it. | Change it to `audit=1` if nothing needs it off. |
| `has an audit=1 of its own that not every kernel has yet` | It's in the boot config and not in every kernel's options. | Write the boot menu again, such as with `update-grub`, or set it for every kernel with `grubby`. |
| `The boot loader's own tool failed` | The role couldn't put `audit=1` on the boot line, and took back what it had changed. | Run again with `-v`, fix what the tool says and run the role again. |
| `the boot menu came out without it` | The role added `audit=1`, and something set the boot line again after it. | Look for a later file in `/etc/default/grub.d` that sets `GRUB_CMDLINE_LINUX` or an `audit=` of its own, and have `audit=1` there. |
| `The boot loader the role put audit=1 in has changed or its tool failed` | The `audit=1` can still be in that loader's config. | Run again with `-v` and fix what the tool says. Where the host has another boot loader now, take `audit=1` out of the old one's config yourself and delete `/var/lib/hyperi_audit/boot-audit`. The next run then sets the new one. |
| `still boots without it` | The role set `audit=1` and the host has restarted since, so its boot loader reads another config. | Look at how the host boots, such as its own image or a network boot, and add it there. |
| `The kernel audit config is locked (enabled=2)` | An earlier run locked the rules. `auditd.conf` changes apply now, and the rules at the next reboot. | Reboot when it suits, then check `auditctl -l`. |
| `Reboot this host. Its kernel is locked` | A removal took the role off, and the kernel keeps its rules until the next boot. | Reboot. |
| `The receiver never took the records in` | A removal found records still queued on disk. | Deploy the role again with the same receiver to send them or run the removal again with `hyperi_linux_purge: true` to delete them. |
| `There is no /var/lib/hyperi_audit/before.json` | The removal has no record of what the host had. A first deploy stopped before it wrote one, an earlier release deployed the host, or someone copied the role's files there by hand. | If the role changed `auditd.conf`, put yours back from config management or a backup. |
| `Restart auditd and rsyslog. hyperi_linux_start_services is false` | A removal restarted nothing. | Restart both when it suits. rsyslog sends until then. |
| `Reboot this host` in a deploy | `-a task,never` turned syscall auditing off here. Processes already running stay unaudited, and a locked kernel audits no syscall at all. Every run says so until the reboot. | Reboot. |
| `none of its services or programs are on this host` | The overlay or service found no config or program it knows. It added no rules for one. `web` still watches a web root. | Install the service, then run the role again. For one in another place, use `hyperi_linux_service_accounts` and `hyperi_linux_service_folders`. |
| `This host has no account or folder called` | A name in `hyperi_linux_service_accounts`, `hyperi_linux_automation_users` or `hyperi_linux_service_folders` isn't here. | Nothing, where one list serves a fleet. Else fix the name or run the role again once it's there. |
| `so it gets no copy` | The cloud copy isn't connected. The receiver still gets everything. | Check the service's agent or endpoint. |
| `Nothing here for linux` | The name is in hyperi-agent's list for another system, such as `iis`. | Nothing. One list can serve a whole fleet. |
| `A container runtime is installed` | It's there and `hyperi_containers` is `false`. | Leave it, or set it to `true` to log them. |
| `hyperi_containers needs AppArmor or SELinux` | `hyperi_containers` is `true`, and the host has neither on or runs a 6.8 kernel, as Ubuntu's matches no AppArmor label. | Turn one on. On a 6.8 kernel install `linux-generic-hwe-24.04` on Ubuntu 24.04, or go back to 5.15 on 22.04. Then reboot, run the role again, and reboot once more if it says the rules wait for one. |
| `WARNING: Kernel holds N of the M rules` | The kernel loaded fewer rules than `augenrules` merged, beyond the ones the line names as unloadable here (a missing directory, no SELinux, an AppArmor profile that isn't loaded, a repeated rule). On el7 the kernel has no filesystem filter and skips `exclude_tracefs` and `exclude_debugfs`, and that is expected. On a current kernel something else kept a rule out. | A locked kernel takes no rule, so on a test host that isn't locked, load the rules one at a time with `auditctl` to find the line it rejects. |
| `the merged ruleset does not end in -e 2` | A file in `rules.d` sorts after `hyperi-audit.rules` and sets `-e` itself. | Rename that file to sort first, or drop its `-e` line. |

## Records that look wrong

With the cause in the second column, these need nothing done.

| What you see | Why |
| --- | --- |
| `auditctl -l` shows `exe=` for a rule written as `exe!=` | Older versions, such as Ubuntu 24.04's, print it wrong. The kernel has the rule as it was written |
| `unix_chkpwd`, `sshd` or `cron` logs as `shadow`, or `sshd`, `rsyslogd` or the nightly `logrotate` as `session` or `login` | A kernel fault that came with [this commit](https://github.com/torvalds/linux/commit/81905b5acb), which distro updates have too. Once a watched file is replaced, a rule that leaves a program out no longer knows that program. So a password change or a log rotation brings extra events until a reboot. None is lost. `logrotate` run by a person logs by design, and with `compliance` on so does every writer |
| On RHEL 9 a `program_change` names a login file such as `~/.docker/config.json`, not a program | Its kernel looks up the programs a file's rules name each time the file is made, replaced or removed. The write then counts as one in that program's folder. We saw it on its 5.14 kernel, and not on Debian 13 or Ubuntu 24.04 |

## Records not arriving

When records are not arriving, walk the path from the host outward, as root on the host, and stop at the first check that fails:

1. `systemctl is-active auditd rsyslog` prints `active` twice.
2. `tail -n 3 /var/log/audit/audit.log` shows recent records. If not, auditd is not writing, or the kernel holds no rules (`auditctl -l`).
3. `ls -l /var/log/audit/audit.log` shows a group rsyslog runs in, mode `0640` or wider. On Debian and Ubuntu that is `adm`.
4. `grep -E '^\s*(\$IncludeConfig|include\().*rsyslog\.d/' /etc/rsyslog.conf` finds an uncommented include, so rsyslog reads `/etc/rsyslog.d/99-hyperi-rsyslog.conf`.
5. `rsyslogd -N1` reports no errors.
6. Each receiver port in `99-hyperi-rsyslog.conf` answers from the host: `timeout 5 bash -c '</dev/tcp/<receiver>/<port>' && echo open`. If not, check firewalls on the path, and on SELinux hosts `semanage port -l | grep <port>`.
7. With a TLS transport, rsyslog's log names any handshake failure. `No supported cipher suites have been found` with `hyperi_receiver_tls_verify: false` means the host's crypto policy turns off anonymous ciphers. Turn the check on ([transport](transport.md)). `relp-tls` then needs the two client files as well.

If all seven pass, rsyslog has what it needs to send. Run `logger hyperi-test` and look for that line at the receiver on the syslog port. With a [cloud log service](transport.md#cloud-log-services) as the receiver, test the target and port in `99-hyperi-rsyslog.conf` in step 6 instead. The role sends an Azure or Google agent no syslog line, so look for an audit record there. If it doesn't arrive, `journalctl -u rsyslog` names a suspended action or a failed connection.
