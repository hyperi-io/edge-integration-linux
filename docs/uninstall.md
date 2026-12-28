# Uninstall

Removal is by hand, as root on each host. The TLS check is the exception, because the role removes it when you turn it off. Removing the role stops the host's audit stream reaching the receiver, so put whatever replaces it in place in the same change.

| The role | Reverse it by |
|---|---|
| Wrote `/etc/audit/rules.d/hyperi-audit.rules` | Deleting it. |
| Removed `-a task,never` from `/etc/audit/rules.d/audit.rules` (SUSE, Azure Linux and Amazon Linux 2023 and later ship it) | Adding that line back in step 1, if you want syscall auditing off. |
| Set nine values in `/etc/audit/auditd.conf` | Restoring the file from config management or a backup ([the values](configuration.md#auditdconf)). Reinstalling the audit package keeps a changed config file. |
| Wrote `/etc/rsyslog.d/99-hyperi-rsyslog.conf` | Deleting it, then its queue files in rsyslog's work directory. |
| Created `/var/lib/rsyslog`, where the host's config set no work directory and it wasn't there | Deleting it if nothing else uses it. The SELinux label on one that was there is the policy's own and can stay. |
| Appended `$IncludeConfig /etc/rsyslog.d/*.conf` to `/etc/rsyslog.conf`, where nothing included `rsyslog.d` | Deleting that line, where it is the file's only mention of `rsyslog.d`. |
| Wrote `/etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf` (audit 4) | Deleting it, then `systemctl daemon-reload`. |
| Loaded the SELinux module `rsyslog_read_audit_logs` and labelled the receiver ports | `semodule -r` and `semanage port -d`. The port labels are harmless to leave. |
| Installed the [rsyslog module](transport.md) for a TLS or RELP transport, the SELinux policy tools on SELinux hosts where it forwarded, and `audit-rules` and `findutils` where they were missing | Removing each package after step 8 where nothing else uses it. |
| Installed the TLS check, where `hyperi_audit_compliance` was true | The commands below. The packages it installed stay (`python3`, `logrotate`, `util-linux` and the one with `useradd`). So does a folder with a file of yours in it. |

If the TLS check is on, run the role once with `hyperi_audit_compliance: false`. Then remove its account, its group where `userdel` left one (Ubuntu) and its records:

```sh
userdel hyperi-tls
! getent group hyperi-tls || groupdel hyperi-tls
rm -rf /var/log/hyperi-tls
```

Then remove the rest:

1. Note the work directory if the first line prints one. If your own rsyslog queues or `imfile` inputs use it too, set it in `/etc/rsyslog.conf`. Then delete the rules file and the forwarder:

   ```sh
   grep -i workdirectory /etc/rsyslog.d/99-hyperi-rsyslog.conf
   rm -f /etc/audit/rules.d/hyperi-audit.rules /etc/rsyslog.d/99-hyperi-rsyslog.conf
   rm -f /etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf
   rm -rf /var/lib/hyperi_audit
   ```

2. Restore `/etc/audit/auditd.conf` from your config management or backup.
3. In `/etc/rsyslog.conf`, delete `$IncludeConfig /etc/rsyslog.d/*.conf` if nothing else in the file mentions `rsyslog.d`. EL 8 and later, Amazon Linux and current Debian include it themselves, and the role left those files alone.
4. On SELinux hosts, remove the policy module:

   ```sh
   semodule -r rsyslog_read_audit_logs
   ```

5. Check `auditctl -s`. If it shows `enabled 2` or `enabled=2`, the kernel is locked. Reboot and skip the next step.
6. Otherwise load the remaining rules and restart the services. EL's auditd unit sets `RefuseManualStop=yes`, so restart auditd there with `service auditd restart` in place of `systemctl`.

   ```sh
   systemctl daemon-reload
   augenrules --load
   systemctl restart auditd rsyslog
   ```

7. Delete what the forwarder left in rsyslog's work directory: the queue files named `hyperi_audit*`, `hyperi_syslog*`, `hyperi_compliance*` and `hyperi_cloud_*`, and the read positions in `audit.log` and `records.ndjson`. Those are the files `grep -lE 'audit.log|hyperi-tls' imfile-state:*` prints there. The directory is the one step 1 printed, or the one your rsyslog config sets. On SUSE look in `/` too.
8. Check the host:

   ```sh
   auditctl -l | grep -cE 'key=(T1059_)?root_tmp'   # 0
   test -e /etc/rsyslog.d/99-hyperi-rsyslog.conf || echo removed
   systemctl is-active auditd rsyslog            # active, twice
   ```

Then confirm at the receiver that records from the host have stopped arriving on the audit port.

A run that stopped part way through a restart can leave `/run/systemd/system/auditd.service.d/10-hyperi-allow-stop.conf` behind until the next reboot. Delete it and run `systemctl daemon-reload` if it is there.
