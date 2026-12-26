# Uninstall

Removal is by hand, as root on each host. The TLS check is the exception, because the role removes it when you turn it off. Removing the role stops the host's audit stream reaching the receiver, so put whatever replaces it in place in the same change.

| The role | Reverse it by |
|---|---|
| Wrote `/etc/audit/rules.d/hyperi-audit.rules` | Deleting it. The other files in `rules.d` were never touched. |
| Set nine values in `/etc/audit/auditd.conf` | Restoring the file from config management or a backup ([the values](configuration.md#auditdconf)). Reinstalling the audit package keeps a changed config file. |
| Wrote `/etc/rsyslog.d/99-hyperi-rsyslog.conf` | Deleting it, then its queue files in rsyslog's work directory. |
| Created `/var/lib/rsyslog`, where the host's config set no work directory and it wasn't there | Deleting it if nothing else uses it. The SELinux label on one that was there is the policy's own and can stay. |
| Appended `$IncludeConfig /etc/rsyslog.d/*.conf` to `/etc/rsyslog.conf`, where nothing included `rsyslog.d` | Deleting that line, where it is the file's only mention of `rsyslog.d`. |
| Wrote `/etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf` (audit 4) | Deleting it, then `systemctl daemon-reload`. |
| Set `USE_AUGENRULES="yes"` in `/etc/sysconfig/auditd` (el6) | Running `augenrules`, then setting it back to `"no"`. |
| Loaded the SELinux module `rsyslog_read_audit_logs` and labelled the receiver ports | `semodule -r` and `semanage port -d`. The port labels are harmless to leave. |
| Installed the [rsyslog module](transport.md) for a TLS or RELP transport, the SELinux policy tools on SELinux hosts where it forwarded, and `audit-rules` and `findutils` where they were missing | Removing the package, if nothing else uses it. |
| Installed the TLS check, where `hyperi_audit_compliance` was true | Running the role once with it `false`, then `userdel hyperi-tls`, `groupdel hyperi-tls` where the group is still there (Ubuntu), and deleting `/var/log/hyperi-tls`. `python3` and `logrotate` stay, and so does a folder with a file of yours in it. |

Turn the TLS check off first, if it is on. Then remove the rest:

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

5. Check `auditctl -s`. If it shows `enabled 2`, the kernel is locked: reboot, and skip the next step. On el6 first run `augenrules` and set `USE_AUGENRULES="no"`. With `"no"` the boot loads `/etc/audit/audit.rules` as it stands.
6. Otherwise load the remaining rules and restart the services. EL's auditd unit sets `RefuseManualStop=yes`, so restart auditd there with `service auditd restart` in place of `systemctl`. el6 has no `systemctl`: use `service auditd restart` and `service rsyslog restart`.

   ```sh
   systemctl daemon-reload
   augenrules --load
   systemctl restart auditd rsyslog
   ```

7. Delete what the forwarder left in rsyslog's work directory: the queue files named `hyperi_audit*`, `hyperi_syslog*` and `hyperi_compliance*`, and the read position in `audit.log`. That is `audit_log` on el6 and elsewhere the file `grep -l audit.log imfile-state:*` prints there. The directory is the one step 1 printed, or the one your rsyslog config sets. On SUSE look in `/` too.
8. Check the host:

   ```sh
   auditctl -l | grep -cE 'key=(T1059_)?root_tmp'   # 0
   test -e /etc/rsyslog.d/99-hyperi-rsyslog.conf || echo removed
   systemctl is-active auditd rsyslog            # active, twice
   ```

Then confirm at the receiver that records from the host have stopped arriving on the audit port.

A run that stopped part way through a restart can leave `/run/systemd/system/auditd.service.d/10-hyperi-allow-stop.conf` behind until the next reboot. Delete it and run `systemctl daemon-reload` if it is there.
