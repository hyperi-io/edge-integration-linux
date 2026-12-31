# Uninstall

`hyperi_audit_state: absent` takes the role off a host. Its audit records and its syslog stop reaching the receiver, so put whatever replaces it in place in the same change.

```sh
ansible-playbook -i environments/prod site.yml --limit old-host -e hyperi_audit_state=absent
```

- Reboot each host the play tells you to. The kernel's rules are locked, so it has this role's rules until then.
- The play names the files of any records the receiver never took. Deploy the role again with the same receiver to send them, or delete those files and lose the records.
- With `hyperi_audit_start_services: false` nothing is restarted, so rsyslog keeps sending until you restart it.
- A second run changes nothing.

To take a host out for good, set it in that host's variables and drop the host from the inventory after the run.

| The role | A removal |
|---|---|
| Set nine values in `/etc/audit/auditd.conf` ([the list](configuration.md#auditdconf)) | Puts back the lines the first deploy recorded in `/var/lib/hyperi_audit/before.json`. |
| Put `# hyperi_audit: ` in front of `-a task,never` in `/etc/audit/rules.d/audit.rules` (SUSE, Azure Linux and Amazon Linux 2023 and later ship it) | Takes that off, so the host audits no syscalls once its rules load again. |
| Added `$IncludeConfig /etc/rsyslog.d/*.conf` to `/etc/rsyslog.conf` between two `hyperi_audit` comments, where nothing included `rsyslog.d` | Takes out all three lines. |
| Wrote its rules, its forwarder and its systemd and tmpfiles drop-ins | Deletes them. That goes for a `hyperi-audit.rules` you copied there by hand as well. On a locked host one drop-in goes at the next boot. |
| Loaded the SELinux module `rsyslog_read_audit_logs` | Removes it. |
| Made `/var/lib/rsyslog`, where rsyslog had no work directory | Deletes it if it's empty. |
| Installed the TLS check, where `hyperi_audit_compliance` was true | Deletes it with its account and its records in `/var/log/hyperi-tls`. A folder with a file of yours in it stays. |

An older release recorded none of that. With no `before.json` on the host, `auditd.conf` keeps the role's values, and an older release's edits to `audit.rules` and `rsyslog.conf` stay. The play says so.

These stay:

- auditd and rsyslog, both running, unless `hyperi_audit_start_services` is `false`.
- Every package the role installed, because something else may use it by now.
- The SELinux labels on the receiver's ports, which let syslog use them. Check them before another service takes a port.

## By hand

For a host Ansible can't reach any more. Run it all as root.

If the account `hyperi-tls` or any of the folders below is there, remove the TLS check first. The account and records stay on a host where the check was turned off. This takes the whole of its four folders, so move out any file of your own, such as a site profile:

```sh
systemctl disable --now hyperi-tls.timer || true
systemctl stop hyperi-tls.service || true
rm -f /etc/systemd/system/hyperi-tls.service /etc/systemd/system/hyperi-tls.timer /etc/logrotate.d/hyperi-tls /etc/tmpfiles.d/hyperi-tls.conf
rm -rf /usr/lib/hyperi-tls /etc/hyperi-tls /var/lib/hyperi-tls /var/log/hyperi-tls
! id hyperi-tls || userdel hyperi-tls
! getent group hyperi-tls || groupdel hyperi-tls
```

Then the rest:

1. Note the work directory if the first line prints one. If your own rsyslog queues or `imfile` inputs use it too, set it in `/etc/rsyslog.conf`. Then delete the rules file and the forwarder:

   ```sh
   grep -i workdirectory /etc/rsyslog.d/99-hyperi-rsyslog.conf
   rm -f /etc/audit/rules.d/hyperi-audit.rules /etc/rsyslog.d/99-hyperi-rsyslog.conf
   for unit in auditd audit-rules augenrules; do
     rm -f "/etc/systemd/system/$unit.service.d/10-hyperi-order.conf"
   done
   rm -f /etc/tmpfiles.d/zz-hyperi-audit.conf
   ```

2. Undo its two edits:

   ```sh
   test ! -f /etc/audit/rules.d/audit.rules || sed -i -E 's/^# hyperi_audit: ( *-[aA])/\1/' /etc/audit/rules.d/audit.rules
   sed -i '/^# BEGIN hyperi_audit$/,/^# END hyperi_audit$/d' /etc/rsyslog.conf
   ```

3. Put the `auditd_conf` lines in `/var/lib/hyperi_audit/before.json` back in `/etc/audit/auditd.conf`. Where one is empty, delete that setting's line. Note what `rsyslog_workdir` says for step 8. With no such file, take `auditd.conf` from your config management or a backup. Reinstalling the audit package keeps a changed config file. An older release added `$IncludeConfig /etc/rsyslog.d/*.conf` to the end of `/etc/rsyslog.conf` with no marks round it, so compare that with your backup too.
4. On SELinux hosts, remove the policy module:

   ```sh
   semodule -r rsyslog_read_audit_logs
   ```

5. Write the merged rules file without the role's, or the next boot loads them again. Then check whether the kernel is locked:

   ```sh
   augenrules
   auditctl -s | grep enabled
   ```

   `enabled 2` or `enabled=2` means it is. Reboot and skip the next step. If `augenrules` said it was `exiting with no changes`, the boot writes the merged file.
6. Otherwise restart the services, clear the kernel's rules and load what's left. EL's auditd unit sets `RefuseManualStop=yes`, so restart auditd there with `service auditd restart` in place of `systemctl`. If your own rules lock the kernel, the restart has loaded them and the last two lines fail, which is fine.

   ```sh
   systemctl daemon-reload
   systemctl restart auditd rsyslog
   auditctl -D
   augenrules --load
   ```

7. In rsyslog's work directory, look for the role's queue files: `hyperi_audit*`, `hyperi_syslog*`, `hyperi_compliance*` and `hyperi_cloud_*`. They hold records the receiver never got. If you want those, put the forwarder back until they've gone. Else delete them and the read positions this prints. The directory is the one step 1 printed, or the one your rsyslog config sets. On SUSE look in `/` too, where older releases left them.

   ```sh
   grep -lE '(/var/log/audit/audit[.]log|/var/log/hyperi-tls/records[.]ndjson)("|$)' imfile-state:*
   ```

8. Delete what's left of the role:

   ```sh
   rm -f /etc/systemd/system/audit-rules.service.d/10-hyperi-locked.conf
   rm -rf /var/lib/hyperi_audit
   rm -f /var/run/hyperi-audit-reboot
   for unit in auditd audit-rules augenrules; do
     rmdir "/etc/systemd/system/$unit.service.d" 2>/dev/null || true
   done
   systemctl daemon-reload
   ```

   Where `rsyslog_workdir` was `false` the role made `/var/lib/rsyslog`, so run `rmdir /var/lib/rsyslog` as well.

9. Check the host:

   ```sh
   auditctl -l | grep -cE 'key=(T1059_)?root_tmp'   # 0
   test -e /etc/rsyslog.d/99-hyperi-rsyslog.conf || echo removed
   systemctl is-active auditd rsyslog            # active, twice
   ```

Then confirm at the receiver that records from the host have stopped arriving on the audit and syslog ports.

A run that stopped part way through a restart can leave `/run/systemd/system/auditd.service.d/10-hyperi-allow-stop.conf` behind until the next reboot. Delete it and run `systemctl daemon-reload` if it is there.
