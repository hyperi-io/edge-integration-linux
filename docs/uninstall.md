# Uninstall

`hyperi_linux_state: absent` takes the role off a host. Its audit records and its syslog stop reaching the receiver. Put whatever replaces it in place in the same change.

```sh
ansible-playbook -i inventories/production hyperi.linux.fleet -e hyperi_hosts=old-host -e hyperi_linux_state=absent
```

- Reboot each host the play tells you to. The kernel's rules are locked, so it has this role's rules until then.
- The play names the files of any records the receiver never took and leaves them for root alone to read. Deploy the role again with the same receiver to send them or run the removal again with `hyperi_linux_purge: true` to delete them.
- With `hyperi_linux_start_services: false` rsyslog isn't restarted and keeps sending until you restart it.
- If the package manager is busy or broken the run stops. On Debian and Ubuntu that's before it changes anything. On an RPM distro it can be at the last step. Run it again.
- A second run changes nothing.

To take a host out for good, set it in that host's variables and drop the host from the inventory after the run.

| The role | A removal |
|---|---|
| Set nine values in `/etc/audit/auditd.conf` ([the list](configuration.md#auditdconf)) | Puts back the lines the first deploy recorded in `/var/lib/hyperi_audit/before.json`. |
| Put `# hyperi_audit: ` in front of `-a task,never` in `/etc/audit/rules.d/audit.rules` (SUSE, Azure Linux and Amazon Linux 2023 and later ship it) | Takes that off, so the host audits no syscalls once its rules load again. |
| Added `$IncludeConfig /etc/rsyslog.d/*.conf` to `/etc/rsyslog.conf` between two `hyperi_audit` comments, where nothing included `rsyslog.d` | Takes out all three lines. |
| Wrote its rules, its forwarder and its systemd and tmpfiles drop-ins | Deletes them. That goes for a `hyperi-audit.rules` you copied there by hand as well. On a locked host one drop-in goes at the next boot. |
| Put `audit=1` on the kernel's boot line | Takes it off. The host boots without it from its next reboot. GRUB's menu is written again, so it can differ from the old one in other ways, as after a kernel update. |
| Loaded the SELinux module `rsyslog_read_audit_logs` and labelled the receiver's ports | Removes both. |
| Installed packages | Removes each one that no other package depends on, even where a script of yours uses it. |
| Made `/var/lib/rsyslog`, where rsyslog had no work directory | Deletes it if it's empty. |
| Installed the TLS check, where the profiles had `tls-check` | Deletes it with its account and its records in `/var/log/hyperi-tls`. A folder with a file of yours in it stays. |

These stay:

- auditd and rsyslog where the host had them before, both running unless `hyperi_linux_start_services` is `false`.
- A package the role installed that another package depends on now, and any from a deploy that was cut off while it installed them.
- The newer rsyslog, auditd and transport module where the role upgraded them. Both services stay enabled at boot.
- `/var/log/audit`, the host's own audit log. `hyperi_linux_purge: true` on the run that takes auditd off deletes it too, where the role installed auditd.
- An `auditd.conf` value somebody changed since the deploy. On Debian and Ubuntu all of auditd's config files stay where `/var/log/audit` is a disk of its own.

## By hand

For a host Ansible can't reach any more. Run it all as root, and start with [the boot line](#the-boot-line-by-hand).

If the account `hyperi-tls` or any of the folders below is there, remove the TLS check first. The account and records stay on a host where the check was turned off. This takes the whole of its four folders, so move out any file of your own, such as a site profile, and any record in `/var/log/hyperi-tls` you want to keep:

```sh
systemctl disable --now hyperi-tls.timer || true
systemctl stop hyperi-tls.service || true
rm -f /etc/systemd/system/hyperi-tls.service /etc/systemd/system/hyperi-tls.timer /etc/logrotate.d/hyperi-tls /etc/tmpfiles.d/hyperi-tls.conf
rm -rf /usr/lib/hyperi-tls /etc/hyperi-tls /var/lib/hyperi-tls /var/log/hyperi-tls
! id hyperi-tls || userdel hyperi-tls
! getent group hyperi-tls || groupdel hyperi-tls
```

## The rules and the forwarder by hand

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
   test ! -f /etc/audit/rules.d/audit.rules || sed -i -E 's/^# hyperi_audit: ([[:blank:]]*-[aA][[:blank:]]*(task,never|never,task)[[:blank:]]*)$/\1/' /etc/audit/rules.d/audit.rules
   sed -i '/^# BEGIN hyperi_audit$/,/^# END hyperi_audit$/d' /etc/rsyslog.conf
   ```

3. Put the `auditd_conf` lines in `/var/lib/hyperi_audit/before.json` back in `/etc/audit/auditd.conf`. Where one is empty, delete that setting's line. Leave a setting whose value isn't the one in `auditd-conf.json` beside it, as somebody changed it since. Note what `rsyslog_workdir` says for step 9. With no such file, take `auditd.conf` from your config management or a backup. Reinstalling the audit package keeps a changed config file.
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

7. In rsyslog's work directory, look for the role's queue files: `hyperi_audit`, `hyperi_syslog`, `hyperi_compliance` or one of those with `cloud_` after `hyperi_`, then a dot and a number or `qi`. They hold records the receiver never got. To send them, put the forwarder back until they've gone. Else delete them and the read positions this prints, unless an input of your own reads the audit log. Run it there: step 1 printed the directory, or your rsyslog config sets it.

   ```sh
   grep -lE '(/var/log/audit/audit[.]log|/var/log/hyperi-tls/records[.]ndjson)("|$)' imfile-state:*
   ```

8. Take SELinux's syslog label off the ports the role gave it. Then remove the packages it installed that nothing else on the host uses. One with `rc` after it had config files here before the role, so don't purge it. On Debian and Ubuntu move `/var/log/audit` first if you keep it (purging auditd deletes it):

   ```sh
   test ! -f /var/lib/hyperi_audit/ports || xargs -r -n1 semanage port -d -p tcp < /var/lib/hyperi_audit/ports
   cat /var/lib/hyperi_audit/packages
   ```

9. Delete what's left of the role:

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

10. Check the host:

   ```sh
   auditctl -l | grep -cE 'key=(T1059_)?root_tmp'   # 0
   test -e /etc/rsyslog.d/99-hyperi-rsyslog.conf || echo removed
   systemctl is-active auditd rsyslog            # active, for each one the host keeps
   ```

   Without `auditctl`, reboot to clear the kernel.

Then confirm at the receiver that records from the host have stopped arriving on the audit and syslog ports.

A run that stopped part way through a restart can leave `/run/systemd/system/auditd.service.d/10-hyperi-allow-stop.conf` behind until the next reboot. Delete it and run `systemctl daemon-reload` if it is there.

## The boot line by hand

Where `/var/lib/hyperi_audit/boot-audit` exists the role put `audit=1` on the kernel's boot line. Copy `ansible/roles/hyperi_linux/files/boot_audit.sh` from this repo to the host and run it. It reads that file and takes off what the role added:

```sh
sh boot_audit.sh off /var/lib/hyperi_audit/boot-audit   # removed
```

After `removed`, the host boots without it from its next reboot. `left` means the boot loader's tool failed and what it said is above that, or the host has another boot loader than the one the file names. Then take `audit=1` out of that loader's config yourself, before step 9 deletes the file.
