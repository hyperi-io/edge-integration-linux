# Configuration reference

Every variable the `hyperi_audit` role reads, what each ruleset level and overlay adds, and the `auditd.conf` values the role sets. Defaults live in `roles/hyperi_audit/defaults/main.yml`, and the ruleset in `roles/hyperi_audit/templates/hyperi-audit.rules.j2`. Set the variables in your inventory's `vars:` block, in `group_vars/`, or with `--extra-vars`.

## Role variables

The role checks its inputs before it touches the host, so a bad value fails the run in the first few tasks with a message naming the variable. The contents of a TLS profile are checked later, by the check itself once it is installed.

| Variable | Default | Accepts | Effect |
|---|---|---|---|
| `hyperi_audit_receiver_address` | the value of `collector_address`, else empty | host name or IP address | The receiver for both streams. Required while `hyperi_audit_forward` is true. A value that is empty, or holds anything but letters, digits, `.`, `:` and `-`, fails the run. |
| `hyperi_audit_forward` | `true` | `true`, `false` | `false` keeps auditd and its ruleset, removes the rsyslog forwarder and needs no receiver. If the forwarder set rsyslog's work directory ([transport](transport.md)), that setting goes too. Set your own first if other inputs use it. Use `false` on hosts where [hyperi-agent](https://github.com/hyperi-io/hyperi-agent) reads `audit.log` and the system log and ships them, so each record reaches the receiver once. |
| `hyperi_audit_level` | `medium` | `low`, `medium`, `high` | Ruleset depth. Levels are cumulative: `medium` is `low` plus more, `high` is `medium` plus more. |
| `hyperi_audit_use_cases` | `[]` | a list of `webserver`, `edge`, `container-host` | Overlays applied on top of the level. See [Overlays](#overlays). |
| `hyperi_audit_webserver_users` | `www-data`, `apache`, `nginx`, `httpd`, `lighttpd`, `caddy` | account names | Accounts the `webserver` overlay treats as web servers. The role resolves the ones that exist on the host to uids at deploy time. When none exist it warns and adds no webshell rules. |
| `hyperi_audit_user_watch_max` | `20` | integer, 0 or more | How many login accounts get a watch on their `authorized_keys` (`medium`) and shell start-up files (`high`). Accounts with a login shell and a home directory qualify. Each watch costs every syscall about 2 ns. |
| `hyperi_audit_transport` | `tcp` | `tcp`, `syslog-tls`, `relp`, `relp-tls` | How both streams leave the host. See [transport](transport.md). |
| `hyperi_audit_tls_mode` | `anon` | `anon`, `server`, `mutual` | TLS trust for `syslog-tls` and `relp-tls`. `relp-tls` takes `anon` or `mutual`. Ignored for `tcp` and `relp`. |
| `hyperi_audit_tls_ca_file` | empty | absolute path on the endpoint | CA that signed the receiver's certificate. Required for `server` and `mutual`. |
| `hyperi_audit_tls_client_cert` | empty | absolute path on the endpoint | The endpoint's certificate. Required for `mutual`. |
| `hyperi_audit_tls_client_key` | empty | absolute path on the endpoint | The endpoint's private key. Required for `mutual`. |
| `hyperi_audit_tls_permitted_peer` | empty | a certificate name, no spaces or quotes | The name the receiver's certificate must carry under `server` and `mutual`. Empty means the receiver address. Required when the receiver address is an IP. |
| `hyperi_audit_attack_labels` | empty | `true`, `false`, empty | `true` starts an audit key with its MITRE ATT&CK technique id, where one maps. Empty keeps what the host has, and a new host gets plain names ([ATT&CK labels](#attck-labels)). |
| `hyperi_audit_port_audit` | `12201` | 1 to 65535 | Receiver port for the audit stream. |
| `hyperi_audit_port_syslog` | `12205` | 1 to 65535 | Receiver port for the syslog stream. |
| `hyperi_audit_compliance` | `false` | `true`, `false` | `true` installs an hourly check that reports what TLS the host's own libraries offer ([TLS compliance reports](tls-compliance.md)). Also audits changes to the check's four folders, under the key `logging` (`T1685_logging` with labels on). Setting this or `hyperi_audit_forward` to `false` removes the check. Its account and records stay ([uninstall](uninstall.md)). |
| `hyperi_audit_compliance_profile` | `cnsa2` | `cnsa2`, `cnsa2-strict` or a mapping | The profile the check judges against. |
| `hyperi_audit_start_services` | `true` | boolean | `false` writes the config and leaves services alone, `hyperi-tls.timer` included. The container harness uses it, because its containers run no init. |

TLS file paths must be absolute with no quotes or whitespace, because they land inside rsyslog config.

### ATT&CK labels

A key names what a rule watches for, such as `root_tmp` for a program root ran from `/tmp`. With `hyperi_audit_attack_labels: true` it starts with the MITRE ATT&CK technique id where one maps: `T1059_root_tmp`.

- Left empty, the role looks for ids in `/etc/audit/rules.d/hyperi-audit.rules`, or in the older `hs-audit.rules` where that is the only one. If any key there has an id, every key gets its id and an upgrade doesn't break a saved search. Otherwise the host gets plain names. Where the rest of your hosts have ids, set `true` for the inventory before you add one.
- `true` or `false` always wins. A host with locked rules loads the changed keys at its next reboot, and until every host has rebooted the receiver gets both forms.
- When MITRE retires an id the key keeps it. Some rules have a retired id and its replacement as two keys. The kernel logs two keys as one hex string, so a text search finds neither until the receiver [decodes it](ruleset-design-notes.md#keys-order-and-scoping).
- Some plain names differ from the text after the id, because two techniques share it:

| With the id | Without |
|---|---|
| `T1098_account` | `chage` |
| `T1136_account` | `account_tools` |
| `T1003.007_process_vm` | `process_vm_read` |
| `T1055_process_vm` | `process_vm_write` |
| `T1547_sysctl` | `sysctl_config` |
| `T1685_sysctl` | `sysctl_exec` |
| `T1033_recon` | `recon_user` |
| `T1046_recon` | `recon_scan` |
| `T1049_recon` | `recon_network` |
| `T1082_recon` | `recon_host` |
| `T1135_recon` | `recon_shares` |
| `T1518.001_recon` | `recon_security` |

With labels off, a rule with two techniques keeps the first one's name. A write to `/etc/passwd` is `localuser` alone, and running `tcpdump` is `sniff`.

### Deprecated variables

Both still work, and both will go in a later major release.

| Variable | Use instead | Behaviour |
|---|---|---|
| `collector_address` | `hyperi_audit_receiver_address` | Read as the receiver when `hyperi_audit_receiver_address` is unset. |
| `hyperi_audit_profile_override` | `hyperi_audit_level` and `hyperi_audit_use_cases` | `low`, `medium` or `high` replaces the level. `internet` runs `medium` with the `edge` and `webserver` overlays, added to any overlays you set. The run logs a warning naming the level and overlays it chose. |

## Levels

Pick the lowest level that covers what you need to see. Every level shares the control block, the self-protection watches and the final `-e 2` lock. Each row lists what that level adds to the one before it.

### Settings that change with the level

| Setting | `low` | `medium` | `high` |
|---|---|---|---|
| Kernel backlog (`-b`) | 8192 | 8192 | 16384 |
| `priority_boost` in `auditd.conf` | 2 | 4 | 4 |
| `CWD` records | excluded | kept | kept |
| `ptrace` | `POKETEXT`, `POKEDATA`, `POKEUSER` only | every call | every call |
| systemd unit watches | `/etc/systemd/system`, `/usr/lib/systemd/system` and the generator directories | all of `/etc/systemd`, `/usr/lib/systemd`, `/usr/local/lib/systemd`, `/run/systemd/system` | as `medium` |

### What each level adds

| Area | `low` (the base) | `medium` adds | `high` adds |
|---|---|---|---|
| Execution | Root exec from `/tmp`, `/var/tmp`, `/dev/shm`. Any exec from `/dev/shm`. setuid exec. A setuid or setgid bit being set | Root exec from `/home`, `/usr/local/bin`, `/opt`. setgid exec | Any exec from `/tmp` and `/var/tmp`. `bash` as root, `python`, `python3`, `perl`. Exec in another user's privilege context. setuid and setgid calls. Every command a login session runs, as the last rule, bar the excluded ones below |
| Audit self-protection | `/var/log/audit`, `/etc/audit`, `/etc/audisp`, the audit tools | `/etc/libaudit.conf`, `ausearch`, `aureport`, `aulast`, `aulastlogin`, `auvirt` | |
| Kernel | eBPF, `memfd_create`, `kexec`, `open_by_handle_at`, `process_vm_readv` and `_writev`, module load and unload, `/etc/modprobe.d`, PAM module directories | `setns`, `unshare`, `pivot_root`, `io_uring_setup`, sysctl files and `sysctl`, `/etc/modules-load.d` | `pidfd_getfd`, `userfaultfd` |
| Time | `settimeofday`, `clock_settime`, `/etc/localtime` | `adjtimex`, file timestamp changes from a login session | |
| Persistence | cron directories and `crontab`, `/var/spool/cron`, init scripts, `rc.local`, `systemctl`, systemd generator directories | `anacrontab`, cron and at allow and deny lists, `at`, `/etc/init`, motd scripts, udev rules (`/etc`, `/usr/lib` and `/run`), `/usr/local/lib/systemd`, `/boot` | XDG autostart |
| Accounts and credentials | `sudoers`, `passwd`, `group`, `shadow` reads and writes, `gshadow`, `useradd`, `usermod`, `userdel`, `su`, `sudo`, `pkexec`, `pam.d`, `pam.conf` | group tools, `gpasswd`, `chage`, `setcap`, `opasswd`, `ldapsearch`, `dbus-send`, `gdbus`, polkit rules, Kerberos and SSSD config, root touching another user's home | `limits.conf`, `limits.d`, `pam_env.conf` |
| Shell and SSH | `ld.so.preload`, `/etc/profile` and `profile.d`, root's `.bashrc`, `sshd_config`, `/root/.ssh` | `ld.so.conf`, shell rc files, root's other profiles. Each login account's `authorized_keys` | Each login account's `.bashrc` and `.profile` | |
| File changes from a login session | | `chmod`, `chown` and xattr calls, file deletion and rename | |
| Defence evasion | dmesg clear, ASLR off, rsyslog and syslog-ng config, `setenforce`, `systemd-run`, SELinux and AppArmor config, `shred`, `wipe`, root deleting files | `scrub`, `dd`, `chcon`, `setfiles`, `semanage`, `setsebool` from a session | |
| Network | AF_ALG crypto sockets, raw packet sockets, socket filters | Every successful IPv4 and IPv6 `connect`. Network config files. Firewall config, `firewall-cmd`, `ufw` | Every IPv4 and IPv6 socket created, DNS lookups included |
| Mounts and host identity | `mknod`, mounts from a session (old and new mount API), `sethostname`, `/etc/hosts` | `chroot` from a session, `swapon`, `swapoff`, `/etc/hostname`, `/etc/issue` | |
| Power | `shutdown`, `reboot`, the `reboot(2)` syscall | `poweroff`, `halt` | |
| Tools | `wget`, `curl`, `ssh`, `socat`, `nc`, `ncat`, `stunnel` | `ftp`, `scp`, `sftp`, remote-desktop tools, `certutil`, `unzip`, `base64`, `openssl`, mail config | Recon tools (`whoami`, `id`, `uname`, `nmap`, `ss`, `tcpdump` and more), archive tools, `cp` and `mv` from a session |
| Containers and packages | `docker` and its socket | `dockerd`, `podman`, `containerd`, `runc`, `crictl`, `kubelet`, Docker config. Package managers | More package managers |
| High only | | | SysV IPC, denied opens under `/etc` and `/root`, login records (`utmp`, `wtmp`, `btmp`, `lastlog`), BigFix, Chef, Salt and Puppet config where installed |

Every level carries a 32-bit ABI tripwire: the rules are `arch=b64`, so `b32` rules flag a 32-bit process loading a module, tracing or changing uid. `medium` and up add its `execve`, `open` and `connect`, which fire on every such call a 32-bit app makes.

At `high`, `grep`, `ls`, `cat` and seven other common commands run from a login session are excluded, so `sudo` sessions do not flood the privilege-context rule.

## Overlays

An overlay adds or removes rules for what the host does. Combine them freely with any level.

| Overlay | Adds | Removes | Use it on |
|---|---|---|---|
| `webserver` | Every `execve` and `execveat` by a web server account, key `webshell`. Any exec from `/var/www`, `/srv/www`, `/srv/http` or `/usr/share/nginx/html`, key `webroot_exec` | `connect` logging for those accounts, which talk to their backends on every request | Hosts serving HTTP |
| `edge` | nothing | Per-connection `connect` logging (`medium`, `high`) and per-socket logging (`high`) | Internet-facing hosts with a firewall or NIDS that logs flows |
| `container-host` | nothing | The runtime's own namespace (`setns`, `unshare`, `pivot_root`), mount (old and new API) and `bpf` calls from `runc`, `crun`, `containerd`, `dockerd`, `conmon` and PID 1 | Docker, containerd or Podman hosts |

Per-connection logging is the largest event source the ruleset has. On a busy host it can overflow the kernel backlog, and `--backlog_wait_time 0` then drops events rather than stalling the host. Measured numbers are in [rulesets](rulesets.md#the-cost-of-a-rule).

## auditd.conf

The role edits `/etc/audit/auditd.conf` line by line and leaves every other line alone. An unknown key or value there stops `auditd` from starting, so the two version-dependent values are chosen from the `ausearch -v` the role reads on the host.

| Setting | Value | Why |
|---|---|---|
| `name_format` | `hostname` | Every record carries the host name, so the receiver can tell hosts apart. |
| `log_group` | `adm` on Debian and Ubuntu, `root` elsewhere | rsyslog runs as `syslog` in group `adm` on Ubuntu and must read `audit.log`. |
| `log_format` | `ENRICHED` on audit 2.8 and later, else `RAW` | ENRICHED resolves uids and syscall numbers to names at write time. |
| `flush` | `incremental_async` on audit 2.6 and later, else `incremental` | Async flush keeps durability without an fsync on every record. |
| `freq` | `200` | Records between flushes. |
| `priority_boost` | `2` at `low`, `4` otherwise | Lower on `low` hosts to leave CPU for the workload. |
| `max_log_file` | `100` | MB per log file. |
| `num_logs` | `5` | Rotated files kept. |
| `max_log_file_action` | `ROTATE` | Rotate rather than suspend or halt on a full log. |
