# Configuration reference

Every variable the `hyperi_linux` role reads, what each ruleset level and overlay adds, and the `auditd.conf` values the role sets. Defaults live in `ansible/roles/hyperi_linux/defaults/main.yml`, and the ruleset in `ansible/roles/hyperi_linux/templates/hyperi-audit.rules.j2`. Set the variables in your inventory's `vars:` block, in `group_vars/` in the inventory's folder, or with `--extra-vars`.

## Role variables

A name with no `linux` in it means the same to the Windows and macOS roles and [hyperi-agent](https://github.com/hyperi-io/hyperi-agent), where they have it ([which system has which](https://github.com/hyperi-io/edge-integration-linux/blob/main/shared/rules/settings.json)). Set it once for all of them. A Mac can also take the transport `https`, which this role rejects, so set that in the `macos` group.

The role checks its inputs before it touches the host, so a bad value fails the run in the first few tasks with a message naming the variable. The contents of a TLS profile are checked later, by the check itself once it is installed.

| Variable | Default | Accepts | Effect |
|---|---|---|---|
| `hyperi_receiver_address` | empty | host name or IP address | The receiver for both streams. With forwarding on, empty sends to a [cloud log service](transport.md#cloud-log-services) or fails the run where the host has none. A value that holds anything but letters, digits, `.`, `:` and `-` fails the run. |
| `hyperi_linux_cloud_copy` | `false` | `true`, `false` | With forwarding on and a receiver set, `true` also sends to the host's [cloud log service](transport.md#cloud-log-services) and fails the run where it has none. |
| `hyperi_linux_cloudwatch_address` | empty | host name or IP address | The CloudWatch Logs syslog endpoint, used ahead of any agent on the host. Empty looks it up on AWS where the role needs a [cloud log service](transport.md#cloud-log-services) and the host has no agent. |
| `hyperi_forward` | `true` | `true`, `false` | `false` keeps auditd and its ruleset, removes the rsyslog forwarder and needs no receiver. If the forwarder set rsyslog's work directory ([transport](transport.md)), that setting goes too. Set your own first if other inputs use it. Use `false` on hosts where [hyperi-agent](https://github.com/hyperi-io/hyperi-agent) reads `audit.log` and the system log and ships them, so each record reaches the receiver once. |
| `hyperi_profiles_<group>` | none | a list of levels, overlays, service names and `tls-check`, in any order, with at least one in it | What to log, by inventory group. `hyperi_profiles_host` is the host's own list. Everything named adds up over all the host's groups. The highest level wins. With none it is `medium`. See [Profiles](#profiles). |
| `hyperi_linux_profiles` | `[]` | the same, or empty | Replaces what the host's groups bring, for this role alone. Empty keeps theirs. |
| `hyperi_leave_out` | `[]` | overlays and service names | Takes these off, whichever group brings them. A level in it stops the run. |
| `hyperi_linux_automation_users` | `[]` | account names, never `root` | Accounts whose commands are left out, such as the one your deployment tool logs in with. What they change is still logged, and so is each run of a program the rules name, such as `docker` or `curl`. |
| `hyperi_linux_service_accounts` | `[]` | account names, never `root` | Accounts whose every command is logged under `service_exec`, or `webshell` where a web service has the account. For a service the role can't find by itself, such as a Node app. |
| `hyperi_linux_service_folders` | `[]` | full paths of letters, digits, `.`, `_` and `-`, with no `/` at the end | Folders to log changes in, under `service_config`. For a container's config kept in a folder on the host. |
| `hyperi_linux_secret_readers` | `[]` | full paths of programs, as above | Programs other than the service that may read its keys and data, such as restic. A backup run by cron counts as a person and logs each file it reads without this. Naming a script such as certbot does nothing, as the kernel sees its interpreter. |
| `hyperi_containers` | `false` | `true`, `false` | `true` logs the commands run inside containers too, under `container_exec`. It needs AppArmor or SELinux on, and on Ubuntu a kernel other than 6.8 ([containers](containers.md)). On a Kubernetes node each health check that runs a command is an event. |
| `hyperi_linux_user_watch_max` | `20` | integer, 0 or more | How many login accounts get the rules on files in a home folder, such as `authorized_keys`, cloud logins and systemd units. Accounts with a login shell and a home directory qualify. |
| `hyperi_receiver_transport` | `tcp` | `tcp`, `tls`, `relp`, `relp-tls` | How both streams leave the host ([transport](transport.md)). `relp-tls` needs both client files, or `hyperi_receiver_tls_verify: false` and neither. |
| `hyperi_receiver_tls_verify` | `true` | `true`, `false` | `false` encrypts and doesn't check whose certificate it is ([TLS](transport.md#tls-checks-the-receivers-certificate)). Ignored for `tcp` and `relp`. |
| `hyperi_receiver_tls_ca_file` | empty | absolute path on the endpoint | The CA that signed the receiver's certificate. Empty takes the ones the distro trusts. |
| `hyperi_receiver_tls_client_cert_file` | empty | absolute path on the endpoint | The host's own certificate, for a receiver that asks for one. |
| `hyperi_receiver_tls_client_key_file` | empty | absolute path on the endpoint | The key of that certificate. Set both or neither. |
| `hyperi_receiver_tls_server_name` | empty | a certificate name, no spaces or quotes | The name the receiver's certificate must have. Empty means the receiver address, or the service's name for a CloudWatch Logs `vpce-` name. Required when the receiver address is an IP and the certificate is checked. |
| `hyperi_attack_labels` | `false` | `true`, `false` | `true` starts an audit key with its MITRE ATT&CK technique id, where one maps ([ATT&CK labels](#attck-labels)). |
| `hyperi_receiver_port_audit` | `12201` | 1 to 65535 | Your receiver's port for the audit stream. A [cloud log service](transport.md#cloud-log-services) has its own. |
| `hyperi_receiver_port_syslog` | `12205` | 1 to 65535 | Your receiver's port for the syslog stream. |
| `hyperi_tls_check_profile` | `cnsa2` | `cnsa2`, `cnsa2-strict` or a mapping | What the hourly TLS check compares with. `tls-check` in the profiles turns the check on ([TLS check](tls-check.md)). |
| `hyperi_noise_filter`, `hyperi_noise_filter_except` | `true`, `[]` | | Nothing on Linux. On Windows and macOS they leave known noise out. In auditd the first matching rule wins, so a rule for that would change what the ones under it do. |
| `hyperi_linux_state` | `present` | `present`, `absent` | `absent` takes the role off the host and puts back what it changed ([uninstall](uninstall.md)). It also reads `hyperi_linux_purge` and `hyperi_linux_start_services`. |
| `hyperi_linux_purge` | `false` | `true`, `false` | With `absent`, `true` also deletes the records the receiver never took, and `/var/log/audit` where the role installed auditd. |
| `hyperi_linux_arrival_check` | empty | full path of a task file | Runs after the connection check, on hosts that forward and start services, to see that an event reached your receiver ([how](deploying-to-a-fleet.md#checking-that-an-event-arrives)). A wrong path, or a file that isn't a list of tasks, fails the host before the role changes it. A mistake in a task shows when it runs, after the deploy. |
| `hyperi_linux_boot_audit` | `true` | `true`, `false` | `true` puts `audit=1` on the kernel's boot line, which the host takes at its next reboot ([why](security-considerations.md#boot-with-audit1)). `false` takes off what the role put there. |
| `hyperi_linux_start_services` | `true` | boolean | `false` writes the config and leaves services alone, `hyperi-tls.timer` included. The container harness uses it, because its containers run no init. |

TLS file paths must be absolute with no quotes or whitespace, because they land inside rsyslog config.

### ATT&CK labels

A key names what a rule watches for, such as `root_tmp` for a program root ran from `/tmp`. With `hyperi_attack_labels: true` it starts with the MITRE ATT&CK technique id where one maps: `T1059_root_tmp`. A key with two techniques has both ids, as in `T1040_T1049_sniff`. An id says the event is relevant to a technique. It isn't a detection.

- The ids come from [shared/rules/labels/linux.json](../shared/rules/labels/linux.json), the list hyperi-agent uses too. An id MITRE retires changes there. So a key's id can change with a release but the name after it doesn't.
- `network_connect_4` and `susp_activity` never get an id, because SigmaHQ's rules match them whole.
- Turning labels on or off renames the keys. Change your saved searches with it. A host with locked rules sends the old keys until its next reboot. The receiver gets both forms until your last host has rebooted.

## Profiles

Give each inventory group its list. A host gets the lists of every group it's in:

```yaml
# group_vars/all.yml
hyperi_profiles_all: [medium]
# group_vars/webservers.yml
hyperi_profiles_webservers: [web, postgresql]
```

The variable is `hyperi_profiles_` and the group's name, with anything but letters, digits and `_` turned to `_`. The run stops on one that names no group of the host. It also stops on a bare `hyperi_profiles`. There's more in [the shared fleet steps](../shared/ansible/shared/fleet.md#profiles).

- A level says how much to log about people and the system. An overlay adds what matters for the services a host runs.
- Nothing in the list takes a rule away, and the order doesn't matter. `medium` holds all of `low`, and `high` holds all of `medium`.
- An overlay only adds rules for the services it finds on the host. The run names an overlay that found none, bar the ones that have rules of their own. A name for another system, such as `iis`, adds nothing and the run says so, so a fleet can have one list.
- Install a service first, then run the role. A rule on a folder that isn't there yet doesn't load.

## Levels

Pick the lowest level that answers your question. Every level has the control block, the self-protection watches and the final `-e 2` lock.

| | `low` | `medium` | `high` |
|---|---|---|---|
| For | Busy servers and the ones only automation logs in to | Servers people log in to | Sensitive hosts and investigations |
| Answers | Which security-sensitive changes and operations happened? | The same, and which commands did people run as root or through sudo? | The same, and which commands did each person run and which files did they change or delete? |

### Settings that change with the level

Beyond its rules, a level sets these:

| Setting | `low` | `medium` | `high` |
|---|---|---|---|
| Kernel backlog (`-b`) | 8192 | 8192 | 65536 |
| `priority_boost` in `auditd.conf` | 2 | 4 | 4 |

The `compliance` overlay sets the backlog to 65536 at every level. The kernel uses about 310 MB for one that size while it's full and 39 MB for 8192, and almost nothing the rest of the time.

### What each level adds

The main ones are here and [coverage](coverage.md) has them all. Each column adds to the one before it.

| Area | `low` | `medium` adds | `high` adds |
|---|---|---|---|
| Commands | Root running a program from `/tmp`, `/var/tmp` or `/dev/shm`. Anyone running one from `/dev/shm`. A person running a setuid program that gives root. A service's account, other than root, starting `bash` or `dash` | Every command a person runs as root or as another account. Every command of a root login and of root's cron jobs. Root running a program from `/home`, `/usr/local/bin` or `/opt`. setgid programs that give root's group | Every command a person runs. `python` and `perl` have a key of their own, and so has `bash` in a root login. Any program run from `/tmp` and `/var/tmp` |
| Files | Any change under `/etc`. A setuid or setgid bit being set. A program in `/usr/bin`, `/usr/sbin` or `/usr/local/bin` being made, changed, renamed or deleted. A library in the library folders, or a program in `/usr/local/sbin`, being made, renamed or deleted | `/boot`, `/usr/lib/udev/rules.d` and the rest of `/usr/lib/systemd` | Each file a person deletes, renames, or changes the mode, owner or date of. The same deletes by a root login. What a person does as root in someone else's home folder |
| Audit and logs | `/var/log/audit`, `/etc/audit`, `auditctl`, `auditd`, `augenrules`. `auth.log`, `secure`, `syslog` and `messages` changed by anything but rsyslog. The sign-in records (`wtmp`, `btmp`, `lastlog`, and the newer `wtmp.db` and `lastlog2.db`) changed by anything but the programs that keep them | Anyone running `ausearch`, `aureport`, `aulast`, `aulastlogin` and `auvirt` | `utmp`, `faillog` and `tallylog` |
| Kernel | Loading an eBPF program, a module or a new kernel. `memfd_create`, `memfd_secret`, `open_by_handle_at`, `pidfd_getfd`, `io_uring_setup`, kernel TLS. `/proc/sys/kernel` | `sysctl` | `userfaultfd` |
| Processes | Attaching to or writing into another process. A person reading one | | |
| Persistence | cron and at, init scripts, `rc.local`, systemd units, udev rules, motd scripts, XDG autostart, root's own systemd units and linger | People running `crontab` and `at` | |
| Accounts | `sudo`, `su`, `pkexec`, `passwd`, `useradd`, `usermod`, `userdel`. Reads of `shadow` | Group tools, `gpasswd`, `chage`, `opasswd`, `ldapsearch`, `dbus-send`, `gdbus` | A program the kernel stops from switching account. Opens it denies under `/etc` and `/root` |
| Logins stored on the host | Reads of root's and each person's `aws`, `gcloud`, `kubectl`, `docker` and `gh` login file. Each person's `authorized_keys` | | Each person's shell start-up files |
| Network | AF_ALG, packet and raw sockets, socket filters. `wget`, `curl`, `ssh`, `socat`, `nc`, `ncat`, `stunnel` and tunnels such as `cloudflared` | `bash` connecting by itself. `ftp`, `scp`, `sftp` and remote desktops | Every connection a person's session makes |
| Mounts and namespaces | People mounting. Anyone making a user namespace. A process inside a container mounting, changing namespace or making a device | People entering a namespace or a `chroot` | `swapon`, `swapoff` |
| Defence evasion | dmesg cleared, address randomisation turned off, `setenforce`, `systemd-run`, `chattr`, `shred`, `wipe` | `dd`, `scrub`, `chcon`, `setfiles`, `semanage`, `setsebool` | |
| Tools | People running `docker`, `podman`, `runc`, `crun`, `ctr` and `crictl`. Connections to the runtimes' sockets | Package managers, `openssl`, `base64`, `certutil`, `unzip` | Recon tools (`whoami`, `id`, `uname`, `nmap`, `ss`, `tcpdump` and more), archive tools, `cp` and `mv` |

- A login file on a host is normal. The rule logs a person's session reading one and leaves out `docker` reading its own. `kubectl` and `gh` log each time, as where they are installed varies. So do `aws` and `gcloud`, which the kernel sees as Python.
- A file edited in place under `/etc` logs as `etc_write`, unless a rule names it. `/etc/passwd` logs as `localuser` and `/etc/hosts` as `hosts`. The audit, systemd, `pam.d`, `sudoers.d` and `sshd_config.d` folders keep a key of their own too.
- On Ubuntu 26.04 the core tools share one program file, so a rule on `dd` would log every `ls`. The role leaves out its rules for `shred`, `dd`, `base64` and `chcon` there, `cp`, `mv`, `id`, `whoami` and `uname` at `high`, and `chmod` and `rm` in `compliance`.
- A package manager's own changes are left out where it's a program of its own: `dpkg` on Debian and Ubuntu, elsewhere the first the host has of `dnf5`, `tdnf` and `rpm`. `yum`, and `dnf` before version 5, are Python scripts. A rule can't tell those from any other script, so their changes log on RHEL 7 to 10 and Amazon Linux. One full upgrade of Rocky 9 logged about 1,700 events as `program_change`, of 3,800 in all.
- `touch` on a program in `/usr/bin`, `/usr/sbin` or `/usr/local/bin` logs, as it opens the file. A program that sets the date alone logs as `time`, for a person at `high`.
- The library folders are `/usr/lib`, `/usr/lib64`, `/usr/local/lib`, `/usr/local/lib64`, Debian's `/usr/lib/x86_64-linux-gnu` or `/usr/lib/aarch64-linux-gnu`, and `/lib` and `/lib64`. A library in a folder below them doesn't log, bar PAM's modules, which log as `pam_module`. A library written over in place doesn't log, and nor does a program in `/usr/local/sbin`.
- In `/root/.ssh` a file made, renamed or deleted logs. One written over in place logs where it has a usual name, such as `authorized_keys` or `id_ed25519`.
- `ssh`, `sshd` and the container runtimes have watches of their own, so those log whoever changes them, a package manager too.
- Every level keeps the `CWD` record, the folder a command ran in. Without it a file name with no folder in front says nothing.
- Rules on system calls see the 64-bit calls alone, so every level has a rule for 32-bit ones. File watches see both, and so does `etc_write`. `program_change` sees 64-bit calls alone.

## Overlays

An overlay adds rules for the services in it that the host has. Name one service instead to get that service alone.

<!-- overlays -->

| Overlay | Services |
| --- | --- |
| `web` | `nginx`, `lighttpd`, `apache`, `tomcat`, `node`, `php-fpm`, `caddy` |
| `proxy` | `nginx`, `caddy`, `haproxy`, `squid`, `traefik`, `envoy`, `varnish`, `keepalived` |
| `dns` | `coredns`, `bind`, `unbound`, `dnsmasq`, `powerdns`, `knot`, `nsd` |
| `dhcp` | `kea`, `isc-dhcpd` |
| `database` | `postgresql`, `mysql`, `oracle`, `redis`, `valkey`, `mongodb`, `clickhouse` |
| `messaging` | `kafka`, `redpanda`, `rabbitmq`, `nats` |
| `directory` | `keycloak`, `dex`, `glauth`, `openldap`, `389-ds`, `freeipa`, `krb5-kdc`, `freeradius`, `samba-ad` |
| `mail` | `postfix`, `dovecot`, `exim`, `zimbra` |
| `file` | `samba`, `nfs`, `minio`, `vsftpd`, `proftpd` |
| `secrets` | `openbao`, `vault` |
| `vpn` | `openvpn`, `wireguard`, `strongswan` |
| `container` | `docker`, `containerd`, `cri-o`, `podman`, `kubelet`, `k3s`, `rke2`, `etcd`, `kube-control-plane` |
| `jump` | `sshd` on a bastion. Also logs every command each person runs |
| `hypervisor` | `proxmox-ve`, `libvirt` |
| `backup` | `proxmox-backup`, `restic`, `bacula` |
| `automation` | `gitlab`, `gitea`, `jenkins`, `awx`, `salt`, `puppet` |
| `build` | `github-runner`, `gitlab-runner`. Also watches the login and autorun files `developer` does |
| `developer` | none. For [a machine people write software on](#a-developers-machine) |
| `connections` | none. Adds every IPv4 and IPv6 connection by anyone |
| `compliance` | none. Adds the audit rules the DISA STIGs name and file history. It doesn't make a host compliant |

<!-- /overlays -->

What each service adds, where it has one:

| Key | Logs |
|---|---|
| `service_config` | Its config changed. A file in its `/etc` folder that the list doesn't name logs as `etc_write` when it's edited in place |
| `service_binary` | Its programs and modules replaced |
| `service_tool` | A person running its admin tools |
| `service_secret` | Another program reading its keys. Where the list has no reader for a file, a person reading it. That goes for databases, scripts, Kubernetes and certificates' keys, which any server on the host may use |
| `webshell`, `service_exec` | Any command its account runs, `curl` and the other tools with keys of their own included. With `web` or the service named, a web service's account gets `webshell`. Under `proxy` alone it's `service_exec`. Left out where the service starts programs by design, such as mail servers, or where its config says it does, such as PostgreSQL with an archive command |
| `webroot_exec` | With `web`, a program run from a web root |

The list of paths and accounts is in [services.yml](../ansible/roles/hyperi_linux/vars/services.yml). It's made from the list hyperi-agent and our Windows and macOS integrations share, and [profile-exceptions.yml](https://github.com/hyperi-io/edge-integration-linux/blob/main/scripts/profile-exceptions.yml) has where this role differs and why. [Coverage](coverage.md) has what each profile sees.

- `connections` is for hosts with no flow logs. At 100 connections a second and about 1 KB an event, the default 500 MB of audit log holds about 85 minutes.
- `build` watches those login files without logging every command. A runner's jobs have no login session, so there a read logs for any process, `docker`, `podman` and `ssh` reading their own included.
- `node` has no unit, config or account of its own to find. Name its account in `hyperi_linux_service_accounts`.
- A service built from source is found only at the paths in the list. The role says when an overlay found none of its services, so name its account and folder.
- Monitoring agents such as Zabbix start a shell for each check, and that logs as `service_shell`. Name the agent's account in `hyperi_linux_automation_users` to leave it out.
- Proxmox mounts `/etc/pve` after the rules are locked at boot, so changes there aren't seen. Its own task log has them.
- A service told to use another config path by its start-up flags isn't covered. Name the folder in `hyperi_linux_service_folders`.

### A developer's machine

`developer` logs every command each person runs, with its arguments and its parent's process number. On top of that:

| Key | Logs |
|---|---|
| `cred_read` | A login file in a home folder being read: ssh keys, git, npm, PyPI, Cargo, cloud, Vault, AI agents, databases and shell history |
| `autorun` | A file changed that has an editor, an AI agent, git or ssh run something or tells an agent what to do, such as `~/.claude/settings.json`, `~/.codex/AGENTS.md` or `~/.gitconfig` |
| `extension` | An editor's list of extensions changed: one installed, updated, removed or pinned. It shows when and by what, not which one |
| `shellprofile` | A shell start-up file changed in a home folder, such as `~/.bashrc` or `~/.zshenv`. `high` has this too |

- It goes on servers people develop on too, not only laptops. CI runners take `build`.
- Nothing here is an alert by itself. These files are read all day by the tools they belong to. `ssh`, `docker`, `podman` and git's own store reading theirs is left out unless `build` is named too, as each run of those is logged anyway. A shell reading its own history is left out too.
- People type passwords and tokens as arguments. auditd can't mask them, so they reach the receiver.
- A file watch needs its folder there when the rules load. An editor installed later, or a new account, waits for the next run of the role and a reboot.
- Files inside a project aren't watched, such as `.env`, `.vscode/tasks.json` and `.git/hooks`. A rule takes one path, with no wildcards.
- An ssh key with a name of its own isn't watched. The rule covers `id_rsa`, `id_ecdsa`, `id_ed25519` and the two hardware key names. A rule on all of `~/.ssh` would be checked on every system call, once for each account.

The files are in [vars/main.yml](../ansible/roles/hyperi_linux/vars/main.yml).

## auditd.conf

See [what auditd can take](performance.md#what-auditd-can-take) for how `log_format`, `flush`, `freq` and `priority_boost` do in a flood of events. The role edits `/etc/audit/auditd.conf` line by line and leaves every other line alone. An unknown key or value there stops `auditd` from starting, so the two version-dependent values are chosen from the `ausearch -v` the role reads on the host.

| Setting | Value | Why |
|---|---|---|
| `name_format` | `hostname` | Every record carries the host name, so the receiver can tell hosts apart. |
| `log_group` | `adm` on Debian and Ubuntu, `root` elsewhere | rsyslog runs as `syslog` in group `adm` on Ubuntu and must read `audit.log`. |
| `log_format` | `ENRICHED` on audit 2.8 and later, else `RAW` | ENRICHED writes the names of accounts and system calls into the record. The receiver hasn't got this host's accounts. |
| `flush` | `incremental_async` on audit 2.6 and later, else `incremental` | Async flush keeps durability without an fsync on every record. |
| `freq` | `200` | Records between flushes. |
| `priority_boost` | `2` at `low`, `4` otherwise | Lower on `low` hosts to leave CPU for the workload. |
| `max_log_file` | `100` | MB per log file. |
| `num_logs` | `5` | Rotated files kept. |
| `max_log_file_action` | `ROTATE` | Rotate rather than suspend or halt on a full log. |
