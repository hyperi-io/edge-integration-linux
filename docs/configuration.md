# Configuration reference

Every variable the `hyperi_audit` role reads, what each ruleset level and overlay adds, and the `auditd.conf` values the role sets. Defaults live in `roles/hyperi_audit/defaults/main.yml`, and the ruleset in `roles/hyperi_audit/templates/hyperi-audit.rules.j2`. Set the variables in your inventory's `vars:` block, in `group_vars/`, or with `--extra-vars`.

## Role variables

The role checks its inputs before it touches the host, so a bad value fails the run in the first few tasks with a message naming the variable. The contents of a TLS profile are checked later, by the check itself once it is installed.

| Variable | Default | Accepts | Effect |
|---|---|---|---|
| `hyperi_audit_receiver_address` | the value of `collector_address`, else empty | host name or IP address | The receiver for both streams. With forwarding on, empty sends to a [cloud log service](transport.md#cloud-log-services) or fails the run where the host has none. A value that holds anything but letters, digits, `.`, `:` and `-` fails the run. |
| `hyperi_audit_cloud_copy` | `false` | `true`, `false` | With forwarding on and a receiver set, `true` also sends to the host's [cloud log service](transport.md#cloud-log-services) and fails the run where it has none. |
| `hyperi_audit_cloudwatch_address` | empty | host name or IP address | The CloudWatch Logs syslog endpoint, used ahead of any agent on the host. Empty looks it up on AWS where the role needs a [cloud log service](transport.md#cloud-log-services) and the host has no agent. |
| `hyperi_audit_forward` | `true` | `true`, `false` | `false` keeps auditd and its ruleset, removes the rsyslog forwarder and needs no receiver. If the forwarder set rsyslog's work directory ([transport](transport.md)), that setting goes too. Set your own first if other inputs use it. Use `false` on hosts where [hyperi-agent](https://github.com/hyperi-io/hyperi-agent) reads `audit.log` and the system log and ships them, so each record reaches the receiver once. |
| `hyperi_audit_profiles` | the value of `hyperi_profiles`, else `[medium]` | a list of levels, overlays and service names, in any order | What to log. Everything named adds up. The highest level named wins and with none it is `medium`. See [Profiles](#profiles). |
| `hyperi_audit_automation_users` | `[]` | account names, never `root` | Accounts whose commands are left out, such as the one your deployment tool logs in with. What they change is still logged, and so is each run of a program the rules name, such as `docker` or `curl`. |
| `hyperi_audit_service_accounts` | `[]` | account names, never `root` | Accounts whose every command is logged under `service_exec`, or `webshell` where a web service has the account. For a service the role can't find by itself, such as a Node app. |
| `hyperi_audit_service_folders` | `[]` | full paths of letters, digits, `.`, `_` and `-`, with no `/` at the end | Folders to log changes in, under `service_config`. For a container's config kept in a folder on the host. |
| `hyperi_audit_secret_readers` | `[]` | full paths of programs, as above | Programs other than the service that may read its keys and data, such as restic. A backup run by cron counts as a person and logs each file it reads without this. Naming a script such as certbot does nothing, as the kernel sees its interpreter. |
| `hyperi_audit_containers` | `false` | `true`, `false` | `true` logs the commands run inside containers too, under `container_exec`. It needs AppArmor or SELinux on ([containers](containers.md)). On a Kubernetes node each health check that runs a command is an event. |
| `hyperi_audit_user_watch_max` | `20` | integer, 0 or more | How many login accounts get the rules on files in a home folder, such as `authorized_keys`, cloud logins and systemd units. Accounts with a login shell and a home directory qualify. |
| `hyperi_audit_transport` | `tcp` | `tcp`, `syslog-tls`, `relp`, `relp-tls` | How both streams leave the host. See [transport](transport.md). |
| `hyperi_audit_tls_mode` | `anon` | `anon`, `server`, `mutual` | TLS trust for `syslog-tls` and `relp-tls`. `relp-tls` takes `anon` or `mutual`. Ignored for `tcp` and `relp`. |
| `hyperi_audit_tls_ca_file` | empty | absolute path on the endpoint | CA that signed the receiver's certificate. Required for `server` and `mutual`. |
| `hyperi_audit_tls_client_cert` | empty | absolute path on the endpoint | The endpoint's certificate. Required for `mutual`. |
| `hyperi_audit_tls_client_key` | empty | absolute path on the endpoint | The endpoint's private key. Required for `mutual`. |
| `hyperi_audit_tls_permitted_peer` | empty | a certificate name, no spaces or quotes | The name the receiver's certificate must carry under `server` and `mutual`. Empty means the receiver address, or the service's name for a CloudWatch Logs `vpce-` name. Required when the receiver address is an IP. |
| `hyperi_audit_attack_labels` | `false` | `true`, `false` | `true` starts an audit key with its MITRE ATT&CK technique id, where one maps ([ATT&CK labels](#attck-labels)). |
| `hyperi_audit_port_audit` | `12201` | 1 to 65535 | Your receiver's port for the audit stream. A [cloud log service](transport.md#cloud-log-services) has its own. |
| `hyperi_audit_port_syslog` | `12205` | 1 to 65535 | Your receiver's port for the syslog stream. |
| `hyperi_audit_compliance` | `false` | `true`, `false` | `true` installs an hourly check that reports what TLS the host's own libraries offer ([TLS compliance reports](tls-compliance.md)). Also audits changes to the check's four folders, under the key `logging` (`T1685_logging` with labels on). Setting this or `hyperi_audit_forward` to `false` removes the check. Its account and records stay until the role itself is removed ([uninstall](uninstall.md)). |
| `hyperi_audit_compliance_profile` | `cnsa2` | `cnsa2`, `cnsa2-strict` or a mapping | The profile the check judges against. |
| `hyperi_audit_state` | `present` | `present`, `absent` | `absent` takes the role off the host and puts back what it changed ([uninstall](uninstall.md)). `hyperi_audit_start_services` is the one other setting it reads. |
| `hyperi_audit_start_services` | `true` | boolean | `false` writes the config and leaves services alone, `hyperi-tls.timer` included. The container harness uses it, because its containers run no init. |

TLS file paths must be absolute with no quotes or whitespace, because they land inside rsyslog config.

### ATT&CK labels

A key names what a rule watches for, such as `root_tmp` for a program root ran from `/tmp`. With `hyperi_audit_attack_labels: true` it starts with the MITRE ATT&CK technique id where one maps: `T1059_root_tmp`. A key with two techniques has both ids, as in `T1040_T1049_sniff`. An id says the event is relevant to a technique. It isn't a detection.

- The ids come from [shared/rules/labels/linux.json](../shared/rules/labels/linux.json), the list hyperi-agent uses too. An id MITRE retires changes there. So a key's id can change with a release but the name after it doesn't.
- `network_connect_4` and `susp_activity` never get an id, because SigmaHQ's rules match them whole.
- Turning labels on or off renames the keys. Change your saved searches with it. A host with locked rules sends the old keys until its next reboot. The receiver gets both forms until your last host has rebooted.

### Deprecated variables

`collector_address` still works and will go in a later major release. It is read as the receiver when `hyperi_audit_receiver_address` is unset.

These are gone and the role stops where one is still set:

| Was | Now |
|---|---|
| `hyperi_audit_level: medium` | `hyperi_audit_profiles: [medium]` |
| `hyperi_audit_use_cases: [webserver]` | `web` in `hyperi_audit_profiles` |
| `hyperi_audit_use_cases: [container-host]` | `container` in `hyperi_audit_profiles` |
| `hyperi_audit_use_cases: [edge]` | nothing. `medium` no longer logs every connection |
| `hyperi_audit_profile_override: internet` | `hyperi_audit_profiles: [medium, web]` |
| `hyperi_audit_webserver_users` | the role finds the account of each web server it knows. `hyperi_audit_service_accounts` takes your app's own, and one the list hasn't got such as `lighttpd`, under the key `service_exec` |

## Profiles

`hyperi_audit_profiles` takes a level, any overlays and any service by name:

```yaml
hyperi_audit_profiles: [medium, web, postgresql]
```

Unset, it takes `hyperi_profiles`, one list for the Linux, Windows and macOS roles and hyperi-agent. Set `hyperi_audit_profiles` where the Linux hosts need a list of their own.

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
| `CWD` records, the folder each command ran in | excluded, unless you name an overlay, or a service the host has | kept | kept |

The `compliance` overlay sets the backlog to 65536 at every level. The kernel uses about 310 MB for one that size while it's full and 39 MB for 8192, and almost nothing the rest of the time.

### What each level adds

The main ones are here and [coverage](coverage.md) has them all. Each column adds to the one before it.

| Area | `low` | `medium` adds | `high` adds |
|---|---|---|---|
| Commands | Root running a program from `/tmp`, `/var/tmp` or `/dev/shm`. Anyone running one from `/dev/shm`. A person running a setuid program that gives root. A service's account, other than root, starting `bash` or `dash` | Every command a person runs as root or as another account. Every command of a root login and of root's cron jobs. Root running a program from `/home`, `/usr/local/bin` or `/opt`. setgid programs that give root's group | Every command a person runs. `python` and `perl` have a key of their own, and so has `bash` in a root login. Any program run from `/tmp` and `/var/tmp` |
| Files | Any change under `/etc`. A setuid or setgid bit being set. The programs of `ssh`, `sshd` and the container runtimes being replaced | `/boot`, `/usr/lib/udev/rules.d` and the rest of `/usr/lib/systemd` | Each file a person deletes, renames, or changes the mode, owner or date of. The same deletes by a root login. What a person does as root in someone else's home folder |
| Audit and logs | `/var/log/audit`, `/etc/audit`, `auditctl`, `auditd`, `augenrules`. `auth.log`, `secure`, `syslog` and `messages` changed by anything but rsyslog | Anyone running `ausearch`, `aureport`, `aulast`, `aulastlogin` and `auvirt` | Login records (`utmp`, `wtmp`, `btmp`, `lastlog`) |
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
- Rules on system calls see 64-bit programs alone, so every level has one for 32-bit programs. File watches see both, and so does `etc_write`.

## Overlays

An overlay adds rules for the services in it that the host has. Name one service instead to get that service alone.

<!-- overlays -->

| Overlay | Services |
| --- | --- |
| `web` | `nginx`, `apache`, `tomcat`, `node`, `php-fpm`, `caddy` |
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

The list of paths and accounts is in [services.yml](../roles/hyperi_audit/vars/services.yml). It's made from the list hyperi-agent and our Windows and macOS integrations share, and [profile-exceptions.yml](https://github.com/hyperi-io/edge-integration-linux/blob/main/scripts/profile-exceptions.yml) has where this role differs and why. [Coverage](coverage.md) has what each profile sees.

- `connections` is for hosts with no flow logs. At 100 connections a second and about 1 KB an event, the default 500 MB of audit log holds about 85 minutes.
- `build` watches those login files without logging every command. A runner's jobs have no login session, so there a read logs for any process, `docker`, `podman` and `ssh` reading their own included.
- `node` has no unit, config or account of its own to find. Name its account in `hyperi_audit_service_accounts`.
- A service built from source is found only at the paths in the list. The role says when an overlay found none of its services, so name its account and folder.
- Monitoring agents such as Zabbix start a shell for each check, and that logs as `service_shell`. Name the agent's account in `hyperi_audit_automation_users` to leave it out.
- Proxmox mounts `/etc/pve` after the rules are locked at boot, so changes there aren't seen. Its own task log has them.
- A service told to use another config path by its start-up flags isn't covered. Name the folder in `hyperi_audit_service_folders`.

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

The files are in [vars/main.yml](../roles/hyperi_audit/vars/main.yml).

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
