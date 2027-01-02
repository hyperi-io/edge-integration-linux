# What each profile sees

<!-- Written by scripts/render_docs.py from shared/rules/profiles and data/coverage.json. -->

Each row is one thing that happens on a host and the audit key, record type or system log it's in. Most events are somebody doing their job.

- Where a row has several keys, the profile named adds the first ones. Narrower rules, some of them at another level, can log the same event under one of the rest, so search for them all.
- See [how to choose profiles](configuration.md#profiles) and [what the levels cost](performance.md).
- `system log` is the host's own syslog, which the role forwards beside the audit records unless a cloud agent already does. A name in capitals is an audit record that needs no rule.
- The ATT&CK ids are the techniques an event is relevant to.
- hyperi-agent and our Windows and macOS integrations share this list, so a row means the same thing on each.

## low

The lightest level, and in every other one.

| What happens | Logged by | Key or record | ATT&CK | Notes |
| --- | --- | --- | --- | --- |
| Somebody signs in to the host, with the account | `low` | `USER_LOGIN`, `USER_START`, system log | T1078 | - |
| A sign-in is rejected, with the account and the address | `low` | `USER_AUTH`, `USER_LOGIN`, system log | T1110 | - |
| An account is made, removed, enabled or given a new password by an administrator | `low` | `account_tools`, `localuser`, `shadow_write`, `passwd` | T1136, T1098, T1531 | - |
| An account joins or leaves a group that gives administrator rights | `low` | `localgroup`, `account_tools` | T1098.007 | - |
| The rules for who can run commands as root change | `low` | `sudoers`, `polkit` | T1548.003 | - |
| A key that lets somebody sign in over SSH is added | `low` | `ssh_keys`, `root_ssh` | T1098.004 | - |
| A module that decides who gets in is added or changed: PAM, an LSA package, a credential provider | `low` | `pam`, `sshd`, `authconfig`, `pam_module` | T1556 | - |
| The host's own password store is read by something that isn't part of signing in | `low` | `shadow`, `opasswd` | T1003 | - |
| A service's own account starts a shell | `low` | `service_shell` | T1059.004 | Not a service that runs as root. Reports: [1](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) |
| A program runs from a temporary, shared or download folder | `low` | `root_tmp`, `root_vartmp`, `root_devshm`, `devshm_exec`, `tmp_exec` | T1059 | By root, and by anyone from /dev/shm. Every account's from /tmp at high, as tmp_exec |
| A tunnel program is started | `low` | `tunnel`, `ssh` | T1572 | Reports: [1](https://arcticwolf.com/resources/blog/citrixbleed-2-to-cloudflared-the-tools-and-techniques-behind-anubis-ransomware-attacks/) |
| A service, scheduled task, launch item or start-up entry is added, for the host or for one person | `low` | `systemd`, `cron`, `at`, `init`, `rclocal`, `autostart`, `udev` | T1543.002, T1053.003, T1547, T1037 | A home's folders as they were when the rules loaded. Reports: [1](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/) [2](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
| The start-up file of root's shell or of every account's is changed | `low` | `shellprofile`, `rootbash`, `motd` | T1546.004 | The host's and root's. Each person's at high and developer |
| A package manager is told to run something of its own at each update | `low` | `etc_write` | T1546.016 | Reports: [1](https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms) |
| A library is set to load into every program | `low` | `ldpreload`, `ldpath` | T1574.006 | - |
| A kernel module or driver is loaded or removed | `low` | `mod` | T1547.006 | - |
| A program is loaded into the kernel with bpf | `low` | `ebpf` | T1014 | - |
| A file in the host's own configuration changes, such as its name, mounts or name service | `low` | `etc_write`, `hostname`, `issue`, `mount`, `network`, `networkmanager`, `nsswitch`, `swap` | T1542.003, T1565 | - |
| One of the SSH programs is replaced | `low` | `ssh_binary` | T1554 | Reports: [1](https://www.sygnia.co/blog/operation-highland-velvet-ant/) |
| A program or library in a system folder is added or changed | `low` | `program_change` | T1554, T1036.005 | A library, or a program in `/usr/local/sbin`, written over in place doesn't show. Nor does one in a folder below the system's own. Updates show where the package manager is a Python script: `yum`, and `dnf` before version 5 |
| The date of a program in a system folder is set back | `low` | `program_change` | T1070.006 | `touch` on a program in `/usr/bin`, `/usr/sbin` or `/usr/local/bin` shows, as it opens the file. A program that sets the date alone shows at `high` as `time`, for a person. Updates show where the package manager is a Python script: `yum`, and `dnf` before version 5 |
| The file that overrides DNS names is changed | `low` | `hosts` | T1565.001 | - |
| A certificate authority is added to those the host trusts | `low` | `etc_write` | T1553.004 | /etc/ssl/certs and /etc/pki |
| A file is made to run as its owner, whoever starts it | `low` | `setuid_set`, `setcap` | T1548.001, T1548 | - |
| What the host records is changed or turned off | `low` | `auditconfig`, `audittools`, `audispconfig`, `logging`, `CONFIG_CHANGE` | T1685 | - |
| A log or a sign-in record is cleared, deleted or edited | `low` | `login`, `session`, `auditlog`, `dmesg_clear` | T1685.006 | Not the systemd journal. Reports: [1](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/from-langflow-to-monero-inside-cve-2026-33017-cryptominer) [2](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/) |
| Antivirus, AppArmor, SELinux, Gatekeeper or a system protection is turned off | `low` | `selinux`, `apparmor`, `systemd` | T1685 | Reports: [1](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/from-langflow-to-monero-inside-cve-2026-33017-cryptominer) |
| The clock is set by hand | `low` | `clock` | - | - |
| The program that records these events is stopped or removed | `low` | `systemd`, `DAEMON_END` | T1685 | - |
| A person runs a program that takes root's rights by itself | `low` | `setuid_exec`, `sudo`, `su`, `passwd`, `setgid_exec` | T1548.001 | - |
| One program attaches to another or writes its memory | `low` | `ptrace`, `process_vm_write` | T1055 | - |
| A program takes data or open files out of another's memory | `low` | `process_vm_read` | T1003 | Reports: [1](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path) |
| A program makes itself root in a namespace of its own | `low` | `namespace` | T1611 | Not one made with clone3, whose flags a rule can't read |
| A program opens a raw or packet socket | `low` | `raw_socket`, `socket_bpf` | T1040, T1205.002 | Reports: [1](https://www.rapid7.com/blog/post/tr-new-whitepaper-stealthy-bpfdoor-variants/) |
| A program makes an io_uring ring, whose calls no system call rule sees | `low` | `io_uring` | - | Reports: [1](https://www.elastic.co/security-labs/linux-rootkits-2-caught-in-the-act) |
| A program is held in memory with no file behind it | `low` | `memfd` | T1620 | - |
| A program uses the kernel's crypto socket | `low` | `af_alg` | T1068 | Reports: [1](https://www.splunk.com/en_us/blog/security/detecting-copy-fail-cve-2026-31431-phenomenal-power-itty-bitty-script.html) |
| A program turns on TLS inside the kernel | `low` | `ktls` | T1068 | The nginx service is left out, as it uses it |
| A kernel setting is changed while the host runs | `low` | `sysctl_config`, `dmesg_off`, `sysctl_exec` | T1611 | Reports: [1](https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/) |
| A 32-bit program changes the host's configuration | `low` | `etc_write` | - | - |
| A device that is a whole disk is made by hand | `low` | `specialfiles` | T1006, T1611 | Made, not opened |
| A process in a container mounts, enters a namespace or makes a device | `low` | `container_escape`, `shocker` | T1611 | On AppArmor not a setns or every mount from a privileged container. On Ubuntu's 6.8 kernel, or with neither AppArmor nor SELinux, that goes for any container ([how](containers.md)). Reports: [1](https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/) |
| A program connects to a container runtime's socket | `low` | `docker_sock`, `runtime_sock` | T1610, T1611 | Reports: [1](https://webflow.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) |
| A container runtime's programs or configuration change | `low` | `runtime_binary`, `docker_config`, `etc_write` | T1554 | - |
| A container starts with full rights over the host | `low` | `specialfiles` | T1610 | By the device it makes for each of the host's disks |
| A person runs a container tool, with its arguments: host folders and full rights show there | `low` | `docker`, `podman`, `runc`, `crun`, `ctr`, `crictl` | T1609, T1610 | - |
| A program other than its own tool reads a cloud, cluster or registry login file | `low` | `cred_read` | T1552.001 | Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| The host's firewall is turned off or stopped | `low` | `firewall` | T1686 | Reports: [1](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/from-langflow-to-monero-inside-cve-2026-33017-cryptominer) |
| A rule is added to the host's firewall | `low` | `firewall` | T1686 | - |
| Somebody signs in over the network, with the account and the address | `low` | `USER_LOGIN`, system log | T1021.004 | - |
| SSH is started with a tunnel back to this host | `low` | `ssh` | T1572 | Each run of ssh, with its arguments |
| The host starts, stops or is told to restart | `low` | `power`, `SYSTEM_BOOT`, `SYSTEM_SHUTDOWN`, `DAEMON_START`, `DAEMON_END`, system log | T1529 | Where `shutdown` and `reboot` are links to `systemctl`, a person running one logs as `systemd` |

## medium

The default. It has everything in `low` too.

| What happens | Logged by | Key or record | ATT&CK | Notes |
| --- | --- | --- | --- | --- |
| A signed-in person runs a command as an administrator | `medium` | `admin_exec`, `root_exec`, `root_home`, `root_localbin`, `root_opt`, `root_shell` | T1059, T1548 | - |
| bash itself opens a network connection | `medium` | `shell_connect` | T1059.004, T1095 | - |
| A remote support tool is started | `medium`, `developer`, `jump` | `rat`, `session_exec`. In `developer`, `jump`: `session_exec` | T1219 | Rat has TeamViewer, rdesktop and xfreerdp. Others show as a command at high, developer and jump |
| Software is installed or removed | `medium` | `pkg` | - | By anyone, with a package manager. The agent reads the package manager's log at `low` too |

## high

It has everything in `low` and `medium` too.

| What happens | Logged by | Key or record | ATT&CK | Notes |
| --- | --- | --- | --- | --- |
| Every program a person starts, with its arguments | `developer`, `high`, `jump` | `session_exec`, `base64`, `certutil`, `chage`, `chattr`, `dd`, `ftp`, `getcap`, `ldap`, `nc`, `ncat`, `openssl`, `perl`, `python`, `scp`, `sftp`, `socat`, `steg`, `stunnel`, `unzip` | T1059 | - |
| A program with a system tool's name runs from somewhere else | `developer`, `high`, `jump` | `session_exec` | T1036.005 | The path is in the event, and the receiver compares it |
| A program a person started connects out, with the address | `high`, `connections` | `connect4`, `connect6`, `shell_connect`. In `connections`: `connect4`, `connect6` | T1071 | - |
| A person's own shell start-up file is changed | `high`, `developer` | `shellprofile` | T1546.004 | - |
| A person deletes a file or changes its owner, mode or date | `high`, `compliance` | `filedel`, `perm_mod`, `filedel_root`, `scrub`, `shred`, `time`, `wipe` | T1070.004, T1070.006, T1222.002 | Dates and what root deletes are at high alone, as time and filedel_root |
| A command deletes a whole home folder | `developer`, `high`, `jump`, `compliance` | `session_exec`, `filedel`. In `developer`, `jump`: `session_exec`. In `compliance`: `filedel` | T1485 | Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| A login file is copied by a command | `developer`, `high`, `jump` | `session_exec`, `stage` | T1552.001 | The read logs as cred_read too, where the file is one the profile watches. By the command, or by the read when a program other than the file's own tool opens it |
| A search tool or secret scanner is run over a home folder | `developer`, `high`, `jump` | `session_exec` | T1552.001 | Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| A package install starts a shell, a downloader or a runtime | `developer`, `high`, `jump` | `session_exec` | T1195.001 | A command another rule names logs under that key, such as curl. The parent is a process number, to join on. Reports: [1](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
| A runtime that just arrived runs from a temporary or hidden folder | `developer`, `high`, `jump` | `session_exec` | T1105 | Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| An AI coding agent is started with its approvals off | `developer`, `high`, `jump` | `session_exec` | T1059 | By its arguments. Reports: [1](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
| An editor or AI agent starts a downloader | `developer`, `high`, `jump` | `curl`, `wget`, `session_exec` | T1105 | A command another rule names logs under that key, such as curl. The parent is a process number, to join on |
| A development server starts a shell | `developer`, `high`, `jump` | `session_exec` | T1059 | A command another rule names logs under that key, such as curl. The parent is a process number, to join on |
| A tool is asked to print a login it holds | `developer`, `high`, `jump` | `session_exec` | T1555 | - |
| A git push replaces what was there | `developer`, `high`, `jump` | `session_exec` | T1565.001 | - |
| A self-hosted build runner is set up | `developer`, `high`, `jump` | `session_exec` | T1543 | Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| A file sync or cloud copy tool is started | `developer`, `high`, `jump` | `session_exec` | T1567.002 | - |
| Shadow copies or backups are deleted by command | `developer`, `high`, `jump` | `session_exec` | T1490 | By a person's command |
| A git hook's file is made | `developer`, `high`, `jump` | `session_exec` | T1546 | By the command that writes it. One a program makes by itself doesn't show |
| git is told to take its hooks from another folder | `developer`, `high`, `jump`, `build` | `session_exec`, `autorun`. In `high`, `jump`: `session_exec`. In `build`: `autorun` | T1546 | core.hooksPath set by command or in the person's git config |
| A command fetches a script and runs it in one go | `developer`, `high`, `jump` | `session_exec` | T1204.004 | - |
| Tools that list accounts, networks, shares or security products are run | `developer`, `high`, `jump` | `recon_user`, `recon_host`, `recon_network`, `recon_scan`, `recon_security`, `recon_shares`, `session_exec`, `sniff`. In `developer`, `jump`: `session_exec` | T1033, T1082, T1049, T1046, T1135, T1518.001 | - |
| Files are packed or split by a command | `developer`, `high`, `jump` | `archive`, `session_exec`. In `developer`, `jump`: `session_exec` | T1560 | - |

## Overlays

What each adds to the level under it.

| What happens | Logged by | Key or record | ATT&CK | Notes |
| --- | --- | --- | --- | --- |
| A service's own account starts any program | every service overlay but `automation`, `backup`, `build`, `container`, `hypervisor`, `jump`, `mail`, `web` | `service_exec`, `container_exec`, `webroot_exec`, `webshell` | T1059, T1505.003 | Webshell in the web overlay. The others left out start programs all day, or have no account of their own. Reports: [1](https://www.wiz.io/blog/postgresql-cryptomining) |
| Any program connects out, with the address | `connections` | `connect4`, `connect6`, `network_connect_4` | T1071 | From medium up, bash's own log as shell_connect |
| A Kubernetes node's configuration, or a pod it starts by itself, changes | `container` | `service_config` | T1610 | Reports: [1](https://safedep.io/malicious-litellm-1-82-8-analysis/) |
| A service's configuration or zones change | every service overlay but `jump` | `service_config` | - | Reports: [1](https://securitylabs.datadoghq.com/articles/web-traffic-hijacking-nginx-configuration-malicious/) [2](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/) |
| A service's program or one of its modules is replaced | every service overlay but `jump` | `service_binary` | T1554, T1505.003 | - |
| A person runs a service's administration tool | every service overlay but `build`, `jump` | `service_tool` | - | - |
| A service's keys or secrets are read by another program | every service overlay | `service_secret` | T1552 | Reports: [1](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) |
| A virtual machine is stopped, or its backups lose their protection, by command | `hypervisor` | `service_tool` | T1489, T1490 | Reports: [1](https://privum.cloud/blog/proxmox-ransomware-pay2key-backups-hypervisor-security/) |
| A database is set to run commands on its host or runs one | `database` | `service_exec` | T1505.001, T1059 | The command it runs, not the setting. Not Oracle's, nor PostgreSQL's where it archives with a command of its own. Reports: [1](https://www.wiz.io/blog/postgresql-cryptomining) |
| One program opens several services' login files | `developer`, `build` | `cred_read` | T1552.001 | The files in hyperi_linux_login_files and hyperi_linux_developer_login_files, where their folder was there when the rules loaded. An ssh key whose name isn't one of the five standard ones isn't seen. Reports: [1](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) |
| A hook, tool list or editor task is written that an AI agent or editor runs by itself | `developer`, `build` | `autorun` | T1546 | Files in a home folder, not in a project. ~/.claude.json is left out, as Claude Code rewrites it all day. Reports: [1](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/) [2](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem) |
| An editor extension is installed or updated | `developer` | `extension` | T1176.002 | When and by what, not which extension |
| Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has | `compliance` | `privileged`, `denied`, `perm_mod`, `filedel` | - | - |
| Somebody signs in over a VPN, with the account and the address | `vpn` | system log | T1133 | From the VPN's own log. No audit rule can see it |
| The host's TLS settings, compared with a profile | `tls-check` | - | - | Needs forwarding on. It reads the defaults of OpenSSL and GnuTLS. hyperi-agent checks Apache, nginx and PostgreSQL |

## What the standards ask for

The controls that name something above. Logging it is one part of meeting a control, and no profile makes a host compliant.

| Standard | Control | What shows it |
| --- | --- | --- |
| DISA STIG | all of it | Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has |
| CIS Benchmarks | all of it | Settings, denied file opens and tools run that the DISA STIGs and CIS name and no level has |
| PCI DSS | 10.2.1.2 | A signed-in person runs a command as an administrator |
| PCI DSS | 10.2.1.4 | A sign-in is rejected, with the account and the address |
| PCI DSS | 10.2.1.5 | An account is made, removed, enabled or given a new password by an administrator. An account joins or leaves a group that gives administrator rights |
| PCI DSS | 10.2.1.6 | What the host records is changed or turned off. A log or a sign-in record is cleared, deleted or edited |
| Australian ISM | 1566 | Every program a person starts, with its arguments |
| Australian ISM | 1977 | Somebody signs in to the host, with the account. Every program a person starts, with its arguments |
| NIS2, Regulation 2024/2690 | 3.2.3(e) | A signed-in person runs a command as an administrator. Every program a person starts, with its arguments |
