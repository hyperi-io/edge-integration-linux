# Ruleset design notes

<!-- doc-age: history -->

Why some rules in `ansible/roles/hyperi_linux/templates/hyperi-audit.rules.j2` look the way they do. The template's own comments carry the one-line version. The changelog is in [ruleset history](ruleset-history.md).

## Loading on old kernels and arm64

`-i` comes first. It skips any directive, syscall or field the running kernel doesn't know (el7's 3.10, say) instead of aborting the load. auditctl's `fileopt()` checks the ignore flag AFTER a line fails, so even a getopt "unrecognized option" (`--backlog_wait_time` on an auditctl too old to know it) is swallowed.

The skip is right per host because it reacts to the real kernel. Ubuntu 16.04 has an old auditd on a kernel that knows `--backlog_wait_time`, so a static auditd-version gate would strip the CPU fix there. `auditd.conf` is the opposite: an unknown keyword or value is fatal at daemon start, so `hyperi_linux_auditd_conf` in `vars/main.yml` gates those on the auditd version.

`-i` doesn't rescue a rule with one unknown syscall name: auditctl drops the WHOLE rule (in `auditctl.c` the parse returns -1 and the rule never reaches the kernel). Appending a newer syscall to a working `-S` list therefore deletes that rule on el7, and `-i` hides it. The role reads the host's table with `ausyscall --dump` and drops the names it lacks, and the published files give each such name a line of its own. That covers arm64 too, which has no `open`, `unlink`, `rename` or `chmod`, only their `*at` forms. A rendered file copied to another host is not refitted.

## Keys, order and scoping

The exit filter is first-match-wins. Until v4.2 the ruleset left out common commands such as `cat`, by auid plus a path with no euid scoping. Below those excludes, `sudo cat /tmp/x` went unlogged: auid stays the login uid, so the exclude won. Scoping them by euid fails the other way: auid=unset (4294967295) is >=1000, so every daemon would be un-excluded and flood the backlog. The rules for a service's account went above the excludes for the same reason, because www-data runs with auid=unset and a webshell's first moves are cat, ls and whoami. They stay on top so that `curl` run by a web server logs as `webshell`.

`priv_ctx_exec` MUST keep `-F auid!=unset`. Daemons have auid=unset and uid=0, so `auid!=uid` is true for every daemon execve.

A rule may carry more than one `-k` (auditctl.8): one rule and one record, at no extra cost to the host. The kernel joins the keys with byte 0x01 and logs them as unquoted hex, so `-k connect4 -k network_connect_4` arrives as `key=636F6E6E65637434016E6574776F726B5F636F6E6E6563745F34`. `ausearch -k` finds either key, but a search or a Sigma rule at the receiver finds neither until its parser decodes the hex and splits it at 0x01.

SigmaHQ's `network_service_scanning` matches `key='network_connect_4'` literally and `susp_c2_commands` matches `key='susp_activity'`, so those rules keep both keys. The tool watches (wget, curl, nmap and the rest) each log an EXECVE record with argv, at a fraction of the cost of a general `-S execve`. Sigma's `type: EXECVE` rules match those records. None of this assumes SigmaHQ is in the pipeline: every rule earns its place on its own key.

## Why individual rules exist

The socket rules are rare, not per-connection telemetry, so they are in low. AF_ALG (`a0=38`) is the kernel crypto API: ransomware that encrypts there instead of in a userspace library leaves no library trace. The SOCKADDR_ALG bind (`a2=88`) and SOL_ALG on setsockopt (`a1=279`) had rules of their own until v4.2, and neither happens without the socket. We deliberately drop upstream's `-F auid>=1000 -F auid!=unset` scoping, because ransomware usually runs from a compromised service (auid=unset), at the cost of a few boot-time events from cryptsetup. Raw sockets (`AF_PACKET=17`, `SOCK_RAW=3`) mean sniffers and covert channels, and `SO_ATTACH_FILTER` (`a1=1`, `a2=26`) is packet capture.

The dmesg, ASLR and logging-config rules each close a documented bypass of the Neo23x0 config we forked: the repo CheraghiMilad/bypass-Neo23x0-auditd-config exists to defeat it. syslog(2) action 4 is SYSLOG_ACTION_READ_CLEAR, 5 CLEAR and 6 CONSOLE_OFF. `setenforce 0` writes `/sys/fs/selinux/enforce`, which `-w /etc/selinux/` cannot see, so the binary itself is watched. systemd-run reparents a payload to PID 1, away from the caller's auid. Upstream STIG and OSPP both single it out: "It is not audit aware, specifically watch it".

- User crontabs live in `/var/spool/cron/crontabs/` on Debian and Ubuntu, and in `/var/spool/cron/` on EL. The spool file is the artefact and crontab(1) the actor, so medium and up watch the binary too.
- gpasswd and chage are the account changes the useradd, usermod and group* watches miss.
- `nsswitch.conf` selects the passwd, group and shadow backend. Repointing it is an auth bypass (T1556).
- fchmodat2 (kernel 6.6+) is where chmod routes on current kernels.
- AppArmor is the Ubuntu and Debian MAC. Without its watches, editing or unloading a profile was a whole-distro T1562.001 blind spot.
- A rule that leaves a program out leaves out whatever runs as that program. So the mutes for rsyslog on the system logs and nginx on kernel TLS hold only with `auid=unset`, for a service nobody started by hand.
- `lost` isn't every loss. A kernel booted without `audit=1` drops what it holds, uncounted, when auditd stalls ([the figures](performance.md#when-auditd-stalls)).
- SELinux AVC denials stay logged, because they flag exploit attempts.
- Not added: SigmaHQ's 19 BPFDoor lock and pid file names. We first left them out because each watch seemed to cost every syscall about 2 ns, about 34 ns for the list. The bench for v4.2 showed a file watch costs other calls nothing. They stay out, because `raw_socket` sees the packet socket BPFDoor opens whatever its files are called.
