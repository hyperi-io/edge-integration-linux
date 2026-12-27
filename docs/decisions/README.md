# Architecture decision records

One file per decision in [MADR](https://adr.github.io/madr/) format. A record is never edited once accepted: a later record supersedes it.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-auditd-to-file-to-rsyslog-not-audisp.md) | auditd -> file -> rsyslog, not audisp | Accepted, the el6 floor moved by 0004 |
| [0002](0002-layered-ruleset-and-dir-watch-form.md) | One layered ruleset template, cheap directory watches, added beside the distro's rules | Accepted, point 3 changed by 0003 |
| [0003](0003-remove-the-rule-that-stops-syscall-auditing.md) | Remove the rule that stops syscall auditing | Accepted |
| [0004](0004-drop-rhel-6.md) | Drop RHEL and CentOS 6 | Accepted |
