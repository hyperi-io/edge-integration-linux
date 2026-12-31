# Architecture decision records

One file per decision in [MADR](https://adr.github.io/madr/) format. Once a record is accepted only its status line and dead references change. A later record supersedes the decision.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-auditd-to-file-to-rsyslog-not-audisp.md) | auditd -> file -> rsyslog, not audisp | Accepted, the el6 floor moved by 0004 |
| [0002](0002-layered-ruleset-and-dir-watch-form.md) | One layered ruleset template, cheap directory watches, added beside the distro's rules | Accepted, point 1 changed by 0005, point 3 by 0003 |
| [0003](0003-remove-the-rule-that-stops-syscall-auditing.md) | Remove the rule that stops syscall auditing | Accepted |
| [0004](0004-drop-rhel-6.md) | Drop RHEL and CentOS 6 | Accepted |
| [0005](0005-profiles-only-add.md) | Profiles only add, and one list picks them | Accepted |
