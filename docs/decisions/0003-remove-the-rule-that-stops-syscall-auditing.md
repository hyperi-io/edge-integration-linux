# 3. Remove the rule that stops syscall auditing

Status: accepted. Changes point 3 of [ADR 0002](0002-layered-ruleset-and-dir-watch-form.md), which left every other file in `rules.d` in place.

The audit package on SUSE 15 and 16 and Amazon Linux 2023 ships `-a task,never` in `/etc/audit/rules.d/audit.rules`. With that rule loaded the kernel audits no syscall. The role's rules loaded beside it and none fired.

## Decision

1. The role removes `-a task,never` from `/etc/audit/rules.d/audit.rules` on every distro. The file's own comment says to remove it for syscall auditing.
2. Where another file in `rules.d` has the rule, the deploy stops before it changes anything and names the file. That file belongs to the site.

Consequences, good:

- The rules fire on those distros.
- No deploy locks a kernel with syscall auditing off.

Bad, and we accept it:

- The role edits a file the audit package owns. A package upgrade can bring the line back, and the next deploy removes it.
- A process that started while the rule was loaded stays unaudited until it restarts, so the host needs a reboot.

Rejected: `-d task,never` in `hyperi-audit.rules`. The merged file would hold both lines, and the role's count of loaded rules would be off by one.
