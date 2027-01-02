# Rulesets

The role renders one audit ruleset per host from `ansible/roles/hyperi_linux/templates/hyperi-audit.rules.j2`. You name a level and any overlays or services, and the order of the lines decides which key an event gets.

Each level logs everything the one below it does and an overlay only adds to the level you name. A test checks every pair.

```mermaid
flowchart LR
    accTitle: L4 Detail -- Ruleset layers
    accDescr: The low, medium and high levels are cumulative. One level and any overlays, for services, developers, compliance or connections, render into one rules file.

    subgraph levels["Levels"]
        direction LR
        low["low"] --> medium["medium"] --> high["high"]
    end

    subgraph overlays["Overlays"]
        direction LR
        web["Services, such as web"] ~~~ comp["compliance"] ~~~ conn["connections"]
    end

    rules[("Rules file")]

    overlays -->|any overlay| rules
    levels -->|one level| rules

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef group fill:none,stroke:#64748B,stroke-width:1px,stroke-dasharray:2 4
    class rules store
    class levels,overlays group
```

*Figure 1. L4 Detail -- Ruleset layers. Each arrow inside Levels means "adds to".* Up: [L3 Components -- edge-integration-linux endpoint](architecture.md).

The role looks at the host's accounts, files and system calls first, so the rules match what is there. An overlay gets rules for the services found. Every directory watch takes the cheaper form where the directory exists ([the cost of a rule](#the-cost-of-a-rule)). What each level and overlay holds is in [configuration](configuration.md#levels).

The role writes `/etc/audit/rules.d/hyperi-audit.rules`. It also comments out `-a task,never` in `audit.rules` where it finds it. SUSE, Azure Linux and Amazon Linux 2023 and later ship that line, and it stops the kernel auditing syscalls. Reboot when the role asks for it. A process that started while that line was loaded stays unaudited until it restarts, and a locked kernel keeps the line until then.

`augenrules` merges the directory in `ls -1v` order and keeps the last `-b`, `-f`, `--backlog_wait_time` and `-e` it reads. `hyperi-audit.rules` sorts after `audit.rules` and every `NN-*.rules`, so its control lines win, and a local file that sorts after it can override them.

The kernel checks rules in load order and the first one that matches an event decides it, file watches included. `test/lab/semantics.sh` checks this on a live kernel, and it holds on kernels 6.12, 6.8 and 5.14. The template is laid out around four consequences:

- A `never` rule silences the `always` rules loaded after it, never those before. Every exclude sits above the rules it is meant to quiet.
- The execution rules sit above the excludes, so no exclude can hide a root exec from `/tmp`.
- The first match also gives the key. So the order is a service's account, its files, the levels' files and folders, then the wide rules such as every change under `/etc`. `curl` run by a web server's account logs as `webshell`, and by a person as `curl`.
- Distro files in `rules.d` load before `hyperi-audit.rules`. A broad `never` rule in one of them silences the matching HyperI rules.

The ruleset is forked from Florian Roth's (Neo23x0) "Best Practice Auditd Configuration" (https://github.com/Neo23x0/auditd, Apache-2.0), then merged in turn with the public baselines:

Neo23x0 (Florian Roth) -> ACSC (ASD) OpenSCAP -> NIST -> DISA STIG -> alphagov/GDS -> US DoD -> SigmaHQ

A key can start with its MITRE ATT&CK technique id ([ATT&CK labels](configuration.md#attck-labels)). Rules marked `sigma:` in the template also let a SigmaHQ auditd rule fire where your pipeline runs SigmaHQ. The SigmaHQ rules that match on `susp_activity` or `network_connect_4` fire only where the pipeline [decodes a two-key rule's hex](ruleset-design-notes.md#keys-order-and-scoping). The detection logic in the `sigma:` rules comes from SigmaHQ (https://github.com/SigmaHQ/sigma) under the Detection Rule License 1.1. The changelog is in [ruleset history](ruleset-history.md), and the reasons behind individual rules are in the [design notes](ruleset-design-notes.md).

## Using a rules file on its own

Each profile is published as a plain auditd rules file, for any x64 or arm64 host, no Ansible needed:

| Profile | File |
|---|---|
| `low` | https://github.com/hyperi-io/edge-integration-linux/blob/main/rules/hyperi-audit-low.rules |
| `medium` | https://github.com/hyperi-io/edge-integration-linux/blob/main/rules/hyperi-audit-medium.rules |
| `high` | https://github.com/hyperi-io/edge-integration-linux/blob/main/rules/hyperi-audit-high.rules |

The keys in these files have no ATT&CK ids. The same three files with ids are in https://github.com/hyperi-io/edge-integration-linux/tree/main/rules/attack-labels.

First delete `-a task,never` from any file in `/etc/audit/rules.d`, or no rule fires. SUSE, Azure Linux and Amazon Linux 2023 and later ship it in `audit.rules`. Reboot once the rules are loaded, because a process that started under that line stays unaudited until it restarts.

Copy one to `/etc/audit/rules.d/hyperi-audit.rules` and run `augenrules --load`. The last line, `-e 2`, locks the rules until the next reboot, so comment it out for the first load. `augenrules --load` prints each rule the kernel rejects. Compare the count from `auditctl -l` with `/etc/audit/audit.rules`, then put the line back and load again. Other files in `rules.d` load too, and one that sorts after `hyperi-audit.rules` can change its settings. The overlays need the role, as they follow what is on the host.

Some lines fail on some hosts and the `-i` at the top skips them:

- A system call the host lacks, such as `open` on arm64 or `fchmodat2` before kernel 6.6. Each has a line of its own.
- A folder that isn't there.
- On kernel 5.14, a line that leaves out a program the host doesn't have. That loses no events.
- Before audit 3.0, the rules for IP connections, which use `saddr_fam`. The role writes another form there.

The files are generated from the template. CI fails if they drift from it, or if a heavier level stops logging what the lighter one does.

The role also does what a static file can't:

- Comments out `-a task,never` in `audit.rules`, and stops when another file has it.
- Points exec watches at the real binary. A watch on a symlink never fires, and `/usr/bin/python3`, `/bin/nc` and `/sbin/reboot` are symlinks on most distros.
- Watches the `authorized_keys`, cloud logins and systemd units of up to `hyperi_linux_user_watch_max` login accounts. `high` and `developer` add their shell start-up files.
- Leaves out an exception that names a program the host doesn't have, as kernel 5.14 rejects it. A rule that watches a missing program stays.
- Watches a missing persistence directory for its creation, where the static file's rule fails to load.

## Where `compliance` differs from the STIGs

The overlay adds the rules the DISA STIGs and CIS name that no level has. A scanner can still report these:

- `-f 1`: when auditing fails the kernel logs it. The STIGs ask for `-f 2`, which halts the host.
- `max_log_file_action = ROTATE`: the oldest log goes once there are five of 100 MB. Check your STIG and how long you have to keep them.
- One rule for all of `/etc` in place of a line for most of its files, and our own keys. A scanner that looks for its own lines word for word won't find them.
- One rule covers the dangerous calls of 32-bit programs, where a STIG repeats each rule for them.

## The cost of a rule

Every system call is checked against each rule on the exit list, so the number of rules sets a floor for what a busy server pays. The form of a rule decides whether it is on that list at all.

40 rules of each form, on Debian 13's 6.12 kernel, timed on `getppid`, which does almost nothing itself. `test/lab/dirform.sh` prints them:

| Form | One call | What the kernel does with it |
|---|---|---|
| no rules | 80 ns | - |
| one rule of any kind | 108 ns | audit starts work on every call |
| `-w <file>` or `-F path=<file>` | 107 ns | files it under that file, so other calls never see it. 160 of them cost the same |
| `-F dir=<folder> -F perm=wa`, or `-S <call>` | 161 ns | checks whether the rule names this call |
| `-w <folder>` | 269 ns | checks every field on every call |

- One rule for all of `/etc` replaced about 30 for its folders, each checked on every call.
- The cost goes up faster past 40 rules: 160 of the `-S` kind took a call to 758 ns.
- A folder that's missing when the role runs can't take a `dir=` rule. It keeps the `-w` form, or gets no rule where most hosts haven't got it.
- The files in `rules/` give some system calls a line of their own so that any host can load them. They cost a little more than the role's.

What a level costs a working server, with the most each is allowed, is in [performance](performance.md). CI fails when a level has more rules checked on every call than it had at the last bench.

How many events a rule logs matters more than the check. At the old `medium`, unpacking 2,000 files could fill the backlog. `high` logs each file now, and its backlog is eight times as deep. `--backlog_wait_time 0` makes an overflow drop events rather than stall every process on the host.

## Adding a rule

Most mistakes here leave the ruleset loading cleanly while a detection goes quiet, so the kernel test is the check that counts.

1. Check every syscall name is in the x86_64 or aarch64 table (`ausyscall aarch64 --dump`). The role drops the names a host lacks before writing the file, because `auditctl` drops a whole rule over one unknown name. So `-S unlink -S unlinkat` covers x64 and arm64 in one line.
2. Key it with a plain name for what it watches, such as `root_tmp`, and never one that means something else already. Unless it's a `never` rule, the key needs a row in [shared/rules/labels/linux.json](../shared/rules/labels/linux.json) with its ATT&CK techniques, or an empty list where none fits. That file is hyperi-agent's. Add the row there, then bring the new copy in beside your rule with `uv run shared/scripts/shared_files.py update shared/pin.json --commit <commit on hyperi-agent's main> --report /tmp/report.md` and write `rules/` again with `scripts/regenerate-shared.sh`. A test fails on a key with no row and on an audit key's row with no rule.
3. Keep every existing key. Rename one and every search and alert on it stops matching. Where one has to change, put the old and the new in [the history](ruleset-history.md). Don't add a second key to a rule. The kernel writes two keys as one hex string and a plain text search finds neither ([design notes](ruleset-design-notes.md#keys-order-and-scoping)).
4. The exception is a new rule that a SigmaHQ rule matches by key. Put both keys on it (`-k connect4 -k network_connect_4`). SigmaHQ's key takes `"literal": true` in its row, so it never gets an id.
5. Put a `never` rule above every `always` rule it is meant to silence.
6. Watch a folder under `/etc` with the `folder()` macro and any other with `wdir()`. `flat()` is for a folder with none below it. It costs other calls nothing but misses a file edited in place, so add a `-w` line for each file where that matters. Add the path to `ansible/roles/hyperi_linux/vars/main.yml`. The render fails on a path missing from that list.
7. Most selective field first. The kernel stops at the first field that fails.
8. Add a trigger to `test/triggers.json`, run as a person or a service. One that needs another account or has to stay silent goes in `DETECTIONS` in `test/test_kernel.py`. Then run it in a lab VM or let the CI kernel job run it ([test/README.md](https://github.com/hyperi-io/edge-integration-linux/blob/main/test/README.md)).
