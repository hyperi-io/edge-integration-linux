# Performance

<!-- doc-age: history -->

What each audit ruleset costs a working server, and how many events auditd can take. To change a table or chart, change its file in `docs/data/` and run `cd test && uv run --locked python lab/bench_docs.py page` with `merrow` on your `PATH`. The stall table is edited by hand.

## One rule and one event

<!-- bench: one rule -->

| Clock cycles | Check a rule on a call | Log an event | Checks one event pays for |
| --- | ---: | ---: | ---: |
| debian-13 | 11 | 156,075 | 14,241 |
| rocky-9 | 12 | 504,455 | 43,755 |

<!-- /bench -->

So a rule that logs all day costs far more than one that's only checked. The dearest ones log each file a person touches and each connection made, and those are at `high` or in an overlay. [How the levels were chosen](how-levels-were-chosen.md#the-noisy-rules) lists them.

## Debian 13

<!-- bench: debian-13 host -->

Kernel 6.12.122+deb13-cloud-amd64 on two cores of a 12th Gen Intel(R) Core(TM) i7-1255U, 9 rounds, 2027-01-02.

<!-- /bench -->

<!-- bench: debian-13 caps -->

| Level | Rules checked on every call | Job nearest its cap | CPU added | Cap |
| --- | ---: | --- | ---: | ---: |
| low | 59 | nginx, a 1 KB file | +20% | 25% |
| medium | 75 | nginx, a 1 KB file | +24% | 30% |
| high | 98 | nginx, a 1 KB file | +34% | 40% |

<!-- /bench -->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/audit-cost-debian-13-dark.svg">
  <img alt="Grid of workloads against rulesets on Debian 13, each cell how many times the CPU of no rules. The six server jobs stay under twice it, and high takes four to five times on the job of 2,000 files" src="img/audit-cost-debian-13-light.svg">
</picture>

CPU for each request or job, against no rules:

<!-- bench: debian-13 cpu -->

| Workload | stig | low | medium | high | two runs with no rules |
| --- | ---: | ---: | ---: | ---: | ---: |
| nginx, a 1 KB file | +9% | +20% | +24% | +34% | 4% |
| nginx, proxying each request | +7% | +14% | +22% | +31% | 2% |
| PostgreSQL, one-row reads | +3% | +7% | +8% | +11% | 1% |
| PostgreSQL, writes | +8% | +13% | +16% | +17% | 5% |
| Valkey, GETs on 200 connections | +7% | +15% | +23% | +34% | 4% |
| make, 150 C files | +5% | +9% | +10% | +21% | 1% |
| unpack, chmod and delete 2,000 files | +156% | +11% | +13% | +359% | 4% |

<!-- /bench -->

A host with a container runtime checks 11 more rules on every call, for [container escapes](containers.md). In a run of its own they took `low` from +16% to +20% on the 1 KB nginx job, with Docker's rules and no Docker. We haven't timed them at `medium` or `high`.

One system call, or the few it takes to open and close a file, make a connection or start a program:

<!-- bench: debian-13 syscalls -->

| Clock cycles a call | no rules | stig | low | medium | high |
| --- | ---: | ---: | ---: | ---: | ---: |
| `getppid`, the cheapest call there is | 333 | 460 | 745 | 988 | 1,407 |
| write 64 bytes | 830 | 1,034 | 1,391 | 1,681 | 2,063 |
| open and close a file | 3,478 | 4,797 | 5,819 | 6,464 | 7,008 |
| stat a file | 1,477 | 2,245 | 3,028 | 3,571 | 3,611 |
| TCP connect, accept and close | 42,819 | 45,552 | 47,983 | 50,248 | 83,775 |
| start a program | 1,166,720 | 1,322,370 | 1,235,890 | 1,394,900 | 1,909,530 |

<!-- /bench -->

Events from one login session that unpacks, changes and deletes 2,000 files three times:

<!-- bench: debian-13 loss -->

| Ruleset | Events logged | Records dropped |
| --- | ---: | ---: |
| stig | 6,165 | 0 |
| low | 11 | 0 |
| medium | 19 | 0 |
| high | 18,526 | 0 |

<!-- /bench -->

## Rocky 9

<!-- bench: rocky-9 host -->

Kernel 5.14.0-741.22.1.el9_9.x86_64 on two cores of a 12th Gen Intel(R) Core(TM) i7-1255U, 9 rounds, 2027-01-02.

<!-- /bench -->

Kernel 5.14 pays more for each rule than 6.12 does, so the 1 KB nginx job has higher caps of its own here. A server that hands out tiny files all day on RHEL 9 or its rebuilds pays the most. `low` has no room left there, as four of its nine rounds went over 40%. Its other jobs have the same caps as Debian's.

<!-- bench: rocky-9 caps -->

| Level | Rules checked on every call | Job nearest its cap | CPU added | Cap |
| --- | ---: | --- | ---: | ---: |
| low | 58 | nginx, a 1 KB file | +40% | 40% |
| medium | 72 | nginx, a 1 KB file | +51% | 55% |
| high | 95 | nginx, a 1 KB file | +68% | 70% |

The caps here for nginx, a 1 KB file: 40% for `low`, 55% for `medium`, 70% for `high`.

<!-- /bench -->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/audit-cost-rocky-9-dark.svg">
  <img alt="Grid of workloads against rulesets on Rocky 9, each cell how many times the CPU of no rules. The six server jobs stay under twice it, and high takes over nine times on the job of 2,000 files" src="img/audit-cost-rocky-9-light.svg">
</picture>

CPU for each request or job, against no rules:

<!-- bench: rocky-9 cpu -->

| Workload | stig | low | medium | high | two runs with no rules |
| --- | ---: | ---: | ---: | ---: | ---: |
| nginx, a 1 KB file | +21% | +40% | +51% | +68% | 1% |
| nginx, proxying each request | +8% | +16% | +22% | +30% | 2% |
| PostgreSQL, one-row reads | +4% | +8% | +9% | +14% | 1% |
| PostgreSQL, writes | +4% | +10% | +12% | +15% | 5% |
| Valkey, GETs on 200 connections | +6% | +16% | +20% | +33% | 2% |
| make, 150 C files | +6% | +8% | +10% | +25% | 1% |
| unpack, chmod and delete 2,000 files | +597% | +16% | +18% | +828% | 2% |

<!-- /bench -->

One system call, or the few it takes to open and close a file, make a connection or start a program:

<!-- bench: rocky-9 syscalls -->

| Clock cycles a call | no rules | stig | low | medium | high |
| --- | ---: | ---: | ---: | ---: | ---: |
| `getppid`, the cheapest call there is | 316 | 560 | 725 | 944 | 1,411 |
| write 64 bytes | 1,368 | 1,634 | 1,937 | 2,181 | 2,570 |
| open and close a file | 3,038 | 4,532 | 5,696 | 6,323 | 6,668 |
| stat a file | 1,413 | 2,319 | 2,959 | 3,302 | 3,393 |
| TCP connect, accept and close | 48,081 | 49,503 | 52,557 | 54,656 | 115,375 |
| start a program | 1,041,990 | 1,061,360 | 1,149,540 | 1,169,240 | 3,148,900 |

<!-- /bench -->

Events from one login session that unpacks, changes and deletes 2,000 files three times:

<!-- bench: rocky-9 loss -->

| Ruleset | Events logged | Records dropped |
| --- | ---: | ---: |
| stig | 12,334 | 0 |
| low | 27 | 0 |
| medium | 29 | 0 |
| high | 18,636 | 0 |

<!-- /bench -->

## Events from everyday work

What one run of each job logs on Debian 13. `*` marks a job in which the kernel dropped some.

<!-- bench: everyday-server events -->

| Job | low | medium | high | medium-web | medium-database | medium-jump | medium-connections | medium-compliance |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| idle, 1 minute | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| a root cron job of 4 commands | 7 | 13 | 13 | 13 | 13 | 13 | 13 | 13 |
| ssh login | 9 | 18 | 26 | 18 | 18 | 19 | 23 | 19 |
| what a person's first login adds | 25 | 25 | 101 | 25 | 25 | 38 | 25 | 98 |
| admin session, 12 commands | 55 | 69 | 110 | 69 | 69 | 78 | 99 | 200 |
| the same admin session as root | 52 | 79 | 109 | 79 | 79 | 79 | 109 | 79 |
| psql and 3 commands as postgres | 16 | 33 | 47 | 33 | 36 | 35 | 43 | 34 |
| 40 sudo calls as Ansible makes them | 288 | 418 | 628 | 418 | 418 | 421 | 623 | 419 |
| 3 packages reinstalled by a person | 28 | 142 | 5,566 | 142 | 142 | 143 | 152 | 4,886 |
| 3 packages reinstalled by the system | 13 | 27 | 27 | 27 | 27 | 27 | 27 | 27 |
| log rotation | 19 | 19 | 19 | 19 | 19 | 19 | 21 | 21 |
| 3 services restarted | 16 | 16 | 16 | 16 | 16 | 16 | 24 | 16 |
| 5 rounds of monitoring checks | 11 | 11 | 11 | 11 | 11 | 11 | 21 | 11 |
| 200 proxied requests | 1 | 1 | 1 | 1 | 1 | 1 | 202 | 1 |
| 2,000 home files backed up with sudo | 16 | 28 | 2,042 | 28 | 28 | 29 | 38 | 29 |
| 150 files built by a person | 9 | 19 | 934 | 19 | 19 | 624 | 24 | 323 |
| 2,000 files unpacked and deleted by a person | 8 | 18 | 6,191 | 18 | 18 | 28 | 23 | 4,126 |
| 2,000 files unpacked and deleted as root | 9 | 37 | 4,146 | 37 | 37 | 37 | 42 | 37 |
| strace of one ls | 18 | 30 | 43 | 30 | 30 | 34 | 40 | 31 |
| container started by a service | 5 | 5 | 9 | 5 | 5 | 5 | 5 | 5 |
| container health check | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| container started by a person | 36 | 74 | 288 | 74 | 74 | 75 | 87 | 285 |

<!-- /bench -->

- Each job ran once, with systemd's user manager already up for both accounts. Starting one is a person's first login, which has its own row.
- A person's jobs go through a real ssh login, so they have a login id. A service's have none.
- The VM's own timers and cron jobs are stopped. On a real host they add events of their own.

## A developer's day

<!-- bench: everyday-developer events -->

| Job | low | medium | high | low-developer | medium-developer |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 commits and a forced push | 16 | 36 | 424 | 82 | 82 |
| 10 fetches over ssh | 88 | 198 | 358 | 251 | 251 |
| npm install of 4 packages | 21 | 33 | 577 | 64 | 64 |
| 5 type checks and 10 test runs | 73 | 83 | 367 | 355 | 355 |
| dev server restarted 5 times | 28 | 38 | 62 | 50 | 51 |
| Python environment and 1 package | 8 | 18 | 640 | 44 | 44 |
| container built and run on a folder | 58 | 90 | 649 | 83 | 106 |
| 50 shell commands by an AI agent | 8 | 18 | 253 | 221 | 221 |
| editor extension reinstalled | 22 | 32 | 101 | 68 | 68 |

<!-- /bench -->

These add up to a day, by this count of each job:

<!-- bench: developer day jobs -->

- 10 commits and a forced push: twice
- 10 fetches over ssh: 3 times
- npm install of 4 packages: twice
- 5 type checks and 10 test runs: 10 times
- dev server restarted 5 times: 4 times
- Python environment and 1 package: once
- container built and run on a folder: 5 times
- 50 shell commands by an AI agent: 20 times
- editor extension reinstalled: once

<!-- /bench -->

<!-- bench: developer day -->

| Profiles | Events a day | MB of log | Most of them |
| --- | ---: | ---: | --- |
| low | 1,660 | 1 | `io_uring` 748, `CRED_ACQ` 160, `container_escape` 110 |
| medium | 2,574 | 2 | `admin_exec` 800, `io_uring` 748, `CRED_ACQ` 160 |
| high | 16,040 | 20 | `session_exec` 7,119, `filedel` 4,421, `perm_mod` 1,020 |
| low-developer | 9,742 | 12 | `session_exec` 7,981, `io_uring` 748, `CRED_ACQ` 160 |
| medium-developer | 9,861 | 12 | `session_exec` 7,177, `admin_exec` 800, `io_uring` 748 |

<!-- /bench -->

A script did this work, so read it as an order of magnitude. A day with more AI agent work or test runs is higher.

## What auditd can take

One program calls `connect` on a local UDP socket at a steady rate for three seconds and each call is an event. It shares two cores with auditd and rsyslog. This is the share of events lost with one setting changed at a time:

<!-- bench: debian-13 flood runs -->

3 rounds, 2026-12-31.

<!-- /bench -->

<!-- bench: debian-13 flood -->

| Setting | 10,000 a second | 20,000 a second | 40,000 a second |
| --- | ---: | ---: | ---: |
| the role's own | 0 | 0 | 7% |
| `log_format = RAW` | 0 | 0 | 0 |
| no forwarder | 0 | 0 | 0 |
| `-b 16384` | 0 | 0 | 13% |
| `-b 32768` | 0 | 0 | 6% |
| `-b 65536` | 0 | 0 | 0 |
| `priority_boost = 0` | 0 | 0 | 13% |
| `priority_boost = 2` | 0 | 0 | 10% |
| `priority_boost = 8` | 0 | 0 | 2% |
| `freq = 50` | 0 | 0 | 1% |
| `freq = 1000` | 0 | 0 | 12% |
| `flush = none` | 0 | 0 | 3% |
| `flush = incremental` | 14% | 46% | 73% |
| `flush = data` | 88% | 94% | 97% |

<!-- /bench -->

- The role's own settings here are `medium`'s, with a backlog of 8192. `low` has the same backlog and `priority_boost = 2`. Neither loses anything up to 20,000 events a second, and at 40,000 the loss varies a lot from round to round. The 65536 that `high` and `compliance` use lost none.
- `RAW` cut the CPU of the whole VM by 40% at 40,000 a second. It also leaves out the account names, and a receiver hasn't got this host's accounts.
- `flush = data` waits for the disk on every record. `incremental` is what audit before 2.6 gets, as it has no `incremental_async`.

## When auditd stalls

A stalled disk can stop auditd reading for a second or two. What the kernel does with the events it holds depends on how the host booted. We paused auditd while about 3,000 events came in, on Rocky 8 and 9, Debian 13 and Ubuntu 26.04, and counted the ones in its log after:

| auditd paused | `audit=1` at boot | Without it |
|---|---:|---:|
| 1 second | all | 95% or more |
| 2 seconds | all | 2% |
| 5 seconds | all | 2% |

- The `audit=1` column is Rocky 9 and Debian 13. All of it was measured on 2026-12-31.
- `lost` said 0 every time, so nothing on the host shows it.
- A deeper backlog doesn't help. Once auditd's socket is full the kernel waits about half a second, and without `audit=1` it then throws away everything it holds ([`kauditd_hold_skb`](https://github.com/torvalds/linux/blob/v6.12/kernel/audit.c)).

So the role boots a host with [`audit=1`](security-considerations.md#boot-with-audit1). `test/lab/stall.py` runs it again, and each count is in [the data](https://github.com/hyperi-io/edge-integration-linux/blob/main/docs/data/auditd-stall.tsv).

## How it is measured

Up to DFE suite 2.1 we made these checks by hand, with bash on VMs while we worked on the rules. The bench makes the same ones and keeps the figures.

- The server runs in a VM with two CPU cores to itself, and auditd and rsyslog share those cores with it. The clients run outside the VM on other cores.
- CPU is counted in clock cycles, because heat moves the bench host's clock between runs. It includes auditd, kauditd and rsyslog.
- The slowest 1% of requests moved by more than half between two equal runs, so there is no table of them.
- A server with no CPU to spare does that much less work. One with CPU to spare keeps its throughput and uses more CPU.
- Each round loads every ruleset once in a random order, and no rules twice. Each figure is the median of the rounds. A run is compared with the cheaper of the two, because anything else on the host only adds to one. The last column is how far those two differ.
- The rules are the ones the role writes for that VM, without the lock at the end. auditd and rsyslog have the role's own settings, and records go to a receiver outside the VM.
- `auditd.conf` is the one `medium` gets, at every level.
- `stig` is the audit package's own `10-base-config` and `30-stig` sample rules, for comparison.

The commands to run it again are in [the lab's README](https://github.com/hyperi-io/edge-integration-linux/blob/main/test/lab/README.md).
