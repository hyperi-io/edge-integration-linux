# How the levels were chosen

Every rule costs the host something. This page has what each one had to earn, and what you don't see at each level.

What each level and overlay logs is in [configuration](configuration.md#levels) and [coverage](coverage.md). What they cost is in [performance](performance.md).

## Cost against benefit

A rule costs:

- CPU, disk and memory on the host, measured as CPU cycles for each request, KB logged and the size of the backlog.
- Event spam, counted from everyday jobs by rule.
- False positives - what normal work sets it off.

It has to pay for that with one of:

- Visibility - something you can look up that you couldn't before.
- Detections - the published attacks it logs a step of.
- Correlation - the login, account and command that tie one event to the next.

Three facts from the bench decide most of it:

- A watch on one file costs nothing on a call that names no file. So it goes in `low`, unless it logs too many events.
- A rule on a folder or a system call is checked on every call the host makes. So `low` has as few of them as it can.
- An event has a price past the disk. When the backlog fills the kernel drops whatever comes next, and that may be the event you wanted.

An event is something you can look up. It isn't an alert. Most of what these rules log is somebody doing their job.

## What each level is for

Each level holds the one before it:

| | `low` | `medium` | `high` |
|---|---|---|---|
| For | Busy servers, and servers only automation logs in to | Servers people log in to | Sensitive hosts and investigations |
| It answers | Which risky changes and operations happened? | And which commands did people run as root or with sudo? | And what did each person run, delete and change? |

`medium` is the default. Each has a cap on the CPU it may add to a server job - 25% for `low`, 30% for `medium` and 40% for `high` - and a test fails when the median of a level's rounds goes past it. One job on Rocky 9 has [caps of its own](performance.md#rocky-9).

## The noisy rules

These made most of the events and showed the least for them. Each was narrowed or moved:

| Key | The noise | The fix |
|---|---|---|
| `perm_mod`, `filedel`, `time` | One event for each file a person touches | Moved to `high`. `compliance` has the first two |
| `filedel_root` | The same for root, and `low` had it | Moved to `high` |
| `power_abuse` | Each file root reads or changes under `/home` | Moved to `high`. `medium` has the command that did it |
| `connect4`, `connect6` | One for each connection | People's at `high`, everyone's in the `connections` overlay |
| `ptrace` | A debugger makes thousands a second | Attaching and writing by anyone. Reading isn't logged |
| `ebpf` | Every read of a kernel map. Cilium makes them all day | Loading a program alone |
| `specialfiles` | Nine ordinary devices at each container start | Disk devices by anyone, every kind by a person |
| `mount`, `namespace` | Container starts and systemd's sandboxes | People, containers, and any new user namespace |
| `systemd` on `systemctl` | Each status check by monitoring | People alone. The unit files are still watched |
| `setid` | Several for each sudo and cron job | Gone. `high` logs failed changes as `setid_fail` |
| `socket` | One for each IP socket, with no address in it | Gone. The connection rules have the address |
| `32bit-abi` | Every file a 32-bit program opens | Program starts, connections, the dangerous calls and any write to `/etc` |

- Calico's `calico-node` runs `iptables` in its own container, and that logs as `raw_socket`. A rule that leaves a program out goes by its file, and the container's copy is another file than the host's. One that goes by label would leave out other containers too.
- One person unpacking 2,000 files at the old `medium` filled the backlog, and the kernel dropped other events behind them.
- `medium` still logs a connection bash makes by itself. bash rarely does, and a common reverse shell does nothing else.

## What `medium` doesn't show

- Which files a person deleted, or whose owner, mode or date they changed, outside the folders we watch. The commands they ran as root are there.
- What a person ran as themselves, bar the tools we watch such as `curl` and `ssh`.
- Where a program connected to, unless it's bash.
- What a service ran, unless it's bash or dash, a tool we watch, or a service an overlay covers. A service that runs as root isn't seen starting a shell.

## What no level shows

Some things a rule can't see:

- What was written to a file. `high` logs that a file was deleted, or its permissions or date changed, and not what is in it.
- A shell's built-in commands, and what a script does inside one program.
- File and network calls made inside an `io_uring` ring, which no rule on a system call sees. The ring being made is logged.
- User namespaces made with `clone3`, as a rule can't read its flags.
- Anything after a kernel rootkit loads. The load is the event to catch.
- SQL, mail and share activity. That's in the service's own log.

It can also miss:

- Events the kernel dropped as somebody flooded the log on purpose. Any account can do that at any level.
- Changes to the systemd journal, which only `compliance` watches.
- A file in a folder that wasn't there when the rules loaded, such as `~/.aws` on an account that never used it. It waits for the next run of the role and a reboot.
- A folder that is a mount of its own and mounts later, such as `/etc/pve` on Proxmox.
