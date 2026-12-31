# Kernel lab

Throwaway VMs, each booting a distro kernel, for audit rules, detections and syscall benchmarks. The kernel audit subsystem is shared by every container on a host, so this work needs VMs.

`lab.py` runs QEMU with KVM inside a container on a remote Docker host, and reaches each VM over SSH through a jump host. Point it at your KVM host with `AUDITLAB_JUMP` (`user@host` for the jump), `AUDITLAB_CACHE` (an absolute path on that host for cloud images) and `AUDITLAB_DOCKER_CONTEXT` (the Docker context, or unset to use `DOCKER_HOST`). The VM user is `lab` with passwordless `sudo`, and its key pair is generated into `.keys/`, which git ignores.

The `esh` entry boots Debian 13 for an EdgeStream Hub install: `up esh --mem 6144 --disk 30 --forward 12201`. Each ESH config change runs a full playbook, so ESH suits a long-lived lab receiver and the harness keeps rsyslog for per-test assertions.

```sh
python3 test/lab/lab.py up <distro>             # fetch and verify the cloud image, boot, wait for SSH
python3 test/lab/lab.py run <distro> -- <cmd>   # run a command in the VM
python3 test/lab/lab.py ssh-config <distro>     # print an SSH Host block, for ssh -F or ansible-playbook
python3 test/lab/lab.py down <distro>           # destroy the VM and its disk; --all for every VM
```

The distros it can boot are the keys of `DISTROS` in `lab.py`.

Each script below deletes the loaded audit rules, so use a VM you can throw away.

| Script | Run in the VM as root | Prints |
|---|---|---|
| `dirform.sh` | With `bench.c` built as `/tmp/bench` (`gcc -O2 -o /tmp/bench bench.c`) | What 40 rules of each form cost a call they don't match, and 160 of two of them |
| `probes2.sh` | From an SSH session | How many events each rule form logs for a setuid exec, an exec from a file descriptor and a connect to a unix socket |
| `stall.py` | With auditd running and no rules locked, once with `audit=1` at boot and once without. The python3 of Rocky 8 and Leap 15 is too old for it | How many events reach the log when auditd stops reading for 1, 2 and 5 seconds |
| `semantics.sh` | From an SSH session, so the shell has a login uid | One line per rule-order case, E1 to E7. `test_kernel.py` checks the expected answers. |

## The audit bench

`bench.py` measures what each audit ruleset costs a working server, and [docs/performance.md](../../docs/performance.md) has its figures. It replaces the checks we ran by hand up to DFE suite 2.1, with bash on VMs while we worked on the rules.

Run it on the KVM host itself, with `AUDITLAB_CACHE` set and `AUDITLAB_JUMP` unset, from `test/`:

```sh
uv run --locked python lab/lab.py up debian-13 --cpus 2 --mem 6144 --disk 30 --bench
uv run --locked python lab/bench.py debian-13 --setup --out debian-13.jsonl
uv run --locked python lab/bench_docs.py add debian-13 debian-13.jsonl
uv run --locked python lab/bench_docs.py page
```

- `--vcpus`, `--io-cpus` and `--client-cpus` say which of the host's cores the VM, QEMU and the clients get. The defaults fit an i7-1255U.
- `--rules` and `--workloads` pick a part of it. `--extra <folder>` adds each `.rules` file in a folder, so a site can bench its own.
- `--out` names a new file. `bench_docs.py add` takes a run only when it has every level and every workload.
- `--everyday server` or `--everyday developer` counts the events of everyday jobs in place of the CPU, on Debian and Ubuntu.
- `--flood` tries `auditd.conf` values, backlog sizes and no forwarder. It sends connects at each of `--rates` and counts the events the kernel lost. Name one ruleset that logs connects, such as `medium-connections`.
- Rulesets load without their final `-e 2`, so the VM stays unlocked between runs.
- `bench_docs.py page` draws the charts with merrow (https://github.com/hyperi-io/merrow). `test_bench_docs.py` fails when the page and the data differ.
