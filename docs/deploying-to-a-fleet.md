# Deploying to a fleet

hyperi-agent and the Linux, Windows and macOS integrations deploy the same way, from one inventory. The groups, profiles, batches and removal for all four are in [the shared fleet steps](../shared/ansible/shared/fleet.md). This page has what's different on Linux. Get one host working first with [getting started](getting-started.md).

```sh
ansible-playbook -i inventories/production hyperi.linux.fleet
```

The play checks every host's settings and finds who answers. Then it deploys to one host, 10% of them, half and the rest. On each host it then checks that rsyslog holds its connections to the receiver. A host that fails gets the last config that worked back. A host with none, such as on its first deploy, keeps the new one. The [TLS check](tls-check.md) keeps the profile that run gave it. A host that fails doesn't stop the others of its batch. The run ends after that batch, so fix the host and run again for the rest.

The play takes the hosts of `linux` and `linux_legacy`. With any in `linux_legacy` add `-e hyperi_hosts=linux`, and give the rest [a run of their own](#old-distros).

On a big fleet one bad host can stop every run at the same batch. `-e hyperi_max_fail_percentage=5` goes on until more than 5% of a batch has failed. The run also stops before the next batch once more than 5% of the hosts so far have failed or stopped answering. In a batch of under 20 hosts one failure is over that, so leave the host out with `-e 'hyperi_hosts=linux:!web01'`. Ansible doesn't read the percentage from the inventory.

## Canary hosts

Put one host of each distro and version you run in a `canary` group, and run that first with `-e 'hyperi_hosts=linux:&canary'`. The tasks differ by distro family and audit version, so Debian 13 working says little about RHEL 9. Don't use `--limit` in its place: it leaves out the check that the pattern has a host, so a misspelt one ends well and deploys to nobody.

## Upgrades

This role has no version setting. Every run brings rsyslog, its module and the audit package up to the distro's latest release. To upgrade the role, install the new collection where you deploy from, run it on `canary` and then on the rest.

## Reboots

- A first run on SUSE, Azure Linux and Amazon Linux 2023 and later says `Reboot this host`. What was running before stays unaudited until then ([rulesets](rulesets.md)).
- The rules are locked once loaded, so changed ones load at the next reboot. The run warns of the lock on every locked host, changed or not.
- `audit=1` on the kernel's boot line waits for a reboot too ([why](security-considerations.md#boot-with-audit1)). The run says so, and doesn't say `Reboot this host` for it.
- A removal stops forwarding at once, unless `hyperi_linux_start_services` is `false`. The kernel keeps its rules until the reboot the run asks for.

The play reboots nothing. Where Ansible does your reboots, put this play in a playbook of your own after `- import_playbook: hyperi.linux.fleet`. It reboots each host the run said `Reboot this host` for. A changed profile or `audit=1` alone waits for your next reboot. After a run where a host failed or didn't answer, Ansible doesn't start that play, so leave the host out and run again.

```yaml
- hosts: "{{ hyperi_hosts | default('linux:linux_legacy') }}"
  become: true
  serial: 1
  tasks:
    - name: Check whether the role asked for a reboot
      ansible.builtin.stat:
        path: /var/run/hyperi-audit-reboot
      register: due

    - name: Reboot
      ansible.builtin.reboot:
      when: due.stat.exists
```

## Checking that an event arrives

The play proves that rsyslog has a connection to the receiver's ports, not that your receiver keeps what it gets. To check that too, write a task file and name it in `hyperi_linux_arrival_check`. It runs after the connection check, on hosts that forward and start services, and never with `--check`. If it fails the run stops and the last config that worked goes back, where there is one.

On SUSE, Azure Linux and Amazon Linux 2023 and later leave it out of the first run. The session that makes the change stays unaudited until the reboot.

This one is for an rsyslog receiver that writes audit records to a file:

```yaml
- name: Make an audited change
  ansible.builtin.tempfile:
    path: /etc/cron.d
    prefix: hyperi-probe.
  register: probe
  changed_when: false

- name: Take it away again
  ansible.builtin.file:
    path: "{{ probe.path }}"
    state: absent
  changed_when: false

- name: Look for it at the receiver
  ansible.builtin.command:
    argv: [grep, -qF, "{{ probe.path }}", /var/log/remote/audit.log]
  delegate_to: receiver.example.com
  register: seen
  until: seen.rc | default(1) == 0
  retries: 6
  delay: 5
  changed_when: false
  # Without this a receiver you can't log in to ends the run, and nothing goes back.
  ignore_unreachable: true

- name: Stop when it isn't there
  ansible.builtin.assert:
    that: seen.rc | default(1) == 0
```

## Old distros

EL 7 and 8, Amazon Linux 2 and Ubuntu 18.04 and 20.04 need an older Ansible on the machine you deploy from. Put them in the group `linux_legacy` and give them a run of their own ([legacy targets](deploying-to-legacy-targets.md)). Current Ansible reaches SUSE 15 once it has the `python311` package and `ansible_python_interpreter` set to `/usr/bin/python3.11`.
