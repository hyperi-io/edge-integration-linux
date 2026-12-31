# Deploying to a fleet

Roll the role out in batches, one distro family at a time, and stop at the first host whose audit stream does not reach the receiver. Get one host working first with [getting started](getting-started.md).

The batch is the unit of risk. The role restarts auditd and rsyslog on every host it changes. The tasks branch on the distro family and the audit version, so a batch that mixes el7 and Debian 13 runs two code paths at once and hides which one broke.

Stage the rollout:

1. A non-production canary: one host per distro and version you run. Deploy, reboot, and check the receiver gets records after the reboot, when the rules from the run are live.
2. A production canary: one low-criticality host per family.
3. A small ring of about 5% of each family.
4. Wider rings of 20%, then the rest, ordered by criticality with the most critical hosts last.

Move to the next stage once every batch in the current one gets through the gate below. Re-runs are safe: the role changes what differs, and restarts services when their config changed. When a batch fails, fix the cause and re-run the same `--limit`. Turning the TLS check or forwarding off removes that part. `hyperi_audit_state: absent` takes the whole role off a host ([uninstall](uninstall.md)), and a removal goes in batches as a deploy does.

## One play with a ramp and a hard stop

Copy `site.yml` to `fleet.yml` and add the ramp, the hard stop and the gate:

```yaml
- name: Deploy the audit ruleset and forwarder in batches
  hosts: all
  become: true
  serial: [1, 5, "20%"]
  max_fail_percentage: 0
  vars:
    removing: "{{ hyperi_audit_state | default('present') == 'absent' }}"
  pre_tasks:
    - name: Check whether the role is on the host
      ansible.builtin.stat:
        path: "{{ item }}"
      loop: [/var/lib/hyperi_audit, /etc/audit/rules.d/hyperi-audit.rules]
      register: had_role
  roles:
    - role: hyperi_audit
  post_tasks:
    - name: Read auditd's state in the kernel
      ansible.builtin.command: auditctl -s
      register: kernel
      changed_when: false

    - name: Check whether the role asked for a reboot
      ansible.builtin.stat:
        path: /var/run/hyperi-audit-reboot
      register: reboot_due

    - name: Reboot
      ansible.builtin.reboot:
      when: reboot_due.stat.exists or (removing and had_role.results | selectattr('stat.exists') | length > 0 and kernel.stdout is search('enabled[= ]2'))

    - name: Read the service states
      ansible.builtin.service_facts:

    - name: Check auditd and rsyslog are running
      ansible.builtin.assert:
        that:
          - ansible_facts['services']['auditd.service']['state'] == 'running'
          - ansible_facts['services']['rsyslog.service']['state'] == 'running'

    - name: Check the receiver's audit port is reachable
      ansible.builtin.wait_for:
        host: "{{ hyperi_audit_receiver_address }}"
        port: "{{ hyperi_audit_port_audit }}"
        timeout: 15
      when: not removing and hyperi_audit_forward | default(true) | bool

    - name: Make an audited change, key cron
      ansible.builtin.shell: probe=$(mktemp /etc/cron.d/hyperi-probe.XXXXXX) && rm "$probe"
      changed_when: false
      when: not removing and hyperi_audit_forward | default(true) | bool
```

The role asks for a reboot on its first run on SUSE, Azure Linux and Amazon Linux 2023 and later, because processes already running stay unaudited until then ([rulesets](rulesets.md)). A removal reboots each host that had the role's rules and has them locked. On a host already locked a changed profile loads at the next reboot, which this play doesn't force. The run says which hosts are waiting. Take the `Reboot` step out if you reboot hosts another way. While `/var/run/hyperi-audit-reboot` is on a host, it still waits for that reboot, and its event check can fail.

`serial` runs the play in batches of 1, then 5, then 20% of the hosts. `max_fail_percentage: 0` aborts the play when any host in a batch fails, a failed `post_tasks` step included, so a red gate stops the next batch.

The last step makes an event, and the gate is complete once you check it arrived. How depends on your receiver. For an rsyslog receiver that writes remote audit lines to a file, add steps like these to the `post_tasks`, the first before the change and the second after it. The count has to grow, because the file also holds the host's earlier cron events:

```yaml
    - name: Count the host's cron events at the receiver
      ansible.builtin.command: grep -cE 'node={{ ansible_facts["hostname"] }}[. ].*key="(T1053[.]003_)?cron"' /var/log/remote/audit.log
      delegate_to: receiver.example.com
      register: before
      failed_when: before.rc > 1
      changed_when: false
      when: not removing and hyperi_audit_forward | default(true) | bool

    - name: Check the event reached the receiver
      ansible.builtin.command: grep -cE 'node={{ ansible_facts["hostname"] }}[. ].*key="(T1053[.]003_)?cron"' /var/log/remote/audit.log
      delegate_to: receiver.example.com
      register: seen
      until: seen.stdout | int > before.stdout | int
      retries: 6
      delay: 5
      changed_when: false
      when: not removing and hyperi_audit_forward | default(true) | bool
```

Put each host in three kinds of group: environment, criticality and distro family. Then pick each run's hosts by intersecting them with `--limit`, where `:` is union, `:&` intersection and `:!` exclusion.

```yaml
all:
  vars:
    hyperi_audit_receiver_address: "receiver.example.com"
  children:
    staging:
      hosts:
        canary-el9.stg.example.net:
    prod:
      hosts:
        app01.example.net:
        app42.example.net:
    el9:
      hosts:
        canary-el9.stg.example.net:
        app01.example.net:
        app42.example.net:
    tier_low:
      hosts:
        app01.example.net:
    tier_high:
      hosts:
        app42.example.net:
```

```sh
ansible-playbook -i environments/prod fleet.yml --limit 'staging:&el9'
ansible-playbook -i environments/prod fleet.yml --limit 'prod:&el9:&tier_low'
ansible-playbook -i environments/prod fleet.yml --limit 'prod:&el9:!tier_high'
ansible-playbook -i environments/prod fleet.yml --limit 'prod:&el9:&tier_high'
```

Per-group settings, such as `hyperi_audit_profiles: [low]` for constrained hosts or `hyperi_audit_profiles: [medium, web]` for web servers, go in `group_vars/<group>.yml` ([configuration](configuration.md)). EL 7 and 8, Amazon Linux 2 and Ubuntu 18.04 and 20.04 need a pinned Ansible on the control node. Run them separately ([deploying to legacy targets](deploying-to-legacy-targets.md)).
