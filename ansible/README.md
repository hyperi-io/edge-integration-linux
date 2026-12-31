# hyperi.linux

An Ansible collection that sets up auditd on Linux hosts and forwards their audit records and syslog. It installs auditd and rsyslog from the distro, writes the audit rules for the profiles you name and checks that rsyslog is connected to the receiver.

## Install

Each release has the collection as a tarball. Pin it in `collections/requirements.yml`:

```yaml
collections:
  - name: https://github.com/hyperi-io/edge-integration-linux/releases/download/v<version>/hyperi-linux-<version>.tar.gz
    type: url
```

```sh
ansible-galaxy collection install -r collections/requirements.yml
```

From a clone, `ansible-galaxy collection install --force ./ansible` does the same. It needs ansible-core 2.12 or later on Python 3.10 or later, and `community.general` for SUSE hosts. <!-- prose-disable-line DOC-AGE-2 -->

## Deploy

1. Put each host in the group `linux` and set where the records go. RHEL 7 and 8, Amazon Linux 2 and Ubuntu 18.04 and 20.04 go in `linux_legacy` and need [an older Ansible](https://github.com/hyperi-io/edge-integration-linux/blob/main/docs/deploying-to-legacy-targets.md):

   ```yaml
   # inventories/production/hosts.yml
   all:
     children:
       linux: {hosts: {web01.example.com: }}
   # inventories/production/group_vars/all.yml
   hyperi_receiver_address: receiver.example.com
   ```

2. See what would change. On a host with no rsyslog or auditd yet a dry run stops where it reads their versions, so skip this there:

   ```sh
   ansible-playbook -i inventories/production hyperi.linux.fleet -K --check
   ```

3. Run it without `--check`.

Groups, their profiles, batches and removal are in [deploying to a fleet](https://github.com/hyperi-io/edge-integration-linux/blob/main/docs/deploying-to-a-fleet.md). Every setting is in the [configuration reference](https://github.com/hyperi-io/edge-integration-linux/blob/main/docs/configuration.md). In a play of your own, use the role `hyperi.linux.hyperi_linux`.
