# Deploying to legacy targets

Current `ansible-core` can't drive the Python that EL 7 and 8, Amazon Linux 2 and Ubuntu 18.04 and 20.04 ship, so you pin an older Ansible on the control node, the machine you deploy from. `uvx` runs the pinned Ansible, and the Python it needs, in a throwaway environment:

```sh
# EL 7 and 8, Amazon Linux 2, Ubuntu 18.04 and 20.04
uvx --python 3.10 --from ansible==5.10 ansible-galaxy collection install --force ./ansible
uvx --python 3.10 --from ansible==5.10 ansible-playbook -i inventories/production hyperi.linux.fleet -e hyperi_hosts=linux_legacy

# current targets: no pin
ansible-playbook -i inventories/production hyperi.linux.fleet -e hyperi_hosts=linux
```

This needs [`uv`](https://docs.astral.sh/uv/) on the control node and a clone of this repo. To install a release instead, see [the collection](../ansible/README.md#install). Keep these hosts in the group `linux_legacy` so each run uses one Ansible.

`ansible==5.10` bundles `ansible-core` 2.12, the floor the role declares in `ansible/roles/hyperi_linux/meta/main.yml`. CI deploys to these hosts with it. `ansible-core` 2.16 is the last line that reaches EL 7 and 8 and Ubuntu 18.04 ([support matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html)). Upstream maintains neither. <!-- prose-disable-line DOC-AGE-3 -->

Keep `--python 3.10` too. `ansible-core` 2.12 predates the import-hook change in CPython 3.12, so on a newer interpreter it installs and then fails at run time with `'_AnsiblePathHookFinder' object has no attribute 'find_spec'`.
