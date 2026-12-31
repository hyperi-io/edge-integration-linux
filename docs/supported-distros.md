# Supported distributions

The role supports current Linux releases and end-of-life ones back to RHEL and CentOS 7. Unpatched, long-lived hosts are the ones that most need auditing, so reaching them is deliberate.

[`test/matrix.yml`](https://github.com/hyperi-io/edge-integration-linux/blob/main/test/matrix.yml) is the source of truth and names each test image. This table is its prose view. The harness uses no image that needs a subscription. Rocky, Alma and Oracle Linux stand in for RHEL. SLES is tested on SUSE's free base images, which come under SUSE's own licence and are never part of a release.

| Release | Bucket | Notes |
|---|---|---|
| Ubuntu 26.04, 24.04, 22.04 | current | |
| Debian 13, 12 | current | Debian 13 ships audit 4, which loads rules from a separate unit. The role loads them itself unless the restart already has. |
| Rocky 9, 10 | current | |
| AlmaLinux 9 | current | |
| Rocky 8 | current | Its `python3` is 3.6, so deploy to it with the pinned Ansible below. |
| Amazon Linux 2023 | current | Its repositories have no RELP module, so use `tcp` or `syslog-tls`. |
| Amazon Linux 2027 | preview | No RELP module either. |
| Azure Linux 4 | current | |
| openSUSE Leap 16.1 | current | |
| openSUSE Leap 15.6 | end of life | Its `python3` is 3.6, so the harness points Ansible at `python3.11`. |
| SLES 16.1, 16.0 | current | |
| SLES 15 SP7 | current | `python3.11`, as on Leap 15.6. |
| RHEL and CentOS 7 | end of life | Tested on Oracle Linux 7. |
| Amazon Linux 2 | end of life | |
| Ubuntu 20.04, 18.04 | end of life | |

The end-of-life bucket is best effort. Its hosts ship a `python3` older than current `ansible-core` drives, so CI converges all but Leap 15.6 with the same pinned `ansible==5.10` you deploy them with ([deploying to legacy targets](deploying-to-legacy-targets.md)). A failure there or on a preview release doesn't block a merge.

Gaps in the matrix, which are not statements of non-support:

- RHEL and Ubuntu Pro images are never used.
- The harness runs no kernel. Rule loading and detections are tested on Ubuntu in CI, and rule order on Debian 13, Ubuntu 24.04 and Rocky 9 in the lab ([test/README.md](https://github.com/hyperi-io/edge-integration-linux/blob/main/test/README.md)).

Where an old release needs an old tool, such as `ansible==5.10` on the control node for el7, the pin stays. Current `ansible-core` can't reach that release, so dropping the pin breaks every host on it. Moving the support floor is a separate decision, and it doesn't license upgrading the pins of a release still in range.

## RHEL and CentOS 6

The role doesn't support RHEL and CentOS 6. The floor is el7 ([ADR 0004](decisions/0004-drop-rhel-6.md)). The role stops there with `this role supports RHEL and CentOS 7 and later`, before it changes anything. Current Ansible fails earlier, on the host's Python. A host an earlier release set up keeps auditing and forwarding as it is, with no new rules or fixes. Move it to a supported release, or remove the role's work with [the uninstall page of the last release that supported them](https://github.com/hyperi-io/edge-integration-linux/blob/v4.0.12/docs/uninstall.md), which has the el6 steps.
