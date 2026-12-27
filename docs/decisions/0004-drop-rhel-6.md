# 4. Drop RHEL and CentOS 6

Status: accepted. Moves the floor [ADR 0001](0001-auditd-to-file-to-rsyslog-not-audisp.md) describes from el6 to el7.

This role and [hyperi-agent](https://github.com/hyperi-io/hyperi-agent) support the same Linux releases. hyperi-agent can't run on RHEL or CentOS 6: their kernel is 2.6.32 and Rust's standard library needs 3.2.

## Decision

The role supports RHEL and CentOS 7 and later. On an older one it stops before it changes anything. It also stops where rsyslog is still below 7 after the package update, before it writes the forwarder or the rules. That catches a rebuild with another name, unless its rsyslog is 7 or later. Every supported release runs systemd. The role looks for no other init system.

Consequences, good:

- One list of supported releases holds for both.
- One forwarder template. The rsyslog 5 one is gone, with the init-script handling only el6 needed.
- RELP no longer depends on the rsyslog version.

Bad, and we accept it:

- A RHEL or CentOS 6 host gets no new rules or fixes from this role. What an earlier release set up there keeps running. Release 4.0.12 still deploys to it.
- `ansible==5.10` stays, because [el7 and other releases with an old Python](../deploying-to-legacy-targets.md) need it.
