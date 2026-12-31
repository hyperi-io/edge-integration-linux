# What each profile sees

<!-- Written by scripts/render_docs.py from shared/rules/profiles and data/coverage.json. -->

Each row is one thing that happens on a host and the audit key, record type or system log it's in. Most events are somebody doing their job.

- Where a row has several keys, the profile named adds the first ones. Narrower rules, some of them at another level, can log the same event under one of the rest, so search for them all.
- See [how to choose profiles](configuration.md#profiles) and [what the levels cost](performance.md).
- `system log` is the host's own syslog, which the role forwards beside the audit records unless a cloud agent already does. A name in capitals is an audit record that needs no rule.
- The ATT&CK ids are the techniques an event is relevant to.
- hyperi-agent and our Windows and macOS integrations share this list, so a row means the same thing on each.
