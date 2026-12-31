# 5. Profiles only add, and group lists join

Status: accepted. Replaces the settings and overlays in point 1 of [ADR 0002](0002-layered-ruleset-and-dir-watch-form.md).

The `edge` and `container-host` overlays took rules out, so what a host logged depended on the mix. `edge` on top of `webserver` logged less than `webserver` alone, and nobody could tell from the settings. The levels had grown by hand over years. `medium` logged each file a person changed and not the commands they ran as root, and one `tar` could fill the backlog.

## Decision

1. Profiles are levels, overlays and services by name, in any order. A host gets the lists of all its inventory groups joined (`hyperi_profiles_<group>`), or `hyperi_linux_profiles` alone where that's set. The highest level named wins and with none it is `medium`.
2. A level or overlay never takes out what another logs. The template puts the narrowest rule first, and `test/test_combinations.py` checks every pair on both security modules.
3. Most overlays are a name for a group of services. The services, their files and their accounts are data in `ansible/roles/hyperi_linux/vars/services.yml`, which `scripts/render_services.py` writes from the list hyperi-agent keeps for all our endpoint projects. `scripts/profile-exceptions.yml` has where we differ. The role writes rules for the ones it finds on the host.
4. `low` logs changes and operations. `medium` adds the commands people run as root or as another account. `high` adds every command a person runs, each file they delete or change the mode, owner or date of, and each connection they make.
5. Commands inside containers are off until a site turns them on.

Consequences, good:

- A site can name `[medium, web, container, build]` and get the sum.
- A default host logs the commands behind a change, in fewer events than each file took.
- A new service is an entry in hyperi-agent's list, and `scripts/regenerate-shared.sh` writes it into the role.

Bad, and we accept it:

- A default host no longer logs which files a person deleted or changed the mode of, or where a program connected to. `high` has both, `compliance` the files and `connections` the connections.
- An event has one key, except where a SigmaHQ rule matches by key. `connect4` has `network_connect_4` beside it, and tools such as `curl` and `ssh` have `susp_activity`. A command that two profiles name logs under one of their keys, and `TIES` in the test lists each pair.
- The order of the template is part of what it does. A rule put in the wrong place takes another's key, and the test finds it.

Related:

- [`../configuration.md`](../configuration.md#profiles) - the settings and what each profile holds.
- [`../rulesets.md`](../rulesets.md) - the order of the rules.
