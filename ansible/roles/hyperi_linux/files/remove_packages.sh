#!/bin/sh
# Remove the packages named in $1 that nothing else needs, and print each one.
# With $2 as keep the host's audit log stays: purging Debian's auditd deletes it.
# With $2 as check nothing is removed. It fails where the package manager can't work.
# $3 is the host's OS family. A name with rc after it had its config files here before.
set -u
LC_ALL=C
export LC_ALL
log=/var/log/audit
aside=$log.hyperi-kept
family=$3

# Something else still needs the package, so it stays. Any other failure ends the run.
needed() {
    case "$1" in
        *'dependency problems'* | *'is needed by'* | *'essential package'*) return 0 ;;
    esac
    printf '%s\n' "$1" >&2
    exit 1
}

remove() {
    if [ "$family" = Debian ]; then
        # A run that stopped before its purge left the config files alone.
        state=$(dpkg-query -W -f '${db:Status-Status}' "$1" 2> /dev/null)
        case "$state" in
            '' | not-installed) return 1 ;;
            config-files) [ "$3" != rc ] || return 1 ;;
            *)
                if ! said=$(dpkg --remove "$1" 2>&1); then
                    needed "$said"
                    return 1
                fi
                ;;
        esac
        if [ "$3" = rc ]; then return 0; fi
        moved=no
        if [ "$2" = keep ] && [ "$1" = auditd ] && [ -d "$log" ]; then
            # A log on a disk of its own can't move, and then auditd's config files stay.
            if [ -e "$aside" ] || ! mv "$log" "$aside"; then
                [ "$state" != config-files ]
                return
            fi
            moved=yes
        fi
        purged=yes
        # Over ssh stderr comes back among the names, so a warning stays out of it.
        if ! said=$(dpkg --purge "$1" 2>&1); then
            printf '%s\n' "$said" >&2
            purged=no
        fi
        if [ "$moved" = yes ]; then
            { rm -rf "$log" && mv "$aside" "$log"; } || purged=no
        fi
        if [ "$purged" = no ]; then
            # The purge can't delete a log on a disk of its own.
            [ "$1" = auditd ] && mountpoint -q "$log" || exit 1
            [ "$state" != config-files ]
        fi
    else
        rpm -q "$1" > /dev/null 2>&1 || return 1
        if ! said=$(rpm -e "$1" 2>&1); then
            needed "$said"
            return 1
        fi
    fi
}

if [ "$2" = check ]; then
    if [ "$family" = Debian ]; then
        said=$(apt-get check 2>&1) || needed "$said"
    else
        # With a broken database every package looks as if it's not there.
        if ! said=$(rpm -q rpm 2>&1); then
            printf '%s\n' "$said" >&2
            exit 1
        fi
        while read -r name _; do
            rpm -q "$name" > /dev/null 2>&1 || continue
            said=$(rpm -e --test "$name" 2>&1) || needed "$said"
        done < "$1"
    fi
    exit 0
fi

# A run cut off during the purge left the log there.
if [ -d "$aside" ] && [ ! -e "$log" ]; then mv "$aside" "$log"; fi

# EL's and SUSE's packages copy one of these into rules.d and leave it there. An
# install without them leaves an empty file.
copied=/etc/audit/rules.d/audit.rules
unchanged=no
if [ -f "$copied" ]; then
    [ -s "$copied" ] || unchanged=yes
    for stock in /usr/share/audit-rules/*.rules /usr/share/audit/sample-rules/*.rules \
        /usr/share/doc/audit*/rules/*.rules; do
        if [ -f "$stock" ] && [ "$(cat "$stock")" = "$(cat "$copied")" ]; then unchanged=yes; fi
    done
fi

# One package can hold another, so go round until a round removes none.
again=yes
while [ "$again" = yes ]; do
    again=no
    while read -r name had; do
        if remove "$name" "$2" "$had" < /dev/null; then
            echo "$name"
            again=yes
        fi
    done < "$1"
done
# augenrules wrote these, so no rpm package owns them.
if grep -qE '^auditd?$' "$1" && [ ! -e /sbin/auditd ]; then
    rm -f /etc/audit/audit.rules /etc/audit/audit.rules.prev
    if [ "$unchanged" = yes ]; then rm -f "$copied"; fi
    rmdir /etc/audit/rules.d /etc/audit 2> /dev/null
    # A log on a disk of its own is emptied, and its folder can't go.
    if [ "$2" = purge ]; then rm -rf "$log" 2> /dev/null || [ -z "$(ls -A "$log")" ]; fi
fi
