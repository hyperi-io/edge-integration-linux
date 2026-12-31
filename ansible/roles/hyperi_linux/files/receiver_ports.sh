#!/bin/sh
# Name each port given that rsyslog holds no connection to, and fail if there is one.
# Rsyslog connects when it has a line to send, and drops a receiver it doesn't trust.
set -u

# The inodes of rsyslog's sockets, with a | between them.
sockets() {
    grep -lx rsyslogd /proc/[0-9]*/comm 2> /dev/null \
        | while read -r comm; do ls -l "${comm%/comm}/fd" 2> /dev/null; done \
        | sed -n 's/.*socket:\[\([0-9]*\)\]$/\1/p' \
        | tr '\n' '|'
}

# Grep, because a minimal SLES has no awk. 01 is an established connection.
is_open() {
    cat /proc/net/tcp /proc/net/tcp6 2> /dev/null \
        | grep -Eq "^ *[0-9]+: [0-9A-F]+:[0-9A-F]+ [0-9A-F]+:$(printf '%04X' "$1") 01( +[^ ]+){5} +($(sockets)none) "
}

all_open() {
    for port; do is_open "${port}" || return 1; done
}

for try in 1 2 3 4 5 6 7 8 9 10; do
    # One that's turned down is gone again by the second look.
    if all_open "$@" && sleep 3 && all_open "$@"; then exit 0; fi
    if [ "${try}" = 1 ]; then
        auditctl -m "hyperi_linux looks for its receiver" > /dev/null
        logger -t hyperi_linux "looks for its receiver"
    fi
    sleep 2
done
for port; do is_open "${port}" || echo "${port}"; done
exit 1
