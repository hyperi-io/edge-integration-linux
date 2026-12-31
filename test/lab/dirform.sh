#!/usr/bin/env bash
# Compare what each form of rule costs a system call that it doesn't match.
set -uo pipefail

mkdir -p /etc/benchdir
for i in $(seq 1 160); do
    mkdir -p "/etc/benchdir/d${i}"
    touch "/etc/benchdir/f${i}"
done

rule() {
    case "$1" in
        folder) echo "-w /etc/benchdir/d$2/ -p wa -k bench" ;;
        dir) echo "-a always,exit -F arch=b64 -F perm=wa -F dir=/etc/benchdir/d$2 -k bench" ;;
        file) echo "-w /etc/benchdir/f$2 -p wa -k bench" ;;
        call) echo "-a always,exit -F arch=b64 -S mkdir -F a1=$2 -k bench" ;;
    esac
}

# Time bench.c's calls with COUNT rules of one FORM loaded.
run_form() {
    local form="$1" count="$2" file
    file="$(mktemp)"
    for i in $(seq 1 "${count}"); do rule "${form}" "${i}"; done > "${file}"
    auditctl -D > /dev/null
    auditctl -R "${file}" > /dev/null 2>&1
    printf '%-6s rules=%-3s %s\n' "${form}" "$(auditctl -l | grep -c bench)" "$(sudo -u "${SUDO_USER:-lab}" /tmp/bench | tr '\n' ' ')"
    rm -f "${file}"
}

auditctl -e 1 > /dev/null
run_form none 0
run_form call 1
for form in file dir call folder; do run_form "${form}" 40; done
for form in file call; do run_form "${form}" 160; done
auditctl -D > /dev/null
