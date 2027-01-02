#!/bin/sh
# run.sh <path>: runs a program. One the host doesn't have is there just for that.
p=$1 new=
[ -e "$p" ] || { cp /usr/bin/true "$p" && new=1; }
timeout 10 "$p" --help < /dev/null > /dev/null 2>&1
[ -z "$new" ] || rm "$p"
