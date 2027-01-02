#!/bin/sh
# folders.sh <folder>...: makes those the host lacks, as a rule on one has to find it there.
# With none named it removes the ones it made.
made=/run/hyperi-trigger/made
make() {
  [ -n "$1" ] && [ ! -d "$1" ] || return 0
  make "${1%/*}"
  mkdir "$1" && echo "$1" >> "$made"
}
for folder; do make "$folder"; done
[ $# -gt 0 ] || [ ! -e "$made" ] || sort -r "$made" | xargs rmdir
