#!/bin/sh
# change.sh <path>: sets a file's time to now. One the host doesn't have is made and removed.
p=$1 folder=${1%/*} made='' new=''
[ -d "$folder" ] || { mkdir "$folder" && made=1; }
[ -e "$p" ] || [ -L "$p" ] || new=1
touch "$p"
[ -z "$new" ] || rm "$p"
[ -z "$made" ] || rmdir "$folder"
