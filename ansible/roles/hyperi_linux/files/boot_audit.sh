#!/bin/sh
# Put audit=1 on the boot line of every kernel, or take off what this script put there.
# $1 is on or off, $2 the note of what it did, and dry as $3 changes nothing.
# It prints one word, which tasks/boot_audit.yml explains, or nothing where there is
# nothing to take off.
set -u
umask 022
LC_ALL=C
PATH=$PATH:/usr/sbin:/sbin
export LC_ALL PATH
want=$1
note=$2
dry=${3:-}
dropin=/etc/default/grub.d/99-hyperi-audit.cfg
defaults=/etc/default/grub
# The role's own line in $defaults, which is shell and can set the options any way.
# shellcheck disable=SC2016 # GRUB's shell expands it.
line='GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1" # hyperi_linux'
kept=/etc/kernel/cmdline
ours='(^|["[:space:]])audit=1(["[:space:]]|$)'

has() { command -v "$1" > /dev/null 2>&1; }

# A container boots with its host's line, and Proxmox keeps copies update-grub can miss.
# A GRUB menu made without 10_linux can be one that somebody wrote, so it isn't made again.
find_tool() {
    tool=none
    cfg=
    if systemd-detect-virt -cq 2> /dev/null || [ -e /etc/kernel/proxmox-boot-uuids ]; then
        return
    elif has update-grub && [ -f /boot/grub/grub.cfg ] && [ -x /etc/grub.d/10_linux ]; then
        tool=update-grub
        cfg=/boot/grub/grub.cfg
    elif has grubby && grubby --info=ALL 2> /dev/null | grep -q '^kernel='; then
        tool=grubby
    elif has update-bootloader && ! grep -qsE '^LOADER_TYPE="?grub2(-efi)?"?$' /etc/sysconfig/bootloader; then
        tool=update-bootloader
    elif has grub2-mkconfig && [ -f /boot/grub2/grub.cfg ] && [ -f "$defaults" ] && [ -x /etc/grub.d/10_linux ]; then
        tool=grub2-mkconfig
        cfg=/boot/grub2/grub.cfg
    fi
}

# The options each of this system's kernels boots with, a line for each.
kernels() {
    case $tool in
        update-bootloader) update-bootloader --get-option audit ;;
        grubby)
            grubby --info=ALL | grep '^args='
            grep -hs '^[[:space:]]*set kernelopts=' /etc/grub2.cfg /etc/grub2-efi.cfg
            ;;
        # Another section can have a memory test or another system on the disk.
        *)
            sed -n '\|^### BEGIN /etc/grub.d/10_linux|,\|^### END|p' "$cfg" | grep -E '^[[:space:]]*linux' \
                || grep -E '^[[:space:]]*linux' "$cfg"
            ;;
    esac
}

every_kernel_has_it() {
    lines=$(kernels)
    [ -n "$lines" ] && ! printf '%s\n' "$lines" | grep -qvE "$ours"
}

no_kernel_has_it() {
    lines=$(kernels)
    [ -n "$lines" ] && ! printf '%s\n' "$lines" | grep -qE "$ours"
}

# A removal that failed can leave the menu as it was, without what it's made from.
next_menu_has_it() {
    case $tool in
        update-grub) [ -e "$dropin" ] || site_has_it ;;
        grub2-mkconfig) grep -qxF "$line" "$defaults" || site_has_it ;;
    esac
}

# The options the site sets for the menus to come.
site() {
    for f in "$defaults" /etc/default/grub.d/*.cfg; do
        [ "$f" = "$dropin" ] || grep -hsE '^[[:space:]]*(export[[:space:]]+)?GRUB_CMDLINE' "$f"
    done | grep -vxF "$line" | sed 's/[[:space:]]#.*//; s/^[^=]*=//' | tr "\"' \t" '\n'
}

# grubby sets these files too, so there an audit=1 can be the role's.
site_has_it() {
    case $tool in
        update-grub | grub2-mkconfig) site | grep -qx audit=1 ;;
        *) return 1 ;;
    esac
}

# Each audit= the kernels have, and each one the site has set and not yet put in force.
values() {
    {
        kernels
        [ "$tool" = update-grub ] || cat "$kept" 2> /dev/null
        site
    } | tr "\"' \t" '\n' | grep '^audit=' | sort -u
}

# EL 8's image for BIOS and EFI keeps its options on the EFI partition, where GRUB can't
# read them in a BIOS boot. It takes the copy in grub.cfg, which grubby leaves alone.
fallback() {
    for menu in /etc/grub2.cfg /etc/grub2-efi.cfg; do
        ! grep -qs '^[[:space:]]*set kernelopts="' "$menu" \
            || sed -i --follow-symlinks "/^[[:space:]]*set kernelopts=\"/{s/ audit=1\([\" ]\)/\1/;$1}" "$menu" \
            || return
    done
}

rebuild() {
    case $tool in
        update-bootloader) update-bootloader --config ;;
        update-grub) update-grub ;;
        # SUSE's own, where there is one, as it knows where an EFI host keeps its copy.
        grub2-mkconfig) if has update-bootloader; then update-bootloader --config; else grub2-mkconfig -o "$cfg"; fi ;;
    esac
}

# One that someone has added to is theirs, and stays.
# shellcheck disable=SC2016 # GRUB's shell expands it.
forget_line() {
    sed -i --follow-symlinks '/^GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1" # hyperi_linux$/d' "$defaults"
}

add() {
    case $tool in
        update-bootloader) update-bootloader --add-option audit=1 && rebuild ;;
        grubby) grubby --update-kernel=ALL --args=audit=1 && fallback 's/"$/ audit=1"/' ;;
        # SUSE 15's update-bootloader takes --add-option, returns 0 and does nothing.
        grub2-mkconfig) forget_line && sed -i --follow-symlinks "\$a $line" "$defaults" && rebuild ;;
        *)
            mkdir -p "${dropin%/*}" \
                && echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX audit=1\"" > "$dropin" \
                && rebuild
            ;;
    esac
}

take_off() {
    case $tool in
        # A tool that fails before it writes the menu has left nothing to take off.
        update-grub) rm -f "$dropin" && { rebuild || no_kernel_has_it; } ;;
        grub2-mkconfig) forget_line && { rebuild || no_kernel_has_it; } ;;
        # An audit= of another value is the site's.
        update-bootloader)
            ! values | grep -qx audit=1 || update-bootloader --del-option audit=1 || return
            rebuild
            ;;
        *) ! values | grep -qx audit=1 || { grubby --update-kernel=ALL --remove-args=audit=1 && fallback ''; } ;;
    esac
}

# grubby and update-bootloader make this file where there was none, for the kernels to
# come. Its sum is noted, as one that has changed since is the site's.
note_kept() {
    if ! grep -qx new "$note" || grep -q '^made ' "$note"; then
        return
    elif [ -e "$kept" ]; then
        echo "made $(cksum < "$kept")" >> "$note"
    else
        sed -i '/^new$/d' "$note"
    fi
}

# Take it off for good, or say `left` and keep the note.
undo() {
    sum=$(cksum 2> /dev/null < "$kept")
    take_off >&2 || { echo left; exit; }
    # With no sum the deploy stopped part way, and the file is its tool's.
    if grep -qxF "made $sum" "$note" || { grep -qx new "$note" && ! grep -q '^made ' "$note"; }; then
        rm -f "$kept"
    fi
    rm "$note"
}

booted() { grep -qE '(^| )audit=(1|on)( |$)' /proc/cmdline; }

find_tool
if [ -e "$note" ] && ! grep -qx "tool $tool" "$note"; then
    # The old boot loader's config can still have it.
    echo left
    exit
fi
if [ "$want" = off ]; then
    [ -e "$note" ] || exit 0
    [ "$dry" = dry ] || undo
    echo removed
    exit
fi

[ "$tool" != none ] || { booted && echo on || echo none; exit; }
found=$(values)
if [ -n "$found" ] && [ "$found" != audit=1 ]; then
    echo site
    exit
elif every_kernel_has_it && { [ ! -e "$note" ] || next_menu_has_it; }; then
    if booted; then
        echo on
    elif [ -e "$note" ] && [ "$(stat -c %Y "$note")" -lt "$(sed -n 's/^btime //p' /proc/stat)" ]; then
        echo ignored
    else
        echo waiting
    fi
    exit
elif [ -n "$found" ] && { [ ! -e "$note" ] || site_has_it; }; then
    # GRUB_CMDLINE_LINUX_DEFAULT leaves the recovery entries without it.
    if booted; then echo on; else echo pending; fi
    exit
fi
did=added
if [ "$dry" != dry ]; then
    # Written first, so a run that stops part way can still be undone.
    if [ ! -e "$note" ]; then
        {
            echo "tool $tool" \
                && case $tool in grubby | update-bootloader) [ -e "$kept" ] || echo new ;; esac
        } > "$note.part" && mv "$note.part" "$note" || exit
    fi
    add >&2 || did=failed
    note_kept
    if [ "$did" = added ] && { ! every_kernel_has_it || [ "$(values)" != audit=1 ]; }; then did=lost; fi
    # Its time says whether the host has restarted since.
    if [ "$did" = added ]; then touch "$note"; else undo; fi
fi
echo "$did"
