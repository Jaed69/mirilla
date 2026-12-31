#!/bin/sh
# Run with sudo by "mirilla add --admin" and "remove", from the installed copy: the list of servers that may be
# administered belongs to root, so no program of the user can point a name at another server. Reads the server's
# host keys from stdin.
set -eu
umask 022
export LC_ALL=C
list=/etc/mirilla/admin
name=$2
printf '%s' "$name" | grep -Eqx '[a-z0-9][a-z0-9-]{0,30}'
rm -f "/run/mirilla-admin/$name"  # an approval is for the server it was given for
case $1 in
    add)
        printf '%s' "$3" | grep -Eqx '[A-Za-z0-9_.:-]+'
        printf '%s' "$4" | grep -Eqx '[0-9]{1,5}'
        mkdir -p "$list"
        trap 'rm -f "$list/.new"' EXIT
        { echo "# $3 $4"; sed "s/^/$name /"; } > "$list/.new"
        mv "$list/.new" "$list/$name" ;;
    remove)
        rm -f "$list/$name"
        # A server taken out takes its saved actions with it.
        if [ -d "/etc/mirilla/actions/$name" ]; then
            rm -rf "/etc/mirilla/actions/$name"
            echo "mirilla: the saved actions of $name are gone with it" >&2
        fi ;;
esac
