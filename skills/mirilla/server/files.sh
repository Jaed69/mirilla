# What "mirilla put", "undo" and "changes" run as root on a server, each approved by the user. Nothing of this is
# installed there: admin-run sends it as the command, after a "set --" of words of base64, digits and letters.
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
export PATH LC_ALL
keep=/var/backups/mirilla
most=204800

# 10: the file changed; 11: the path or the file cannot be taken; 12: not written; 13: written, but not all was
# well; 14: there is no such copy.
fail() { code=$1; shift; echo "mirilla: $*" >&2; exit "$code"; }
decoded() { printf '%s' "$1" | base64 -d; }
encoded() { base64 | tr -d '\n'; echo; }
digest() { sha256sum < "$1" | cut -d' ' -f1; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
plain_file() { [ ! -L "$1" ] && [ -f "$1" ]; }

# Every folder on the way is a real one that only root can change, so nobody else can swap any part of the path
# between a look and the next step.
safe_folders() {
    folder=${1%/*}
    while :; do
        at=${folder:-/}
        [ ! -L "$at" ] && [ -d "$at" ] || return 1
        case $(stat -c '%u %A' "$at") in "0 "d????-??-?*) ;; *) return 1 ;; esac
        [ -n "$folder" ] || return 0
        folder=${folder%/*}
    done
}

# use PATH64: the file to work on.
use() {
    path=$(decoded "$1"; echo .)
    path=${path%.}
    case $path in /*) ;; *) fail 11 "not a full path" ;; esac
    case $path/ in *//* | */./* | */../*) fail 11 "not a plain path" ;; esac
    safe_folders "$path" ||
        fail 11 "a folder of the path is missing, is a link, or others than root can change it"
}

# What is there: "new", or "file MODE UID GID".
state() {
    if absent "$path"; then echo new; return; fi
    [ ! -L "$path" ] || fail 11 "it is a link"
    [ -f "$path" ] || fail 11 "it is not a plain file"
    [ "$(stat -c %h "$path")" = 1 ] || fail 11 "the file has more than one name (a hard link)"
    [ "$(stat -c %s "$path")" -le $most ] || fail 11 "the file is larger than 200 KB"
    echo "file $(stat -c '%a %u %g' "$path")"
}

# The state and, on a second line, the content.
show() {
    now=$(state)
    echo "$now"
    if [ "$now" = new ]; then echo; else head -c $most "$path" | encoded; fi
}

# A copy with the owner, the mode and, where the system has them, the ACL and the SELinux label.
same() {
    if cp --version 2>/dev/null | grep -q coreutils; then cp --preserve=all "$1" "$2"; else cp -p "$1" "$2"; fi
}

# On the disk. Where sync takes no file, everything is written out.
flush() {
    if sync --version 2>/dev/null | grep -q coreutils; then sync "$1"; else sync; fi
}

# A line of its own in the server's log: the command there holds the path only in base64.
note() { logger -t mirilla-admin "$1" 2>/dev/null || true; }

# record ID: what was kept of one change. Fails if it is not there, or not whole: a power cut can leave it so.
record() {
    safe_folders "$keep/$1/record" && [ -f "$keep/$1/record" ] || return 1
    { read -r of && read -r after && read -r was && read -r date && read -r why && read -r had; } \
        < "$keep/$1/record" && path=$(decoded "$of" 2>/dev/null) && [ -n "$path" ]
}

# Whether the file is still as the user was shown it: $before is its hash, or "new".
unchanged() {
    if [ "$before" = new ]; then absent "$path"; else plain_file "$path" && [ "$(digest "$path")" = "$before" ]; fi
}

finish() {
    code=$?
    trap '' HUP INT TERM
    [ -z "$tmp" ] || rm -f "$tmp"
    # A signal can come once the file was replaced and before this program knows: the file says which.
    if [ -n "$done_" ] || { [ -n "$placing" ] && ! unchanged; }; then
        [ "$code" = 0 ] || code=13
    else
        [ -z "$copy" ] || rm -rf "$copy"  # nothing was written: no change to list
        case $code in 10 | 11) ;; *) code=12 ;; esac
    fi
    exit "$code"
}

# change PATH64 ID WHY64 MODE UID GID FROM: what the user was shown. From stdin come two lines, the hashes before and
# after ("new" for no file), and then the new content: a command can be seen by others here, and is logged. A file that
# is not there gets MODE, UID and GID, and the rest from the copy FROM.
change() {
    of=$1 id=$2 why=$3 mode=$4 uid=$5 gid=$6 from=$7
    copy='' tmp='' placing='' done_=''
    trap finish EXIT
    trap 'exit 1' HUP INT TERM
    trap '' PIPE  # nobody may be listening any more, and what is half done must still be cleaned
    read -r before
    read -r after
    use "$of"
    [ -d "$keep" ] || { (umask 022; mkdir -p "${keep%/*}"); mkdir -p "$keep"; }
    safe_folders "$keep/x" || fail 12 "others than root can change the folder of the copies"
    chmod 700 "$keep"
    command -v flock >/dev/null || fail 12 "flock is not on this server"
    exec 9>> "$keep/.lock"
    tries=0
    until flock -n 9; do  # not for ever: the user is told when this takes too long, and then it must not happen
        tries=$((tries + 1))
        [ $tries -lt 20 ] || fail 12 "another change is going on"
        sleep 1
    done
    now=$(state)
    unchanged || fail 10 "the file is not the one the user was shown"
    [ "$now" = new ] || [ "$now" = "file $mode $uid $gid" ] || fail 10 "its owner or mode are not those shown"
    mkdir "$keep/$id"
    copy=$keep/$id
    if [ "$now" != new ]; then
        same "$path" "$copy/old"
        [ "$(digest "$copy/old")" = "$before" ] || fail 10 "the file changed while it was copied"
    fi
    printf '%s\n' "$of" "$after" "$now" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$why" "$before" > "$copy/record"
    # The copy is on the disk before the file it keeps is touched.
    [ "$now" = new ] || flush "$copy/old"
    flush "$copy/record"
    flush "$copy"
    flush "$keep"
    if [ "$after" = new ]; then
        unchanged || fail 10 "the file changed"
        placing=1
        rm "$path"
    else
        tmp=$(mktemp "${path%/*}/.mirilla.XXXXXX")
        # What the copy gives the empty file stays when the content is written into it.
        if [ "$now" != new ]; then same "$path" "$tmp"
        elif [ "$from" != - ]; then same "$keep/$from/old" "$tmp"
        fi
        cat > "$tmp"
        [ "$(digest "$tmp")" = "$after" ] || fail 12 "the new content did not arrive whole, or did not fit"
        chown "$uid:$gid" "$tmp"
        chmod "$mode" "$tmp"
        flush "$tmp"
        unchanged && [ "$(state)" = "$now" ] || fail 10 "the file changed"
        placing=1
        mv -f "$tmp" "$path"
    fi
    done_=1
    if [ "$now" = new ] && [ "$from" = - ] && [ "$after" != new ] && command -v restorecon >/dev/null; then
        restorecon "$path"
    fi
    flush "${path%/*}/"
    if [ "$after" = new ]; then absent "$path"; else [ "$(digest "$path")" = "$after" ]; fi ||
        fail 13 "it does not read back as sent"
    note "changed $path, copy $id"
}

# kept ID: the path, the two states and contents of one change, and what is there now.
kept() {
    record "$1" || fail 14 "there is no such copy, or its record is damaged"
    [ "$was" = new ] || [ "$(digest "$keep/$1/old")" = "$had" ] || fail 14 "the copy is damaged"
    use "$of"
    note "read copy $1 and $path to show the undo"
    echo "$of"
    echo "$after"
    echo "$was"
    if [ "$was" = new ]; then echo; else head -c $most "$keep/$1/old" | encoded; fi
    show
}

# The last 200 changes, and whether each is still in place, or the file is as before it. No content.
changes() {
    [ -d "$keep" ] || return 0
    set -- "$keep"/*/record
    [ $# -le 200 ] || { echo "older $(($# - 200))"; shift $(($# - 200)); }
    for entry; do
        entry=${entry%/record}
        entry=${entry##*/}
        [ -f "$keep/$entry/record" ] || continue
        record "$entry" || { echo damaged; continue; }
        there=no
        if safe_folders "$path"; then
            is=
            if absent "$path"; then is=new; elif plain_file "$path"; then is=$(digest "$path"); fi
            case $is in "$after") there=yes ;; "$had") there=back ;; esac
        fi
        echo "$entry $date $of $why $there"
    done
}

verb=$1
shift
case $verb in
    read) use "$1"; note "read $path to show a change"; show ;;
    kept) kept "$1" ;;
    write) change "$@" ;;
    list) changes ;;
    *) fail 2 "unknown request" ;;
esac
