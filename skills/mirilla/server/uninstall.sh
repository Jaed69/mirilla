# Runs as root on the server, sent by "mirilla remove". Also clears what a failed "add" left.
# Only what mirilla made is taken out: what somebody else put under its names is left, and said.
set -eu
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
left=
foreign=
still() { echo "mirilla: still there: $1" >&2; left=1; }
kept() { echo "mirilla: left alone, not mirilla's to remove: $1" >&2; foreign=1; }
# Ours: a file that holds nothing but the lines "mirilla add" writes, the account's rule among them.
our_rule() {
    [ -f "$sudoers" ] && [ ! -L "$sudoers" ] && grep -qxF "$line" "$sudoers" &&
        ! grep -qvxF -e "$line" -e "Defaults:$name !requiretty" "$sudoers"
}
# A folder of root with the marks of an earlier add, or with nothing in it.
our_folder() {
    [ -d "$home" ] && [ ! -L "$home" ] && [ "$(stat -c %u "$home")" = 0 ] &&
        { { [ "$name" = mirilla ] && [ -e "$home/slot1" ]; } || grep -qs "$program" "$home/.ssh/authorized_keys" ||
            [ -z "$(find "$home" -mindepth 1 ! -path "$home/.ssh")" ]; }
}
# Ours: a program with the line that every version of mirilla's has.
our_program() { [ -f "$program" ] && [ ! -L "$program" ] && grep -q "$mark" "$program"; }
# take_out ACCOUNT PROGRAM RULE MARK: one account with its folder, program and sudo rule.
take_out() {
    name=$1 program=$2 line=$3 mark=$4
    home=/var/lib/$name
    sudoers=/etc/sudoers.d/$name
    staged=/usr/local/sbin/.${program##*/}.new
    # Everything is told apart before anything goes. Our account is the one whose home is our folder.
    account='' group='' folder=''
    if id "$name" >/dev/null 2>&1; then
        account=theirs
        [ "$(getent passwd "$name" | cut -d: -f6)" != "$home" ] || account=ours
    fi
    gid=$(getent group "$name" | cut -d: -f3)
    if [ -n "$gid" ]; then
        group=theirs
        if [ "$account" = ours ] && [ "$(id -g "$name")" = "$gid" ]; then group=ours; fi
    fi
    if [ -e "$home" ] || [ -L "$home" ]; then
        folder=theirs
        if [ "$account" = ours ] || our_folder; then folder=ours; fi
    fi
    # Who else is in the group, as a member of it or with it as their own.
    listed=$(getent group "$name" | cut -d: -f4 | tr , '\n' | grep -vx -e "$name" -e '' || :)
    primary=
    [ -z "$gid" ] || primary=$(getent passwd | awk -F: -v gid="$gid" -v own="$name" '$4 == gid && $1 != own { print $1 }')
    members=$(printf '%s\n' "$listed" "$primary" | awk 'NF && !seen[$0]++' | tr '\n' ' ')
    members=${members% }

    if our_rule; then rm -f "$sudoers"; fi
    if our_program; then rm -f "$program"; fi
    rm -f "$staged"
    if [ "$folder" = ours ]; then
        rm -f "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.new"
        # The lock files and the mark of the mode. What a command left in the other folder is never deleted.
        [ "$name" != mirilla ] || rm -f "$home"/slot[1-4] "$home/full"
    fi
    if [ "$account" = ours ]; then
        # Ends open connections; an account in use cannot be deleted.
        if command -v pkill >/dev/null; then pkill -KILL -u "$name" || true; sleep 1; fi
        if command -v userdel >/dev/null; then userdel "$name" || true; else deluser "$name" || true; fi
        # BusyBox's deluser takes the group of that name with it, whoever else is in it: give it back.
        if { [ "$group" = theirs ] || [ -n "$members" ]; } && ! getent group "$name" >/dev/null; then
            addgroup -g "$gid" "$name"
            for user in $listed; do addgroup "$user" "$name"; done
        fi
    fi
    if [ "$group" = ours ] && [ -z "$members" ] && getent group "$name" >/dev/null; then
        if command -v groupdel >/dev/null; then groupdel "$name" || true; else delgroup "$name" || true; fi
    fi
    if [ "$folder" = ours ]; then
        for dir in "$home/.ssh" "$home"; do
            [ ! -d "$dir" ] || rmdir "$dir" || true
        done
    fi

    # Look again, and say what would not go.
    if our_rule; then still "$sudoers"; fi
    if our_program; then still "$program"; fi
    if [ -e "$staged" ] || [ -L "$staged" ]; then still "$staged"; fi
    if [ "$folder" = ours ] && { [ -e "$home" ] || [ -L "$home" ]; }; then still "$home"; fi
    if [ "$account" = ours ] && id "$name" >/dev/null 2>&1; then still "the account $name"; fi
    if [ "$group" = ours ] && getent group "$name" >/dev/null; then
        still "the group $name${members:+, which others are in: $members}"
    fi
    if [ -e "$sudoers" ] || [ -L "$sudoers" ]; then our_rule || kept "$sudoers"; fi
    if [ -e "$program" ] || [ -L "$program" ]; then our_program || kept "$program"; fi
    [ "$account" != theirs ] || kept "the account $name"
    [ "$group" != theirs ] || kept "the group $name"
    [ "$folder" != theirs ] || kept "$home"
}
# The administrator account first: it matters most if something here fails.
take_out mirilla-admin /usr/local/sbin/mirilla-admin 'mirilla-admin ALL=(root) NOPASSWD: ALL' \
    '^# Runs the command the user approved'
take_out mirilla /usr/local/sbin/mirilla-gate 'mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate' \
    '^# mirilla-gate: the only program'
[ -z "$left" ] || exit 4
if [ -z "$foreign" ]; then echo "mirilla: removed; checked that nothing is left"
else echo "mirilla: removed; checked that nothing of mirilla is left"; fi
[ ! -d /var/backups/mirilla ] ||
    echo "mirilla: the copies of the files it changed stay in /var/backups/mirilla (root only)"
echo "mirilla: the server's own log keeps the record of the questions"
