# Runs as root on the server, sent by "mirilla remove". Also clears what a failed "add" left.
# Only what mirilla made is taken out: what somebody else put under its names is left, and said.
set -eu
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
home=/var/lib/mirilla
sudoers=/etc/sudoers.d/mirilla
# Ours: a file that holds nothing but the lines "mirilla add --full" writes, the program's rule among them.
our_rule() {
    [ -f "$sudoers" ] && [ ! -L "$sudoers" ] &&
        grep -qxF 'mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate' "$sudoers" &&
        ! grep -qvxE 'mirilla ALL=\(root\) NOPASSWD: /usr/local/sbin/mirilla-gate|Defaults:mirilla !requiretty' "$sudoers"
}
# A folder of root with the marks of an earlier add, or with nothing in it.
our_folder() {
    [ -d "$home" ] && [ ! -L "$home" ] && [ "$(stat -c %u "$home")" = 0 ] &&
        { [ -e "$home/slot1" ] || grep -qs /usr/local/sbin/mirilla-gate "$home/.ssh/authorized_keys" ||
            [ -z "$(find "$home" -mindepth 1 ! -path "$home/.ssh")" ]; }
}
# Everything is told apart before anything goes. Our account is the one whose home is our folder.
account='' group='' folder=''
if id mirilla >/dev/null 2>&1; then
    account=theirs
    [ "$(getent passwd mirilla | cut -d: -f6)" != "$home" ] || account=ours
fi
gid=$(getent group mirilla | cut -d: -f3)
if [ -n "$gid" ]; then
    group=theirs
    if [ "$account" = ours ] && [ "$(id -g mirilla)" = "$gid" ]; then group=ours; fi
fi
if [ -e "$home" ] || [ -L "$home" ]; then
    folder=theirs
    if [ "$account" = ours ] || our_folder; then folder=ours; fi
fi
# Who else is in the group, as a member of it or with it as their own.
listed=$(getent group mirilla | cut -d: -f4 | tr , '\n' | grep -vx -e mirilla -e '' || :)
primary=
[ -z "$gid" ] || primary=$(getent passwd | awk -F: -v gid="$gid" '$4 == gid && $1 != "mirilla" { print $1 }')
members=$(printf '%s\n' "$listed" "$primary" | awk 'NF && !seen[$0]++' | tr '\n' ' ')
members=${members% }

if our_rule; then rm -f "$sudoers"; fi
rm -f /usr/local/sbin/mirilla-gate /usr/local/sbin/.mirilla-gate.new
[ "$folder" != ours ] || rm -f "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.new" "$home"/slot[1-4] \
    "$home/full"
if [ "$account" = ours ]; then
    # Ends open connections; an account in use cannot be deleted.
    if command -v pkill >/dev/null; then pkill -KILL -u mirilla || true; sleep 1; fi
    if command -v userdel >/dev/null; then userdel mirilla || true; else deluser mirilla || true; fi
    # BusyBox's deluser takes the group of that name with it, whoever else is in it: give it back.
    if { [ "$group" = theirs ] || [ -n "$members" ]; } && ! getent group mirilla >/dev/null; then
        addgroup -g "$gid" mirilla
        for user in $listed; do addgroup "$user" mirilla; done
    fi
fi
if [ "$group" = ours ] && [ -z "$members" ] && getent group mirilla >/dev/null; then
    if command -v groupdel >/dev/null; then groupdel mirilla || true; else delgroup mirilla || true; fi
fi
if [ "$folder" = ours ]; then
    for dir in "$home/.ssh" "$home"; do
        [ ! -d "$dir" ] || rmdir "$dir" || true
    done
fi

# Look again, and say what would not go.
left=
still() { echo "mirilla: still there: $1" >&2; left=1; }
if our_rule; then still "$sudoers"; fi
for path in /usr/local/sbin/mirilla-gate /usr/local/sbin/.mirilla-gate.new; do
    if [ -e "$path" ] || [ -L "$path" ]; then still "$path"; fi
done
if [ "$folder" = ours ] && { [ -e "$home" ] || [ -L "$home" ]; }; then still "$home"; fi
if [ "$account" = ours ] && id mirilla >/dev/null 2>&1; then still "the account mirilla"; fi
if [ "$group" = ours ] && getent group mirilla >/dev/null; then
    still "the group mirilla${members:+, which others are in: $members}"
fi
foreign=
kept() { echo "mirilla: left alone, not mirilla's to remove: $1" >&2; foreign=1; }
if [ -e "$sudoers" ] || [ -L "$sudoers" ]; then our_rule || kept "$sudoers"; fi
[ "$account" != theirs ] || kept "the account mirilla"
[ "$group" != theirs ] || kept "the group mirilla"
[ "$folder" != theirs ] || kept "$home"
[ -z "$left" ] || exit 4
if [ -z "$foreign" ]; then echo "mirilla: removed; checked that nothing is left"
else echo "mirilla: removed; checked that nothing of mirilla is left"; fi
echo "mirilla: the server's own log keeps the record of the questions"
