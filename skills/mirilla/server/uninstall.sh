# Runs as root on the server, sent by "mirilla remove". Also clears what a failed "add" left.
set -eu
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
home=/var/lib/mirilla
rm -f /etc/sudoers.d/mirilla /usr/local/sbin/mirilla-gate /usr/local/sbin/.mirilla-gate.new \
    "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.new" "$home"/slot[1-4] "$home/full"
# Only our account: one with another home is somebody else's.
ours() { [ "$(getent passwd mirilla | cut -d: -f6)" = "$home" ]; }
theirs() { id mirilla >/dev/null 2>&1 && ! ours; }
if id mirilla >/dev/null 2>&1 && ours; then
    # Ends open connections; an account in use cannot be deleted.
    if command -v pkill >/dev/null; then pkill -KILL -u mirilla || true; sleep 1; fi
    if command -v userdel >/dev/null; then userdel mirilla || true; else deluser mirilla || true; fi
fi
if ! theirs && getent group mirilla >/dev/null; then
    if command -v groupdel >/dev/null; then groupdel mirilla || true; else delgroup mirilla || true; fi
fi
for dir in "$home/.ssh" "$home"; do
    [ ! -d "$dir" ] || rmdir "$dir" || true
done
# Look again, and say what would not go.
left=
still() { echo "mirilla: still there: $1" >&2; left=1; }
for path in /etc/sudoers.d/mirilla /usr/local/sbin/mirilla-gate /usr/local/sbin/.mirilla-gate.new "$home"; do
    if [ -e "$path" ] || [ -L "$path" ]; then still "$path"; fi
done
if theirs; then
    echo "mirilla: another account named mirilla, not made by mirilla, was left alone" >&2
else
    if id mirilla >/dev/null 2>&1; then still "the account mirilla"; fi
    if getent group mirilla >/dev/null; then still "the group mirilla"; fi
fi
[ -z "$left" ] || exit 4
echo "mirilla: removed; checked that nothing is left"
echo "mirilla: the server's own log keeps the record of the questions"
