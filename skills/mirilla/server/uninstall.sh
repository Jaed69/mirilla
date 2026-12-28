# Runs as root on the server, sent by "mirilla remove". Also clears what a failed "add" left.
set -eu
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
home=/var/lib/mirilla
rm -f /etc/sudoers.d/mirilla /usr/local/sbin/mirilla-gate /usr/local/sbin/.mirilla-gate.new \
    "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.new" "$home"/slot[1-4]
# Only our account: one with another home is somebody else's.
if id mirilla >/dev/null 2>&1 && [ "$(getent passwd mirilla | cut -d: -f6)" = "$home" ]; then
    # Ends open connections; an account in use cannot be deleted.
    if command -v pkill >/dev/null; then pkill -KILL -u mirilla || true; sleep 1; fi
    if command -v userdel >/dev/null; then userdel mirilla; else deluser mirilla; fi
fi
for dir in "$home/.ssh" "$home"; do
    [ ! -d "$dir" ] || rmdir "$dir"
done
echo "mirilla: removed"
