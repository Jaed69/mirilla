# Runs as root on the server, sent by "mirilla add --admin" with install.sh. Running it again updates it.
# With check_only set it only refuses what it must, so that nothing at all is changed then.
set -eu
umask 022
home=/var/lib/mirilla-admin
sudoers=/etc/sudoers.d/mirilla-admin
keys=$home/.ssh/authorized_keys
new=/usr/local/sbin/.mirilla-admin.new
rule=
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
if ! command -v sudo >/dev/null || ! command -v visudo >/dev/null; then
    echo "mirilla: the server needs sudo installed" >&2; exit 3
fi
# Ours: a file that holds nothing but the lines written below, the account's rule among them.
our_rule() {
    [ -f "$sudoers" ] && [ ! -L "$sudoers" ] && grep -qxF 'mirilla-admin ALL=(root) NOPASSWD: ALL' "$sudoers" &&
        ! grep -qvxE 'mirilla-admin ALL=\(root\) NOPASSWD: ALL|Defaults:mirilla-admin !requiretty' "$sudoers"
}
# A folder of root with the access line of an earlier add, or with nothing in it.
our_folder() {
    [ -d "$home" ] && [ ! -L "$home" ] && [ "$(stat -c %u "$home")" = 0 ] &&
        { grep -qs /usr/local/sbin/mirilla-admin "$keys" || [ -z "$(find "$home" -mindepth 1 ! -path "$home/.ssh")" ]; }
}
# Ours: a program with the line that every version of mirilla's has.
program=/usr/local/sbin/mirilla-admin
our_program() {
    [ -f "$program" ] && [ ! -L "$program" ] && grep -q '^# Runs the command the user approved' "$program"
}
# What is already there under our names must be ours, or nothing at all is changed.
refuse() { echo "mirilla: $1; nothing was changed" >&2; exit 3; }
if id mirilla-admin >/dev/null 2>&1; then
    [ "$(getent passwd mirilla-admin | cut -d: -f6)" = "$home" ] || refuse "another mirilla-admin account already exists"
else
    ! getent group mirilla-admin >/dev/null || refuse "a group named mirilla-admin already exists"
    if [ -e "$home" ] || [ -L "$home" ]; then our_folder || refuse "$home already holds something else"; fi
fi
if [ -e "$sudoers" ] || [ -L "$sudoers" ]; then our_rule || refuse "$sudoers holds another rule"; fi
if [ -e "$program" ] || [ -L "$program" ]; then our_program || refuse "$program is not mirilla's"; fi
[ -z "${check_only:-}" ] || exit 0
# Nothing half made stays behind, also when a step fails.
trap 'rm -f "$new" "$keys.new" "$rule"' EXIT
trap 'exit 1' HUP INT TERM
if id mirilla-admin >/dev/null 2>&1; then
    :
elif command -v useradd >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$home" --shell /bin/sh mirilla-admin
else
    trap '' HUP INT TERM  # stopped between the two, the group would look like somebody else's
    addgroup -S mirilla-admin
    adduser -S -D -H -h "$home" -s /bin/sh -G mirilla-admin mirilla-admin || { delgroup mirilla-admin; exit 3; }
    trap 'exit 1' HUP INT TERM
fi
echo 'mirilla-admin:*' | chpasswd -e  # no password can ever match; the key still works
mkdir -p "$home/.ssh" /usr/local/sbin
chown root:root "$home" "$home/.ssh"
chmod 755 "$home" "$home/.ssh"
cat > "$new" <<'MIRILLA_ADMIN_EOF'
#!/bin/sh
# Runs the command the user approved on his computer, and leaves it in this server's log first. logger cuts what
# is longer than 1 KiB, so long lines are folded here, and "  | " starts every further piece and line: a command
# cannot imitate another entry.
[ -n "$SSH_ORIGINAL_COMMAND" ] || { echo "mirilla-admin: no command" >&2; exit 2; }
# Without this, some loggers succeed when the message never reached the log.
strict=
if logger --help 2>&1 | grep -q -e --socket-errors; then strict=--socket-errors=on; fi
entry=$(printf '%s\n' "command from ${SSH_CONNECTION%% *}: $SSH_ORIGINAL_COMMAND" | LC_ALL=C awk '
    function out(piece) { print (pieces++ ? "  | " : "") piece }
    {
        while (length($0) > 900) {
            n = 900  # bytes; never between the bytes of one character
            while (n > 896 && substr($0, n + 1, 1) >= "\200" && substr($0, n + 1, 1) <= "\277") n--
            out(substr($0, 1, n))
            $0 = substr($0, n + 1)
        }
        out($0)
    }') && printf '%s\n' "$entry" | logger $strict -t mirilla-admin 2>/dev/null ||
    { echo "mirilla-admin: not run, because it could not be logged on the server" >&2; exit 2; }
exec sudo -n -H -- /bin/sh -c "$SSH_ORIGINAL_COMMAND"
MIRILLA_ADMIN_EOF
chown root:root "$new"
chmod 755 "$new"
mv "$new" /usr/local/sbin/mirilla-admin
[ -d /etc/sudoers.d ] || install -d -m 750 /etc/sudoers.d
rule=$(mktemp)
echo 'mirilla-admin ALL=(root) NOPASSWD: ALL' > "$rule"
for file in /etc/sudoers /etc/sudoers.d/*; do
    if [ "$file" != "$sudoers" ] && grep -qs '^[^#]*requiretty' "$file"; then
        echo 'Defaults:mirilla-admin !requiretty' >> "$rule"
        break
    fi
done
visudo -cqf "$rule"
install -m 440 -o root -g root "$rule" "$sudoers"
# One key for each computer: replace this one's, keep the others.
cat > "$keys.new" <<'KEY_EOF'
restrict,command="/usr/local/sbin/mirilla-admin" @ADMIN@
KEY_EOF
if [ -f "$keys" ]; then
    awk 'index($0, " @ADMINKEY@ ") == 0 && $NF != "@ADMINTAG@"' "$keys" >> "$keys.new"
fi
chmod 644 "$keys.new"
mv "$keys.new" "$keys"
if command -v restorecon >/dev/null; then restorecon -R "$home" /usr/local/sbin/mirilla-admin; fi
echo "mirilla: administrator access installed"
# Say it when the SSH settings name who may enter and leave this account out. They are never edited here.
sshd=$(command -v sshd || echo /usr/sbin/sshd)
settings=$("$sshd" -T -C user=mirilla-admin,host=localhost,addr=127.0.0.1 2>/dev/null) || settings=
set -f
for option in AllowUsers AllowGroups; do
    patterns=$(printf '%s\n' "$settings" | awk -v option="$option" \
        'tolower($1) == tolower(option) { for (i = 2; i <= NF; i++) print $i }')
    [ -n "$patterns" ] || continue
    names=mirilla-admin
    [ "$option" = AllowUsers ] || names=$(id -Gn mirilla-admin)
    found=
    for pattern in $patterns; do
        for name in $names; do
            # shellcheck disable=SC2254 # a pattern of sshd, on purpose
            case $name in ${pattern%@*}) found=1 ;; esac
        done
    done
    [ -n "$found" ] || echo "mirilla: WARNING: the SSH settings of this server have $option without mirilla-admin, so" \
        "it will refuse every \"mirilla admin\" command. Add mirilla-admin there yourself; mirilla does not edit" \
        "the SSH settings" >&2
done
set +f
