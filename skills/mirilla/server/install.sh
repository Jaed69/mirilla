# Runs as root on the server, sent by "mirilla add". Running it again updates it.
set -eu
umask 022
# basic: nothing ever runs as root for a question. full: one sudo rule, for the program below only.
mode=@MODE@
[ "$(id -u)" = 0 ] || { echo "mirilla: this account cannot use sudo; use an administrator" >&2; exit 3; }
if [ "$mode" = full ] && { ! command -v sudo >/dev/null || ! command -v visudo >/dev/null; }; then
    echo "mirilla: the server needs sudo installed" >&2; exit 3
fi
for tool in logger flock; do
    command -v "$tool" >/dev/null || { echo "mirilla: the server needs $tool, from the package util-linux" >&2; exit 3; }
done
home=/var/lib/mirilla
sudoers=/etc/sudoers.d/mirilla
keys=$home/.ssh/authorized_keys
new=/usr/local/sbin/.mirilla-gate.new
rule=
# Ours: a file that holds nothing but the lines "mirilla add --full" writes, the program's rule among them.
our_rule() {
    [ -f "$sudoers" ] && [ ! -L "$sudoers" ] &&
        grep -qxF 'mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate' "$sudoers" &&
        ! grep -qvxE 'mirilla ALL=\(root\) NOPASSWD: /usr/local/sbin/mirilla-gate|Defaults:mirilla !requiretty' "$sudoers"
}
# A folder of root with the marks of an earlier add, or with nothing in it.
our_folder() {
    [ -d "$home" ] && [ ! -L "$home" ] && [ "$(stat -c %u "$home")" = 0 ] &&
        { [ -e "$home/slot1" ] || grep -qs /usr/local/sbin/mirilla-gate "$keys" ||
            [ -z "$(find "$home" -mindepth 1 ! -path "$home/.ssh")" ]; }
}
# Ours: a program with the line that every version of mirilla's has.
program=/usr/local/sbin/mirilla-gate
our_program() { [ -f "$program" ] && [ ! -L "$program" ] && grep -q '^# mirilla-gate: the only program' "$program"; }
# What is already there under our names must be ours, or nothing at all is changed.
refuse() { echo "mirilla: $1; nothing was changed" >&2; exit 3; }
if id mirilla >/dev/null 2>&1; then
    [ "$(getent passwd mirilla | cut -d: -f6)" = "$home" ] || refuse "another mirilla account already exists"
else
    ! getent group mirilla >/dev/null || refuse "a group named mirilla already exists"
    if [ -e "$home" ] || [ -L "$home" ]; then our_folder || refuse "$home already holds something else"; fi
fi
if [ -e "$sudoers" ] || [ -L "$sudoers" ]; then our_rule || refuse "$sudoers holds another rule"; fi
if [ -e "$program" ] || [ -L "$program" ]; then our_program || refuse "$program is not mirilla's"; fi
# Nothing half made stays behind, also when a step fails.
trap 'rm -f "$new" "$keys.new" "$rule"' EXIT
trap 'exit 1' HUP INT TERM
if id mirilla >/dev/null 2>&1; then
    :
elif command -v useradd >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$home" --shell /bin/sh mirilla
else
    trap '' HUP INT TERM  # stopped between the two, the group would look like somebody else's
    addgroup -S mirilla
    adduser -S -D -H -h "$home" -s /bin/sh -G mirilla mirilla || { delgroup mirilla; exit 3; }
    trap 'exit 1' HUP INT TERM
fi
echo 'mirilla:*' | chpasswd -e  # no password can ever match; certificates still work
# Everything belongs to root, so the account cannot widen its own access.
mkdir -p "$home/.ssh" /usr/local/sbin
chown root:root "$home" "$home/.ssh"
chmod 755 "$home" "$home/.ssh"
# Lock files of the queue: the account may read and lock them. One in use is never replaced.
for n in 1 2 3 4; do
    [ -e "$home/slot$n" ] || : > "$home/slot$n"
    chown root:mirilla "$home/slot$n"
    chmod 640 "$home/slot$n"
done
cat > "$new" <<'MIRILLA_GATE_EOF'
@AUDIT@
MIRILLA_GATE_EOF
chown root:root "$new"
chmod 755 "$new"
mv "$new" /usr/local/sbin/mirilla-gate
# The group that reads the system's log: only basic mode needs it.
journal=
if getent group systemd-journal >/dev/null; then journal=1; fi
joined() { case " $(id -nG mirilla) " in *" systemd-journal "*) return 0 ;; *) return 1 ;; esac; }
if [ "$mode" = full ]; then
    [ -d /etc/sudoers.d ] || install -d -m 750 /etc/sudoers.d
    rule=$(mktemp)
    # No arguments in the rule: the program checks its words, and sudo-rs takes no wildcards there.
    echo 'mirilla ALL=(root) NOPASSWD: /usr/local/sbin/mirilla-gate' > "$rule"
    for file in /etc/sudoers /etc/sudoers.d/*; do
        if [ "$file" != "$sudoers" ] && grep -qs '^[^#]*requiretty' "$file"; then
            echo 'Defaults:mirilla !requiretty' >> "$rule"
            break
        fi
    done
    visudo -cqf "$rule"
    install -m 440 -o root -g root "$rule" "$sudoers"
    : > "$home/full"  # tells the program that it may use the rule
    chmod 644 "$home/full"
    # Last, so a step that fails above leaves basic mode working.
    if joined; then
        if command -v gpasswd >/dev/null; then gpasswd -d mirilla systemd-journal >/dev/null
        else delgroup mirilla systemd-journal; fi
    fi
else
    rm -f "$home/full" "$sudoers"
    if [ -n "$journal" ] && ! joined; then
        if command -v usermod >/dev/null; then usermod -a -G systemd-journal mirilla
        else addgroup mirilla systemd-journal; fi
    fi
fi
# One authority line for each computer: replace this one's, keep the others.
cat > "$keys.new" <<'CA_EOF'
cert-authority,restrict,principals="mirilla",command="/usr/local/sbin/mirilla-gate gate" @CA@
CA_EOF
if [ -f "$keys" ]; then
    awk 'index($0, " @KEY@ ") == 0 && $NF != "@TAG@"' "$keys" >> "$keys.new"
fi
chmod 644 "$keys.new"
mv "$keys.new" "$keys"
if command -v restorecon >/dev/null; then restorecon -R "$home" /usr/local/sbin/mirilla-gate; fi
echo "mirilla: installed"
