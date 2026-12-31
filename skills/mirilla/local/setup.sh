#!/bin/sh
# Run with sudo by "mirilla setup": installs a root-owned copy of mirilla and creates the certificate
# authority of this computer. "setup.sh remove" takes all of it out again. With "admin", or if it was there
# already, also the administrator key and the service that asks before using it.
set -eu
umask 022
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
etc=/etc/mirilla
lib=/usr/local/lib/mirilla
bin=/usr/local/bin/mirilla
units=/etc/systemd/system
policy=/usr/share/polkit-1/actions/io.github.jaed69.mirilla.policy
work=
cleanup() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
    # Stopped between the two steps of the swap: the previous copy goes back.
    [ -d "$lib" ] || [ ! -d "$lib.old" ] || mv "$lib.old" "$lib"
    [ ! -d "$lib" ] || rm -rf "$lib.old"
    rm -rf "$lib.new" "$etc/ca.cred.new" "$etc/admin.cred.new"
}
# The copy is made from files a program of the user can edit: only plain files in plain folders are taken, so
# a link cannot put a file that only root may read into a copy that everyone reads.
plain() {
    if [ -L "$2" ] || ! test "$1" "$2"; then
        echo "mirilla: $2 is a link or not a plain file; setup copies neither" >&2
        exit 3
    fi
}
# copy MODE FILE...  cp -P copies a link as a link, so one that appears after the first look is seen too.
copy() {
    mode=$1; shift
    for file; do
        cp -P "$src/$file" "$lib.new/$file"
        plain -f "$lib.new/$file"
        chmod "$mode" "$lib.new/$file"
    done
}

ours() { [ -L "$bin" ] && [ "$(readlink "$bin")" = "$lib/mirilla" ]; }

# Everything but the user's list of servers, in ~/.config/mirilla. Then look, and say what would not go.
remove() {
    [ "$(id -u)" = 0 ] || { echo "mirilla: run it through mirilla setup --remove" >&2; exit 1; }
    had_admin=
    [ ! -e "$etc/admin.cred" ] || had_admin=1
    had_actions=
    [ -z "$(ls -A "$etc/actions" 2>/dev/null)" ] || had_actions=1
    # One at a time: systemctl does nothing for any of them if one is missing.
    for socket in mirilla-ca mirilla-admin mirilla-admin-stop; do
        systemctl disable --now "$socket.socket" 2>/dev/null || true
        systemctl stop "$socket@*" 2>/dev/null || true
    done
    if ours; then rm -f "$bin"; fi
    for path in "$units"/mirilla-ca* "$units"/*.wants/mirilla-ca* /run/mirilla-ca.sock /dev/shm/mirilla.* \
        "$units"/mirilla-admin* "$units"/*.wants/mirilla-admin* /run/mirilla-admin.sock /run/mirilla-admin-stop.sock \
        /run/mirilla-admin "$policy" "$etc" "$lib" "$lib.new" "$lib.old"; do
        rm -rf "$path" 2>/dev/null || true
    done
    systemctl daemon-reload
    systemctl reset-failed 'mirilla-ca*' 'mirilla-admin*' 2>/dev/null || true
    left=
    for path in "$units"/mirilla-ca* "$units"/*.wants/mirilla-ca* /run/mirilla-ca.sock /dev/shm/mirilla.* \
        "$units"/mirilla-admin* "$units"/*.wants/mirilla-admin* /run/mirilla-admin.sock /run/mirilla-admin-stop.sock \
        /run/mirilla-admin "$policy" "$etc" "$lib" "$lib.new" "$lib.old"; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "mirilla: still there: $path" >&2; left=1; fi
    done
    if ours; then echo "mirilla: still there: $bin" >&2; left=1; fi
    for unit in $(systemctl list-units --all --plain --no-legend 'mirilla-ca*' 'mirilla-admin*' | awk '{ print $1 }'); do
        echo "mirilla: still there: the unit $unit" >&2; left=1
    done
    [ -z "$left" ] || { echo "mirilla: this computer is not clean; take out what is listed above" >&2; exit 4; }
    echo "mirilla: removed from this computer; checked that nothing is left"
    echo "mirilla: the sealed key of its authority is destroyed too: nothing can sign with it again"
    [ -z "$had_admin" ] || echo "mirilla: the administrator key is destroyed too, and every approval ended"
    [ -z "$had_actions" ] || echo "mirilla: the saved actions are gone too"
    echo "mirilla: your list of servers stays in ~/.config/mirilla, and the servers keep their access until" \
        "mirilla remove NAME USER@HOST (run it from the downloaded copy)"
}

case ${1:-} in
    ''|admin) ;;
    remove) remove; exit 0 ;;
    *) echo "mirilla: setup.sh takes nothing, admin, or remove" >&2; exit 2 ;;
esac
admin=
if [ "${1:-}" = admin ] || [ -e "$etc/admin.cred" ]; then admin=1; fi

user=${SUDO_USER:?run it through mirilla setup}
if { [ -e "$bin" ] || [ -L "$bin" ]; } && ! ours; then
    echo "mirilla: $bin is not ours; move it away and run setup again" >&2
    exit 3
fi
# A plain setup must still update the read-only part where the programs that ask are gone.
kept=
if [ -n "$admin" ]; then
    for tool in pkcheck zenity notify-send; do
        command -v "$tool" >/dev/null && continue
        [ "${1:-}" != admin ] || { echo "mirilla: administrator access needs $tool to ask you" >&2; exit 3; }
        echo "mirilla: warning: administrator access needs $tool to ask you; it stays as it was, and the rest is" \
            "updated. Install $tool and run mirilla setup --admin" >&2
        admin='' kept=1
        break
    done
fi
src=$(cd "$here/.." && pwd -P)
programs='mirilla local/ca-sign local/admin-run server/mirilla-gate'
texts='SKILL.md watch local/notify.py local/saved.py server/files.sh local/setup.sh local/register.sh local/mirilla-ca.socket local/mirilla-ca@.service
    local/mirilla-admin.socket local/mirilla-admin@.service local/mirilla-admin-stop.socket
    local/mirilla-admin-stop@.service local/io.github.jaed69.mirilla.policy server/install.sh server/admin-install.sh
    server/uninstall.sh'
plain -d "$src/local"
plain -d "$src/server"
for file in $programs $texts; do plain -f "$src/$file"; done
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# The copy that add and remove run from: programs of the user cannot change it. It is made apart and then
# swapped in, so a failure keeps the previous one, also when setup runs from that very copy.
[ -d "$lib" ] || [ ! -d "$lib.old" ] || mv "$lib.old" "$lib"
rm -rf "$lib.new" "$lib.old"
install -d -m 755 "$lib.new" "$lib.new/local" "$lib.new/server"
# shellcheck disable=SC2086 # lists of our own names, split on purpose
copy 755 $programs
# shellcheck disable=SC2086
copy 644 $texts
if [ -n "$kept" ]; then  # the administrator programs stay as they were: from our own copy, which is root's
    for file in local/admin-run local/saved.py server/files.sh local/register.sh local/mirilla-admin.socket \
        local/mirilla-admin@.service local/mirilla-admin-stop.socket local/mirilla-admin-stop@.service \
        local/io.github.jaed69.mirilla.policy; do
        [ ! -f "$lib/$file" ] || cp -p "$lib/$file" "$lib.new/$file"
    done
fi
mkdir -p "$etc" /usr/local/bin
# key NAME WHAT WHICH: a key sealed to this computer, made once.
key() {
    # A replaced board or a reset chip leaves a key that can no longer be opened.
    lost=
    if [ -e "$etc/$1.cred" ] && ! systemd-creds decrypt --name="$1" "$etc/$1.cred" - >/dev/null 2>&1; then lost=1; fi
    if [ -e "$etc/$1.cred" ] && [ -z "$lost" ]; then return; fi
    work=$(mktemp -d /dev/shm/mirilla.XXXXXX)  # memory only: the open key never touches the disk
    ssh-keygen -q -t ed25519 -N '' -C "mirilla-$1" -f "$work/$1"
    # Sealed to the security chip (TPM) and to this system; not to boot measurements, which updates change.
    systemd-creds encrypt --name="$1" --with-key="${MIRILLA_SEAL:-host+tpm2}" --tpm2-pcrs= "$work/$1" "$etc/$1.cred.new"
    chmod 600 "$etc/$1.cred.new"
    install -m 644 "$work/$1.pub" "$etc/$1.pub"
    rm -rf "$work"
    [ -z "$lost" ] || mv "$etc/$1.cred" "$etc/$1.cred.old"
    mv "$etc/$1.cred.new" "$etc/$1.cred"
    [ -z "$lost" ] || echo "mirilla: this computer could not open its $2 (kept as $etc/$1.cred.old), so it" \
        "made a new one: run mirilla add again for every server$3" >&2
}
key ca authority ""
[ -z "$admin" ] || key admin "administrator key" " that has --admin"
[ -z "$admin" ] || install -d -m 755 "$etc/actions"
[ ! -d "$lib" ] || mv "$lib" "$lib.old"
mv "$lib.new" "$lib" || { mv "$lib.old" "$lib"; exit 1; }
rm -rf "$lib.old"
ln -sfn "$lib/mirilla" "$bin"
# socket NAME: install its two units and start it.
socket() {
    sed "s/@USER@/$user/" "$lib/local/$1.socket" > "$units/$1.socket"
    install -m 644 "$lib/local/$1@.service" "$units/$1@.service"
    systemctl daemon-reload
    systemctl enable "$1.socket"
    # Several setups in a row would reach systemd's limit of starts and leave the service down.
    systemctl reset-failed "$1.socket" 2>/dev/null || true
    systemctl restart "$1.socket"
}
socket mirilla-ca
if [ -n "$admin" ]; then
    install -D -m 644 "$lib/local/io.github.jaed69.mirilla.policy" "$policy"
    socket mirilla-admin
    socket mirilla-admin-stop
fi
case " $(id -nG "$user") " in
    *" docker "*) echo "mirilla: warning: $user is in the docker group: any program of that user is root on this" \
        "computer and could copy the authority, though it would still only get the read-only questions" >&2
        [ -z "$admin$kept" ] || echo "mirilla: WARNING: that includes the administrator key: such a program could use it" \
            "WITHOUT asking you. Take $user out of the docker group for the approval to be a real barrier" >&2 ;;
esac
