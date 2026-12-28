#!/bin/sh
# Run with sudo by "mirilla setup": installs a root-owned copy of mirilla and creates the certificate
# authority of this computer. "setup.sh remove" takes all of it out again.
set -eu
umask 022
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
etc=/etc/mirilla
lib=/usr/local/lib/mirilla
bin=/usr/local/bin/mirilla
units=/etc/systemd/system
work=
cleanup() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
    # Stopped between the two steps of the swap: the previous copy goes back.
    [ -d "$lib" ] || [ ! -d "$lib.old" ] || mv "$lib.old" "$lib"
    [ ! -d "$lib" ] || rm -rf "$lib.old"
    rm -rf "$lib.new" "$etc/ca.cred.new"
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
    systemctl disable --now mirilla-ca.socket 2>/dev/null || true
    systemctl stop 'mirilla-ca@*' 2>/dev/null || true
    if ours; then rm -f "$bin"; fi
    for path in "$units"/mirilla-ca* "$units"/*.wants/mirilla-ca* /run/mirilla-ca.sock /dev/shm/mirilla.* \
        "$etc" "$lib" "$lib.new" "$lib.old"; do
        rm -rf "$path" 2>/dev/null || true
    done
    systemctl daemon-reload
    systemctl reset-failed 'mirilla-ca*' 2>/dev/null || true
    left=
    for path in "$units"/mirilla-ca* "$units"/*.wants/mirilla-ca* /run/mirilla-ca.sock /dev/shm/mirilla.* \
        "$etc" "$lib" "$lib.new" "$lib.old"; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "mirilla: still there: $path" >&2; left=1; fi
    done
    if ours; then echo "mirilla: still there: $bin" >&2; left=1; fi
    for unit in $(systemctl list-units --all --plain --no-legend 'mirilla-ca*' | awk '{ print $1 }'); do
        echo "mirilla: still there: the unit $unit" >&2; left=1
    done
    [ -z "$left" ] || { echo "mirilla: this computer is not clean; take out what is listed above" >&2; exit 4; }
    echo "mirilla: removed from this computer; checked that nothing is left"
    echo "mirilla: the sealed key of its authority is destroyed too: nothing can sign with it again"
    echo "mirilla: your list of servers stays in ~/.config/mirilla, and the servers keep their access until" \
        "mirilla remove NAME USER@HOST (run it from the downloaded copy)"
}

case ${1:-} in
    '') ;;
    remove) remove; exit 0 ;;
    *) echo "mirilla: setup.sh takes nothing, or remove" >&2; exit 2 ;;
esac

user=${SUDO_USER:?run it through mirilla setup}
if { [ -e "$bin" ] || [ -L "$bin" ]; } && ! ours; then
    echo "mirilla: $bin is not ours; move it away and run setup again" >&2
    exit 3
fi
src=$(cd "$here/.." && pwd -P)
programs='mirilla local/ca-sign server/mirilla-gate'
texts='SKILL.md local/setup.sh local/mirilla-ca.socket local/mirilla-ca@.service server/install.sh server/uninstall.sh'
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
mkdir -p "$etc" /usr/local/bin
# A replaced board or a reset chip leaves an authority that can no longer be opened.
lost=
if [ -e "$etc/ca.cred" ] && ! systemd-creds decrypt --name=ca "$etc/ca.cred" - >/dev/null 2>&1; then lost=1; fi
if [ ! -e "$etc/ca.cred" ] || [ -n "$lost" ]; then
    work=$(mktemp -d /dev/shm/mirilla.XXXXXX)  # memory only: the open key never touches the disk
    ssh-keygen -q -t ed25519 -N '' -C mirilla-ca -f "$work/ca"
    # Sealed to the security chip (TPM) and to this system; not to boot measurements, which updates change.
    systemd-creds encrypt --name=ca --with-key="${MIRILLA_SEAL:-host+tpm2}" --tpm2-pcrs= "$work/ca" "$etc/ca.cred.new"
    chmod 600 "$etc/ca.cred.new"
    install -m 644 "$work/ca.pub" "$etc/ca.pub"
    [ -z "$lost" ] || mv "$etc/ca.cred" "$etc/ca.cred.old"
    mv "$etc/ca.cred.new" "$etc/ca.cred"
    [ -z "$lost" ] || echo "mirilla: this computer could not open its authority (kept as $etc/ca.cred.old), so it" \
        "made a new one: run mirilla add again for every server" >&2
fi
[ ! -d "$lib" ] || mv "$lib" "$lib.old"
mv "$lib.new" "$lib" || { mv "$lib.old" "$lib"; exit 1; }
rm -rf "$lib.old"
ln -sfn "$lib/mirilla" "$bin"
sed "s/@USER@/$user/" "$lib/local/mirilla-ca.socket" > "$units/mirilla-ca.socket"
install -m 644 "$lib/local/mirilla-ca@.service" "$units/mirilla-ca@.service"
systemctl daemon-reload
systemctl enable mirilla-ca.socket
# Several setups in a row would reach systemd's limit of starts and leave the authority down.
systemctl reset-failed mirilla-ca.socket 2>/dev/null || true
systemctl restart mirilla-ca.socket
case " $(id -nG "$user") " in
    *" docker "*) echo "mirilla: warning: $user is in the docker group: any program of that user is root on this" \
        "computer and could copy the authority, though it would still only get the read-only questions" >&2 ;;
esac
