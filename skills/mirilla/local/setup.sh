#!/bin/sh
# Run once with sudo by "mirilla setup": creates the certificate authority on this computer.
set -eu
umask 022
here=$(cd "$(dirname "$0")" && pwd)
user=${SUDO_USER:?run it through mirilla setup}
etc=/etc/mirilla
mkdir -p "$etc" /usr/local/lib/mirilla
install -m 755 "$here/ca-sign" /usr/local/lib/mirilla/ca-sign
# A replaced board or a reset chip leaves an authority that can no longer be opened.
lost=
if [ -e "$etc/ca.cred" ] && ! systemd-creds decrypt --name=ca "$etc/ca.cred" - >/dev/null 2>&1; then lost=1; fi
if [ ! -e "$etc/ca.cred" ] || [ -n "$lost" ]; then
    work=$(mktemp -d /dev/shm/mirilla.XXXXXX)  # memory only: the open key never touches the disk
    trap 'rm -rf "$work" "$etc/ca.cred.new"' EXIT
    trap 'exit 1' HUP INT TERM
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
sed "s/@USER@/$user/" "$here/mirilla-ca.socket" > /etc/systemd/system/mirilla-ca.socket
install -m 644 "$here/mirilla-ca@.service" /etc/systemd/system/mirilla-ca@.service
systemctl daemon-reload
systemctl enable mirilla-ca.socket
systemctl restart mirilla-ca.socket
case " $(id -nG "$user") " in
    *" docker "*) echo "mirilla: warning: $user is in the docker group: any program of that user is root on this" \
        "computer and could copy the authority, though it would still only get the read-only questions" >&2 ;;
esac
