#!/bin/sh
# Runs a fake jailbroken iPhone for the `fake_device` integration test: a real OpenSSH
# sshd in a user namespace, chrooted into <dir>/root, with the iOS layout the device code
# uses (/var/containers/Bundle/Application, /var/mobile/Media, /private/var -> /var) and
# fake `sudo`, `appinst`, `uicache`, `ps`, `sw_vers`, `sysctl` and `fairplayd`. Uploaded
# Mach-O programs run through binfmt_misc in the namespace, which hands them to
# `fake-macho`: it answers the way fairplay-decrypt's credential programs and ipadecrypt's
# helper do (per ipadecrypt's parsing code) and logs the SHA-256 of what it was asked to
# run. Nothing runs on a device and nothing here is Apple code.
#
# Usage: start.sh <dir> <port>   (Linux only; needs unprivileged user namespaces with
# /etc/subuid entries, binfmt_misc in user namespaces (Linux 6.7+), sshd and python3)
# The test writes <dir>/root/fake/state/* before connecting; logins: root and mobile
# (uid 501), passwords in <dir>/root/fake/state/{root,mobile}.password.
set -eu
dir=$(cd "$1" && pwd)
port=$2
here=$(cd "$(dirname "$0")" && pwd)
root="$dir/root"

mkdir -p "$root/fake/bin" "$root/fake/etc" "$root/fake/sbin" "$root/fake/state" \
    "$root/etc" "$root/dev" "$root/proc" "$root/tmp" "$root/usr" \
    "$root/var/empty" "$root/var/root" "$root/var/tmp" "$root/var/mobile/Media" \
    "$root/var/containers/Bundle/Application" "$root/private"
chmod 777 "$root/fake/state"
chmod 1777 "$root/tmp" "$root/var/tmp" "$root/var/mobile/Media" "$root/var/containers/Bundle/Application"
chmod 755 "$root/var/empty"
for link in bin sbin lib lib64; do
    [ -e "$root/$link" ] || ln -s "$(readlink "/$link" || echo "usr/$link")" "$root/$link"
done
[ -e "$root/private/var" ] || ln -s ../var "$root/private/var"
for log in calls.log appinst.log uicache.log; do touch "$root/fake/state/$log"; chmod 666 "$root/fake/state/$log"; done
cp "$here"/bin/* "$root/fake/bin/"
chmod 755 "$root"/fake/bin/*
cp /etc/ld.so.cache "$root/etc/" 2>/dev/null || true
printf 'passwd: files\ngroup: files\nshadow: files\n' > "$root/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n' > "$root/etc/hosts"
printf 'root:x:0:0:root:/var/root:/bin/sh\nmobile:x:501:501:Mobile:/var/mobile:/bin/sh\nsshd:x:22:22:sshd:/var/empty:/bin/false\n' > "$root/etc/passwd"
printf 'root:x:0:\nmobile:x:501:\nsshd:x:22:\n' > "$root/etc/group"
{
    echo "root:$(openssl passwd -6 "$(cat "$root/fake/state/root.password")"):19000:0:99999:7:::"
    echo "mobile:$(openssl passwd -6 "$(cat "$root/fake/state/mobile.password")"):19000:0:99999:7:::"
    echo "sshd:!:19000::::::"
} > "$root/etc/shadow"
[ -f "$root/fake/etc/host_key" ] || ssh-keygen -q -t ed25519 -N '' -f "$root/fake/etc/host_key"
cat > "$root/fake/etc/sshd_config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey /fake/etc/host_key
PidFile none
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin yes
PubkeyAuthentication yes
AuthorizedKeysFile /fake/state/authorized_keys
StrictModes no
Subsystem sftp internal-sftp
SetEnv PATH=/fake/bin:/usr/bin:/bin:/usr/sbin:/sbin
EOF
# fairplayd: a script whose file also holds the tables the Arcade search reads. It runs
# as mobile (uid 501), so a mobile login through the fake sudo - which cannot really
# elevate - can still restart it, as a real sudo could.
{
    printf '#!/bin/sh\nwhile :; do sleep 1; done\nexit 0\n'
    cat "$root/fake/state/fairplayd-tables.bin" 2>/dev/null || true
} > "$root/fake/sbin/fairplayd.H2"
cat > "$root/fake/sbin/fairplayd-supervisor" <<'PY'
#!/usr/bin/python3
import os
import subprocess

os.setgid(501)
os.setuid(501)
while True:
    subprocess.run(["/bin/sh", "/fake/sbin/fairplayd.H2"])
PY
chmod 755 "$root/fake/sbin/fairplayd-supervisor"

exec unshare --map-root-user --map-auto --mount --pid --fork --kill-child sh -c '
    set -eu
    root=$1
    mount --rbind /usr "$root/usr"
    mount --rbind /dev "$root/dev"
    mount -t proc proc "$root/proc"
    mount -t binfmt_misc binfmt_misc "$root/proc/sys/fs/binfmt_misc"
    printf ":macho:M::\\xcf\\xfa\\xed\\xfe::/fake/bin/fake-macho:" > "$root/proc/sys/fs/binfmt_misc/register"
    mkdir -p "$root/var/mobile/Media/ipadecrypt/helpers" "$root/var/mobile/Media/ipadecrypt/staging"
    # Both logins write the Media tree, as on a device where mobile owns it.
    for dir in "$root/var/mobile" "$root/var/mobile/Media" \
        "$root/var/mobile/Media/ipadecrypt" "$root/var/mobile/Media/ipadecrypt/helpers" \
        "$root/var/mobile/Media/ipadecrypt/staging"; do
        chown 501:501 "$dir"
        chmod 777 "$dir"
    done
    exec chroot "$root" /bin/sh -c "
        /fake/sbin/fairplayd-supervisor &
        exec /usr/sbin/sshd -D -e -f /fake/etc/sshd_config
    "
' sh "$root"
