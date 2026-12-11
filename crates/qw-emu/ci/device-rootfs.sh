#!/bin/sh
# Build a test embedded-Linux device root file system as SquashFS: Alpine
# user space with an HTTPS server (OpenSSL) and an SSH server (Dropbear)
# started from its init, keys generated at build time.
# Usage: device-rootfs.sh <amd64|arm64> <compression> <output.sqfs>
# Needs docker (with binfmt for a foreign platform) and squashfs-tools.
set -eu
plat="$1"; comp="$2"; out="$(realpath -m "$3")"
work="$(mktemp -d)"
docker run --rm --platform "linux/$plat" -v "$work:/out" alpine:3.21 sh -euc '
apk add --no-cache openssl dropbear >/dev/null
mkdir -p /etc/dropbear /etc/device
dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null
dropbearkey -t ecdsa -s 256 -f /etc/dropbear/dropbear_ecdsa_host_key >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=qw-test-device \
  -keyout /etc/device/https.key -out /etc/device/https.crt 2>/dev/null
cat > /etc/inittab <<INIT
::sysinit:/etc/device-rc
::respawn:/bin/sleep 3600
INIT
cat > /etc/device-rc <<RC
#!/bin/sh
dropbear -R -E -p 22 2>/dev/null
openssl s_server -quiet -www -accept 443 -cert /etc/device/https.crt -key /etc/device/https.key >/dev/null 2>&1 &
RC
chmod +x /etc/device-rc
rm -rf /var/cache/apk/*
tar -C / --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./out --exclude=./.dockerenv -cf /out/rootfs.tar .
'
mkdir "$work/root"
tar -C "$work/root" -xf "$work/rootfs.tar" 2>/dev/null || true
mkdir -p "$(dirname "$out")"
mksquashfs "$work/root" "$out" -comp "$comp" -all-root -no-xattrs -noappend -quiet
echo "built $out ($(wc -c < "$out") bytes, $plat, $comp)"
