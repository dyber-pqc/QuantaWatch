#!/bin/sh
# Install a QuantaVirt QEMU release package into /opt/quantavirt/qemu, checking
# its published checksum. Usage: install-quantavirt.sh <tag> <package name>
# Needs GH_TOKEN for `gh release download`.
set -eu
tag="$1"; pkg="$2"
sudo apt-get install -y -qq libglib2.0-0t64 libpixman-1-0 libfdt1 zlib1g libzstd1 \
  libseccomp2 libslirp0 librbd1 libtasn1-6 libgmp10 >/dev/null
d="$(mktemp -d)"
gh release download "$tag" -R dyber-pqc/qemu -p "$pkg.tar.xz" -p "$pkg.tar.xz.sha256" -D "$d"
(cd "$d" && sha256sum -c "$pkg.tar.xz.sha256")
sudo mkdir -p /opt/quantavirt/qemu
sudo tar -xJf "$d/$pkg.tar.xz" -C /opt/quantavirt/qemu --strip-components=1
ls /opt/quantavirt/qemu/bin /opt/quantavirt/qemu/share/qemu
/opt/quantavirt/qemu/bin/qemu-system-x86_64 --version
