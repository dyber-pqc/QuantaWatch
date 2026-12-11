#!/bin/sh
# Build a QuantaWatch emulation kernel: kernel.org LTS, tinyconfig plus the
# fragments here. Usage: build.sh <x86_64|aarch64> <output file>
# Needs: build-essential flex bison bc libelf-dev, and for aarch64 on an
# x86-64 host gcc-aarch64-linux-gnu.
set -eu
KVER=6.18.67
KSHA=5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c
arch="$1"; out="$(realpath -m "$2")"
here="$(cd "$(dirname "$0")" && pwd)"
work="${QW_KERNEL_WORK:-$(mktemp -d)}"
case "$arch" in
  x86_64) karch=x86_64; image=arch/x86/boot/bzImage; cross="" ;;
  aarch64) karch=arm64; image=arch/arm64/boot/Image
           if [ "$(uname -m)" = aarch64 ]; then cross=""; else cross=aarch64-linux-gnu-; fi ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
cd "$work"
if [ ! -d "linux-$KVER" ]; then
  curl -fsSLo "linux-$KVER.tar.xz" "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KVER.tar.xz"
  echo "$KSHA  linux-$KVER.tar.xz" | sha256sum -c -
  tar -xf "linux-$KVER.tar.xz"
fi
cd "linux-$KVER"
m() { make -s ARCH="$karch" CROSS_COMPILE="$cross" KBUILD_BUILD_USER=quantawatch \
  KBUILD_BUILD_HOST=quantawatch KBUILD_BUILD_TIMESTAMP="$KVER" "$@"; }
m mrproper
m tinyconfig
scripts/kconfig/merge_config.sh -m .config "$here/common.config" "$here/$arch.config" >/dev/null
m olddefconfig
# Every requested option must have survived dependency resolution.
missing="$(cat "$here/common.config" "$here/$arch.config" | grep '^CONFIG_.*=y' |
  while read -r opt; do grep -qx "$opt" .config || echo "$opt"; done)"
if [ -n "$missing" ]; then
  echo "kernel config incomplete; not enabled:" >&2; echo "$missing" >&2; exit 1
fi
m -j"$(nproc)"
mkdir -p "$(dirname "$out")"
cp "$image" "$out"
echo "built $out ($(wc -c < "$out") bytes, Linux $KVER $arch)"
