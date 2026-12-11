#!/bin/sh
# Rebuild the prebuilt harness binaries (run from this directory).
set -eu
for t in x86_64 aarch64; do
  cargo build --release --target "$t-unknown-uefi"
  cp "target/$t-unknown-uefi/release/qw-harness.efi" "prebuilt/qw-harness-$t.efi"
done
