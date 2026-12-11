#!/bin/sh
# Rebuild the prebuilt harness binaries in ../prebuilt (run from this
# directory, on Linux with Rust 1.93.0, as CI does).
set -eu
for t in x86_64 aarch64; do
  cargo build --release --target "$t-unknown-uefi"
  cp "target/$t-unknown-uefi/release/qw-harness.efi" "../prebuilt/qw-harness-$t.efi"
done
