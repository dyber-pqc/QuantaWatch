# qw-emu

Firmware emulation for [QuantaWatch](https://quantawatch.app): run what a
firmware image carries on an emulated product chosen from where the image
comes from, and measure what the running firmware does with cryptography.

| The image is                        | Emulated product | What runs and what is measured |
|-------------------------------------|------------------|--------------------------------|
| UEFI platform firmware, x86-64      | `uefi-x86_64` (Q35, SMM, EDK II) | **Secure Boot twin**: the image's own PK / KEK / db / dbx enrolled; unsigned and untrusted controls, RSA-2048/3072/4096, ECDSA P-256/P-384, ML-DSA-65, LMS and XMSS probes, and your candidate images submitted to the firmware's image verifier. **Driver emulation**: the image's DXE drivers run one by one under a watchdog while the protocols they look up and install are recorded (hashing, PKCS#7, image verification, TLS, RNG, TPM). |
| UEFI platform firmware, AArch64     | `uefi-aarch64` (virt, EDK II) | The same, on QuantaVirt QEMU's Secure Boot AArch64 EDK II build. |
| Embedded-Linux root file system (SquashFS, cpio) | `linux-x86_64` / `linux-aarch64` (q35 / virt), `linux-mips` / `linux-mipsel` / `linux-mips64` / `linux-mips64el` (Malta) | The device's own init boots on a QuantaWatch kernel; its listening services are forwarded out of the emulator and measured with QuantaWatch's TLS and SSH scanners. 32-bit x86 and ARM user space run through the kernels' compat layers; MIPS devices run on the kernel for their word size and byte order. |

Products run on **QuantaVirt QEMU**, Dyber's QEMU build
(<https://github.com/dyber-pqc/qemu>, installed under `/opt/quantavirt/qemu`).
The emulation kernels are built from kernel.org LTS sources by
`kernel/build.sh` and released with QuantaWatch as
`quantawatch-emu-kernel-<arch>`.

```sh
qw emulate firmware.cap --plan          # which products, without running
qw emulate firmware.cap --candidate shimx64.efi -o report.json
qw emulate device-rootfs.sqfs --kernel quantawatch-emu-kernel-aarch64
qw emulate openwrt-malta-be-rootfs-squashfs.img --kernel quantawatch-emu-kernel-mips
```

The platform and the services around a driver are EDK II's, the code most
vendor firmware is built from; the keys, drivers and devices are the image's.
When the image has its own security driver (SecurityStubDxe, with the
vendor's image verification library), the Secure Boot twin also loads it
and asks it about every control and probe, reported as `imageVerifier`
beside the twin's own verdicts. `--verifier-from <bios>` takes it from
another image (for a key store), `--no-image-verifier` skips it.
Reports say which emulator ran them. The UEFI probe harness
(`harness/`, a `no_std` Rust UEFI application) is shipped prebuilt and is
rebuilt bit for bit in CI.

Licensed under Apache-2.0.
