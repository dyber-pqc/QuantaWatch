# Case study: Lenovo ThinkPad X1 Carbon 12th Gen system firmware 1.51

**Question:** can this laptop's firmware verify a post-quantum signature
today, and if not, what would it take?

**Answer, measured by booting it:** no. The firmware's own Secure Boot
verifier, with Lenovo's own keys enrolled, admits RSA-2048, RSA-3072 and
RSA-4096 signatures and rejects ECDSA, ML-DSA-65, LMS and XMSS. LMS and
XMSS are the stateful hash-based algorithms CNSA 2.0 requires for firmware
signing. Post-quantum Secure Boot on this platform needs a firmware update
that ships a new image verifier, and where that is not offered, new
hardware.

## The image

| | |
|---|---|
| Firmware | ThinkPad X1 Carbon 12th Gen / X1 2-in-1 9th Gen system firmware 1.51 (`com.lenovo.SingleCapThinkPadN3YETXXW.firmware`) |
| Source | Lenovo's release on the LVFS (fwupd.org), a UEFI capsule |
| Capsule (`.cab`) sha256 | `bff885ddc4eebe9c39091f4cf63e6a03757ba921cd11780306002c77fe00443d` |
| `firmware.bin` sha256 | `d32390a2cbc765605f28c7e5bf8b16c5d1393c542c75e173979e1f50645f93c9` |
| Reproduce | [`.github/workflows/case-study.yml`](../../.github/workflows/case-study.yml) downloads the capsule from the LVFS, checks both checksums and runs everything below. The capsule is not stored in this repository. |

## 1. Firmware engine (static)

`qw scan firmware firmware.bin` unpacked 25 regions (35 MB), 33 firmware
volumes and 628 EFI programs (7 of them Authenticode-signed). It found 48
certificates and reported 58 findings, among them:

- the capsule's own signature (RSA-2048 / SHA-256) and the signatures on
  its embedded images (RSA-2048, RSA-3072 and RSA-4096, one of them with
  SHA-1);
- the Secure Boot signature lists: every certificate in PK, KEK, db and
  dbx is RSA;
- build markers of the OpenSSL 1.1.1 line, end of life since 2023-09-11;
- Phoenix's example PK and KEK certificates, with empty public keys, left
  in the image.

## 2. Emulation plan

`qw emulate firmware.bin --plan` chose an x86-64 UEFI platform with 420 DXE
drivers. Lenovo keeps the default Secure Boot keys in Phoenix SecureCore
Technology variable-store records, not in UEFI variables. QuantaWatch reads
those records and takes each record's role from its contents:

| Variable | Contents |
|---|---|
| PK | Lenovo Ltd. PK CA 2012 |
| KEK | Lenovo Ltd. KEK CA 2012; Microsoft Corporation KEK CA 2011; Microsoft Corporation KEK 2K CA 2023 |
| db | ThinkPad Product CA 2012; Lenovo UEFI CA 2014; Microsoft Windows Production PCA 2011; Windows UEFI CA 2023 |
| dbx | 431 SHA-256 hashes; Canonical Ltd. Secure Boot Signing; Debian Secure Boot Signer; Virtual UEFI SubCA |

## 3. Secure Boot twin, with Lenovo's own verifier

The twin is an EDK II platform on QuantaVirt QEMU with Lenovo's PK, KEK,
db and dbx enrolled. Into the twin it loads Lenovo's own `SecurityStubDxe`
(the driver that carries the platform's image verifier) and asks Lenovo's
verifier about every image. EDK II's verifier is asked as well, for
comparison.

| Image | Lenovo's verifier | EDK II's verifier |
|---|---|---|
| Unsigned image | rejected | rejected |
| Signed by a key not in db | rejected | rejected |
| RSA-2048, RSA-3072, RSA-4096 (certificate in db) | **admitted** | admitted |
| ECDSA P-256, P-384 (certificate in db) | rejected | rejected |
| ML-DSA-65 (certificate in db) | **rejected** | rejected |
| LMS (HSS, SHA-256/M32/H5) (certificate in db) | **rejected** | rejected |
| XMSS (SHA2_10_256) (certificate in db) | **rejected** | rejected |
| Ubuntu's shim (Microsoft UEFI CA 2011) | rejected | rejected |
| Ubuntu's GRUB (Canonical) | rejected | rejected |

Two results stand out:

- **No post-quantum algorithm is accepted.** The certificate for each probe
  was enrolled in db, so a rejection means the verifier cannot process the
  algorithm, not that it distrusts the key.
- **Third-party bootloaders are off by default.** Lenovo's default db does
  not hold the Microsoft UEFI CA (the "third-party" CA), so the
  Microsoft-signed shim that Linux distributions boot through is rejected
  until a user enables that CA in setup. Its replacement, Microsoft UEFI CA
  2023, is not in the default db either.

## 4. Driver emulation

All 420 DXE drivers ran one by one under a watchdog (71 boots, 69
minutes): 351 returned, 27 reset the machine and 42 hung. The ones that
hung or reset expect the real chipset. One driver,
`LenovoVariableStoreSmmRuntimeDxe`, changes how the platform judges images.
The twin restarts after it.

These drivers provide or use cryptographic services: `SecurityStubDxe`
(image verification), `Hash2DxeCrypto` (hashing), `RngDxe` (random
numbers), `TpmVendorInfineon` (TPM), `VariableSmmRuntimeDxe` and Lenovo's
variable drivers (authenticated variables), `FmpDxe` (signed capsule
updates, six instances), and the secure camera and TrackPoint drivers.

## What it means

| | |
|---|---|
| Today | Every signature this platform verifies at boot (Secure Boot images, signed capsules) is RSA. |
| CNSA 2.0 | Firmware signing should prefer LMS / XMSS from 2025 and use them exclusively by 2030. This verifier accepts neither. |
| Path | A firmware update with an LMS / XMSS / ML-DSA image verifier, and new PK / KEK / db certificates. If Lenovo does not ship one for this model, PQ Secure Boot means replacing the hardware. QuantaWatch's hardware engine turns that into a date. |

## Limits

- The platform under the drivers is EDK II on QuantaVirt QEMU, not
  Lenovo's board. Lenovo's verifier is Lenovo's code, but drivers that need
  the real chipset hang or reset, and are reported that way.
- The results are for firmware 1.51. Rerun the workflow for a later
  release.
