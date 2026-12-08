# Synthetic TPM vendor CA fixtures

**Everything in this directory is synthetic.** None of it comes from
Microsoft or from any TPM vendor, and none of it should be trusted for
anything. It exists only to test `qw tpm-ca import` (`qw_tpm::ca_bundle`)
and the MS-CAB reader (`qw_tpm::cab`).

| File | What it is |
|------|------------|
| `synthetic-TrustedTpm.cab` | Cabinet built with Windows `makecab` (MSZIP, 20-byte header reserve like a signed cabinet, several CFDATA blocks). Laid out like Microsoft's `TrustedTpm.cab`: `setup.cmd`, `setup.ps1`, and `<vendor>\RootCA` / `<vendor>\IntermediateCA` folders. |
| `synthetic-TrustedTpm-none.cab` | The same contents, stored without compression. |
| `synthetic-ek-p256.der` | An EK certificate issued by "QW Test Vendor A EK Intermediate CA (synthetic)" for the P-256 key whose private scalar is 32 bytes of `0x09` (the key the unit tests use). |
| `make-synthetic.sh` | Regenerates all three (OpenSSL 3+, Windows `makecab`). The CA private keys are thrown away. |

Contents of both cabinets:

- `QWTestVendorA\RootCA\QW Test Vendor A EK Root CA.crt` (RSA 2048, DER)
- `QWTestVendorA\IntermediateCA\QW Test Vendor A EK Intermediate CA.crt` (RSA 2048, DER)
- `QWTestVendorB\RootCA\QW Test Vendor B ECC Root CA.cer` (ECC P-384, PEM)
- `QWTestVendorB\RootCA\not-a-cert.crt` (not a certificate: must be reported as skipped)
- `QWTestVendorB\IntermediateCA\QW Test Vendor B ECC Intermediate CA.p7b` (ECC P-256 in a PKCS #7 bag)

The real bundle is not committed and must not be: download it from Microsoft
(<https://go.microsoft.com/fwlink/?linkid=2097925>) and import it with
`qw tpm-ca import TrustedTpm.cab`.
