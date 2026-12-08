# Real TPM vendor CA certificates

Public CA certificates, unmodified, used to test signature algorithms that
the synthetic fixtures in `../tpm-ca` don't cover. They're published by
STMicroelectronics and redistributed in Microsoft's `TrustedTpm.cab`
(`STMicro\IntermediateCA`). They're test inputs only: a test passing on them
doesn't make them a trust anchor for anything.

| File | Subject | Key / signature |
|------|---------|-----------------|
| `stsafe-ecc-root-ca-02.der` | C=CH, O=STMicroelectronics NV, CN=STSAFE ECC Root CA 02 (self-signed) | ECC P-521, ecdsa-with-SHA512 |
| `stsafe-tpm-ecc-intermediate-ca-10.der` | CN=STSAFE TPM ECC Intermediate CA 10, issued by STSAFE ECC Root CA 02 | ECC P-384, ecdsa-with-SHA384 (signed by the P-521 root) |
