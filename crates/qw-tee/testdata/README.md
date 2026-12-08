# qw-tee test fixtures

Real Intel PCS and AMD KDS documents, fetched once on 2026-12-08 (UTC) and
committed byte-for-byte as served, so the tests can check real signatures and
real TCB data without touching the network. They are used by
`src/tests_collateral.rs`; the tests evaluate them at a fixed time
(2026-12-09T00:00:00Z) and check that they turn stale after their
`nextUpdate`.

Nothing here came from TEE hardware: there is no real TDX quote or SEV-SNP
report in this directory. The full quote / report pipeline (PCK chain, QE
report, TCB level matching, revocation) is exercised with the generated test
PKI in `src/testpki.rs`; these fixtures cover the parts that can be checked on
real data alone: Intel's signatures over TCB Info and QE Identity, the CRL
signatures and issuers, the TCB level matching against Intel's real levels,
and the AMD KDS CRLs against the pinned ARKs.

`.gitattributes` keeps git from normalizing them.

## Intel PCS (`intel-pcs/`)

| File | Source | SHA-256 |
| --- | --- | --- |
| `tdx_tcb_info_00806F050000.json` | `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806F050000` (response body) | `174aaf6114f0a3ba40b65f9a1d2194e9d1174ee32ecc0ef842b70ae575a52024` |
| `tdx_qe_identity.json` | `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity` (response body) | `f2c195e0a1bc1f1f0db402448c120e0dde8eb86cd39746abc5b24385ff36fb49` |
| `tcb_signing_chain.pem` | The `TCB-Info-Issuer-Chain` response header of the TCB Info request, URL-decoded (the QE Identity's `SGX-Enclave-Identity-Issuer-Chain` header was identical): Intel SGX TCB Signing, then Intel SGX Root CA | `c550544e4442d9be583a5eddd48df8ba0149ddeef40efd3737ebe0f885dc3711` |
| `pck_crl_platform.pem` | `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform` (response body, PEM) | `fe96fb9ec6c6fa57174d737e62bd0cab5bcf51373a4bbbc6f53585be4425d863` |
| `pck_crl_processor.pem` | `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor` (response body, PEM) | `0f881628f36bf5bd8a91f10bbe8b791023cd7338e46032f6f7f062353262fdc8` |
| `root_ca_crl.der` | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` | `c114be5d5ca7aab2d37817eca55aa8a2353853809904ff3695b31c26bcb7465b` |

What they contain:

* TCB Info: `id` TDX, version 3, FMSPC `00806F050000`, issued
  2026-12-08T07:26:39Z, nextUpdate 2027-01-07T07:26:39Z,
  tcbEvaluationDataNumber 20, 6 platform TCB levels, TDX module identities
  `TDX_03` and `TDX_01`.
* QE Identity: `id` TD_QE, version 2, issued 2026-12-08T06:29:02Z,
  nextUpdate 2027-01-07T06:29:02Z, tcbEvaluationDataNumber 20, one level
  (ISVSVN 4, UpToDate).
* PCK Platform CA CRL: thisUpdate 2026-12-08T06:29:00Z, nextUpdate
  2027-01-07T06:29:00Z, 57 entries.
* PCK Processor CA CRL: thisUpdate 2026-12-08T06:43:48Z, nextUpdate
  2027-01-07T06:43:48Z, 13 entries.
* Intel SGX Root CA CRL: thisUpdate 2026-02-26T13:04:00Z, nextUpdate
  2027-02-26T13:04:00Z, no entries.

## AMD KDS (`amd-kds/`)

| File | Source | SHA-256 |
| --- | --- | --- |
| `Milan.crl` | `https://kdsintf.amd.com/vcek/v1/Milan/crl` | `ed25d4bf564f383b5d26475f59bf4f111d419b3f03cf19c16598146426ba6584` |
| `Genoa.crl` | `https://kdsintf.amd.com/vcek/v1/Genoa/crl` | `a7177c27d88c5288dbfe5a81951e4a3b6210fa8b8c4d1ea1cf49c11884623022` |
| `Turin.crl` | `https://kdsintf.amd.com/vcek/v1/Turin/crl` | `736c359524bab68e257380ff2174f1aa7792aadb561b5959eafbcce9d86356d5` |

All three are DER, signed RSASSA-PSS (SHA-384) by the product's ARK, with
nextUpdate 2027-01-09T01:00:00Z (thisUpdate 2026-11-24). Milan and Turin list
no certificates; Genoa lists one (serial `020001`, an older ASK, not the
`020002` ASK in the pinned Genoa chain).

The pinned Turin chain itself, `../certs/amd_turin_cert_chain.crt`, came from
`https://kdsintf.amd.com/vcek/v1/Turin/cert_chain` on the same day (SHA-256
as served, with CRLF line endings,
`cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85`; as
committed, with LF line endings like the Milan and Genoa chains,
`3bc97ef895aa1be2150b2e9fb12403f131e80c68fbc9683d2ae465220188dbfe`); its
ARK-Turin certificate's DER SHA-256 is
`1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a`.

## Refreshing

Fetch the same URLs again (for the TCB Info, also save the URL-decoded
`TCB-Info-Issuer-Chain` header), replace the files, update the hashes and
dates above, and move the fixed evaluation time in `src/tests_collateral.rs`
(`fixture_at`) to a moment inside the new documents' validity.
