# Releases: reproducible builds and signed artifacts

QuantaWatch releases are **reproducible** and **signed twice** — with Sigstore
(what most consumers verify) and with QuantaWatch's own post-quantum signature
(ML-DSA-65, the scheme the product is built on). You do not have to trust the
release pipeline; you can check the math.

## Verifying a release

Every release attaches `SHA256SUMS` (the digest of each binary) plus signatures.

### 1. Check the binaries against the checksums

```bash
sha256sum -c SHA256SUMS
```

### 2. Verify the checksums are authentic

**Post-quantum (ML-DSA-65)** — using the same `qw` CLI the release ships:

```bash
qw verify-file SHA256SUMS \
  --signature SHA256SUMS.sig \
  --public-key docs/release-signing-key.pub
```

The public key `docs/release-signing-key.pub` is committed in this repository
and is the trust anchor: it does not change between releases.

**Sigstore (keyless)** — verifies the checksums were signed by this repo's
release workflow, no key distribution required:

```bash
cosign verify-blob SHA256SUMS \
  --signature SHA256SUMS.cosign.sig \
  --certificate SHA256SUMS.cosign.pem \
  --certificate-identity-regexp 'https://github.com/dyber-pqc/QuantaWatch/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 3. Verify a container image

```bash
cosign verify ghcr.io/dyber-pqc/quantawatch:<tag> \
  --certificate-identity-regexp 'https://github.com/dyber-pqc/QuantaWatch/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Images and the checksums also carry [SLSA build provenance](https://slsa.dev)
(`actions/attest-build-provenance`), verifiable with `gh attestation verify`.

## Reproducing a build

Releases are built with a **pinned toolchain** (`rust-toolchain.toml`), a
**committed `Cargo.lock`** (`--locked`), and a stripped, single-codegen-unit
release profile — so the same source produces the same binary. Rebuild in the
pinned container and compare:

```bash
git checkout v<version>
docker run --rm -v "$PWD:/src" -w /src rust:1.93-bookworm \
  cargo build --release --locked -p qw-gateway -p qw-cli
sha256sum target/release/quantawatch target/release/qw
# Compare against SHA256SUMS from the release.
```

Reproducibility is validated by building in the pinned environment; a native
build on a different OS/linker may differ in platform-specific bytes.

## Maintainer: one-time signing-key setup

The post-quantum release key is a 32-byte seed. **Generate it yourself and never
share it** — QuantaWatch keys are derived deterministically from the seed.

```bash
# 1. Generate a seed and store it as the GitHub Actions secret QW_RELEASE_SEED
openssl rand -hex 32          # -> paste into repo Settings > Secrets > QW_RELEASE_SEED

# 2. Derive the PUBLIC key and commit it as the trust anchor
export QW_RELEASE_SEED=<the same hex seed>
qw sign README.md --seed-env QW_RELEASE_SEED --pubkey-out docs/release-signing-key.pub
git add docs/release-signing-key.pub && git commit -m "chore: publish release signing key"
```

If `QW_RELEASE_SEED` is not set, the release still publishes with the Sigstore
signature; the post-quantum signature is skipped with a warning.

## Windows desktop: MSI installer + Authenticode signing

Tagging a release also builds the native desktop app (`quantawatch-desktop.exe`)
on the Windows runner and packages it two ways:

- **MSI** (`quantawatch-desktop.msi`) via `cargo-wix` + WiX v3 — see
  `crates/qw-desktop/wix/main.wxs`. Best for managed / silent deployment.
- **setup.exe** (`quantawatch-desktop-setup.exe`) via Inno Setup — see
  `crates/qw-desktop/installer/quantawatch-desktop.iss`. A friendly interactive
  installer for individual users.

The exe and both installers are attached to the release and covered by
`SHA256SUMS` + the post-quantum signature like every other artifact.

Build either installer yourself (with the respective tool installed):

```bash
cargo build --release -p qw-desktop
cargo wix --package qw-desktop --no-build                       # MSI
iscc crates\qw-desktop\installer\quantawatch-desktop.iss        # setup.exe
```

Authenticode code-signing is applied when SSL.com eSigner is configured, and
skipped (with a warning) otherwise — an unsigned exe + MSI still ship.

**Maintainer: one-time eSigner setup.** SSL.com **EV** code-signing keys live on
a cloud HSM and can't be exported as a `.pfx`, so signing goes through SSL.com's
**eSigner** cloud service (the `sslcom/esigner-codesign` action). **The
certificate is yours to obtain and safeguard — it is never generated in CI.**
From your SSL.com account, enable eSigner on the certificate and note the
credential ID, then set the TOTP/OTP secret up for automated signing. Store four
GitHub Actions secrets (repo Settings → Secrets):

| Secret | Where it comes from |
|--------|---------------------|
| `ES_USERNAME` | your SSL.com account username |
| `ES_PASSWORD` | your SSL.com account password |
| `ES_CREDENTIAL_ID` | the eSigner credential/certificate ID |
| `ES_TOTP_SECRET` | the eSigner automated-signing TOTP secret (base32) |

The pipeline signs the desktop exe (before packaging) and both installers via
eSigner (`environment_name: PROD`, SHA-256, timestamped). No key material touches
the runner. The MSI's `UpgradeCode` is fixed, so new versions upgrade in place.
Only `ES_USERNAME` gates the steps; all four are required for signing to succeed.
Each release run's summary lists the Authenticode status of every Windows
artifact. If the eSigner step logs `Invalid credentialID parameter`, the
`ES_CREDENTIAL_ID` secret is not the credential ID shown for the certificate in
the SSL.com dashboard (Orders -> certificate -> *Signing Credentials*): copy that
value into the secret and re-run the release. If the order has no *Signing
Credentials* and still offers **activate eSigner cloud signing**, eSigner was
never enrolled (for example, the certificate was issued onto a YubiKey, which CI
cannot use): activate it, then store the new credential ID and TOTP secret. If
activation fails with *"Reissue refused: the reference certificate is revoked"*,
SSL.com support has to enroll eSigner against the order's valid certificate.

Locally (with WiX installed) you can build the MSI without CI:

```bash
cargo install cargo-wix
cargo build --release -p qw-desktop
cargo wix --package qw-desktop --no-build
```

## Verifying a hardware-rooted (TPM 2.0) CBOM attestation

With `attestation.provider: tpm2` the gateway binds every CBOM quote to the
machine's TPM: the ML-DSA-65 signature covers the quote payload, and the TPM
signs a `TPM2_Quote` of PCRs 0-7 whose nonce is the SHA-256 of that payload.
Verify both, offline, with the published CLI:

```bash
curl -s https://<gateway>:9091/api/cbom > cbom.json
qw verify-attestation cbom.json --fingerprint <identity.fingerprint>
```

The CBOM carries the public key that signed it, so a signature check alone
proves only that the document is unmodified and self-consistent. Pin the
gateway's key with `--fingerprint` (`identity.fingerprint` from
`GET /api/config`, obtained over a channel you trust) or `--public-key`
(`keys/gateway_public.key`); a CBOM signed by any other key then fails.
Without a pin, and without hardware evidence, the verifier says
"VERIFIED (integrity only)". `qw verify-evidence` takes the same two flags.

The verifier checks the ML-DSA-65 signature, that the CBOM is unmodified, that
the TPM quote is a genuine `TPMS_ATTEST` from a restricted, TPM-resident ECDSA
P-256 attestation key (AK) that is a primary key of the stated hierarchy, that
its nonce matches this exact quote, that the PCR values match the quoted
digest, and that the AK is the one named in the ML-DSA-signed measurements
(so the hardware quote cannot be stripped or swapped for another TPM's). The
AK lives in the endorsement hierarchy, so it is stable across reboots: record
the printed **TPM AK fingerprint** once and compare it on every later
verification, or certify it once as described next.

### Certifying the AK against the TPM's EK certificate

A pinned fingerprint only says "the same TPM as last time". To establish that
the AK is in a **genuine TPM from a known vendor**, enroll it once:

```bash
qw tpm-enroll --gateway https://<gateway>:9091 --ek-roots ./tpm-vendor-cas/ \
  -o tpm-enrollment.json          # admin API token: --token or QW_API_TOKEN
qw verify-attestation cbom.json --enrollment tpm-enrollment.json
```

`tpm-enroll` does two things:

1. **Checks the EK certificate.** It reads the TPM manufacturer's EK
   certificate from TPM NV, verifies its chain to a root CA in `--ek-roots`,
   and checks that the certified key is the EK this TPM derives.
2. **Runs credential activation.** It encrypts a random secret to that EK,
   bound to the AK's name (`TPM2_MakeCredential`). Only a TPM that holds both
   keys can recover it (`TPM2_ActivateCredential`).

The record it writes holds the AK fingerprint and the verified EK certificate
details. With `--enrollment`, verification fails unless the quote came from
that AK. `--device <spec>` enrolls a local TPM directly, without a gateway.

- **Vendor CAs.** QuantaWatch does not bundle TPM vendor CAs; you decide what
  to trust. `--ek-roots` takes a file or a directory of DER or PEM
  certificates. Self-signed ones are trust anchors and the rest are
  intermediates. The extracted `RootCA` and `IntermediateCA` folders of
  Microsoft's `TrustedTpm.cab` work as-is, and `qw tpm-ca import` builds such
  a directory for you (below).
- **Importing Microsoft's TPM root package.** Microsoft publishes the TPM
  vendor roots and intermediates it trusts as `TrustedTpm.cab`, downloadable
  from <https://go.microsoft.com/fwlink/?linkid=2097925>. QuantaWatch does not
  redistribute it. Download it yourself, check its Authenticode signature
  (Windows: `Get-AuthenticodeSignature .\TrustedTpm.cab` must say `Valid`,
  signed by Microsoft; `qw tpm-ca import` reads the cabinet but does **not**
  check that signature), then:

  ```bash
  qw tpm-ca import TrustedTpm.cab -o ./tpm-vendor-cas/   # --verbose, --json
  qw tpm-enroll --gateway https://<gateway>:9091 --ek-roots ./tpm-vendor-cas/ ...
  ```

  The importer reads the cabinet itself (MS-CAB with MSZIP or no compression,
  which is what `TrustedTpm.cab` uses; LZX / Quantum cabinets are refused with
  a hint to extract them with `expand` or `cabextract` and import the
  directory). It also takes a directory (an already extracted cabinet), or a
  single `.crt` / `.cer` / `.der` / `.pem` / `.p7b` file (`--vendor` names its
  folder). Every certificate is parsed; it is filed by the vendor folder it
  came from as `<vendor>/RootCA/` (self-signed, signature verified) or
  `<vendor>/IntermediateCA/`, deduplicated by SHA-256, and counted per vendor
  (roots, intermediates, expired, skipped non-certificate files). Existing
  files in the output directory are never deleted or overwritten, so
  re-running it after a newer package only adds certificates. The bundle is
  then loaded the same way `--ek-roots` loads it, as a final check.
- **Firmware TPMs.** Intel PTT and AMD fTPM often keep no EK certificate in
  NV; Windows downloads it from the vendor. Export it on the machine (as
  administrator: `Get-TpmEndorsementKeyInfo`) and pass `--ek-cert <file>`.
- **Windows.** TPM Base Services blocks `TPM2_ActivateCredential` for ordinary
  accounts (`0x80280400`). Run the gateway elevated or as a service under
  LocalSystem when enrolling.
- **Supported EKs.** The low-range RSA 2048 and ECC P-256 EKs (TCG templates
  L-1 / L-2) and the high-range templates H-1 to H-4, H-6 and H-7 (RSA 2048 /
  3072 / 4096, ECC P-256 / P-384 / P-521) are supported. Pick one with
  `--ek-kind` (e.g. `ecc-p384-h3`).
- **SM2 EK (H-5).** `--ek-kind sm2-p256-h5` uses the high-range SM2 P-256
  template of the TCG EK Credential Profile 2.6 (rev. 25, Table 8: SM3-256
  name algorithm, SM4-128-CFB symmetric, curve TPM_ECC_SM2_P256, PolicyB SM3),
  EK certificate NV index `0x01C0001A`, template NV index `0x01C0001B`, and
  Policy Index I-4 (`0x01C07F04`) for the PolicyC branch. Credential activation
  uses SM2 ECDH with SM3 KDFs and SM4-CFB. The template bytes, the SM3 policy
  digests and the MakeCredential / ActivateCredential round trip are checked
  against the spec values in unit tests, but **H-5 has not been run against a
  TPM**: the TPM simulator used in CI (swtpm / libtpms) has no SM3 or SM4, and
  so cannot create it. Treat it as untested end to end. EK chains signed with
  SM2 (as Chinese-market TPM vendors issue them) cannot be verified yet, so
  for now an H-5 EK certificate only anchors if its CA chain uses RSA or ECDSA
  signatures.
- **PCR reference values.** `tpm-enroll` records a PCR 0-7 baseline from a
  fresh quote. `verify-attestation --enrollment` fails on drift unless you pass
  `--allow-pcr-drift`; `--pcr-policy policy.json` lists acceptable digests per
  PCR (`{"pcrs": {"0": ["<hex>", "<hex>"], "7": "<hex>"}}`) and a mismatch
  always fails.

### AWS Nitro Enclaves, AMD SEV-SNP and Intel TDX

With `attestation.provider: nitro`, `sev-snp` or `tdx`, the quote carries a
Nitro attestation document, an SEV-SNP report or a TDX DCAP quote whose nonce /
`REPORT_DATA` is the SHA-256 of the quote payload. `qw verify-attestation`
checks it offline against the pinned AWS Nitro Enclaves root G1, AMD ARK
(Milan, Genoa, Turin) or Intel SGX Provisioning Certification Root CA. For
SEV-SNP, set `attestation.sev_vcek` on the gateway so the VCEK travels with the
report, or pass `--sev-vcek` (and `--sev-chain` for a VLEK). TDX quotes carry
their own PCK chain.

Revocation and TCB status need collateral, from files or (opt-in) fetched:

- **Intel TDX.** `--tdx-collateral DIR|FILE` (repeatable) takes the Intel PCS
  v4 TCB Info for the platform's FMSPC, the TD QE Identity, the TCB signing
  chain (the `TCB-Info-Issuer-Chain` header), the PCK CRL (`platform` or
  `processor`) and the Intel SGX Root CA CRL; `--fetch-tdx-collateral` fetches
  them from `api.trustedservices.intel.com` and
  `certificates.trustedservices.intel.com` instead. The verifier checks the
  TCB Info and QE Identity signatures against the TCB signing certificate and
  the pinned root, the CRL signatures and issuers, and that nothing is past
  its `nextUpdate`; then it matches the PCK certificate's SGX TCB components
  and PCESVN, TEE_TCB_SVN and the TDX module identity, and the QE's ISVSVN to
  Intel's TCB levels, like Intel's QVL. The report shows the TCB status
  (`UpToDate`, `SWHardeningNeeded`, `ConfigurationNeeded`,
  `ConfigurationAndSWHardeningNeeded`, `OutOfDate`,
  `OutOfDateConfigurationNeeded`, `Revoked`), the advisory IDs and the
  collateral dates. Only `UpToDate` passes by default; widen with
  `--tdx-accept-tcb UpToDate,SWHardeningNeeded`. `Revoked`, a revoked PCK or
  PCK CA, and stale collateral always fail (stale: unless
  `--allow-stale-collateral`). Without collateral the status is reported as
  `not_evaluated`; `--tdx-require-collateral` makes that a failure.
- **AMD SEV-SNP.** `--sev-crl FILE` (repeatable) takes the AMD KDS CRL
  (`https://kdsintf.amd.com/vcek/v1/{Milan|Genoa|Turin}/crl`); its signature by
  the pinned ARK and its freshness are checked, then the ASK (and VCEK) serial.
  `--fetch-vcek` fetches the chip's VCEK from AMD KDS when none is supplied
  (Turin uses the 8-byte hardware ID and adds `fmcSPL`) and the CRL when no
  `--sev-crl` is given. Without a CRL revocation is reported as not checked;
  `--sev-require-crl` makes that a failure. The reported TCB (SPLs) is shown
  but not judged.
- Fetched documents are cached (`--tee-cache`, default the OS user cache
  directory) until a day before their `nextUpdate`.
- On the gateway, `attestation.sev_crl` / `sev_fetch_vcek` and
  `attestation.tdx_collateral` / `tdx_fetch_collateral` /
  `tdx_accepted_tcb_statuses` do the same at startup (fetching is ignored when
  `air_gapped` is set). The gateway verifies its own evidence with them, falls
  back to software attestation if that fails, ships the CRLs and collateral
  with every quote (verifiers check them independently), and refreshes fetched
  documents while it runs.

Every verdict lists what it did not evaluate: SEV-SNP TCB levels (no minimum
SPLs are enforced), a minimum Intel `tcbEvaluationDataNumber`, `TEE_TCB_SVN2`
on TD 1.5 quotes, and multi-package platform PCK extensions. None of this has
run on real TEE hardware yet: the Intel and AMD collateral tests use real
documents fetched from Intel PCS and AMD KDS (`crates/qw-tee/testdata`), and
the quote / report paths use generated certificate chains.

## Maintainer: crates.io and npm publishing

The release workflow publishes the library crates plus the `qw` verifier CLI to
crates.io (`cargo install qw-cli`), and the TypeScript SDK to npm, when these
repository secrets exist; without them the jobs skip with a warning. Versions
that are already published are skipped, so re-running a tag is safe.

| Secret | How to get it |
|--------|---------------|
| `CARGO_REGISTRY_TOKEN` | crates.io → Account Settings → API Tokens, scopes `publish-new` + `publish-update`. After the first release you can switch to crates.io Trusted Publishing for this workflow and delete the token. |
| `NPM_TOKEN` | npmjs.com: create the `quantawatch` organization (the SDK is `@quantawatch/sdk`), then an automation / granular token with publish rights to it. Releases publish with npm provenance. |

`qw-gateway` and `qw-desktop` are `publish = false`: they ship as signed
binaries, installers and container images, not as libraries. Check that every
other crate still packages with:

```bash
cargo publish --workspace --dry-run
```
