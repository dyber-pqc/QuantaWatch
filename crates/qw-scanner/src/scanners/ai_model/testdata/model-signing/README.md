# Model-signing test fixtures

* `model-key-p256/`, `model-key-p384/`, `model-cert/`: toy models (a small
  safetensors file, a config and a tokenizer) signed with the
  OpenSSF `model_signing` 1.1.1 CLI (`sign key` with P-256 and P-384 keys; `sign
  certificate` with a throwaway P-384 root -> intermediate -> P-256 leaf chain).
  `key-*.pub` are the matching public keys and `ca-root.crt` the root. The
  private keys were discarded.
* `keyless-v1.1.0/`: a Sigstore keyless (Fulcio + Rekor) model signature from
  the sigstore/model-transparency repository (`scripts/tests/v1.1.0-sigstore`,
  Apache-2.0), signed by `stefanb@us.ibm.com` via the issuer
  `https://sigstore.verify.ibm.com/oauth2`; `ignore-me` is excluded when
  verifying. Its certificate carries an SCT from the public-good CT log
  `ctfe.sigstore.dev/2022`, and the bundle has an RFC 3161 timestamp from the
  public-good TSA (`timestamp.sigstore.dev`) besides the Rekor v1 entry, so it
  exercises SCT, timestamp, SET and inclusion-proof checks against the bundled
  public-good trusted root (`../../sigstore-trusted-root.json`, which lists
  the CT logs, the TSA and the Rekor v2 log `log2025-1.rekor.sigstore.dev`).
* `model-cert-crl/`: the `model-cert` statement (same files, same digests)
  re-signed for the revocation tests with a second throwaway chain made with
  OpenSSL 4.1: P-384 root `CN=Test CRL Model Root` (`ca-root.der`) -> P-256
  intermediate -> P-256 leaf (`ml-release@example.com`, serial `0BADC0DE`).
  CRLs from the intermediate (DER): `crl-good.crl` (current until 2126, empty),
  `crl-revoked.crl` (lists the leaf, keyCompromise), `crl-expired.crl`
  (next update 2020-02-01). The private keys were discarded.
* `sigstore-conformance/`: bundle-verify cases copied byte for byte from
  sigstore/sigstore-conformance (`test/assets/bundle-verify`, commit
  `f2d58f3ead91388f017dc08f9e73707de821e3f5`, Apache-2.0), each with its
  upstream `README`, `bundle.sigstore.json` and, where it has one, the
  `trusted_root.json` it is verified against (the Sigstore staging root for
  the Rekor v2 cases; a mock root for `intoto-with-custom-trust-root`).
  `a.txt` is the shared signed artifact. Names ending in `_fail` must fail.
  They cover Rekor v2 `hashedrekord` 0.0.2 entries (message signatures and
  DSSE-over-PAE), checkpoint signed-note parsing and cosignatures, RFC 3161
  timestamps (embedded / non-embedded TSA certificate, expired TSA chain,
  untrusted TSA, wrong data, wrong time, outside the TSA validity), SCTs
  (with a static-CT extension; a wrong CT key), trusted-root validity edges,
  and Rekor v1 `hashedrekord` / `dsse` / `intoto` entries. The tests use the
  conformance harness defaults (identity: the conformance OIDC beacon
  workflow; issuer: `https://token.actions.githubusercontent.com`).

Further negatives (a broken v2 inclusion proof, another leaf index, a v2 body
naming another verifier, a forged checkpoint size, a timestamp over another
signature, CT keys / windows that do not match, a CRL with a bad signature)
are made in the tests by editing copies of these files.

Files here are compared byte for byte; `.gitattributes` keeps git from
rewriting line endings.
