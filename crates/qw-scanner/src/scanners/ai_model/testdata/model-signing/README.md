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
  verifying.

Files here are compared byte for byte; `.gitattributes` keeps git from
rewriting line endings.
