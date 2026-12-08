# Azure connector fixtures (GENERATED)

Recorded-style responses, shaped like the documented Azure REST API
responses. Every certificate in them was **generated** for these tests with
OpenSSL on 2026-12-08; the private keys were discarded. Nothing here was
captured from a real tenant, and all ids, names and hosts are invented.

* `appgw-list.json`: ARM `GET /subscriptions/{id}/providers/Microsoft.Network/applicationGateways?api-version=2024-05-01`
  for one WAF_v2 gateway `agw-edge`:
  * `sslCertificates/uploaded-www`: `publicCertData` is a real base64 DER
    PKCS#7 (certs-only SignedData) bag holding the leaf `CN=www.example.com`
    (ECDSA P-256, signed SHA256withRSA, not after 2028-01-09) and its root
    `CN=QuantaWatch Fixture Root CA (generated)` (RSA-3072, self-signed
    SHA256withRSA, not after 2046-12-03). Made with
    `openssl crl2pkcs7 -nocrl -certfile www.crt -certfile root.crt -outform DER`.
  * `sslCertificates/kv-api`: a `keyVaultSecretId` (versionless) in vault
    `kv-edge`, whose certificate is `keyvault-certificate.json`.
  * `sslCertificates/kv-legacy`: a `keyVaultSecretId` in vault `kv-locked`
    that the tests answer with 403, to show the per-certificate
    "not readable" outcome.
  * `trustedRootCertificates/backend-root`: `data` is the DER of the fixture
    root above (base64).
  * `trustedClientCertificates/legacy-client-ca`: `data` is the DER of a
    self-signed RSA-1024 / SHA1withRSA CA `CN=Legacy Client CA (generated)`
    (not after 2036-12-05), referenced by the `mtls` SSL profile.
  * four HTTP listeners (three HTTPS, one HTTP).
* `keyvault-certificate.json`: Key Vault data plane
  `GET {vault}/certificates/api-cert?api-version=7.4`: `cer` is the DER of a
  self-signed ECDSA P-384 / SHA384withECDSA certificate `CN=api.example.com`
  (not after 2027-12-08); `policy.key_props` states `EC` / `P-384`.

SHA-256 fingerprints: `www.example.com`
`bf02e67800318d1e8b25b59a8d434a6b2634b7066a36fb7451983a9d71211da2`,
`api.example.com`
`58071500be9060b3b9dd88ade4fdf16ac63e74bd196c0992805a6487fc5095a3`,
legacy client CA
`d8ce83b7e0b0958e0eb3d2d092e6bc1228db0d5353586583a6225163cadd459e`.
