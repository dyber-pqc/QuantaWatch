# JKS / JCEKS fixtures (SYNTHETIC)

These keystores were **not** written by `keytool`: no JDK was available when
they were made. They are assembled byte by byte by
[`gen_java_keystores.py`](gen_java_keystores.py) from the published formats,
with tools that share no code with the Rust scanner:

| Step | Tool |
|---|---|
| RSA-2048, EC P-256, Ed25519 and P-384 (trusted CA) keys | `openssl genpkey` (OpenSSL 4.1.0) |
| Self-signed certificates, 10-year validity | `openssl req -x509` |
| Unencrypted PKCS#8 DER | `openssl pkcs8 -topk8 -nocrypt -outform DER` |
| JKS key protection (`sun.security.provider.KeyProtector`, OID 1.3.6.1.4.1.42.2.17.1.1) | Python `hashlib.sha1` |
| JCEKS key protection (`PBEWithMD5AndTripleDES`, OID 1.3.6.1.4.1.42.2.19.1): key/IV derivation | Python `hashlib.md5` |
| JCEKS DES-EDE3-CBC encryption, PKCS#5 padding | `openssl enc -des-ede3-cbc -K .. -iv ..` |
| Store integrity digest, SHA-1(UTF-16BE(password) \|\| "Mighty Aphrodite" \|\| file) | Python `hashlib.sha1` |

Password for both stores and every key entry: `qw-fixture-Passw0rd`.
Every key is a throwaway generated for these tests and protects nothing.

| File | Entries | SHA-256 |
|---|---|---|
| `synthetic.jks` | `rsa-key`, `ec-key`, `ed25519-key` (JKS-protected, each with its certificate), `trusted-ca` (trusted certificate) | `f81d73a52522a14a8d6f3750fb2ae23d034ca407d9a179af164bf59656440811` |
| `synthetic.jceks` | `rsa-key` (PBEWithMD5AndTripleDES, 2 048 iterations; current JDKs default to 200 000, which only makes the debug-build tests slower), `ec-key` (PBEWithMD5AndTripleDES, 20 iterations, equal salt halves to exercise the salt-half reversal), `ed25519-key` (JKS-protected inside a JCEKS store), `trusted-ca` | `759ab49da0d4756fff51c10aec62a02568a55b37be985896778e5c274e9e019a` |

Regenerate (keys are random, so the hashes above change):

```sh
python gen_java_keystores.py .          # OPENSSL=/path/to/openssl to override
```

Used by `crates/qw-scanner/src/scanners/keystore/tests.rs`
(`jks_fixture_decrypts_with_configured_password`,
`jceks_fixture_decrypts_pbe_md5_tdes_and_jks_protected_keys`,
`jks_without_or_with_wrong_password_keeps_todays_inventory`,
`jks_check_digest_mismatch_is_detected`,
`scanner_reads_keystore_passwords_from_files_and_env`).

A keytool-made store would differ only in incidental bytes (real entry
timestamps, random salts, the JDK's choice of encoding for the key-protector
AlgorithmIdentifier parameters); the parser accepts both an absent and a NULL
parameter for the JKS protector.
