# Zeek `ssl.log` / `x509.log` fixtures

These files are **hand-written** to Zeek's documented log layouts. They were not
captured from a live sensor: every address is from a documentation range
(IPv4 `192.0.2.0/24` and `198.51.100.0/24`, RFC 5737; IPv6 `2001:db8::/32`,
RFC 3849), every host name is under `example.com`, and the certificates
described in `x509*.log` are fictional (the fingerprints are SHA-256 digests of
labels such as `fixture leaf legacy.example.com`, not of real certificates).

They are read by the tests in `crates/qw-gateway/src/connectors/passive_tls.rs`
(`fixture_zeek_*`, `provenance_tags_round_trip_and_old_rows_derive_it`).

## Sources for the layout

- `ssl.log` columns and types: the `SSL::Info` record in
  `scripts/base/protocols/ssl/main.zeek`, plus `cert_chain_fps`,
  `client_cert_chain_fps` and `sni_matches_cert` added by
  `scripts/base/protocols/ssl/files.zeek`
  (<https://docs.zeek.org/en/master/scripts/base/protocols/ssl/main.zeek.html>,
  <https://docs.zeek.org/en/master/logs/ssl.html>).
- `x509.log` columns and types: the `X509::Info` record in
  `scripts/base/files/x509/main.zeek`
  (<https://docs.zeek.org/en/master/scripts/base/files/x509/main.zeek.html>,
  <https://docs.zeek.org/en/master/logs/x509.html>).
- `curve` values: the `SSL::ec_curves` table in
  `scripts/base/protocols/ssl/consts.zeek`, whose `&default` writes a codepoint
  the running Zeek does not know as `unknown-<decimal>` (so a sensor that
  predates the ML-KEM entries writes `unknown-4588` for X25519MLKEM768).
- TSV framing: the ASCII writer's header (`#separator \x09`, `#set_separator`,
  `#empty_field`, `#unset_field`, `#path`, `#open`, `#fields`, `#types`) and
  `#close` trailer; `-` is unset, `(empty)` an empty container, `T`/`F` bools.
- JSON: `LogAscii::use_json=T` output, one object per line with flat dotted
  keys (`id.resp_h`) and epoch-seconds timestamps.

## Files

| File | Layout | What it covers |
|------|--------|----------------|
| `ssl.log`, `x509.log` | TSV, Zeek 4.2+ (fingerprint-keyed, deduplicated `x509.log`; `cert_chain_fps`) | TLS 1.3 + `X25519MLKEM768`; TLS 1.3 + `x25519`; TLS 1.2 ECDHE + `secp256r1` whose chain (`cert_chain_fps`) joins the leaf in `x509.log`; a resumed TLS 1.3 session with `curve` unset; IPv6 + `SecP256r1MLKEM768`; a failed handshake (no version/cipher, skipped) |
| `ssl-json.log`, `x509-json.log` | JSON lines, same Zeek 4.2+ fields | an older sensor's `unknown-4588`; `SecP384r1MLKEM1024`; a resumed TLS 1.2 session without `curve` (key exchange *inferred* from the protocol version); TLS 1.2 RSA key transport (inferred from the cipher suite) with an RSA-3072 leaf joined by fingerprint |
| `ssl-legacy.log`, `x509-legacy.log` | TSV, pre-4.2 (`cert_chain_fuids`, `subject`/`issuer`/`validation_status` in `ssl.log`, `id` in `x509.log`) | TLS 1.2 + `secp384r1`, chain joined on the file id |

Sessions whose group comes from the `curve` column are counted as **measured**;
groups derived from the protocol version, cipher suite or (Suricata) client
offer are counted as **inferred**.

There is no generator: edit the files directly, keeping tabs as the TSV
separator and LF line endings.
