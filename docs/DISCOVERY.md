# Discovery depth

What QuantaWatch's artifact, keystore and passive scanners read, how deep they
go, and where they stop. Each section names the code and the test fixtures
behind it.

## Container images and filesystems

`qw scan image <tarball|OCI layout|registry ref>` streams every layer of an
image once, applies whiteouts and later-layer overwrites, and inspects only
the files that survive in the final filesystem. `qw scan binary <file|dir>`
runs the same per-file inspector over a directory tree, such as a mounted root
filesystem. Both find crypto libraries and classify each (library, version)
for post-quantum capability and end-of-life status.

Sources, strongest first:

| Source | Files |
|---|---|
| Alpine apk | `lib/apk/db/installed` |
| Debian / Ubuntu dpkg | `var/lib/dpkg/status`, distroless `var/lib/dpkg/status.d/*` |
| RPM (RHEL, UBI, Fedora, CentOS, Amazon Linux, SUSE) | `rpmdb.sqlite`, `Packages`, `Packages.db` under `var/lib/rpm/` or `usr/lib/sysimage/rpm/` |
| npm | `node_modules/**/package.json` (package roots only) |
| Executables and shared objects | ELF / PE / Mach-O version strings, Go build info, .NET metadata, sonames |
| Archives | jar / war / ear (Maven `pom.properties`, OSGi manifest, shaded Bouncy Castle classes), wheels, nupkgs |
| Runtimes | JDK `release`, Python `dist-info`, `.deps.json` / `.runtimeconfig.json` |

### RPM databases

The installed-package list is read in pure Rust, with no librpm, SQLite or
Berkeley DB library, from all three formats rpm has used:

| Format | Used by | How it is read |
|---|---|---|
| SQLite `rpmdb.sqlite` | rpm 4.16+: RHEL / UBI 9, Fedora 33+ | Table-B-tree walk of the `Packages(hnum, blob)` table, following overflow pages |
| Berkeley DB hash `Packages` | RHEL / UBI 7–8, CentOS, Amazon Linux 2 | Value items of every hash page; overflow-page chains (`H_OFFPAGE`) and inline items; either byte order |
| NDB `Packages.db` | openSUSE / SLES 15.3+ | Slot table to length-prefixed blobs (rpm `lib/backend/ndb`) |

Each record is an RPM header blob; NAME, EPOCH, VERSION, RELEASE and ARCH are
taken from it. The file is identified by its content (SQLite magic, Berkeley
DB hash magic, `RpmP`), so a same-named file that is not an rpmdb is ignored.

Packages are mapped to the same components as apk and dpkg packages and go
through the same knowledge base: `openssl-libs`, SUSE `libopenssl3` /
`libopenssl1_1` / `openssl-3`, `compat-openssl1x`, `gnutls` / `libgnutls30`,
`nss` / `mozilla-nss`, `golang` / `go1.x`, `java-*-openjdk*`, `nodejs` /
`nodejsNN`, `python*-cryptography`, `python*-pycryptodome(x)`, `.NET`
runtimes, `bouncycastle`, `liboqs`, `wolfssl`. The FIPS provider packages
(`openssl-fips-provider`, `libopenssl-3-fips-provider`) carry the provider's
own version, not the library's, and are not counted as OpenSSL. Findings carry
`source: rpm-db`, `package`, `package_evr` (`[epoch:]version-release`),
`package_arch` and `rpmdb_format` (`sqlite`, `bdb` or `ndb`).

Limits:

- Only the main SQLite file is read. Pages still in an un-checkpointed
  `rpmdb.sqlite-wal` are not; rpm checkpoints when it closes the database, so
  images normally ship an empty WAL.
- The version compared against end-of-life dates is the upstream version.
  Distributions backport fixes into older upstream lines (RHEL 8 ships
  OpenSSL 1.1.1k with ongoing security updates), so an end-of-life verdict
  means "upstream no longer supports this line", not "unpatched". The full
  `package_evr` is recorded so that the distribution's own advisories can be
  checked.
- Packages the knowledge base does not cover (libgcrypt, nettle, krb5) are
  read but not reported.

Fixtures: `crates/qw-scanner/tests/fixtures/rpmdb/` holds real databases from
`ubi9/ubi-minimal`, `ubi8/ubi-minimal` and `opensuse/leap:15.6`, with the image
digests, SHA-256s, the trimming steps, and package lists produced by a separate
Python reader. The tests require the Rust reader to return exactly those
lists.

### npm `node_modules`

Every `package.json` at the root of an installed package is read for its
`name` and `version`:

- `node_modules/<name>/package.json` and `node_modules/@scope/<name>/package.json`
- nested installs (`node_modules/a/node_modules/b/`)
- workspace packages' own `node_modules` (`packages/web/node_modules/...`)
- pnpm's store (`node_modules/.pnpm/<id>/node_modules/<name>/`)

Manifests deeper inside a package (`node_modules/x/dist/package.json`) are not
package roots and are skipped. The name comes from the manifest, so an aliased
install (`"forge": "npm:node-forge@1"`) is still recognised. Symlinks are not
followed: pnpm's and workspaces' top-level links point into the store or the
workspace, which the walk reaches directly, so each package is counted once.

Only packages in the npm crypto knowledge base (`cryptolib::NPM_LIBS`, also
known to the `package.json` manifest parser) become findings, as `npm:<name>`
components with `source: package.json` and `ecosystem: npm`:

| Package | Classified as |
|---|---|
| `@noble/post-quantum` | PQC available (ML-KEM, ML-DSA, SLH-DSA) |
| `@noble/curves`, `@noble/ed25519`, `@noble/secp256k1`, `node-forge`, `jsonwebtoken`, `node-jose`, `jsrsasign`, `tweetnacl`, `elliptic`, `node-rsa`, `sshpk` | No PQC: public-key use to migrate |
| `jose`, `openpgp`, `@peculiar/webcrypto`, `libsodium-wrappers`, `sodium-native` | PQC support not verified (reported as unknown, not guessed) |
| `@noble/hashes`, `@noble/ciphers`, `bcrypt`, `bcryptjs`, `argon2` | Symmetric only: nothing for a quantum computer to break (informational) |
| `crypto-js` | Discontinued upstream (end-of-life finding) |

Budgets: the scanners' existing limits apply unchanged. A `package.json` is
read only if it is under the per-file limit (`max_file_bytes`) and 4 MiB. The
filesystem walk stops after 200,000 entries, at directory depth 32, and so
counts files inside `node_modules` too. Each image layer is streamed once.

Not covered: Yarn Plug'n'Play (`.yarn/cache/*.zip`, `.pnp.cjs`) and bundled
or minified code with no `package.json`.

## Keys and keystores

`qw scan keystore <file|dir>` (and the scheduled scan of `scanner.keystore.paths`)
inventories keys and certificates at rest: PEM / DER (PKCS#1, PKCS#8, SEC1,
SPKI, X.509), encrypted PKCS#8, PKCS#12 (`.p12` / `.pfx`), Java JKS and JCEKS
keystores and OpenSSH keys. Each key is reported with its algorithm, size or
curve, whether it is encrypted and how, and a fingerprint of its *public* half.

### Keystore passwords

Candidate passwords come only from configuration, and only names and paths are
ever configured:

| Source | Config (`scanner.keystore`) | CLI (`qw scan keystore`) |
|---|---|---|
| Environment variable | `password_env: [NAME, ...]` | `QW_KEYSTORE_PASSWORD` (always), `--keystore-password-env NAME` (repeatable) |
| File, first line (line ending stripped; files over 64 KiB ignored) | `password_files: [PATH, ...]` | `--keystore-password-file PATH` (repeatable) |

There is deliberately no flag that takes the password itself: it would show up
in process listings and shell history. Values are read when the scan starts,
held only for its duration, wiped afterwards, and never logged, stored or put
in a finding. A finding records only *how* a key was opened:
`opened_with: configured_password` plus `password_env: <NAME>` or
`password_file: <PATH>`.

### PKCS#12

Tried with the empty password, then each candidate. Opening with the empty
password is reported as an unencrypted key (`opened_with: empty_password`).
Without a working password the container is reported as encrypted with its
protection scheme, plus any certificates stored outside the encrypted bags.

### JKS and JCEKS

Certificates in a Java keystore are in clear, so every trusted-certificate entry
and every key entry's chain is always inventoried. Private-key entries are
encrypted:

* **JKS** uses Sun's proprietary key protector (OID 1.3.6.1.4.1.42.2.17.1.1): a
  SHA-1 keystream (`d_i = SHA-1(UTF-16BE(password) || d_{i-1})`, seeded with a
  20-byte salt) XORed with the PKCS#8 key, followed by a SHA-1 check digest of
  password and plaintext.
* **JCEKS** uses `PBEWithMD5AndTripleDES` (OID 1.3.6.1.4.1.42.2.19.1): an
  iterated-MD5 derivation of a DES-EDE3 key and IV from an 8-byte salt (with the
  JDK's quirk of reversing the first salt half when both halves are equal),
  then DES-EDE3-CBC with PKCS#5 padding. A JCEKS store may also hold
  JKS-protected keys; the scanner dispatches on each entry's OID.

With a configured password the scanner decrypts each key entry, parses the
resulting PKCS#8 key and records its real algorithm and size: RSA modulus bits,
EC curve, Ed25519 / Ed448 / X25519, ML-DSA / ML-KEM / SLH-DSA, DSA. Those
findings carry `key_source: decrypted`, and `matches_certificate: true|false`
when both the key and its leaf certificate expose a public-key fingerprint. A
password is accepted for an entry only when the JKS check digest matches, or
(JCEKS) the padding is valid and the plaintext parses as PKCS#8. The keystore's
trailing integrity digest, SHA-1(UTF-16BE(password) || "Mighty Aphrodite" ||
file), is checked against the candidates and reported as
`store_integrity: verified` or `not_verified` (no candidate verifies it: a
different store password, or a modified file). JCEKS iteration counts above
the JDK's own cap (5,000,000) are refused, so a hostile file cannot stall a
scan.

Without a password, or with a wrong one, nothing changes from earlier releases:
the key's algorithm is inferred from its leaf certificate
(`key_source: certificate_chain`), or reported as an encrypted key of unknown
type when the entry has no chain. Either way JKS / JCEKS protection is reported
as weak (it is brute-forceable), and the store itself as a legacy format to
convert to PKCS#12 with PBES2.

Not covered: JCEKS secret-key entries are Java-serialized `SealedObject`s; they
are reported as sealed secret keys and parsing stops there (entries after one
are not read).

Fixtures: `crates/qw-scanner/tests/fixtures/keystore/` holds SYNTHETIC JKS and
JCEKS stores built without a JDK by an independent Python + OpenSSL generator;
its README records how, the test password and each file's SHA-256.

## Firmware images

`qw scan firmware <file|dir>` (scanner id `firmware`; `POST /api/scans` with
`targetType: firmware`; scheduled through `scanner.firmware.paths`) reads
UEFI capsules (`.cap`, FMP), SPI flash dumps (`.bin`, `.rom`, `.fd`, Intel
flash descriptor), EFI binaries (`.efi`), U-Boot FIT / device trees (`.itb`,
`.fit`, `.dtb`) and embedded-Linux images (`.img`, gzip / xz / cpio).

The image is searched for structures, each validated against its own header
and size fields before it is trusted:

| Structure | What is reported |
|---|---|
| Firmware volumes (`_FVH`, checksum) | counted |
| GUID-defined sections: LZMA, LZMA + x86 BCJ | unpacked and searched again (depth and size budgets) |
| GUID-defined sections: Tiano, Brotli; `EFI_SECTION_COMPRESSION` (EFI 1.1 / Tiano) | unpacked and searched again; the EFI / Tiano variant is chosen by which output parses as a section chain |
| SquashFS 4.0 (gzip, LZMA, xz, zstd) | every file analysed under its path in the file system |
| `EFI_SIGNATURE_LIST` | certificates, RSA-2048 keys and hash entries; the NV variable name before the data (`PK`, `KEK`, `db`, `dbx`, `*Default`) gives the role, and deleted copies are not treated as trusted |
| PE / EFI images | subsystem, Authenticode `SignedData` (digest, signer, chain) |
| `WIN_CERTIFICATE_UEFI_GUID` | capsule / authenticated-variable PKCS#7 and RSA2048/SHA-256 blocks |
| FDT / FIT | `signature-N` (algorithm, key hint), `hash-N`, `/signature/key-*` verified-boot keys |
| DER / PEM | certificates, SPKI public keys, private keys (fingerprint only) |
| Crypto libraries | the binary scanner's detectors; for EDK II CryptoPkg (no version string) the OpenSSL release line from build markers (`SIPHASH method` / `X448 algorithm` → 1.1.1, provider names → 3.x), marked as inferred |

Certificates are de-duplicated by SHA-256 with every location and role kept.
A test platform key ("DO NOT TRUST" / "DO NOT SHIP", PKfail, CVE-2024-8105)
enrolled as PK, KEK or db is critical; elsewhere in the image it is high.

The host agents send the platform's live `PK`, `KEK`, `db` and `dbx`
variables when they can read them (Windows: `Get-SecureBootUEFI`, elevated;
Linux: efivarfs). The gateway parses them on ingest, stores the summary
(`secureBoot.keys`) instead of the raw data, and the hardware engine uses
the measured facts (`secure_boot.anchor_algorithms`, `secure_boot.test_key`,
`secure_boot.pqc_anchor`, ...) in place of the assumed RSA-2048 chain.

## Passive TLS (Zeek and Suricata)

QuantaWatch reads TLS sessions that a network sensor already logged. It sends
no packets. Logs arrive by upload (`POST /api/assets/passive-tls`) or through a
`passive_tls` connector that tails files and directories. In a directory it
reads `ssl*`, `x509*`, `eve*` and `tls*` files and skips compressed archives.
Sessions are aggregated per server (IP, port and SNI) and become an inventory
row plus findings.

| Sensor | Input | Key-exchange group |
|--------|-------|--------------------|
| Zeek | `ssl.log` and `x509.log`, TSV (with `#fields` / `#types` headers) or JSON (`LogAscii::use_json=T`) | **Measured**: `ssl.log`'s `curve` column holds the group the server selected |
| Suricata | `eve.json` `event_type: tls` | **Inferred**: Suricata does not log the negotiated group |

### What is read from Zeek

- `ssl.log` fields used: `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`,
  `version`, `cipher`, `curve`, `server_name` and `cert_chain_fps`. Older
  sensors write `cert_chain_fuids`, plus `subject` and `issuer` in place of
  `cert_chain_fps`. A session with neither a version nor a cipher (a failed
  handshake) is skipped.
- `x509.log` fields used: `fingerprint` (or `id` on older sensors),
  `certificate.subject`, `certificate.issuer`, `certificate.serial`,
  `certificate.not_valid_after`, `certificate.key_type`,
  `certificate.key_alg`, `certificate.key_length`, `certificate.curve`,
  `certificate.sig_alg` and `basic_constraints.ca`. Client certificates
  (`client_cert = T`) are ignored.
- The server's leaf certificate is the first entry of `cert_chain_fps` (or
  `cert_chain_fuids`). It is joined to `x509.log` whichever log arrives first.
  The watch connector keeps a bounded certificate cache between polls,
  because Zeek logs each certificate only once per caching interval.
- TSV values are unescaped (`\xNN`, which includes separators inside values
  and UTF-8 bytes). `-` means unset and `(empty)` means an empty set.

### Key-exchange groups: measured or inferred

Zeek's `curve` value is mapped to the IANA group names the rest of
QuantaWatch uses:

- Classical names such as `x25519`, `secp256r1`, `secp384r1` and `ffdhe2048`.
- Hybrids: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- Pure ML-KEM: `MLKEM512`, `MLKEM768` and `MLKEM1024`.
- The obsolete `X25519Kyber768Draft00`.
- `unknown-<decimal>`, which a Zeek build older than these groups writes
  (`unknown-4588` is `X25519MLKEM768`).
- Hex and alias spellings (`0x11ec`, `prime256v1`).

These sessions count as **measured**.

When no group is logged, QuantaWatch records what the rest of the session
still proves and counts it as **inferred**:

- A TLS 1.2-or-earlier session was classical, because the hybrid groups exist
  only in TLS 1.3. If the cipher suite shows RSA key transport or DHE, that is
  recorded too.
- A Suricata session whose client offered no PQ group (in the JA3 string) was
  classical.

Anything else counts as *unknown*. For example, a resumed TLS 1.3 session
without a key share, or a Suricata session whose client offered a hybrid.

Each server carries `kx_measured`, `kx_inferred` and `kx_unknown` session
counts. They are stored as asset tags and added up across polls. Rows saved
before these counts existed get them from the group labels. The channel
finding's metadata includes the following fields:

- `kex_evidence`: `measured`, `inferred`, `mixed` or `none`.
- `kx_measured_sessions`, `kx_inferred_sessions` and `kx_unknown_sessions`.

The finding description also states whether the key exchange was measured or
inferred.

Classification is the same for both kinds of evidence. A server is `hybrid` /
`pqc_ready` only when every session with a known group used a PQ group. If
even one session fell back to a classical group, the server is classical.

### Limits

- TLS 1.3 encrypts the certificate, so a passive sensor sees certificates
  only in TLS 1.2-or-earlier sessions.
- Suricata 8 logs only the chosen cipher and the client's offered groups.
  Use Zeek, or an active `qw scan tls`, to measure the group.
- Each ingest has caps on bytes, line length, distinct servers, cached
  certificates and clients per server. Anything past a cap is counted and
  dropped, never buffered.

Fixtures that follow Zeek's documented layouts, with notes on where each came
from, are in `crates/qw-gateway/tests/fixtures/zeek/`.
