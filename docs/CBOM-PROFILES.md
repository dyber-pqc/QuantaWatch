# CBOM profiles, interface records and the validator

QuantaWatch implements the **draft** CBOM profiles of the PKI Consortium CBOM
Profiles Working Group (<https://pkic.org/wg/cbom/>, drafts in
<https://github.com/pkic/cbom>). These are working-group drafts, not an official
PKIC release; QuantaWatch labels every verdict that way.

**Draft followed:** `pkic/cbom` at commit
[`6938d23`](https://github.com/pkic/cbom/tree/6938d230d8ca15eefcb9c30e6ca13ffbf209eb81)
(main, 26 November 2026): the rules files in `docs/methodology/`, the CycloneDX
mapping `docs/methodology/mapping-cyclonedx-spdx.md`, the reference validator
`docs/methodology/validate_cbom.py`, and decisions 0002 (facts in the CBOM,
judgements in policy), 0003 (disclosure states), 0015 (conformance claims), 0022
(the PQC migration family; drafted in PR #63, "Add the PQC migration depth drafts
and decision 0022", merged 4 October 2026) and 0025 (the consolidated baseline of
25 October 2026).

## Profiles

The rules files are vendored **unchanged** (MIT, `crates/qw-cbom/profiles/pkic/LICENSE`)
and evaluated by a Rust port of the WG's reference validator
(`crates/qw-cbom/src/profile.rs`). A test (`tests/wg_reference_validator.rs`)
checks that the port reproduces the WG validator's verdict and every rule row on
the WG's own Keycloak example documents (CycloneDX 2.0 and the 1.7 legacy form).

| `--profile` | rules file | profile id @ version | scope |
|---|---|---|---|
| `baseline` | `pkic/profile-interface-disclosure.rules.json` | `pkic.example.interface-disclosure@0.10` | product / deployment / service / system; implemented, configured, observed |
| `pqc-migration` | `quantawatch/profile-pqc-migration.rules.json` | `quantawatch.pqc-migration@0.8-qw.1` | product **and deployment**; implemented, **configured, observed** |
| `procurement` | `pkic/profile-procurement.rules.json` | `pkic.example.procurement@0.2` | product; implemented |
| `deployment-disclosure` | `pkic/profile-deployment-disclosure.rules.json` | `pkic.example.deployment-disclosure@0.3` | deployment; configured, observed |
| `pkic-pqc-migration` | `pkic/profile-pqc-migration.rules.json` | `pkic.example.pqc-migration@0.8` | product; implemented |
| `pkic-pqc-migration-extended` | `pkic/profile-pqc-migration-extended.rules.json` | `pkic.example.pqc-migration-extended@0.3` | product; implemented |

`pqc-migration` is the one QuantaWatch file. It restates the WG's PQC migration
v0.8 rules, rule ids and vocabularies **verbatim** (a test compares them) and
widens one thing: the WG draft accepts only products at the `implemented` stage
(decision 0025), while an operator's CBOM describes a deployment it observed.
Widening a scope is not a monotonic extension, so the file extends the same base
the WG profile extends (the baseline v0.10) rather than the WG profile itself, and
says so in its `implements` block. Use `pkic-pqc-migration` to hold a vendor's
product record to the WG text exactly.

### Rule ids

Every result names a rule by the tag of the profile that introduced it
(decision 0011): `interface-disclosure#I3`, `pqc-migration#G1.2[key-establishment]`.

| profile | document rules | per-interface rules | group | reference rules |
|---|---|---|---|---|
| `interface-disclosure` (baseline) | P1 interface declared, P2 management interface or stated absence, P3 subject identifier (purl / tag URI), P4 coverage, P5 subject type, P6 one lifecycle stage | I1 protocol, I2 protocolVersion, I3 keyExchange, I4 encryption, I5 authentication, I6 endpointRoles (2+), I7 interfaceType, I8 lifecycleStage, I9 implementationPurl, I10 keyWrapping (storage), I11 defaultState (SHOULD), I12 intrinsicData (MAY), I13 credentialLifetime (MAY), I14 terminatedBy (MAY) | – | R1 SBOM, R2 vulnerability statements, R3 advisories, R4 security contact (products), R5 configuration guidance (where `deployment-defined`), R6 design intent (MAY) |
| `pqc-migration` | P1 a provider identified (SHOULD); overrides I9 to MUST, not withholdable | I1 protocolVersionsSupported, I2 keyExchangeSupported, I3 authenticationSupported, I4 enablementMethod, I5 minimumProductVersion (software update), I6 providerLocation, I7 coexistence, I8 negotiationControl (SHOULD), I9 integrationConstraints (SHOULD), I10 moduleValidationScheme, I11 moduleValidationRef, I12 keyWrappingSupported (storage), I17 certificationImpact (SHOULD), I18 certificationScheme (SHOULD) | G1 `capabilityByPurpose` for every purpose: G1.1 capabilityStatus, G1.2 blockedBy (unless available), G1.3 roadmapRef (MAY), G1.4 validatedModeAvailability (SHOULD) | R1 support lifecycle, R2 roadmap (SHOULD) |
| `pqc-migration-extended` | P1 storage interface or stated absence, P2 product certification (SHOULD) | I1 keyManagementFunction, I2 keyOperations, I3 keyTypesSupported, I4 keyTypes, I5/I6 key store formats (SHOULD), I7 keyStoreLocation, I8 keyStoreRef (SHOULD), I9 externalDependencies, I10 enablementSetting (SHOULD) | G1.4 tightened to MUST; G1.5 verifierPopulation, G1.6 trustDomain (SHOULD) | – |
| `procurement` | P1 storage interface or stated absence, P2 coverage `all` / `all-external`; I9 MUST | – | – | – |
| `deployment-disclosure` | P1 cites the documents it builds on (BOM-Link + SHA-256) | I1 correspondsTo, I2 observationMethod, I3 observedAt (observed), I4 peerInterface (MAY); I14 terminatedBy tightened to MUST | – | R1 configuration source, R2 observation evidence, R3 data register, R4 issuer policy |

### Outcomes and verdicts

Per rule: **PASS**, **FAIL** (MUST not met), **UNKN** (the CBOM declares the fact
`unknown`, which never satisfies a MUST rule), **HELD** (withheld where the rule
permits it), **warn** (SHOULD / MAY not met), **--** (not applicable), **OPEN**
(inherited from a cited document that was not supplied). Per document:
**CONFORMS** when every MUST rule holds, **DOES NOT CONFORM** otherwise, **REFUSED**
when the carrier version is below the profile's minimum (CycloneDX 1.6 — what
QuantaWatch emits — is accepted as the WG's "legacy" carrier).

### Where QuantaWatch's validator differs from `validate_cbom.py`

All three apply the WG's own principle, stated in `validate_cbom.py`, that
**one omission is reported once**:

1. An undeclared subject type fails P5 only; P3 (whose identifier form is keyed by
   the subject type) is not evaluated.
2. An undeclared document stage fails P6 only; a per-interface I8 that would
   inherit it is not evaluated.
3. P2's absence conditions on the document stage or coverage are not evaluated
   when that stage or coverage is itself undeclared (P6 / P4 report it).

Not implemented: following `--with` cited documents across `correspondsTo`
joins (reported as OPEN, as the WG validator does without `--with`), grace
periods (no vendored rule has one), conformance-claim artifacts (`--claim`).

## The claim

`qw cbom export --profile <name>` validates the document and, **only if it
conforms**, records the claim in `metadata.properties`:

| property | value |
|---|---|
| `quantawatch:profileClaim` | `<profileId>@<version>`, e.g. `quantawatch.pqc-migration@0.8-qw.1` |
| `quantawatch:profileClaim:basis` | the WG draft it implements and the `pkic/cbom` commit; "not an official release" |

The WG carries a claim as a separate artifact bound to the document by digest
(decision 0015); naming it inside the document is QuantaWatch's addition. The
gateway's tenant CBOM never claims a profile by itself — validate it with
`POST /api/cbom/validate` or see the verdicts on the Interfaces page.

## Interface records

A CycloneDX 1.6 document has no "interface" object. QuantaWatch writes one
**`services[]` entry per cryptographic interface** (bom-ref
`interface/<kind>/<location>`), carrying the WG mapping's attributes as
`pkic:profile:*` properties — `pkic:profile:interfaceType` is what makes a
service an interface for any WG-conformant reader:

- the address in the native `endpoints` (`//host:port` for a network endpoint);
- in its `dependencies` entry, the shared protocol configuration that carries it
  and the algorithm, certificate and key components that do each job, so the
  WG reader derives `keyExchange` (`kem` / `key-agree` primitives), `encryption`
  (`ae` / block / stream ciphers), `authentication` (signature algorithms, a
  certificate's signature algorithm) and `keyWrapping` (`securedBy`) natively;
- the implementing library, where known, `provides` the interface
  (`dependencies[].provides`) — the WG's `implementationPurl`.

Why a service and not the WG examples' per-interface protocol component:
QuantaWatch's `protocol` components are *shared configurations* (their identity
is the negotiated suite set, one component per configuration however many
endpoints use it — the mapping's "shared TLS configuration", which is not an
interface). CycloneDX 1.6 cannot express the 2.0 `protocol-configuration` relation
from one protocol component to another, while a service has a native address, a
native dependency on the protocol, and is what the mapping already uses for
application-layer interfaces and key stores (decision 0022, K7). The WG validator
reads both forms the same way.

The document's subject is `metadata.component` (bom-ref `subject`) with
`pkic:profile:subjectType = deployment`, `pkic:profile:subjectIdentifier` (an RFC
4151 tag URI; the gateway writes `tag:quantawatch.local,2026:deployment/<tenant>`),
`pkic:profile:coverage = partial` (an observation never proves it saw every
interface; QuantaWatch's per-scope `compositions` are not document coverage, so
the property is stated explicitly), and, when no management interface was
observed, `pkic:profile:managementInterfaceAbsence = not-reached` (the reason the
baseline accepts at the observed stage with partial coverage).

### What is derived, and from where

| interface (kind) | from | WG `interfaceType` |
|---|---|---|
| `host:port · TLS` (`tls`) | every place a TLS protocol configuration was seen (scans, passive TLS, AI-provider traffic, load-balancer policies), or a certificate served at an endpoint | `service`; `interconnect` for the gateway's own egress |
| `host · SSH` (`ssh`) | SSH scans and host-agent SSH host keys | `management` |
| `<store> · keys in KMS` (`kms`) | AWS / GCP KMS, Azure Key Vault keys, grouped per key store | `storage` |
| `<file> · keystore` (`keystore`) | keystore files | `storage` |
| `<store> · data at rest` / `disk encryption` (`storage`) | data-store findings, host-agent disk encryption | `storage` |
| `Link to the HSM <name> · PKCS#11` (`pkcs11`) | hardware devices of class `hsm` | `interconnect` |
| `VPN gateway <name> · IKE` (`ike`) | hardware devices of class `vpn_gateway`; IPsec/IKE protocol findings | `service` |
| `QuantaWatch PKI CA … · X.509 issuance` (`x509-issuance`) | certificates issued by the built-in PKI | `service` |
| `Vault PKI mount … · key management` (`pki-management`) | `vault_pki` connector roles and issuers | `management` |
| `<issuer> · OIDC / JOSE` (`jose`) | an OpenID Connect issuer the `jose` scanner read (`scanner.jose.issuers`, `qw scan oidc <issuer>`): every algorithm its discovery document advertises (`id_token_signing_alg_values_supported` and the other `*_alg_values_supported` / `*_enc_values_supported` lists) and the keys its JWKS publishes | `service` (roles `issuer` / `relying-party`) |

A `jose` interface answers the JOSE jobs only: JWS signing (or MAC) is
`entity-authentication`, `data-integrity` and `non-repudiation`; key
establishment and encryption are served only when the issuer advertises JWE
algorithms, and otherwise `keyExchange` / `encryption` are the literal `none`.
An HMAC-only issuer states its MACs as `authentication`. Algorithms are
`negotiationControl` "issuer-selected per token" (the `alg` header) and
`coexistence = simultaneous` (a JWKS holds several keys side by side). JOSE
identifiers resolve through the CBOM catalog (`RS256` → `SHA256withRSA`,
`PS*` → `RSASSA-PSS`, `ES256/384/512` → `ECDSA-P256/P384/P521`, `EdDSA` →
`Ed25519`, `HS*` → `HMAC-SHA*`, `RSA-OAEP*` → `RSAES-OAEP`, `RSA1_5` →
`RSAES-PKCS1-v1_5`, `A*KW` → `AES-*-KW`, `ML-DSA-44/65/87` and `ML-KEM-*`
from the IETF drafts). `alg: none` is a High finding, never a component.
JWKS files, saved discovery documents, library configuration and literal JWTs
found in code are inventory (algorithm and key components with `code`
sightings), not interfaces: a file says what a service may use, not where it
answers.

Azure Application Gateway certificates (connector `azure`, source
`azure-app-gateway`) are certificate components carrying the public-key
algorithm and size, signature algorithm, expiry and SHA-256 fingerprints, read
from each certificate's `publicCertData` (PKCS#7) or, for a `keyVaultSecretId`
reference, from the vault's certificate API; the gateway's TLS policies are
protocol configurations, as for load balancers.

### The six questions

| WG question | WG attributes | QuantaWatch's sources |
|---|---|---|
| Q1 capability, per purpose | `capabilityByPurpose:<purpose>:capabilityStatus` for all seven purposes; `keyExchangeSupported`, `authenticationSupported`, `protocolVersionsSupported` | hybrid / PQC groups and signatures observed in use; the interop canary (`ready` / `already required`); the library knowledge base (`qw-scanner` cryptolib: "OpenSSL ≥ 3.5.0 negotiates X25519MLKEM768 by default"); hardware-engine verdicts; symmetric algorithms in use; key types a surface offers. A purpose the protocol does not serve (non-repudiation on TLS) is `not-planned`, blocked by `standard` — the WG vocabulary has no "not applicable" |
| Q2 enablement | `enablementMethod`, `minimumProductVersion` | already in use → `already-enabled`; library offers it → `configuration`; library too old → `software-update` to the knowledge base's named version ("OpenSSL 3.5.0"); hardware verdict `replace` → `hardware-change`, `software-upgradable` → `software-update` |
| Q3 blocker | `capabilityByPurpose:<p>:blockedBy` (`provider` = the library, `product`, `hardware`, `standard`, `certification`) | library knowledge base, hardware verdicts, and vendor statements carried by imported CBOMs (a library that `provides` an interface and states its own capability) |
| Q4 peers | `coexistence`, `negotiationControl`, `integrationConstraints` | interop canary: `ready` → simultaneous, `already required` → exclusive, `path intolerant` / `server not hybrid` → the constraint, with "who acts: you then peers" |
| Q5 assurance | `moduleValidationScheme`, `moduleValidationRef`, `validatedModeAvailability` | the `qw-assurance` snapshot (NIST CMVP with its CAVP references, Common Criteria portal, ENISA EUCC) through `qw_cbom::interfaces::SnapshotAssurance` — in the gateway the same snapshot `GET /api/assurance` serves, including refreshed CMVP status — for the interface's implementing library (or the HSM / VPN device, or the KMS service). Only a **high-confidence** match that claims validation is a fact: `moduleValidationScheme` (`fips-140-3` / `fips-140-2`), `moduleValidationRef` (the certificate page) and `quantawatch:assurance:validated` (certificate number, standard, status, source URL, retrieval date; Common Criteria / EUCC certificates too). Every weaker match is `quantawatch:assurance:candidate` — "not established", with the matcher's `notClaimedBecause` reasons — and the scheme stays `unknown`. When the curated snapshot has no certificate for the module, its full register index (every NIST CMVP certificate, the CMVP Modules In Process / Implementation Under Test lists, every Common Criteria portal product and the EUCC register, as of the index's retrieval date) is searched by name: a listing becomes a `quantawatch:assurance:candidate` (registers state no versions, so it is never established), and `quantawatch:basis:moduleValidationScheme` records the register outcome — `listed`, `in process`, or "not listed … as of <date>", wording used only when that index was consulted. A library's FIPS-build signals (`quantawatch:fips:signal`, see [FIPS-build signals](#fips-build-signals)) take the place of the module's name marker: a **measured**, module-scoped signal for the matched family, at the queried version when the signal states one, lets an exact-version certificate match reach high confidence. An OS FIPS policy flag, an inferred signal or a signal of another version never does; each is stated among the `notClaimedBecause` reasons. `validatedModeAvailability` (whether the deployment runs the module in its validated mode) is not something a certificate tells, so it stays `unknown` |
| Q6 depth | `keyTypes`, `keyTypesSupported`, `keyOperations`, `keyStoreLocation`, `keyManagementFunction`, `keyWrapping`, `keyWrappingSupported`, `externalDependencies` | KMS key specs, Vault PKI role key types and issuer keys, HSM-declared algorithms, data-at-rest keys |

**Unknowns are stated, never omitted.** Every attribute a baseline or
pqc-migration rule asks of an interface that QuantaWatch cannot determine is
written as `pkic:profile:disclosure:<attribute> = unknown` (for a purpose,
`pkic:profile:disclosure:capabilityByPurpose:<purpose>:capabilityStatus`). The
validator reports them as UNKN, and they fail MUST rules: a tenant CBOM full of
unknowns honestly does not conform. How each stated answer is known is in
`quantawatch:basis:<attribute>`; a crypto library seen on the same host is
recorded as `quantawatch:interface:candidateProvider` but never asserted as the
implementation. Operators can declare the implementation with an `assets:` (or
CMDB) tag `implementation:<package URL>` on the asset at that address.

**The implementing library: declared, measured or inferred.** Every interface
whose implementation is known in any way carries
`quantawatch:interface:implementation` (`<name> <version>`),
`quantawatch:interface:implementationConfidence` and
`quantawatch:interface:implementationSource`. The confidence decides what is
stated to a profile (rule I9, `implementationPurl`):

| confidence | from | `implementationPurl` |
|---|---|---|
| `declared` (always wins) | the operator's `implementation:<purl>` tag, or a library that `provides` the interface (an imported vendor CBOM) | stated, through the `provides` edge (K9) |
| `measured` | evidence *at* the interface: the SSH identification string an SSH scan received (`ssh-banner`), the `sshd` version or SSH probe banner the host agent read (`host-agent:sshd`, `host-agent:ssh-probe`), the TLS library the listening process has loaded (agent `listeners[].tlsLibrary`, `host-agent:process-modules`) | stated directly as `pkic:profile:implementationPurl`: the evidence's purl, else the inventory's purl for that library on the host, else `pkg:generic/<name>@<version>`; `quantawatch:basis:implementationPurl` says which measurement |
| `inferred` | exactly one relevant library next to the interface: a TLS library (for TLS; an SSH implementation for SSH; strongSwan / Libreswan for IKE) the cryptolib / binary / host-agent reports place on the same host (`co-located:<source>`), the image or source tree an `assets:` tag `image:<ref>` / `source:<path>` links to the address (`artifact:<ref>`), the runtimes of the container that publishes the port (`host-agent:container-runtime`) or of the runtime the listening process is (`host-agent:process-runtime`), and the host's TLS-library runtimes (`host-agent:runtimes`) | **not stated**: the `pkic:profile:disclosure:implementationPurl = unknown` marker stays, and I9 reports it as not stated; `quantawatch:basis:implementation` lists the evidence |
| `unknown` | no evidence, or several different candidates at the strongest level (`quantawatch:basis:implementation` names them: "2 inferred candidates, none asserted …") | not stated |

A measured implementation the library knowledge base knows informs Q1–Q3 like a
declared one (and Q5 looks it up); an inferred one informs them only as answers
marked "co-located library, inferred". TLS servers expose no reliable stack
fingerprint on the wire, so a TLS scan alone never measures the implementation.
Agent evidence is keyed by the hostname the agent reports: it meets a scanned
interface only when the scan addressed the host by that name. The Interfaces
view and its CSV show `implementation` and `implementation_confidence`; a
third-party CBOM's `implementationPurl` reads as `stated`.

**Ownership.** Interface records carry the same context facts as every other
asset — `quantawatch:owner`, `application`, `businessService`, `criticality`,
`environment` — resolved against the gateway's merged business context (the
`assets:` config plus CMDB sources, `GET /api/context/assets`), with
`quantawatch:contextSource` naming where it came from (`config`,
`cmdb:<name>`, `config+cmdb:<name>`).

### FIPS-build signals

The binary, dependency and image scanners, and the host agents, report what
shows that a library is a FIPS build, or that FIPS mode is on. Each signal is a
JSON object in a `quantawatch:fips:signal` property on the library component
(and in the finding's `fips_signals` evidence line):

```json
{ "kind": "openssl-fips-provider", "scope": "module", "module": "openssl",
  "name": "OpenSSL FIPS Provider", "version": "3.1.2", "basis": "measured",
  "evidence": "provider binary names itself \"OpenSSL FIPS Provider\" and carries version 3.1.2",
  "source": "usr/lib64/ossl-modules/fips.so" }
```

`basis` is `measured` when the module itself said it (its own name and version
strings, `openssl list -providers` showing it active, a configuration that
activates it) and `inferred` when the signal is indirect (a file named
`fips.so` without the provider's strings, a lockfile entry, a `-fips` version
suffix, a provider listed but not active). `scope` is `module` or `os-policy`.

| Signal (`kind`) | Detected from | Basis |
|---|---|---|
| `openssl-fips-provider` | `fips.so` / `fips.dll` / `fips.dylib` carrying "OpenSSL FIPS Provider" and one standalone release string (3.x); `openssl list -providers` (host agent) | measured (file named so without the strings, or listed but not active: inferred) |
| `openssl-fips-config` | `openssl.cnf` with `.include …fipsmodule.cnf` and/or `fips = <section>` with `activate = 1` | measured (listed only: inferred) |
| `openssl-fips-default-properties` | `openssl.cnf` `default_properties = fips=yes` | measured |
| `openssl-fips-module-config` | `fipsmodule.cnf` with `module-mac` (written by `openssl fipsinstall`) | measured |
| `openssl-fips-object-module` | 1.0.x builds: "OpenSSL FIPS Object Module x.y.z"; `FIPS_mode_set` + `FIPS_mode` alone; a `-fips` version suffix | measured / inferred / inferred |
| `boringcrypto` | BoringSSL `BORINGSSL_bcm_*` / FIPS self-test markers | measured, without a version |
| `go-boringcrypto` | Go buildinfo `GOEXPERIMENT=boringcrypto`, or the `crypto/internal/boring/sig.BoringCrypto` marker | measured, without a version |
| `go-fips140` | Go 1.24+ buildinfo `GOFIPS140=vX.Y.Z`, the frozen `crypto/internal/fips140/vX.Y.Z` package path, `DefaultGODEBUG` `fips140=` | measured (`GOFIPS140=latest`: no module version) |
| `aws-lc-fips` | "AWS-LC FIPS x.y.z" or `aws_lc_fips_N_N_N_` symbol prefixes; `aws-lc-fips-sys` in `Cargo.lock` | measured / inferred |
| `wolfssl-fips` | wolfCrypt FIPS markers (`wolfCrypt_GetStatus_fips`, `wolfCrypt_SetCb_fips`, the in-core integrity check string) | measured, without a version |
| `nss-fips-mode` | NSS `pkcs11.txt` naming "NSS Internal FIPS PKCS #11 Module" or carrying the `fips` flag | measured, without a version |
| `bc-fips` / `bctls-fips` | the jar's own metadata (`pom.properties`, or the manifest's bundle symbolic name and version); `pom.xml` dependencies | measured from the jar, inferred from `pom.xml` |
| `sunpkcs11-nss-fips` | `java.security` `security.provider.N=SunPKCS11 …nss-fips…` (`fips.provider.N` alone: inferred) | measured / inferred |
| `os-fips-policy` | Linux `/proc/sys/crypto/fips_enabled`; RHEL-family `crypto-policies/config` `FIPS`; Windows `HKLM\System\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy\Enabled` (Windows agent); macOS: not configurable, stated as such | measured, OS scope |

Modules versioned apart from the library that loads them are their own
components, so their version is never confused with the host library's:
`openssl-fips-provider` (a 3.1.2 provider loaded by a 3.5 libcrypto),
`go-fips140` (the Go Cryptographic Module version, not the toolchain's) and
`aws-lc`.

**How signals move a module match.** No new trust level is added; signals feed
the existing confidence model in `qw-assurance`:

- A measured, module-scoped signal for the matched certificate family counts as
  the module's FIPS marker (the same marker a name such as `bc-fips` carries).
  With an **exact** version match that reaches high confidence, and a high
  match to an active or historical certificate is established as validated.
- A signal that states a version must agree with the queried version (same
  release); otherwise it is rejected and the reason stated.
- A measured signal's self-reported name ("Red Hat Enterprise Linux 9 - OpenSSL
  FIPS Provider", "Go Cryptographic Module") is used to identify the module, so
  a platform-specific certificate can match when the module names its platform.
- An OS FIPS policy flag is context only: it never sets the marker, never
  upgrades a module, and a match with only that is stated as "an OS policy flag
  alone does not show this module is the validated build".
- Inferred signals never upgrade.
- A register-only listing (no version) stays a candidate whatever the signals.

### Judgements

**Next step**, **who acts** and **priority** are judgements, not facts. They are
CycloneDX `annotations`, dated and attributed like the lifecycle judgements, with
JSON text:

```json
{ "type": "quantawatch:interface-plan/v1",
  "summary": "legacy.example.com:443 · TLS: Upgrade to OpenSSL 3.5.0 (who acts: you)",
  "nextStep": "upgrade", "nextStepText": "Upgrade to OpenSSL 3.5.0",
  "whoActs": "you", "priority": "P1", "purpose": "key-establishment" }
```

`nextStep`: `none` | `switch-on` | `upgrade` | `order-hardware` | `await-supplier` |
`await-standard` | `investigate`; `whoActs`: `none` | `you` | `you-then-peers` |
`supplier` | `hardware`. `qw cbom export --facts-only` and `GET /api/cbom?facts=1`
omit them.

### Diff and merge

`qw cbom diff` / `POST /api/cbom/diff` report interface records added, removed or
whose answers changed (fields prefixed `judgement:` are judgements). Merging and
re-ingesting a QuantaWatch CBOM re-derives its interface records.

## Using it

```bash
qw cbom profiles                                   # the built-in profiles
qw cbom validate cbom.json --profile pqc-migration # PASS/FAIL per rule; exit 1 if it does not conform
qw cbom validate vendor.cdx.json --profile pkic-pqc-migration --json
qw cbom validate cbom.json --profile ./my-profile.rules.json   # any WG-format rules file
qw cbom interfaces cbom.json --format csv
qw cbom export ./repo --profile baseline -o cbom.json          # claims the profile only if it conforms
```

Gateway: `GET /api/interfaces` (rows plus the `baseline` and `pqc-migration`
verdicts; `?format=csv`), `POST /api/cbom/validate?profile=<name>[&format=text]`
with any CBOM as the body (empty body: the tenant's own). Both need `cbom:read`.
The dashboard's **Interfaces** page shows the table with filters, CSV export and
the verdicts.

## Tests

- `tests/wg_reference_validator.rs`: the port reproduces the WG validator on the
  WG examples (verdicts and every rule row), legacy and target carriers agree,
  an old carrier is refused.
- `tests/interface_profiles.rs`: an example deployment CBOM conforms to the
  baseline and to pqc-migration; **deleting each required fact in turn fails
  exactly one named rule** (38 facts: every `pkic:profile:` property, every
  dependency edge a rule reads, the provides edge, the lifecycle phase; checked
  against `pqc-migration`, `deployment-disclosure` and
  `pkic-pqc-migration-extended`); unknowns are explicit; judgements are dated
  annotations dropped by facts-only; byte-stable output; diff and merge;
  implementations declared / measured / inferred / ambiguous / unknown, with
  only declared and measured ones stating `implementationPurl`; an OIDC issuer
  as a `jose` interface.
- `tests/cyclonedx_schema.rs`: documents with interface records and a subject
  validate against the official CycloneDX 1.6 schema.
