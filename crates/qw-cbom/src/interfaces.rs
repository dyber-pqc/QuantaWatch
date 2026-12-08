//! Interface records: one entry per cryptographic **interface** — a logical
//! cryptographic boundary such as "api.example.com:443 · TLS", "Link to the
//! HSM · PKCS#11" or "s3://payments-archive · keys at rest" — answering, per
//! interface, the six questions of the PKI Consortium CBOM WG's PQC migration
//! profile (DRAFT, see [`crate::profile`]):
//!
//! | WG question     | carried as (WG attribute names, `pkic:profile:` properties) |
//! |-----------------|--------------------------------------------------------------|
//! | Q1 capability   | `capabilityByPurpose:<purpose>:capabilityStatus` for every purpose of the WG vocabulary; `keyExchangeSupported`, `authenticationSupported`, `protocolVersionsSupported` |
//! | Q2 enablement   | `enablementMethod` (`already-enabled` / `configuration` / `software-update` / `hardware-change` / ...), `minimumProductVersion`, `enablementSetting` |
//! | Q3 blocker      | `capabilityByPurpose:<purpose>:blockedBy` (`provider` = the library, `product`, `hardware`, `standard`, `certification`), `roadmapRef` |
//! | Q4 peers        | `coexistence` (`simultaneous` / `exclusive`), `negotiationControl`, `integrationConstraints` |
//! | Q5 assurance    | `moduleValidationScheme`, `moduleValidationRef`, `capabilityByPurpose:<p>:validatedModeAvailability`, `certificationImpact` |
//! | Q6 depth        | `keyTypes`, `keyTypesSupported`, `keyOperations`, `keyStoreLocation`, `keyManagementFunction`, `keyWrapping`, `keyWrappingSupported`, `externalDependencies` |
//!
//! ## CycloneDX 1.6 mapping
//!
//! CycloneDX 1.6 has no "interface" type. Each interface is a **`services[]`
//! entry** (bom-ref `interface/<kind>/<location>`) carrying the WG mapping's
//! interface attributes as `pkic:profile:*` properties
//! (`pkic:profile:interfaceType` is what marks a service as an interface),
//! the address in the native `endpoints`, and in its `dependencies` entry
//! the components it uses: the shared protocol configuration that carries it
//! (layering, like the WG's HTTPS -> TLS), and the algorithm, certificate and
//! key components that do each job — so key exchange, encryption and
//! authentication are read from native algorithm `primitive`s exactly as the
//! WG reference validator reads them. A library known to implement the
//! interface `provides` it (`dependencies[].provides`), which is how the WG
//! mapping states `implementationPurl`.
//!
//! Why a service and not the WG's per-interface protocol component: a
//! QuantaWatch `protocol` component is a *shared configuration* — its
//! identity is the negotiated suite set, so one component describes every
//! endpoint that negotiates the same suites (the WG mapping's "shared TLS
//! configuration", which is not itself an interface). A per-endpoint
//! interface therefore needs its own element; CycloneDX 1.6's
//! `cryptoRefArray` cannot express the 2.0 `protocol-configuration`
//! relation from one protocol component to another, while a service carries
//! a native address (`endpoints`), a native dependency on the protocol, and
//! is the element the WG mapping already uses for application-layer
//! interfaces and key stores (decision 0022, K7). The WG validator reads both
//! forms identically.
//!
//! ## Facts, unknowns and judgements
//!
//! Every answer above is a **fact** (or a stated unknown); where QuantaWatch
//! cannot determine one, the interface carries the WG disclosure marker
//! `pkic:profile:disclosure:<attribute> = unknown` — never silence — and a
//! profile reports it as not stated. How each fact was established is in
//! `quantawatch:basis:<attribute>` (observed by which source, the interop
//! canary, the library knowledge base, the hardware engine). The **next
//! step**, **who acts** and **priority** are judgements: dated, attributed
//! CycloneDX `annotations` with JSON text of type
//! [`PLAN_TYPE`] (`quantawatch:interface-plan/v1`), dropped by the
//! facts-only export like every other judgement.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, Utc};
use qw_scanner::canary::{CanaryReport, CanaryVerdict};
use qw_scanner::scanners::cryptolib::{self, PqcCapability};
use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::correlate::slug;
use crate::model::*;
use crate::profile::{self, ExtractedInterface, PROP};

/// `type` of an interface-plan judgement annotation.
pub const PLAN_TYPE: &str = "quantawatch:interface-plan/v1";
/// bom-ref prefix of interface records.
pub const INTERFACE_REF_PREFIX: &str = "interface/";
/// `quantawatch:interface:kind`: tls, ssh, ike, pkcs11, storage, kms,
/// keystore, x509-issuance, pki-management.
pub const PROP_KIND: &str = "quantawatch:interface:kind";
/// `quantawatch:interface:location`: the address the interface was seen at.
pub const PROP_LOCATION: &str = "quantawatch:interface:location";
/// `quantawatch:basis:<attribute>`: how QuantaWatch knows an answer.
pub const PROP_BASIS: &str = "quantawatch:basis:";
/// `quantawatch:interface:candidateProvider`: a library seen on the same
/// host, *not* asserted as the implementation (see `implementationPurl`).
pub const PROP_CANDIDATE: &str = "quantawatch:interface:candidateProvider";
/// `quantawatch:interface:implementation`: the library or server software
/// that implements the interface (`<name> [<version>]`), however known.
pub const PROP_IMPLEMENTATION: &str = "quantawatch:interface:implementation";
/// `quantawatch:interface:implementationConfidence`: `declared` (an
/// `implementation:` tag or a `provides` edge), `measured` (observed at the
/// interface itself) or `inferred` (co-located evidence; never stated as the
/// WG `implementationPurl`).
pub const PROP_IMPLEMENTATION_CONFIDENCE: &str = "quantawatch:interface:implementationConfidence";
/// `quantawatch:interface:implementationSource`: where the value came from.
pub const PROP_IMPLEMENTATION_SOURCE: &str = "quantawatch:interface:implementationSource";

/// The WG's cryptographic purposes (`cryptographicPurposeVocabulary`).
pub const PURPOSES: &[&str] = &[
    "key-establishment",
    "encryption",
    "entity-authentication",
    "data-integrity",
    "non-repudiation",
    "key-protection",
    "key-derivation",
];

/// The assurance an interface's module carries (Q5).
///
/// Only an *established* validation sets `scheme`: a high-confidence match
/// to an active or historical certificate. Anything weaker is a candidate,
/// recorded as not established with the reasons, and the scheme stays not
/// stated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleValidation {
    /// WG `moduleValidationSchemeVocabulary` (`fips-140-3`, `fips-140-2`,
    /// `iso-19790`, `national-crypto-approval`, `none`), when established.
    pub scheme: Option<String>,
    /// Certificate URL (e.g. the CMVP certificate page).
    pub reference: Option<String>,
    /// WG `validatedModeAvailabilityVocabulary`, when known.
    pub validated_mode: Option<String>,
    /// Established certificates (FIPS 140, Common Criteria, EUCC).
    pub certificates: Vec<CertificateFact>,
    /// Plausible but not established matches.
    pub candidates: Vec<CertificateFact>,
    /// What the lookup consulted (e.g. the snapshot version).
    pub basis: String,
    /// What a search of the full public registers concluded, when one was
    /// consulted (e.g. "not listed on the NIST CMVP register … as of
    /// 2026-12-07"). Only a lookup that searched complete registers may say
    /// "not listed"; without one, absence proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
}

/// One certificate, as a fact with its provenance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateFact {
    /// `fips140` | `cc` | `eucc`.
    pub program: String,
    /// Certificate number / identifier.
    pub certificate: String,
    /// e.g. `FIPS 140-3`, `Common Criteria`.
    pub standard: String,
    /// `active` | `historical` | `revoked` | `unknown`.
    pub status: String,
    pub source_url: String,
    /// Date the source was read.
    pub retrieved: String,
    /// `high` | `medium` | `low`.
    pub confidence: String,
    /// Why a candidate is not claimed (empty for an established one).
    pub not_claimed_because: Vec<String>,
}

impl CertificateFact {
    /// One-line form for a `quantawatch:assurance:*` property.
    pub fn line(&self) -> String {
        let mut s = format!(
            "{} certificate {} ({}); status {}; source {}; retrieved {}",
            self.standard,
            self.certificate,
            self.program,
            self.status,
            self.source_url,
            self.retrieved
        );
        if !self.not_claimed_because.is_empty() {
            s.push_str(&format!(
                "; not established ({} confidence): {}",
                self.confidence,
                self.not_claimed_because.join("; ")
            ));
        }
        s
    }
}

/// `quantawatch:assurance:validated` (repeated): an established certificate.
pub const PROP_ASSURANCE_VALIDATED: &str = "quantawatch:assurance:validated";
/// `quantawatch:assurance:candidate` (repeated): a plausible certificate that
/// is *not* established, with the reasons.
pub const PROP_ASSURANCE_CANDIDATE: &str = "quantawatch:assurance:candidate";

/// What an assurance lookup is asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceQuery {
    /// `library` | `device` | `service`.
    pub kind: String,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub manufacturer: Option<String>,
    /// FIPS-build / FIPS-mode signals the scanners and host agents recorded
    /// on the library ([`PROP_FIPS_SIGNAL`]).
    pub fips_signals: Vec<qw_assurance::FipsSignal>,
}

/// The FIPS signals recorded on a component ([`PROP_FIPS_SIGNAL`]).
pub fn fips_signals_of(c: &CryptoComponent) -> Vec<qw_assurance::FipsSignal> {
    c.properties
        .iter()
        .filter(|p| p.name == PROP_FIPS_SIGNAL)
        .filter_map(|p| serde_json::from_str(&p.value).ok())
        .collect()
}

/// Hook for Q5 (FIPS 140-3 / CMVP / CAVP / Common Criteria lookups). The
/// gateway's assurance service implements it; without one every interface
/// states `moduleValidationScheme` as not stated (`unknown`).
pub trait AssuranceSource: Send + Sync {
    fn module_validation(&self, q: &AssuranceQuery) -> Option<ModuleValidation>;
}

/// A hardware device the hardware engine assessed (`qw-hardware`), mapped by
/// the caller. HSMs become PKCS#11 interfaces, VPN gateways IKE/IPsec ones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareDevice {
    pub id: String,
    pub name: String,
    /// Device class (`hsm`, `vpn_gateway`, ...).
    pub class: String,
    pub address: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    /// Engine verdict: `replace` | `software-upgradable` | `unknown` | `no-action`.
    pub verdict: String,
    pub summary: String,
    /// `crypto.hw_algorithms`: what the hardware implements.
    pub algorithms: Vec<String>,
    pub firmware_version: Option<String>,
    pub replace_before: Option<NaiveDate>,
}

/// A key-management surface (e.g. a Vault PKI mount and its roles).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagementSurface {
    pub id: String,
    pub name: String,
    pub address: String,
    pub protocol: String,
    /// Key types the surface lets a requester choose (`keyTypesSupported`).
    pub key_types_supported: Vec<String>,
    /// Key types of the keys it currently holds (`keyTypes`).
    pub key_types: Vec<String>,
    /// WG `keyOperationVocabulary` values.
    pub key_operations: Vec<String>,
    pub source: String,
}

/// The deployment the document describes (`metadata.component`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectInfo {
    pub name: String,
    /// RFC 4151 tag URI, e.g. `tag:example.org,2026:deployment/prod`.
    pub identifier: String,
    pub description: Option<String>,
}

/// How a piece of implementation evidence relates to the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImplementationConfidence {
    /// Observed at the interface itself: the SSH identification string the
    /// server sent, the `sshd` binary the host agent ran, the TLS library
    /// the listening process has loaded.
    Measured,
    /// Seen next to the interface (the same host, container or linked
    /// image / source tree), not at it.
    Inferred,
}

/// One piece of evidence about which library or server software implements
/// an interface, gathered outside the inventory (agent reports, SSH
/// identification strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplementationEvidence {
    /// The interface location (`host:port`) or the host it is about.
    pub location: String,
    /// Library or server software name (`OpenSSL`, `OpenSSH`, `rustls`).
    pub name: String,
    pub version: Option<String>,
    /// Package URL, when the evidence names one.
    pub purl: Option<String>,
    pub confidence: ImplementationConfidence,
    /// Short source id (`ssh-banner`, `host-agent:sshd`, ...).
    pub source: String,
    /// Human-readable basis.
    pub basis: String,
}

/// Inputs to interface derivation beyond the components themselves.
#[derive(Clone, Default)]
pub struct InterfaceContext {
    pub subject: Option<SubjectInfo>,
    /// Interop canary reports (latest per target wins).
    pub canaries: Vec<CanaryReport>,
    pub hardware: Vec<HardwareDevice>,
    pub management: Vec<ManagementSurface>,
    pub assurance: Option<Arc<dyn AssuranceSource>>,
    /// Known implementations: an interface location (`host:port`, store) or
    /// host -> the `bom-ref` of the library component that implements it
    /// (declared by the operator). Stated as the library's
    /// `dependencies[].provides` edge, the WG's `implementationPurl`.
    pub implementations: BTreeMap<String, String>,
    /// Evidence about implementing libraries beyond the inventory's library
    /// components (agent listeners and runtimes, SSH identification strings).
    pub implementation_evidence: Vec<ImplementationEvidence>,
    /// Artifacts an interface location or host runs (declared tags
    /// `image:<ref>` / `source:<path>`): libraries found in them are
    /// implementation candidates.
    pub artifacts: BTreeMap<String, Vec<String>>,
    /// Date the library knowledge base is evaluated at (default: today).
    pub today: Option<NaiveDate>,
}

impl std::fmt::Debug for InterfaceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceContext")
            .field("subject", &self.subject)
            .field("canaries", &self.canaries.len())
            .field("hardware", &self.hardware.len())
            .field("management", &self.management.len())
            .field("assurance", &self.assurance.is_some())
            .field("implementations", &self.implementations)
            .field(
                "implementation_evidence",
                &self.implementation_evidence.len(),
            )
            .field("artifacts", &self.artifacts)
            .finish()
    }
}

/// One purpose's answer.
#[derive(Debug, Clone, Default, PartialEq)]
struct PurposeAnswer {
    /// WG `capabilityStatusVocabulary`; `None` = not stated (unknown).
    status: Option<&'static str>,
    /// WG `blockedByVocabulary`.
    blocked_by: Option<&'static str>,
    roadmap_ref: Option<String>,
    validated_mode: Option<String>,
    basis: String,
}

impl PurposeAnswer {
    fn available(basis: impl Into<String>) -> Self {
        Self {
            status: Some("available"),
            basis: basis.into(),
            ..Default::default()
        }
    }
    fn not_served(by: &str) -> Self {
        Self {
            status: Some("not-planned"),
            blocked_by: Some("standard"),
            basis: format!("not a job {by} does: no change to this interface provides it"),
            ..Default::default()
        }
    }
    fn unknown(basis: impl Into<String>) -> Self {
        Self {
            basis: basis.into(),
            ..Default::default()
        }
    }
}

/// An algorithm the interface uses, with its job.
#[derive(Debug, Clone)]
struct Used {
    bom_ref: String,
    name: String,
    primitive: String,
    pqc: PqcStatus,
}

/// An interface record being derived.
#[derive(Debug, Clone, Default)]
struct Rec {
    bom_ref: String,
    name: String,
    kind: &'static str,
    location: String,
    protocol: Option<String>,
    protocol_version: Option<String>,
    interface_type: &'static str,
    roles: Vec<(String, String)>,
    endpoints: BTreeSet<String>,
    sources: BTreeSet<String>,
    depends: BTreeSet<String>,
    used: Vec<Used>,
    /// Literal or non-native values of keyExchange / encryption / authentication.
    literal: BTreeMap<&'static str, String>,
    facts: BTreeMap<&'static str, String>,
    lists: BTreeMap<&'static str, BTreeSet<String>>,
    purposes: BTreeMap<&'static str, PurposeAnswer>,
    basis: BTreeMap<String, String>,
    provider: Option<String>,
    candidate: Option<(String, String, Option<String>)>,
    pqc: Option<PqcStatus>,
    host: String,
    /// Library-KB upgrade target (`<library> <version>`), for the plan.
    upgrade_to: Option<String>,
    hardware_replace_before: Option<NaiveDate>,
    peer_constraint: bool,
    /// Authentication is stated through a certificate's signature algorithm.
    cert_auth: bool,
    /// The hardware device (id) behind a PKCS#11 / IKE interface.
    device: Option<String>,
    /// The interop canary has been run against this interface.
    canary_seen: bool,
    /// Q5 facts: established certificates and not-established candidates.
    assurance_validated: Vec<String>,
    assurance_candidates: Vec<String>,
    /// The implementing library or software, however known.
    implementation: Option<Implementation>,
}

/// The implementation of an interface and how it is known.
#[derive(Debug, Clone, Default)]
struct Implementation {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    /// `declared` | `measured` | `inferred`.
    confidence: &'static str,
    source: String,
    basis: String,
}

impl Implementation {
    fn label(&self) -> String {
        match &self.version {
            Some(v) => format!("{} {v}", self.name),
            None => self.name.clone(),
        }
    }
}

impl Rec {
    fn uses(&self, prims: &[&str]) -> Vec<&Used> {
        self.used
            .iter()
            .filter(|u| prims.contains(&u.primitive.as_str()))
            .collect()
    }
    fn list(&mut self, k: &'static str, v: impl Into<String>) {
        let v = v.into();
        if !v.is_empty() {
            self.lists.entry(k).or_default().insert(v);
        }
    }
    fn fact(&mut self, k: &'static str, v: impl Into<String>, basis: impl Into<String>) {
        self.facts.insert(k, v.into());
        let b = basis.into();
        if !b.is_empty() {
            self.basis.insert(k.to_string(), b);
        }
    }
}

const KEX: &[&str] = &["kem", "key-agree"];
const ENC: &[&str] = &["ae", "block-cipher", "stream-cipher"];
const SIG: &[&str] = &["signature"];
const INTEGRITY: &[&str] = &["hash", "mac", "xof"];

fn is_pq(s: PqcStatus) -> bool {
    matches!(s, PqcStatus::PqcReady | PqcStatus::Hybrid)
}

/// `source=<kind>; scanner=<id>` of an occurrence.
fn occurrence_source(o: &Occurrence) -> Option<String> {
    o.additional_context
        .as_deref()?
        .split(';')
        .find_map(|p| p.trim().strip_prefix("source=").map(str::to_string))
}

/// Host of a location: `api.example.com:443` -> `api.example.com`;
/// `host://web-1/ssh_host_key` -> `web-1`.
fn host_of(loc: &str) -> String {
    if let Some(r) = loc.strip_prefix("host://") {
        return r.split('/').next().unwrap_or(r).to_lowercase();
    }
    crate::migration_program::host_of(loc)
}

/// A network endpoint (`host:port`, optionally with a scheme).
fn is_network(loc: &str) -> bool {
    let l = loc.rsplit("://").next().unwrap_or(loc);
    let hostport = l.split('/').next().unwrap_or(l);
    matches!(hostport.rsplit_once(':'), Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok())
}

/// An `endpoints` value: an IRI-reference. A bare `host:port` becomes the
/// network-path reference `//host:port` (`10.0.0.5:1792` is not an IRI:
/// a scheme cannot start with a digit); characters an IRI forbids are
/// percent-encoded.
fn endpoint_iri(loc: &str) -> String {
    let mut out = String::new();
    if is_network(loc) && !loc.contains("://") {
        out.push_str("//");
    }
    for ch in loc.chars() {
        match ch {
            ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' => {
                for b in ch.to_string().as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// The key store a KMS key belongs to: an ARN without its key id, a vault
/// host, a GCP key ring.
fn kms_store_of(loc: &str) -> String {
    if loc.starts_with("arn:") {
        return loc.split(":key/").next().unwrap_or(loc).to_string();
    }
    if let Some(i) = loc.find("/cryptoKeys/") {
        return loc[..i].to_string();
    }
    if loc.contains("://") {
        let rest = loc.split("://").nth(1).unwrap_or(loc);
        return format!(
            "{}://{}",
            loc.split("://").next().unwrap_or("https"),
            rest.split('/').next().unwrap_or(rest)
        );
    }
    loc.to_string()
}

/// The library knowledge-base id of a library component name.
fn kb_id(name: &str) -> Option<&'static str> {
    use cryptolib::ids;
    let n = name.trim().to_lowercase();
    let n = n.split([' ', '@']).next().unwrap_or(&n).to_string();
    Some(match n.as_str() {
        "openssl" | "libssl" | "libssl3" | "openssl-libs" | "libcrypto" => ids::OPENSSL,
        "libressl" => ids::LIBRESSL,
        "boringssl" => ids::BORINGSSL,
        "wolfssl" => ids::WOLFSSL,
        "gnutls" | "libgnutls30" => ids::GNUTLS,
        "nss" | "libnss3" => ids::NSS,
        "go" | "golang" => ids::GO,
        "bouncycastle" | "bcprov" | "bcprov-jdk18on" => ids::BOUNCYCASTLE,
        "conscrypt" => ids::CONSCRYPT,
        "jdk" | "openjdk" => ids::JDK,
        "dotnet" | ".net" => ids::DOTNET,
        "liboqs" => ids::LIBOQS,
        _ => return None,
    })
}

/// Identity of a library name for comparing evidence: the knowledge-base id
/// when catalogued, else the lower-cased first word.
fn lib_key(name: &str) -> String {
    if let Some(id) = kb_id(name) {
        return id.to_string();
    }
    let n = name.trim().to_lowercase();
    n.split([' ', '@']).next().unwrap_or(&n).to_string()
}

/// A library or server software that can implement an interface of `kind`
/// (a co-located crypto library that cannot is not a candidate: OpenSSL
/// next to an SSH server is not the SSH implementation).
fn implements_kind(kind: &str, name: &str) -> bool {
    let k = lib_key(name);
    match kind {
        "tls" => {
            (kb_id(name).is_some() && k != cryptolib::ids::LIBOQS)
                || matches!(
                    k.as_str(),
                    "rustls" | "s2n" | "s2n-tls" | "mbedtls" | "schannel" | "securetransport"
                )
        }
        "ssh" => matches!(
            k.as_str(),
            "openssh" | "dropbear" | "libssh" | "libssh2" | "wolfssh" | "russh" | "tinyssh"
        ),
        "ike" => matches!(
            k.as_str(),
            "strongswan" | "libreswan" | "openswan" | "racoon" | "ipsec-tools"
        ),
        _ => false,
    }
}

/// One piece of evidence for an implementation.
#[derive(Debug, Clone)]
struct ImplCandidate {
    key: String,
    name: String,
    version: Option<String>,
    purl: Option<String>,
    source: String,
    basis: String,
}

impl ImplCandidate {
    fn of_evidence(e: &ImplementationEvidence) -> Self {
        Self {
            key: lib_key(&e.name),
            name: e.name.clone(),
            version: e.version.clone(),
            purl: e.purl.clone(),
            source: e.source.clone(),
            basis: e.basis.clone(),
        }
    }
    fn of_component(c: &CryptoComponent, source: String, basis: String) -> Self {
        Self {
            key: lib_key(&c.name),
            name: c.name.clone(),
            version: c.version.clone(),
            purl: c.purl.clone(),
            source,
            basis,
        }
    }
}

/// The single implementation all `cands` agree on, or (when they name
/// several) why none is asserted.
fn agree(cands: &[ImplCandidate], confidence: &'static str) -> Result<Implementation, String> {
    let keys: BTreeSet<&str> = cands.iter().map(|c| c.key.as_str()).collect();
    if keys.len() != 1 {
        let mut seen = BTreeSet::new();
        let list: Vec<String> = cands
            .iter()
            .filter(|c| seen.insert((c.key.clone(), c.source.clone())))
            .map(|c| format!("{} ({})", c.name, c.source))
            .collect();
        return Err(format!(
            "{} {confidence} candidates, none asserted: {}",
            keys.len(),
            list.join("; ")
        ));
    }
    let versions: BTreeSet<&str> = cands.iter().filter_map(|c| c.version.as_deref()).collect();
    let sources: BTreeSet<&str> = cands.iter().map(|c| c.source.as_str()).collect();
    let bases: BTreeSet<&str> = cands.iter().map(|c| c.basis.as_str()).collect();
    let name = cands
        .iter()
        .find(|c| kb_id(&c.name).is_some())
        .unwrap_or(&cands[0])
        .name
        .clone();
    Ok(Implementation {
        name,
        version: (versions.len() == 1).then(|| versions.iter().next().unwrap().to_string()),
        purl: cands.iter().find_map(|c| c.purl.clone()),
        confidence,
        source: sources.into_iter().collect::<Vec<_>>().join(", "),
        basis: bases.into_iter().collect::<Vec<_>>().join("; "),
    })
}

/// A package URL for a measured implementation that no evidence gave one:
/// the `generic` type, which names software without a package ecosystem.
fn generic_purl(name: &str, version: Option<&str>) -> String {
    let n: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    match version {
        Some(v) => format!(
            "pkg:generic/{n}@{}",
            v.replace('%', "%25").replace(' ', "%20")
        ),
        None => format!("pkg:generic/{n}"),
    }
}

/// Lower-cased, forward-slashed path or reference for prefix matching.
fn norm_loc(s: &str) -> String {
    s.trim().replace('\\', "/").to_lowercase()
}

/// How the implementation of `rec` is known, from the strongest evidence:
///
/// 1. *measured*: evidence at the interface itself (its exact location; for
///    SSH, the host) that names one implementation;
/// 2. *inferred*: one implementation agreed by everything next to it —
///    relevant crypto libraries on the same host, in an image or source tree
///    the interface is declared to run (`image:` / `source:` tags), and
///    agent evidence for the host or container.
///
/// Several different candidates at a level assert nothing (the reason is
/// returned instead). A declared implementation is handled by the caller
/// and always wins.
fn infer_implementation(
    rec: &Rec,
    libraries: &[&CryptoComponent],
    ctx: &InterfaceContext,
) -> Result<Option<Implementation>, String> {
    let exact = |loc: &str| loc.eq_ignore_ascii_case(&rec.location);
    let relevant = |name: &str| implements_kind(rec.kind, name);
    // 1. Measured.
    let measured: Vec<ImplCandidate> = ctx
        .implementation_evidence
        .iter()
        .filter(|e| e.confidence == ImplementationConfidence::Measured)
        .filter(|e| {
            exact(&e.location)
                || (rec.kind == "ssh"
                    && !rec.host.is_empty()
                    && host_of(&e.location) == rec.host
                    && relevant(&e.name))
        })
        .map(ImplCandidate::of_evidence)
        .collect();
    if !measured.is_empty() {
        let mut im = agree(&measured, "measured")?;
        if im.purl.is_none() {
            // The inventory's own record of that library on the host.
            im.purl = libraries
                .iter()
                .filter(|l| lib_key(&l.name) == lib_key(&im.name))
                .filter(|l| {
                    l.occurrences()
                        .iter()
                        .any(|o| host_of(&o.location) == rec.host)
                })
                .find_map(|l| l.purl.clone())
                .or_else(|| Some(generic_purl(&im.name, im.version.as_deref())));
        }
        return Ok(Some(im));
    }
    if !matches!(rec.kind, "tls" | "ssh" | "ike") {
        return Ok(None);
    }
    // 2. Inferred.
    let mut cands: Vec<ImplCandidate> = ctx
        .implementation_evidence
        .iter()
        .filter(|e| {
            exact(&e.location)
                || (!rec.host.is_empty()
                    && !is_network(&e.location)
                    && host_of(&e.location) == rec.host)
        })
        .filter(|e| relevant(&e.name))
        .map(ImplCandidate::of_evidence)
        .collect();
    if !rec.host.is_empty() {
        for l in libraries.iter().filter(|l| relevant(&l.name)) {
            if let Some(o) = l
                .occurrences()
                .iter()
                .find(|o| host_of(&o.location) == rec.host)
            {
                let src = occurrence_source(o).unwrap_or_else(|| "inventory".into());
                cands.push(ImplCandidate::of_component(
                    l,
                    format!("co-located:{src}"),
                    format!("{} found on {} ({})", l.name, rec.host, o.location),
                ));
            }
        }
    }
    let linked: Vec<&String> = [rec.location.as_str(), rec.host.as_str()]
        .iter()
        .filter(|k| !k.is_empty())
        .filter_map(|k| ctx.artifacts.get(*k))
        .flatten()
        .collect();
    for a in linked {
        let prefix = norm_loc(a);
        if prefix.is_empty() {
            continue;
        }
        for l in libraries.iter().filter(|l| relevant(&l.name)) {
            if let Some(o) = l
                .occurrences()
                .iter()
                .find(|o| norm_loc(&o.location).starts_with(&prefix))
            {
                cands.push(ImplCandidate::of_component(
                    l,
                    format!("artifact:{a}"),
                    format!(
                        "{} found in {a}, which this interface runs ({})",
                        l.name, o.location
                    ),
                ));
            }
        }
    }
    if cands.is_empty() {
        return Ok(None);
    }
    agree(&cands, "inferred").map(Some)
}

fn add_used(rec: &mut Rec, comps: &BTreeMap<&str, &CryptoComponent>, r: &str) {
    let Some(c) = comps.get(r) else { return };
    if c.asset_type() != "algorithm" || rec.used.iter().any(|u| u.bom_ref == r) {
        return;
    }
    let prim = c
        .crypto_properties
        .as_ref()
        .and_then(|p| p.algorithm_properties.as_ref())
        .map(|a| a.primitive.clone())
        .unwrap_or_default();
    rec.used.push(Used {
        bom_ref: r.to_string(),
        name: c.name.clone(),
        primitive: prim,
        pqc: c.pqc_status,
    });
    rec.depends.insert(r.to_string());
}

/// Derive the interface records for a document's components.
pub struct Derived {
    pub services: Vec<CryptoService>,
    pub dependencies: Vec<Dependency>,
    /// `(interface bom-ref, plan)` judgements.
    pub plans: Vec<(String, Plan)>,
    pub subject: Option<MetadataComponent>,
    /// `(library bom-ref, interface bom-ref)`: `provides` edges to add.
    pub provides: Vec<(String, String)>,
}

/// Derive every interface QuantaWatch can observe in `components`.
pub fn derive(
    components: &[CryptoComponent],
    dependencies: &[Dependency],
    ctx: &InterfaceContext,
) -> Derived {
    let today = ctx.today.unwrap_or_else(|| Utc::now().date_naive());
    let comps: BTreeMap<&str, &CryptoComponent> =
        components.iter().map(|c| (c.bom_ref.as_str(), c)).collect();
    let mut recs: BTreeMap<String, Rec> = BTreeMap::new();

    // --- TLS / SSH: every place a protocol configuration was seen in use ----
    for c in components.iter().filter(|c| c.asset_type() == "protocol") {
        let Some(pp) = c
            .crypto_properties
            .as_ref()
            .and_then(|p| p.protocol_properties.as_ref())
        else {
            continue;
        };
        let (kind, proto) = match pp.protocol_type.as_str() {
            "tls" => ("tls", "TLS"),
            "ssh" => ("ssh", "SSH"),
            "ipsec" | "ike" => ("ike", "IKE"),
            _ => continue,
        };
        for o in c.occurrences() {
            if o.location.is_empty() {
                continue;
            }
            let src = occurrence_source(o).unwrap_or_default();
            // SSH interfaces are per host (an SSH scan and a host agent's
            // host key describe the same server).
            let key_loc = if kind == "ssh" {
                host_of(&o.location)
            } else {
                o.location.clone()
            };
            let r = format!("{INTERFACE_REF_PREFIX}{kind}/{}", slug(&key_loc));
            let rec = recs.entry(r.clone()).or_insert_with(|| {
                let egress = src == "ai-provider-traffic";
                Rec {
                    bom_ref: r.clone(),
                    name: format!("{key_loc} · {proto}"),
                    kind,
                    location: key_loc.clone(),
                    protocol: Some(proto.into()),
                    interface_type: match (kind, egress) {
                        ("ssh", _) => "management",
                        (_, true) => "interconnect",
                        _ => "service",
                    },
                    roles: if egress {
                        vec![
                            ("client".into(), "endpoint:quantawatch-gateway".into()),
                            ("server".into(), format!("endpoint:{key_loc}")),
                        ]
                    } else {
                        vec![
                            ("client".into(), "endpoint:any-client".into()),
                            ("server".into(), format!("endpoint:{key_loc}")),
                        ]
                    },
                    host: host_of(&key_loc),
                    ..Default::default()
                }
            });
            if is_network(&o.location) || o.location.starts_with("arn:") {
                rec.endpoints.insert(o.location.clone());
            }
            if !src.is_empty() {
                rec.sources.insert(src.clone());
            }
            rec.depends.insert(c.bom_ref.clone());
            if let Some(v) = &pp.version {
                rec.protocol_version.get_or_insert_with(|| v.clone());
                rec.list("protocolVersionsSupported", v.clone());
                rec.basis
                    .entry("protocolVersionsSupported".into())
                    .or_insert_with(|| "versions observed in use (a lower bound)".into());
            }
            let refs: Vec<String> = pp
                .crypto_ref_array
                .iter()
                .cloned()
                .chain(pp.cipher_suites.iter().flat_map(|s| s.algorithms.clone()))
                .collect();
            for a in refs {
                add_used(rec, &comps, &a);
            }
            rec.pqc = Some(match rec.pqc {
                Some(p) => crate::catalog::worst_status([p, c.pqc_status]),
                None => c.pqc_status,
            });
        }
    }

    // Certificates and keys presented at the same place, and keys at rest.
    for c in components {
        let kind = c.asset_type();
        if kind != "certificate" && kind != "related-crypto-material" {
            continue;
        }
        for o in c.occurrences() {
            let src = occurrence_source(o).unwrap_or_default();
            let tls_ref = format!("{INTERFACE_REF_PREFIX}tls/{}", slug(&o.location));
            let ssh_ref = format!("{INTERFACE_REF_PREFIX}ssh/{}", slug(&host_of(&o.location)));
            // A certificate served at a network endpoint is a TLS interface
            // even when the handshake parameters were not recorded.
            if kind == "certificate"
                && matches!(src.as_str(), "tls-endpoint" | "passive-tls")
                && is_network(&o.location)
                && !recs.contains_key(&tls_ref)
            {
                let loc = o.location.clone();
                recs.insert(
                    tls_ref.clone(),
                    Rec {
                        bom_ref: tls_ref.clone(),
                        name: format!("{loc} · TLS"),
                        kind: "tls",
                        location: loc.clone(),
                        protocol: Some("TLS".into()),
                        interface_type: "service",
                        roles: vec![
                            ("client".into(), "endpoint:any-client".into()),
                            ("server".into(), format!("endpoint:{loc}")),
                        ],
                        host: host_of(&loc),
                        endpoints: [loc.clone()].into(),
                        ..Default::default()
                    },
                );
            }
            if let Some(rec) = recs.get_mut(&tls_ref) {
                rec.depends.insert(c.bom_ref.clone());
                if !src.is_empty() {
                    rec.sources.insert(src.clone());
                }
                continue;
            }
            let host_key = o.location.ends_with("/ssh_host_key") || src == "ssh-endpoint";
            if host_key && kind == "related-crypto-material" {
                let loc = host_of(&o.location);
                let rec = recs.entry(ssh_ref.clone()).or_insert_with(|| Rec {
                    bom_ref: ssh_ref.clone(),
                    name: format!("{loc} · SSH"),
                    kind: "ssh",
                    location: loc.clone(),
                    protocol: Some("SSH".into()),
                    interface_type: "management",
                    roles: vec![
                        ("client".into(), "endpoint:administrator".into()),
                        ("server".into(), format!("endpoint:{loc}")),
                    ],
                    host: loc.clone(),
                    ..Default::default()
                });
                rec.depends.insert(c.bom_ref.clone());
                if !src.is_empty() {
                    rec.sources.insert(src.clone());
                }
                if let Some(a) = key_algorithm_ref(c) {
                    add_used(rec, &comps, &a);
                }
                continue;
            }
            if kind != "related-crypto-material" {
                continue;
            }
            // Keys at rest.
            let (skind, store, label) = match src.as_str() {
                "aws-kms" | "gcp-kms" | "azure-key-vault" => {
                    ("kms", kms_store_of(&o.location), "keys in KMS")
                }
                "keystore" => ("keystore", o.location.clone(), "keystore"),
                "data-store" => ("storage", o.location.clone(), "data at rest"),
                "host-agent" if o.location.ends_with("/disk_encryption") => {
                    ("storage", o.location.clone(), "disk encryption")
                }
                "aws-acm-pca" | "quantawatch-pki" => continue,
                _ => continue,
            };
            let r = format!("{INTERFACE_REF_PREFIX}{skind}/{}", slug(&store));
            let rec = recs.entry(r.clone()).or_insert_with(|| Rec {
                bom_ref: r.clone(),
                name: format!("{store} · {label}"),
                kind: skind,
                location: store.clone(),
                interface_type: "storage",
                host: host_of(&store),
                ..Default::default()
            });
            rec.endpoints.insert(store.clone());
            if !src.is_empty() {
                rec.sources.insert(src.clone());
            }
            rec.depends.insert(c.bom_ref.clone());
            if let Some(a) = key_algorithm_ref(c) {
                add_used(rec, &comps, &a);
            }
            if let Some(alg) =
                key_algorithm_ref(c).and_then(|a| comps.get(a.as_str()).map(|x| x.name.clone()))
            {
                rec.list("keyTypes", alg);
            }
        }
    }

    // --- OIDC issuers: the JWS / JWE algorithms and keys they publish ------
    // A published RSA key's own algorithm (RSA-2048, classed as `pke`) is
    // its key type, not RSA key transport: JWE is only what is advertised
    // (RSA-OAEP is a different component). Keys whose algorithm is itself
    // a JOSE algorithm (ECDSA-P256, ML-DSA-65) stay.
    let key_algorithms: BTreeSet<String> = components
        .iter()
        .filter(|c| c.asset_type() == "related-crypto-material")
        .filter_map(key_algorithm_ref)
        .filter(|r| {
            comps
                .get(r.as_str())
                .and_then(|a| a.crypto_properties.as_ref())
                .and_then(|p| p.algorithm_properties.as_ref())
                .is_some_and(|a| a.primitive == "pke")
        })
        .collect();
    for c in components {
        let at = c.asset_type();
        if at != "algorithm" && at != "related-crypto-material" {
            continue;
        }
        if at == "algorithm" && key_algorithms.contains(&c.bom_ref) {
            continue;
        }
        for o in c.occurrences() {
            if occurrence_source(o).as_deref() != Some("oidc-issuer") || o.location.is_empty() {
                continue;
            }
            let loc = o.location.clone();
            let r = format!("{INTERFACE_REF_PREFIX}jose/{}", slug(&loc));
            let rec = recs.entry(r.clone()).or_insert_with(|| Rec {
                bom_ref: r.clone(),
                name: format!("{loc} · OIDC / JOSE"),
                kind: "jose",
                location: loc.clone(),
                // OpenID Connect Discovery 1.0 is what was read.
                protocol: Some("OIDC".into()),
                protocol_version: Some("1.0".into()),
                interface_type: "service",
                roles: vec![
                    ("issuer".into(), format!("endpoint:{loc}")),
                    ("relying-party".into(), "endpoint:token-verifiers".into()),
                ],
                host: host_of(&loc),
                endpoints: [loc.clone()].into(),
                ..Default::default()
            });
            rec.sources.insert("oidc-issuer".into());
            if at == "algorithm" {
                add_used(rec, &comps, &c.bom_ref);
            } else {
                // A published key is a key type, not an algorithm in use:
                // what tokens are signed / encrypted with is the advertised
                // `alg` list (an RSA key is not RSA key transport).
                rec.depends.insert(c.bom_ref.clone());
                if let Some(a) = key_algorithm_ref(c) {
                    if let Some(n) = comps.get(a.as_str()).map(|x| x.name.clone()) {
                        rec.list("keyTypes", n);
                    }
                }
            }
        }
    }

    // --- Certificate issuance: the built-in PKI, private CAs ----------------
    for c in components
        .iter()
        .filter(|c| c.asset_type() == "certificate")
    {
        let Some(ca) = c
            .properties
            .iter()
            .find(|p| p.name == "quantawatch:pki:caFingerprint")
            .map(|p| p.value.clone())
        else {
            continue;
        };
        let short: String = ca.chars().take(16).collect();
        let r = format!("{INTERFACE_REF_PREFIX}x509-issuance/quantawatch-pki-{short}");
        let rec = recs.entry(r.clone()).or_insert_with(|| Rec {
            bom_ref: r.clone(),
            name: format!("QuantaWatch PKI CA {short} · X.509 issuance"),
            kind: "x509-issuance",
            location: format!("pki://ca/{short}"),
            protocol: Some("X.509".into()),
            protocol_version: Some("3".into()),
            interface_type: "service",
            roles: vec![
                ("issuer".into(), format!("endpoint:quantawatch-pki-{short}")),
                (
                    "relying-party".into(),
                    "endpoint:certificate-verifiers".into(),
                ),
            ],
            ..Default::default()
        });
        rec.sources.insert("quantawatch-pki".into());
        rec.endpoints.insert(format!("pki://ca/{short}"));
        if let Some(sig) = c
            .crypto_properties
            .as_ref()
            .and_then(|p| p.certificate_properties.as_ref())
            .and_then(|cp| cp.signature_algorithm_ref.clone())
        {
            add_used(rec, &comps, &sig);
            let name = comps.get(sig.as_str()).map(|x| x.name.clone());
            if let Some(n) = name {
                rec.list("authenticationSupported", n);
            }
        }
        rec.pqc = Some(match rec.pqc {
            Some(p) if is_pq(p) => p,
            _ => c.pqc_status,
        });
    }

    // --- Hardware: HSMs (PKCS#11) and VPN gateways (IKE) ---------------------
    for d in &ctx.hardware {
        let (kind, proto, itype, label) = match d.class.as_str() {
            "hsm" => ("pkcs11", "PKCS#11", "interconnect", "Link to the HSM"),
            "vpn_gateway" => ("ike", "IKE", "service", "VPN gateway"),
            _ => continue,
        };
        let r = format!("{INTERFACE_REF_PREFIX}{kind}/{}", slug(&d.id));
        let rec = recs.entry(r.clone()).or_insert_with(|| Rec {
            bom_ref: r.clone(),
            name: format!("{label} {} · {proto}", d.name),
            kind,
            location: d.address.clone().unwrap_or_else(|| d.name.clone()),
            protocol: Some(proto.into()),
            interface_type: itype,
            roles: vec![
                ("client".into(), "endpoint:applications".into()),
                ("server".into(), format!("endpoint:{}", d.name)),
            ],
            host: d.address.clone().map(|a| host_of(&a)).unwrap_or_default(),
            ..Default::default()
        });
        rec.sources.insert("hardware".into());
        if let Some(a) = &d.address {
            rec.endpoints.insert(a.clone());
        }
        for a in &d.algorithms {
            rec.list("keyTypesSupported", a.clone());
        }
        rec.facts.insert("providerLocation", "hsm".into());
        rec.basis.insert(
            "providerLocation".into(),
            format!("hardware device {} (class {})", d.id, d.class),
        );
        rec.list("externalDependencies", "hsm");
        rec.hardware_replace_before = d.replace_before;
        rec.device = Some(d.id.clone());
    }

    // --- Key-management surfaces (Vault PKI) --------------------------------
    for m in &ctx.management {
        let r = format!("{INTERFACE_REF_PREFIX}pki-management/{}", slug(&m.id));
        let rec = recs.entry(r.clone()).or_insert_with(|| Rec {
            bom_ref: r.clone(),
            name: format!("{} · key management", m.name),
            kind: "pki-management",
            location: m.address.clone(),
            protocol: Some(m.protocol.clone()),
            interface_type: "management",
            roles: vec![
                ("administrator".into(), "endpoint:pki-operators".into()),
                ("server".into(), format!("endpoint:{}", m.address)),
            ],
            host: host_of(&m.address),
            ..Default::default()
        });
        rec.sources.insert(m.source.clone());
        rec.endpoints.insert(m.address.clone());
        rec.facts
            .insert("keyManagementFunction", "keys-and-certificates".into());
        for k in &m.key_types_supported {
            rec.list("keyTypesSupported", k.clone());
        }
        for k in &m.key_types {
            rec.list("keyTypes", k.clone());
        }
        for k in &m.key_operations {
            rec.list("keyOperations", k.clone());
        }
        rec.list("externalDependencies", "certificate-authority");
    }

    // --- Answers --------------------------------------------------------------
    let libraries: Vec<&CryptoComponent> = components
        .iter()
        .filter(|c| c.component_type == "library")
        .collect();
    let canary_of = |loc: &str| -> Option<&CanaryReport> {
        ctx.canaries
            .iter()
            .filter(|c| {
                format!("{}:{}", c.host, c.port).eq_ignore_ascii_case(loc)
                    || c.target.eq_ignore_ascii_case(loc)
            })
            .max_by_key(|c| c.tested_at)
    };
    let mut plans = Vec::new();
    let mut provides = Vec::new();
    let mut out_deps: Vec<Dependency> = Vec::new();
    let mut out_services = Vec::new();
    for rec in recs.values_mut() {
        // Candidate provider: a crypto library seen on the same host.
        if !rec.host.is_empty() {
            let on_host: Vec<&&CryptoComponent> = libraries
                .iter()
                .filter(|l| {
                    l.occurrences()
                        .iter()
                        .any(|o| host_of(&o.location) == rec.host)
                })
                .filter(|l| kb_id(&l.name).is_some())
                .collect();
            if on_host.len() == 1 {
                let l = on_host[0];
                rec.candidate = Some((l.bom_ref.clone(), l.name.clone(), l.version.clone()));
            }
        }
        // A library that declares it provides this interface (an imported
        // vendor CBOM) is the implementation.
        let edge = dependencies
            .iter()
            .find(|d| d.provides.contains(&rec.bom_ref))
            .map(|d| d.reference.clone());
        let tagged = ctx
            .implementations
            .get(&rec.location)
            .or_else(|| ctx.implementations.get(&rec.host))
            .filter(|l| {
                comps
                    .get(l.as_str())
                    .is_some_and(|c| c.component_type == "library")
            })
            .cloned();
        rec.provider = edge.clone().or(tagged);
        if let Some(l) = &rec.provider {
            provides.push((l.clone(), rec.bom_ref.clone()));
        }
        // How the implementation is known: declared (always wins), else
        // measured or inferred from evidence, else not stated.
        rec.implementation = match rec.provider.as_ref().and_then(|p| comps.get(p.as_str())) {
            Some(c) => Some(Implementation {
                name: c.name.clone(),
                version: c.version.clone(),
                purl: c.purl.clone(),
                confidence: "declared",
                source: if edge.is_some() {
                    "provides".into()
                } else {
                    "implementation-tag".into()
                },
                basis: if edge.is_some() {
                    format!("{} declares it provides this interface", c.bom_ref)
                } else {
                    format!("operator tag implementation:{}", c.bom_ref)
                },
            }),
            None => match infer_implementation(rec, &libraries, ctx) {
                Ok(im) => im,
                Err(why) => {
                    rec.basis.insert("implementation".into(), why);
                    None
                }
            },
        };
        if let Some(im) = &rec.implementation {
            let attr = if im.confidence == "measured" {
                "implementationPurl"
            } else {
                "implementation"
            };
            if im.confidence != "declared" {
                rec.basis.insert(
                    attr.into(),
                    format!("{} ({}): {}", im.confidence, im.source, im.basis),
                );
            }
        }
        answer(rec, &comps, ctx, canary_of(&rec.location), today);
        let plan = plan_for(rec);
        plans.push((rec.bom_ref.clone(), plan));
        let (svc, deps) = to_service(rec);
        out_services.push(svc);
        out_deps.push(deps);
    }

    let subject = ctx.subject.as_ref().map(|s| subject_component(s, &recs));
    Derived {
        services: out_services,
        dependencies: out_deps,
        plans,
        subject,
        provides,
    }
}

fn key_algorithm_ref(c: &CryptoComponent) -> Option<String> {
    c.crypto_properties
        .as_ref()?
        .related_crypto_material_properties
        .as_ref()?
        .algorithm_ref
        .clone()
}

/// The `metadata.component` describing the deployment: subject type, tag-URI
/// identifier, coverage, and (when no management interface was reached) the
/// reason the WG accepts at the `observed` stage.
fn subject_component(s: &SubjectInfo, recs: &BTreeMap<String, Rec>) -> MetadataComponent {
    let mut props = vec![
        Property::new(format!("{PROP}subjectType"), "deployment"),
        Property::new(format!("{PROP}subjectIdentifier"), s.identifier.clone()),
        // An observation never proves it saw every interface.
        Property::new(format!("{PROP}coverage"), "partial"),
    ];
    if !recs.values().any(|r| r.interface_type == "management") {
        props.push(Property::new(
            format!("{PROP}managementInterfaceAbsence"),
            "not-reached",
        ));
    }
    MetadataComponent {
        component_type: "application".into(),
        bom_ref: Some("subject".into()),
        name: s.name.clone(),
        version: None,
        description: s.description.clone(),
        properties: props,
    }
}

fn answer(
    rec: &mut Rec,
    comps: &BTreeMap<&str, &CryptoComponent>,
    ctx: &InterfaceContext,
    canary: Option<&CanaryReport>,
    today: NaiveDate,
) {
    let kex: Vec<Used> = rec.uses(KEX).into_iter().cloned().collect();
    let enc: Vec<Used> = rec.uses(ENC).into_iter().cloned().collect();
    let integ: Vec<Used> = rec.uses(INTEGRITY).into_iter().cloned().collect();
    let mut sig: Vec<String> = rec.uses(SIG).iter().map(|u| u.name.clone()).collect();
    // A certificate's signature algorithm is the authentication the WG reads.
    for d in rec.depends.clone() {
        if let Some(c) = comps.get(d.as_str()) {
            if let Some(s) = c
                .crypto_properties
                .as_ref()
                .and_then(|p| p.certificate_properties.as_ref())
                .and_then(|cp| cp.signature_algorithm_ref.as_ref())
                .and_then(|r| comps.get(r.as_str()))
            {
                sig.push(s.name.clone());
                rec.cert_auth = true;
            }
        }
    }
    let sig_pq = rec
        .depends
        .iter()
        .filter_map(|d| comps.get(d.as_str()))
        .filter(|c| c.asset_type() == "certificate")
        .any(|c| is_pq(c.pqc_status))
        || rec.uses(SIG).iter().any(|u| is_pq(u.pqc));
    // RSA key transport and other non-native key-exchange values: the WG
    // mapping reads only `kem` / `key-agree` primitives, so name them.
    let pke: Vec<String> = rec.uses(&["pke"]).iter().map(|u| u.name.clone()).collect();
    if !pke.is_empty() && kex.is_empty() && matches!(rec.kind, "tls" | "jose") {
        rec.literal.insert("keyExchange", pke.join(","));
    }
    for g in &kex {
        rec.list("keyExchangeSupported", g.name.clone());
    }
    for s in &sig {
        rec.list("authenticationSupported", s.clone());
    }
    if !kex.is_empty() {
        rec.basis
            .entry("keyExchangeSupported".into())
            .or_insert_with(|| "groups observed in use (a lower bound)".into());
    }

    // Library knowledge base on the implementation (or the co-located
    // candidate, which only ever informs answers marked as such).
    // Measured implementations are as certain as declared ones; inferred
    // ones only inform answers marked as inferred.
    let from_impl = |want: &str| {
        rec.implementation
            .as_ref()
            .filter(|im| im.confidence == want && kb_id(&im.name).is_some())
            .map(|im| (im.source.clone(), im.name.clone(), im.version.clone()))
    };
    let lib = rec
        .provider
        .as_ref()
        .and_then(|p| comps.get(p.as_str()))
        .map(|c| (c.bom_ref.clone(), c.name.clone(), c.version.clone(), true))
        .or_else(|| from_impl("measured").map(|(r, n, v)| (r, n, v, true)))
        .or_else(|| from_impl("inferred").map(|(r, n, v)| (r, n, v, false)))
        .or_else(|| rec.candidate.clone().map(|(r, n, v)| (r, n, v, false)));
    let lib_is_candidate = rec
        .candidate
        .as_ref()
        .is_some_and(|(r, _, _)| lib.as_ref().is_some_and(|l| &l.0 == r));
    let kb = lib.as_ref().and_then(|(_, n, v, certain)| {
        kb_id(n).map(|id| {
            (
                cryptolib::assess(id, v.as_deref(), today),
                n.clone(),
                *certain,
            )
        })
    });
    if let Some((_, n, _, true)) = &lib {
        if !rec.facts.contains_key("providerLocation") {
            rec.fact(
                "providerLocation",
                "software",
                format!("implemented by the software library {n}"),
            );
        }
    }
    if let Some((r, n, _, false)) = lib.as_ref().filter(|_| lib_is_candidate) {
        rec.basis.insert(
            "candidateProvider".into(),
            format!("{n} ({r}) is the only catalogued crypto library seen on {}; not asserted as the implementation", rec.host),
        );
    }
    let kb_basis = |kb: &(cryptolib::LibAssessment, String, bool)| {
        format!(
            "library knowledge base: {} {} ({}){}; {}",
            kb.0.display,
            match kb.0.pqc {
                PqcCapability::DefaultHybrid => "negotiates hybrid by default",
                PqcCapability::Available => "offers ML-KEM / ML-DSA (opt-in)",
                PqcCapability::DraftOnly => "only pre-standard drafts",
                PqcCapability::None => "no PQC",
                PqcCapability::Unknown => "PQC capability unknown",
            },
            kb.0.pqc_detail,
            if kb.2 {
                ""
            } else {
                " — co-located library, inferred"
            },
            kb.0.citation
        )
    };

    // JOSE: JWS signs (or MACs) tokens; only JWE algorithms (key
    // management + content encryption) establish keys and encrypt.
    let jwe = rec.kind == "jose" && (!kex.is_empty() || !pke.is_empty() || !enc.is_empty());
    let jose_served: &[&str] = if jwe {
        &[
            "key-establishment",
            "encryption",
            "entity-authentication",
            "data-integrity",
            "non-repudiation",
        ]
    } else {
        &["entity-authentication", "data-integrity", "non-repudiation"]
    };
    let served: &[&str] = match rec.kind {
        "jose" => jose_served,
        "tls" | "ssh" | "ike" => &[
            "key-establishment",
            "encryption",
            "entity-authentication",
            "data-integrity",
            "key-derivation",
        ],
        "pkcs11" => &[
            "key-establishment",
            "encryption",
            "entity-authentication",
            "data-integrity",
            "non-repudiation",
            "key-protection",
            "key-derivation",
        ],
        "storage" | "kms" | "keystore" => &["encryption", "data-integrity", "key-protection"],
        "x509-issuance" => &["entity-authentication", "non-repudiation"],
        "pki-management" => &["entity-authentication", "key-protection"],
        _ => PURPOSES,
    };
    let proto_label = rec.protocol.clone().unwrap_or_else(|| rec.kind.to_string());
    for p in PURPOSES {
        if !served.contains(p) {
            rec.purposes
                .insert(p, PurposeAnswer::not_served(&proto_label));
        }
    }

    // Q1 / Q2 / Q4: key establishment. The canary's findings about peers
    // (coexistence, path constraints) stand whatever else is known.
    let from_canary = match canary.filter(|_| served.contains(&"key-establishment")) {
        None => None,
        Some(c) => {
            rec.canary_seen = true;
            let when = c.tested_at.format("%Y-%m-%d").to_string();
            let b = format!("interop canary {when}: {}", c.summary);
            match c.verdict {
                CanaryVerdict::ReadyForHybridRequired => {
                    rec.fact("enablementMethod", "already-enabled", b.clone());
                    rec.fact("coexistence", "simultaneous", b.clone());
                    Some(PurposeAnswer::available(b))
                }
                CanaryVerdict::AlreadyHybridRequired => {
                    rec.fact("enablementMethod", "already-enabled", b.clone());
                    rec.fact("coexistence", "exclusive", b.clone());
                    Some(PurposeAnswer::available(b))
                }
                CanaryVerdict::PathIntolerant => {
                    rec.peer_constraint = true;
                    rec.fact(
                    "integrationConstraints",
                    "A large or split hybrid ClientHello is dropped or reset on the path to this server while classical handshakes succeed: a middlebox or the server is intolerant, so peers cannot use hybrid until the path is fixed",
                    b.clone(),
                );
                    None
                }
                CanaryVerdict::ServerNotHybrid => {
                    rec.fact(
                    "integrationConstraints",
                    "The server answers a hybrid-capable ClientHello with a classical group: requiring hybrid now would break every client",
                    b.clone(),
                );
                    rec.fact(
                        "negotiationControl",
                        "Server-selected from the client's offered groups (TLS supported_groups)",
                        b.clone(),
                    );
                    None
                }
                _ => None,
            }
        }
    };
    let ke = if !served.contains(&"key-establishment") {
        None
    } else if kex.iter().any(|g| is_pq(g.pqc)) {
        rec.fact(
            "enablementMethod",
            "already-enabled",
            format!(
                "observed negotiating {}",
                kex.iter()
                    .filter(|g| is_pq(g.pqc))
                    .map(|g| g.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        Some(PurposeAnswer::available(
            "hybrid / post-quantum key establishment observed in use",
        ))
    } else {
        from_canary
    };
    let ke = match (ke, &kb) {
        (Some(a), _) => Some(a),
        (None, Some(k)) if served.contains(&"key-establishment") => match k.0.pqc {
            PqcCapability::DefaultHybrid | PqcCapability::Available => {
                rec.fact("enablementMethod", "configuration", kb_basis(k));
                Some(PurposeAnswer::available(kb_basis(k)))
            }
            PqcCapability::None | PqcCapability::DraftOnly => {
                if let Some(v) = k.0.upgrade_to {
                    rec.fact("enablementMethod", "software-update", kb_basis(k));
                    rec.fact(
                        "minimumProductVersion",
                        format!("{} {v}", k.0.display),
                        kb_basis(k),
                    );
                    rec.upgrade_to = Some(format!("{} {v}", k.0.display));
                    Some(PurposeAnswer {
                        status: Some("available"),
                        basis: format!("{} (by upgrading)", kb_basis(k)),
                        ..Default::default()
                    })
                } else {
                    Some(PurposeAnswer {
                        status: Some("not-planned"),
                        blocked_by: Some("provider"),
                        basis: kb_basis(k),
                        ..Default::default()
                    })
                }
            }
            PqcCapability::Unknown => None,
        },
        _ => None,
    };
    if served.contains(&"key-establishment") {
        rec.purposes.insert(
            "key-establishment",
            ke.unwrap_or_else(|| {
                PurposeAnswer::unknown(
                    "no hybrid group observed, no interop canary run and no catalogued implementation",
                )
            }),
        );
    }

    // Entity authentication.
    if served.contains(&"entity-authentication") {
        let a = if sig_pq {
            PurposeAnswer::available("post-quantum / hybrid signature observed in use")
        } else if rec.kind == "x509-issuance" {
            // The built-in PKI issues hybrid (ML-DSA-65 + classical) certificates.
            rec.facts
                .entry("enablementMethod")
                .or_insert_with(|| "configuration".into());
            rec.basis
                .entry("enablementMethod".into())
                .or_insert_with(|| {
                    "QuantaWatch PKI issues hybrid ML-DSA-65 certificates (key_type: hybrid)".into()
                });
            PurposeAnswer::available(
                "QuantaWatch PKI issues hybrid ML-DSA-65 certificates (key_type: hybrid)",
            )
        } else if let Some(k) = kb.as_ref().filter(|k| {
            matches!(
                k.0.pqc,
                PqcCapability::DefaultHybrid | PqcCapability::Available
            ) && k.0.pqc_detail.contains("ML-DSA")
        }) {
            PurposeAnswer::available(kb_basis(k))
        } else if rec
            .lists
            .get("keyTypesSupported")
            .is_some_and(|ks| ks.iter().any(|k| k.to_uppercase().contains("ML-DSA")))
        {
            PurposeAnswer::available("ML-DSA among the key types the surface supports")
        } else {
            PurposeAnswer::unknown(
                "no post-quantum signature observed and no catalogued capability",
            )
        };
        rec.purposes.insert("entity-authentication", a);
    }

    // Symmetric jobs: quantum-safe at current sizes; AES-128 needs a config change.
    let symmetric = |rec: &mut Rec, purpose: &'static str, used: &[Used], what: &str| {
        if !served.contains(&purpose) {
            return;
        }
        let a = if used.is_empty() {
            PurposeAnswer::unknown(format!("no {what} algorithm observed"))
        } else {
            PurposeAnswer::available(format!(
                "{} in use (symmetric; quantum-safe at 256-bit, configuration otherwise)",
                used.iter()
                    .map(|u| u.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        };
        rec.purposes.insert(purpose, a);
    };
    symmetric(rec, "encryption", &enc, "encryption");
    symmetric(
        rec,
        "data-integrity",
        &if integ.is_empty() {
            enc.clone()
        } else {
            integ.clone()
        },
        "integrity",
    );
    if served.contains(&"key-derivation") {
        rec.purposes.insert(
            "key-derivation",
            if rec.kind == "tls" && rec.protocol_version.as_deref() == Some("1.3") {
                PurposeAnswer::available("TLS 1.3 HKDF (symmetric)")
            } else {
                PurposeAnswer::unknown("key derivation function not observed")
            },
        );
    }
    if served.contains(&"key-protection") {
        rec.purposes.insert(
            "key-protection",
            PurposeAnswer::unknown("how the keys are wrapped at rest is not observed"),
        );
    }
    if served.contains(&"non-repudiation") && !rec.purposes.contains_key("non-repudiation") {
        let a = rec
            .purposes
            .get("entity-authentication")
            .cloned()
            .unwrap_or_else(|| PurposeAnswer::unknown("signature capability not observed"));
        rec.purposes.insert("non-repudiation", a);
    }

    // Hardware verdicts override: the silicon decides.
    if let Some(d) = ctx
        .hardware
        .iter()
        .find(|d| rec.device.as_deref() == Some(d.id.as_str()))
    {
        let b = format!("hardware engine verdict '{}': {}", d.verdict, d.summary);
        let pq_hw = d.algorithms.iter().any(|a| {
            let u = a.to_uppercase();
            u.contains("ML-KEM") || u.contains("ML-DSA") || u.contains("SLH-DSA")
        });
        match d.verdict.as_str() {
            "replace" => {
                rec.fact("enablementMethod", "hardware-change", b.clone());
                for p in [
                    "key-establishment",
                    "entity-authentication",
                    "key-protection",
                ] {
                    rec.purposes.insert(
                        p,
                        PurposeAnswer {
                            status: Some("not-planned"),
                            blocked_by: Some("hardware"),
                            basis: b.clone(),
                            ..Default::default()
                        },
                    );
                }
            }
            "software-upgradable" => {
                rec.fact("enablementMethod", "software-update", b.clone());
                if let Some(v) = &d.firmware_version {
                    rec.basis
                        .insert("firmware".into(), format!("current firmware {v}"));
                }
                rec.fact(
                    "minimumProductVersion",
                    "firmware release with PQC support (see hardware engine)",
                    b.clone(),
                );
                for p in ["key-establishment", "entity-authentication"] {
                    rec.purposes
                        .insert(p, PurposeAnswer::available(format!("{b} (by upgrading)")));
                }
            }
            "no-action" if pq_hw => {
                rec.fact("enablementMethod", "already-enabled", b.clone());
                for p in [
                    "key-establishment",
                    "entity-authentication",
                    "key-protection",
                ] {
                    rec.purposes.insert(p, PurposeAnswer::available(b.clone()));
                }
            }
            _ => {}
        }
    }

    // Defaults that are facts of the kind of interface.
    match rec.kind {
        "kms" => {
            rec.list("externalDependencies", "key-vault");
            rec.fact(
                "keyStoreLocation",
                "external-vault",
                "cloud KMS / key vault",
            );
            if rec.sources.iter().all(|s| s == "aws-kms") {
                rec.fact(
                    "providerLocation",
                    "hsm",
                    "AWS KMS keys are generated and used only inside the service's HSMs",
                );
            }
        }
        "keystore" => {
            rec.fact("keyStoreLocation", "software", "keystore file");
            rec.fact("providerLocation", "software", "keystore file");
        }
        "x509-issuance" => {
            rec.literal.insert("keyExchange", "none".into());
            rec.literal.insert("encryption", "none".into());
            rec.fact(
                "providerLocation",
                "software",
                "QuantaWatch PKI software CA",
            );
            rec.fact(
                "coexistence",
                "simultaneous",
                "a CA can issue classical and hybrid certificates side by side",
            );
        }
        "jose" => {
            if !jwe {
                rec.literal.insert("keyExchange", "none".into());
                rec.literal.insert("encryption", "none".into());
            }
            // HMAC-signed tokens: the MAC is the authentication.
            let macs: Vec<String> = rec.uses(&["mac"]).iter().map(|u| u.name.clone()).collect();
            if rec.uses(SIG).is_empty() && !macs.is_empty() {
                rec.literal.insert("authentication", macs.join(","));
            }
            for m in macs {
                rec.list("authenticationSupported", m);
            }
            rec.list("protocolVersionsSupported", "1.0");
            rec.fact(
                "negotiationControl",
                "Issuer-selected per token: the JWS / JWE `alg` header names the algorithm; relying parties accept only the algorithms they are configured to accept",
                "RFC 7515 section 4.1.1; OpenID Connect Discovery 1.0 section 3",
            );
            rec.fact(
                "coexistence",
                "simultaneous",
                "a JWKS publishes several keys and algorithms side by side, chosen per token by kid / alg (RFC 7517 section 5)",
            );
        }
        _ => {}
    }
    if rec
        .depends
        .iter()
        .filter_map(|d| comps.get(d.as_str()))
        .any(|c| c.asset_type() == "certificate")
    {
        rec.list("externalDependencies", "certificate-authority");
    }
    if rec
        .sources
        .iter()
        .any(|s| s == "tls-endpoint" || s == "ssh-endpoint" || s == "oidc-issuer")
    {
        rec.list("observationMethod", "active-probe");
    }
    if rec
        .sources
        .iter()
        .any(|s| s == "passive-tls" || s == "ai-provider-traffic")
    {
        rec.list("observationMethod", "passive-sensor");
    }
    if rec.sources.iter().any(|s| s == "host-agent") {
        rec.list("observationMethod", "endpoint-query");
    }
    if rec.sources.iter().any(|s| {
        matches!(
            s.as_str(),
            "aws-kms" | "gcp-kms" | "azure-key-vault" | "aws-elb" | "vault_pki" | "quantawatch-pki"
        )
    }) {
        rec.list("observationMethod", "platform-query");
    }
    if rec
        .sources
        .iter()
        .any(|s| s == "keystore" || s == "data-store")
    {
        rec.list("observationMethod", "inspection");
    }

    // Q5: assurance.
    let query = match (&rec.provider, &rec.kind) {
        (Some(p), _) => comps.get(p.as_str()).map(|c| AssuranceQuery {
            kind: "library".into(),
            name: c.name.clone(),
            version: c.version.clone(),
            purl: c.purl.clone(),
            manufacturer: None,
            fips_signals: fips_signals_of(c),
        }),
        (None, _)
            if rec
                .implementation
                .as_ref()
                .is_some_and(|im| im.confidence == "measured") =>
        {
            rec.implementation.as_ref().map(|im| AssuranceQuery {
                kind: "library".into(),
                name: im.name.clone(),
                version: im.version.clone(),
                purl: im.purl.clone(),
                manufacturer: None,
                // A measured implementation (an SSH banner, a listener's
                // TLS library) carries no FIPS-build evidence of its own.
                fips_signals: Vec::new(),
            })
        }
        (None, &"pkcs11") | (None, &"ike") => ctx
            .hardware
            .iter()
            .find(|d| rec.device.as_deref() == Some(d.id.as_str()))
            .map(|d| AssuranceQuery {
                kind: "device".into(),
                name: d.model.clone().unwrap_or_else(|| d.name.clone()),
                version: d.firmware_version.clone(),
                purl: None,
                manufacturer: d.manufacturer.clone(),
                fips_signals: Vec::new(),
            }),
        (None, &"kms") => rec.sources.iter().next().map(|s| AssuranceQuery {
            kind: "service".into(),
            name: s.clone(),
            version: None,
            purl: None,
            manufacturer: None,
            fips_signals: Vec::new(),
        }),
        _ => None,
    };
    if let (Some(src), Some(q)) = (&ctx.assurance, query) {
        if let Some(mv) = src.module_validation(&q) {
            let basis = format!(
                "assurance lookup for {} {}{}{}",
                q.kind,
                q.name,
                q.version
                    .as_deref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default(),
                if mv.basis.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", mv.basis)
                }
            );
            if let Some(scheme) = &mv.scheme {
                rec.fact("moduleValidationScheme", scheme.clone(), basis.clone());
                if let Some(r) = &mv.reference {
                    rec.fact("moduleValidationRef", r.clone(), basis.clone());
                }
            } else {
                let mut why: Vec<&str> = Vec::new();
                if !mv.candidates.is_empty() {
                    why.push("candidate certificate(s) only, validation not established");
                }
                if let Some(r) = &mv.register {
                    why.push(r);
                }
                if !why.is_empty() {
                    rec.basis.insert(
                        "moduleValidationScheme".into(),
                        format!("{basis}: {}", why.join("; ")),
                    );
                }
            }
            rec.assurance_validated
                .extend(mv.certificates.iter().map(CertificateFact::line));
            rec.assurance_candidates
                .extend(mv.candidates.iter().map(CertificateFact::line));
            if let Some(vm) = &mv.validated_mode {
                for a in rec.purposes.values_mut() {
                    if a.status == Some("available") {
                        a.validated_mode = Some(vm.clone());
                    }
                }
            }
        }
    }
}

/// [`AssuranceSource`] over the `qw-assurance` snapshot (NIST CMVP / CAVP,
/// Common Criteria portal, ENISA EUCC) and, when the snapshot carries one,
/// its full register index. Only a high-confidence curated match that claims
/// validation is established; every other match — including a register
/// listing by name — is a candidate. The "not listed as of <date>" wording
/// appears only when the register index was consulted.
pub struct SnapshotAssurance {
    snapshot: Arc<qw_assurance::Snapshot>,
    today: NaiveDate,
}

impl SnapshotAssurance {
    pub fn new(snapshot: Arc<qw_assurance::Snapshot>) -> Self {
        Self {
            snapshot,
            today: Utc::now().date_naive(),
        }
    }
    /// The snapshot compiled into the binary.
    pub fn embedded() -> Self {
        Self::new(Arc::new(qw_assurance::Snapshot::embedded()))
    }
    /// Evaluate certificate status at `today` (tests, reproducible output).
    pub fn at(mut self, today: NaiveDate) -> Self {
        self.today = today;
        self
    }
}

fn fact_of(program: &str, m: &qw_assurance::ModuleMatch) -> CertificateFact {
    let conf = match m.confidence {
        qw_assurance::Confidence::High => "high",
        qw_assurance::Confidence::Medium => "medium",
        qw_assurance::Confidence::Low => "low",
    };
    let mut why = m.not_claimed_because.clone();
    if !m.claims_validation && why.is_empty() {
        why.push(format!("certificate status {}", m.module.status));
    }
    CertificateFact {
        program: if m.module.program.is_empty() {
            program.to_string()
        } else {
            m.module.program.clone()
        },
        certificate: m
            .module
            .certificate
            .clone()
            .or_else(|| m.module.portal_id.clone())
            .unwrap_or_else(|| m.module.id.clone()),
        standard: m.module.standard.clone().unwrap_or_default(),
        status: m.module.status.clone(),
        source_url: m.module.source_url.clone(),
        retrieved: m
            .module
            .status_checked
            .clone()
            .unwrap_or_else(|| m.module.retrieved.clone()),
        confidence: conf.into(),
        not_claimed_because: if m.claims_validation { Vec::new() } else { why },
    }
}

/// A register listing as a candidate fact (never established: the
/// registers carry no versions).
fn register_fact(m: &qw_assurance::RegisterMatch, as_of: &str) -> Option<CertificateFact> {
    use qw_assurance::register::{CC, CMVP, EUCC};
    let e = &m.entry;
    let program = match e.register.as_str() {
        CMVP => "fips140",
        CC => "cc",
        EUCC => "eucc",
        _ => return None, // MIP / IUT: no certificate
    };
    Some(CertificateFact {
        program: program.into(),
        certificate: e.id.clone().unwrap_or_else(|| e.label()),
        standard: e.standard.clone().unwrap_or_default(),
        status: e.status.clone(),
        source_url: e.url.clone().unwrap_or_default(),
        retrieved: as_of.to_string(),
        confidence: "medium".into(),
        not_claimed_because: vec![format!(
            "register listing by name ({} / {}); the register states no versions, so the version is not verified",
            e.name, e.vendor
        )],
    })
}

impl AssuranceSource for SnapshotAssurance {
    fn module_validation(&self, q: &AssuranceQuery) -> Option<ModuleValidation> {
        let mut markers = Vec::new();
        for s in [Some(&q.name), q.purl.as_ref(), q.version.as_ref()]
            .into_iter()
            .flatten()
        {
            if s.to_lowercase().contains("fips") {
                markers.push(s.clone());
            }
        }
        let query = qw_assurance::Query {
            library: q.name.clone(),
            version: q.version.clone(),
            vendor: q.manufacturer.clone(),
            platform: None,
            markers,
            signals: q.fips_signals.clone(),
        };
        let a = self.snapshot.assess(&query, self.today);
        let mut out = ModuleValidation {
            basis: match &a.register_as_of {
                Some(d) => format!(
                    "qw-assurance snapshot {} and register index of {d}",
                    a.snapshot_version
                ),
                None => format!("qw-assurance snapshot {}", a.snapshot_version),
            },
            ..Default::default()
        };
        for (program, r) in [("fips140", &a.fips140), ("cc", &a.common_criteria)] {
            for m in &r.matches {
                let f = fact_of(program, m);
                if m.claims_validation {
                    if program == "fips140" && out.scheme.is_none() {
                        out.scheme = match f.standard.as_str() {
                            "FIPS 140-3" => Some("fips-140-3".into()),
                            "FIPS 140-2" => Some("fips-140-2".into()),
                            _ => None,
                        };
                        out.reference = Some(f.source_url.clone());
                    }
                    out.certificates.push(f);
                } else {
                    out.candidates.push(f);
                }
            }
        }
        // Programs the curated layer had nothing for: the register decided.
        let mut notes = Vec::new();
        for r in [&a.fips140, &a.common_criteria] {
            if r.basis != qw_assurance::VerdictBasis::Register {
                continue;
            }
            if let Some(lk) = &r.register {
                out.candidates
                    .extend(lk.listed().filter_map(|m| register_fact(m, &lk.as_of)));
            }
            notes.push(r.summary.clone());
        }
        if !notes.is_empty() {
            out.register = Some(notes.join("; "));
        }
        (out.scheme.is_some()
            || !out.certificates.is_empty()
            || !out.candidates.is_empty()
            || out.register.is_some())
        .then_some(out)
    }
}

/// A next step / who acts judgement for one interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    /// Always [`PLAN_TYPE`].
    #[serde(rename = "type")]
    pub kind: String,
    pub summary: String,
    /// `none` | `switch-on` | `upgrade` | `order-hardware` | `await-supplier`
    /// | `await-standard` | `investigate`.
    pub next_step: String,
    /// Human-readable next step ("Upgrade OpenSSL to 3.5.0").
    pub next_step_text: String,
    /// `none` | `you` | `you-then-peers` | `supplier` | `hardware`.
    pub who_acts: String,
    /// `P0` | `P1` | `P2`.
    pub priority: String,
    /// The purpose the plan is about.
    pub purpose: String,
}

impl Plan {
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_str::<Plan>(text)
            .ok()
            .filter(|p| p.kind == PLAN_TYPE)
    }
}

fn plan_for(rec: &Rec) -> Plan {
    let focus = match rec.kind {
        "storage" | "kms" | "keystore" => "key-protection",
        "x509-issuance" | "pki-management" | "jose" => "entity-authentication",
        _ => "key-establishment",
    };
    let a = rec.purposes.get(focus).cloned().unwrap_or_default();
    let method = rec.facts.get("enablementMethod").map(String::as_str);
    let signing = focus == "entity-authentication";
    let weak = rec.used.iter().any(|u| u.pqc == PqcStatus::ClassicalWeak);
    let vulnerable_in_use = rec.used.iter().any(|u| {
        matches!(
            u.primitive.as_str(),
            "kem" | "key-agree" | "pke" | "signature"
        ) && !is_pq(u.pqc)
    });
    let priority = if weak {
        "P0"
    } else if vulnerable_in_use && matches!(rec.interface_type, "service" | "interconnect" | "peer")
    {
        "P1"
    } else {
        "P2"
    };
    let peers = if rec.peer_constraint || signing {
        "you-then-peers"
    } else {
        "you"
    };
    let (step, text, who) = match (a.status, method, a.blocked_by) {
        (_, Some("hardware-change"), _) | (_, _, Some("hardware")) => (
            "order-hardware",
            match rec.hardware_replace_before {
                Some(d) => format!("Order new hardware (replace before {d})"),
                None => "Order new hardware".to_string(),
            },
            "hardware",
        ),
        (Some("available"), Some("already-enabled"), _) => (
            "none",
            "None: post-quantum already in use".to_string(),
            "none",
        ),
        (Some("available"), Some("software-update"), _) => (
            "upgrade",
            match &rec.upgrade_to {
                Some(v) => format!("Upgrade to {v}"),
                None => "Apply the software / firmware update".to_string(),
            },
            peers,
        ),
        (Some("available"), _, _) => (
            "switch-on",
            if rec.kind == "jose" {
                "Switch on now: publish an ML-DSA signing key and sign tokens with it".to_string()
            } else if signing {
                "Switch on now: issue hybrid ML-DSA certificates".to_string()
            } else {
                "Switch on now: enable the hybrid group (X25519MLKEM768)".to_string()
            },
            peers,
        ),
        (Some(_), _, Some("standard")) => (
            "await-standard",
            "Wait for the standard; revisit at the next review".to_string(),
            "supplier",
        ),
        (Some(_), _, Some(_)) => (
            "await-supplier",
            match &a.roadmap_ref {
                Some(r) => format!("Escalate to the supplier ({r})"),
                None => "Escalate to the supplier".to_string(),
            },
            "supplier",
        ),
        _ => (
            "investigate",
            match rec.kind {
                "tls" if rec.canary_seen => {
                    "Identify the TLS library or server software to establish its capability"
                        .to_string()
                }
                "tls" => {
                    "Establish capability: run the interop canary and identify the TLS library"
                        .to_string()
                }
                "storage" | "kms" | "keystore" => {
                    "Establish how the keys at rest are wrapped".to_string()
                }
                "jose" => {
                    "Establish whether the token issuer and its relying parties support ML-DSA (draft JOSE identifiers)"
                        .to_string()
                }
                _ => "Establish the interface's post-quantum capability".to_string(),
            },
            "you",
        ),
    };
    let summary = format!("{}: {text} (who acts: {})", rec.name, who.replace('-', " "));
    Plan {
        kind: PLAN_TYPE.into(),
        summary,
        next_step: step.into(),
        next_step_text: text,
        who_acts: who.into(),
        priority: priority.into(),
        purpose: focus.into(),
    }
}

/// The attributes a WG profile asks of this interface that it does not state:
/// each becomes an explicit `unknown` disclosure marker.
fn required_markers(rec: &Rec) -> Vec<String> {
    let storage = rec.interface_type == "storage";
    let mut out = Vec::new();
    let has_native = |prims: &[&str]| !rec.uses(prims).is_empty();
    let mut need = |attr: &str, present: bool| {
        if !present {
            out.push(attr.to_string());
        }
    };
    if !storage {
        need("protocol", rec.protocol.is_some());
        need("protocolVersion", rec.protocol_version.is_some());
        need(
            "keyExchange",
            has_native(KEX) || rec.literal.contains_key("keyExchange"),
        );
        need(
            "authentication",
            has_native(SIG) || rec.cert_auth || rec.literal.contains_key("authentication"),
        );
        for l in [
            "protocolVersionsSupported",
            "keyExchangeSupported",
            "authenticationSupported",
        ] {
            need(l, rec.lists.contains_key(l));
        }
        need(
            "negotiationControl",
            rec.facts.contains_key("negotiationControl"),
        );
        need(
            "integrationConstraints",
            rec.facts.contains_key("integrationConstraints"),
        );
    } else {
        need("keyWrapping", false);
        need("keyWrappingSupported", false);
    }
    need(
        "encryption",
        has_native(ENC) || rec.literal.contains_key("encryption"),
    );
    // Only a declared or measured implementation states the WG attribute;
    // an inferred one stays not stated (it is in
    // `quantawatch:interface:implementation*` instead).
    need(
        "implementationPurl",
        rec.provider.is_some()
            || rec
                .implementation
                .as_ref()
                .is_some_and(|im| im.confidence == "measured" && im.purl.is_some()),
    );
    for f in [
        "enablementMethod",
        "providerLocation",
        "coexistence",
        "moduleValidationScheme",
    ] {
        need(f, rec.facts.contains_key(f));
    }
    if rec.interface_type != "peer" {
        need(
            "certificationImpact",
            rec.facts.contains_key("certificationImpact"),
        );
    }
    if rec.facts.get("enablementMethod").map(String::as_str) == Some("software-update") {
        need(
            "minimumProductVersion",
            rec.facts.contains_key("minimumProductVersion"),
        );
    }
    if rec
        .facts
        .get("moduleValidationScheme")
        .is_some_and(|s| s != "none")
    {
        need(
            "moduleValidationRef",
            rec.facts.contains_key("moduleValidationRef"),
        );
    }
    out
}

/// The interface record as a CycloneDX service plus its dependency entry.
fn to_service(rec: &Rec) -> (CryptoService, Dependency) {
    let p = |k: &str| format!("{PROP}{k}");
    let mut props = vec![Property::new(p("interfaceType"), rec.interface_type)];
    if let Some(v) = &rec.protocol {
        props.push(Property::new(p("protocol"), v.clone()));
    }
    if let Some(v) = &rec.protocol_version {
        props.push(Property::new(p("protocolVersion"), v.clone()));
    }
    for (role, who) in &rec.roles {
        props.push(Property::new(
            p(&format!("endpointRole:{role}")),
            who.clone(),
        ));
    }
    for (k, v) in &rec.literal {
        for x in v.split(',') {
            props.push(Property::new(p(k), x.to_string()));
        }
    }
    for (k, vs) in &rec.lists {
        for v in vs {
            props.push(Property::new(p(k), v.clone()));
        }
    }
    for (k, v) in &rec.facts {
        props.push(Property::new(p(k), v.clone()));
    }
    for (purpose, a) in &rec.purposes {
        let g = |attr: &str| p(&format!("capabilityByPurpose:{purpose}:{attr}"));
        match a.status {
            Some(s) => props.push(Property::new(g("capabilityStatus"), s)),
            None => props.push(Property::new(
                p(&format!(
                    "disclosure:capabilityByPurpose:{purpose}:capabilityStatus"
                )),
                "unknown",
            )),
        }
        if let Some(b) = a.blocked_by {
            props.push(Property::new(g("blockedBy"), b));
        }
        if let Some(r) = &a.roadmap_ref {
            props.push(Property::new(g("roadmapRef"), r.clone()));
        }
        if a.status == Some("available") {
            match &a.validated_mode {
                Some(v) => props.push(Property::new(g("validatedModeAvailability"), v.clone())),
                None => props.push(Property::new(
                    p(&format!(
                        "disclosure:capabilityByPurpose:{purpose}:validatedModeAvailability"
                    )),
                    "unknown",
                )),
            }
        }
        if !a.basis.is_empty() {
            props.push(Property::new(
                format!("{PROP_BASIS}capabilityByPurpose:{purpose}"),
                a.basis.clone(),
            ));
        }
    }
    for m in required_markers(rec) {
        props.push(Property::new(p(&format!("disclosure:{m}")), "unknown"));
    }
    for v in &rec.assurance_validated {
        props.push(Property::new(PROP_ASSURANCE_VALIDATED, v.clone()));
    }
    for v in &rec.assurance_candidates {
        props.push(Property::new(PROP_ASSURANCE_CANDIDATE, v.clone()));
    }
    props.push(Property::new(PROP_KIND, rec.kind));
    props.push(Property::new(PROP_LOCATION, rec.location.clone()));
    if let Some((r, _, _)) = &rec.candidate {
        props.push(Property::new(PROP_CANDIDATE, r.clone()));
    }
    if let Some(im) = &rec.implementation {
        // A provider states `implementationPurl` through its `provides`
        // edge (K9); a measured implementation states it directly.
        if im.confidence == "measured" {
            if let Some(purl) = &im.purl {
                props.push(Property::new(p("implementationPurl"), purl.clone()));
            }
        }
        props.push(Property::new(PROP_IMPLEMENTATION, im.label()));
        props.push(Property::new(PROP_IMPLEMENTATION_CONFIDENCE, im.confidence));
        props.push(Property::new(PROP_IMPLEMENTATION_SOURCE, im.source.clone()));
    }
    for (k, v) in &rec.basis {
        props.push(Property::new(format!("{PROP_BASIS}{k}"), v.clone()));
    }
    for s in &rec.sources {
        props.push(Property::new(PROP_SOURCE, s.clone()));
    }
    let pqc = rec
        .pqc
        .unwrap_or_else(|| crate::catalog::worst_status(rec.used.iter().map(|u| u.pqc)));
    let svc = CryptoService {
        bom_ref: rec.bom_ref.clone(),
        name: rec.name.clone(),
        endpoints: rec.endpoints.iter().map(|e| endpoint_iri(e)).collect(),
        authenticated: rec.kind != "storage" && rec.kind != "keystore",
        tls_version: None,
        cipher_suite: None,
        pqc_status: pqc,
        posture_score: crate::PostureEngine::score_pqc_status(&pqc),
        properties: props,
    };
    let dep = Dependency {
        reference: rec.bom_ref.clone(),
        depends_on: rec.depends.iter().cloned().collect(),
        provides: Vec::new(),
    };
    (svc, dep)
}

/// The plans as dated, attributed CycloneDX annotations (one per distinct
/// plan, listing its interfaces).
pub fn plan_annotations(
    plans: Vec<(String, Plan)>,
    annotator: &Annotator,
    at: DateTime<Utc>,
) -> Vec<Annotation> {
    let mut groups: BTreeMap<Plan, BTreeSet<String>> = BTreeMap::new();
    for (r, p) in plans {
        groups.entry(p).or_default().insert(r);
    }
    groups
        .into_iter()
        .map(|(p, subjects)| Annotation {
            bom_ref: None,
            subjects: subjects.into_iter().collect(),
            annotator: annotator.clone(),
            timestamp: at,
            text: serde_json::to_string(&p).unwrap_or_default(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Reading interfaces back (the Interfaces view, diff)
// ---------------------------------------------------------------------------

/// One row of the Interfaces view, read from a CBOM the way a profile reads
/// it (so it works for third-party documents too).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceRow {
    pub bom_ref: String,
    pub name: String,
    pub kind: String,
    pub interface_type: String,
    pub protocol: Option<String>,
    pub protocol_version: Option<String>,
    pub endpoints: Vec<String>,
    /// In-use algorithms per purpose (`key-establishment`, `authentication`,
    /// `encryption`, `key-wrapping`).
    pub algorithms: BTreeMap<String, Vec<String>>,
    /// `available` | `planned` | `not-planned` | `unknown` | `not-applicable`.
    pub key_exchange: String,
    pub authentication: String,
    /// Raw WG `capabilityStatus` per purpose (`unknown` when not stated).
    pub capability: BTreeMap<String, String>,
    /// Q3: `library` | `standard` | `product` | `hardware` | `certification` | `none` | `unknown`.
    pub blocker: String,
    /// Q2 (fact): WG `enablementMethod`, or `unknown`.
    pub enablement: String,
    pub minimum_version: Option<String>,
    /// Q4: `simultaneous` | `exclusive` | `unknown`.
    pub coexistence: String,
    pub peer_constraints: Option<String>,
    /// Q5: module validation scheme, or `unknown`.
    pub assurance: String,
    pub assurance_ref: Option<String>,
    /// Established certificates (`quantawatch:assurance:validated`).
    pub assurance_certificates: Vec<String>,
    /// Candidate certificates, explicitly not established.
    pub assurance_candidates: Vec<String>,
    /// Q6.
    pub key_types: Vec<String>,
    pub key_types_supported: Vec<String>,
    pub key_wrapping: Option<String>,
    /// The implementing library or software (`unknown` when nothing
    /// states or evidences one).
    #[serde(default = "unknown_label")]
    pub implementation: String,
    /// How [`Self::implementation`] is known: `declared` (operator tag or
    /// `provides` edge), `measured` (observed at the interface), `inferred`
    /// (co-located evidence, not stated as `implementationPurl`), `stated`
    /// (a third-party document's `implementationPurl`) or `unknown`.
    #[serde(default = "unknown_label")]
    pub implementation_confidence: String,
    /// Where the implementation value came from.
    #[serde(default)]
    pub implementation_source: Option<String>,
    /// Judgements (latest plan annotation), if any.
    pub next_step: Option<String>,
    pub next_step_text: Option<String>,
    pub who_acts: Option<String>,
    pub priority: Option<String>,
    pub plan_annotator: Option<String>,
    pub plan_date: Option<DateTime<Utc>>,
    pub owner: Vec<String>,
    pub application: Vec<String>,
    pub business_service: Vec<String>,
    pub environment: Vec<String>,
    pub criticality: Option<String>,
    /// Provenance of the owner / application context (`config`,
    /// `cmdb:<name>`, `config+cmdb:<name>`).
    pub context_source: Vec<String>,
    /// Attributes declared `unknown` (not stated).
    pub not_stated: Vec<String>,
    /// How answers are known (`quantawatch:basis:*`).
    pub basis: BTreeMap<String, String>,
    /// Evidence: the components the interface uses.
    pub evidence: Vec<EvidenceRef>,
}

/// A component an interface depends on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRef {
    pub bom_ref: String,
    pub name: String,
    pub asset_type: String,
    pub locations: Vec<String>,
}

fn unknown_label() -> String {
    "unknown".into()
}

fn capability_label(status: Option<&str>) -> String {
    match status {
        Some("available") => "available",
        Some("committed" | "planned" | "under-evaluation") => "planned",
        Some("not-planned") => "not-planned",
        _ => "unknown",
    }
    .into()
}

fn prop_values(el: &Value, name: &str) -> Vec<String> {
    el.get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.get("name").and_then(Value::as_str) == Some(name))
        .filter_map(|p| p.get("value").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// Every interface in a CycloneDX document, with its answers and the latest
/// plan judgement per interface.
pub fn rows(doc: &Value) -> Vec<InterfaceRow> {
    let comps: BTreeMap<String, &Value> = doc
        .get("components")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            c.get("bom-ref")
                .and_then(Value::as_str)
                .map(|r| (r.to_string(), c))
        })
        .collect();
    let deps: BTreeMap<String, Vec<String>> = doc
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| {
            Some((
                d.get("ref")?.as_str()?.to_string(),
                d.get("dependsOn")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            ))
        })
        .collect();
    let mut plans: BTreeMap<String, (DateTime<Utc>, String, Plan)> = BTreeMap::new();
    for a in doc
        .get("annotations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(p) = a.get("text").and_then(Value::as_str).and_then(Plan::parse) else {
            continue;
        };
        let ts = a
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc))
            .unwrap_or_default();
        let who = a
            .pointer("/annotator/organization/name")
            .or_else(|| a.pointer("/annotator/service/name"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        for s in a
            .get("subjects")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            match plans.get(s) {
                Some((t, _, _)) if *t > ts => {}
                _ => {
                    plans.insert(s.to_string(), (ts, who.clone(), p.clone()));
                }
            }
        }
    }

    profile::extract_interfaces(doc)
        .into_iter()
        .map(|i| row_of(&i, &comps, &deps, plans.get(&i.id)))
        .collect()
}

fn row_of(
    i: &ExtractedInterface,
    comps: &BTreeMap<String, &Value>,
    deps: &BTreeMap<String, Vec<String>>,
    plan: Option<&(DateTime<Utc>, String, Plan)>,
) -> InterfaceRow {
    let el = i.element();
    let itype = i.text("interfaceType").unwrap_or_default();
    let status = |p: &str| -> Option<String> {
        match i.group_value("capabilityByPurpose", p, "capabilityStatus") {
            Ok(Some(s)) => Some(s.to_string()),
            _ => None,
        }
    };
    let capability: BTreeMap<String, String> = PURPOSES
        .iter()
        .map(|p| (p.to_string(), status(p).unwrap_or_else(|| "unknown".into())))
        .collect();
    let not_served = |p: &str| {
        status(p).as_deref() == Some("not-planned")
            && matches!(
                i.group_value("capabilityByPurpose", p, "blockedBy"),
                Ok(Some("standard"))
            )
            && prop_values(el, &format!("{PROP_BASIS}capabilityByPurpose:{p}"))
                .iter()
                .any(|b| b.starts_with("not a job"))
    };
    let key_exchange = if itype == "storage" || not_served("key-establishment") {
        "not-applicable".to_string()
    } else {
        capability_label(status("key-establishment").as_deref())
    };
    let authentication = if itype == "storage" || not_served("entity-authentication") {
        "not-applicable".to_string()
    } else {
        capability_label(status("entity-authentication").as_deref())
    };
    let focus = plan
        .map(|p| p.2.purpose.clone())
        .unwrap_or_else(|| "key-establishment".into());
    let blocker = match status(&focus).as_deref() {
        Some("available") => "none".to_string(),
        Some(_) => match i.group_value("capabilityByPurpose", &focus, "blockedBy") {
            Ok(Some("provider")) => "library".into(),
            Ok(Some(b)) => b.to_string(),
            _ => "unknown".into(),
        },
        None => "unknown".into(),
    };
    let text_or_unknown = |a: &str| i.text(a).unwrap_or_else(|| "unknown".into());
    let mut algorithms = BTreeMap::new();
    for (k, a) in [
        ("key-establishment", "keyExchange"),
        ("authentication", "authentication"),
        ("encryption", "encryption"),
        ("key-wrapping", "keyWrapping"),
    ] {
        if let Some(v) = i.get(a) {
            algorithms.insert(k.to_string(), v.list());
        }
    }
    let mut not_stated: Vec<String> = i
        .markers
        .iter()
        .filter(|(_, v)| *v == "unknown")
        .map(|(k, _)| k.clone())
        .collect();
    for (g, keys) in &i.group_markers {
        for (k, attrs) in keys {
            for (a, v) in attrs {
                if v == "unknown" {
                    not_stated.push(format!("{g}:{k}:{a}"));
                }
            }
        }
    }
    let basis: BTreeMap<String, String> = el
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let n = p.get("name")?.as_str()?.strip_prefix(PROP_BASIS)?;
            Some((n.to_string(), p.get("value")?.as_str()?.to_string()))
        })
        .collect();
    let evidence = deps
        .get(&i.id)
        .into_iter()
        .flatten()
        .filter_map(|r| comps.get(r).map(|c| (r, c)))
        .map(|(r, c)| EvidenceRef {
            bom_ref: r.clone(),
            name: c.get("name").and_then(Value::as_str).unwrap_or("").into(),
            asset_type: c
                .pointer("/cryptoProperties/assetType")
                .and_then(Value::as_str)
                .or_else(|| c.get("type").and_then(Value::as_str))
                .unwrap_or("")
                .into(),
            locations: c
                .pointer("/evidence/occurrences")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|o| {
                    o.get("location")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        })
        .collect();
    let first = |name: &str| prop_values(el, name).into_iter().next();
    let (implementation, implementation_confidence) = match (
        first(PROP_IMPLEMENTATION),
        first(PROP_IMPLEMENTATION_CONFIDENCE),
        i.text("implementationPurl"),
    ) {
        (Some(n), Some(c), _) => (n, c),
        (_, _, Some(purl)) => (purl, "stated".to_string()),
        _ => (unknown_label(), unknown_label()),
    };
    InterfaceRow {
        bom_ref: i.id.clone(),
        name: i.name.clone(),
        kind: prop_values(el, PROP_KIND)
            .into_iter()
            .next()
            .or_else(|| i.text("protocol").map(|p| p.to_lowercase()))
            .unwrap_or_else(|| itype.clone()),
        interface_type: itype,
        protocol: i.text("protocol"),
        protocol_version: i.text("protocolVersion"),
        endpoints: el
            .get("endpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| e.as_str().map(str::to_string))
            .collect(),
        algorithms,
        key_exchange,
        authentication,
        capability,
        blocker,
        enablement: text_or_unknown("enablementMethod"),
        minimum_version: i.text("minimumProductVersion"),
        coexistence: text_or_unknown("coexistence"),
        peer_constraints: i.text("integrationConstraints"),
        assurance: text_or_unknown("moduleValidationScheme"),
        assurance_ref: i.text("moduleValidationRef"),
        assurance_certificates: prop_values(el, PROP_ASSURANCE_VALIDATED),
        assurance_candidates: prop_values(el, PROP_ASSURANCE_CANDIDATE),
        key_types: i.get("keyTypes").map(|v| v.list()).unwrap_or_default(),
        key_types_supported: i
            .get("keyTypesSupported")
            .map(|v| v.list())
            .unwrap_or_default(),
        key_wrapping: i.text("keyWrapping"),
        implementation,
        implementation_confidence,
        implementation_source: first(PROP_IMPLEMENTATION_SOURCE),
        next_step: plan.map(|p| p.2.next_step.clone()),
        next_step_text: plan.map(|p| p.2.next_step_text.clone()),
        who_acts: plan.map(|p| p.2.who_acts.clone()),
        priority: plan.map(|p| p.2.priority.clone()),
        plan_annotator: plan.map(|p| p.1.clone()),
        plan_date: plan.map(|p| p.0),
        owner: prop_values(el, PROP_OWNER),
        application: prop_values(el, PROP_APPLICATION),
        business_service: prop_values(el, PROP_BUSINESS_SERVICE),
        context_source: prop_values(el, PROP_CONTEXT_SOURCE),
        environment: prop_values(el, PROP_ENVIRONMENT),
        criticality: prop_values(el, PROP_CRITICALITY).into_iter().next(),
        not_stated,
        basis,
        evidence,
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The Interfaces table as CSV.
pub fn rows_to_csv(rows: &[InterfaceRow]) -> String {
    let mut s = String::from(
        "interface,kind,type,key_exchange,authentication,enablement,next_step,who_acts,blocker,coexistence,assurance,implementation,implementation_confidence,owner,priority,bom_ref\n",
    );
    for r in rows {
        let fields = [
            r.name.clone(),
            r.kind.clone(),
            r.interface_type.clone(),
            r.key_exchange.clone(),
            r.authentication.clone(),
            r.enablement.clone(),
            r.next_step_text.clone().unwrap_or_default(),
            r.who_acts.clone().unwrap_or_default(),
            r.blocker.clone(),
            r.coexistence.clone(),
            r.assurance.clone(),
            r.implementation.clone(),
            r.implementation_confidence.clone(),
            r.owner.join("; "),
            r.priority.clone().unwrap_or_default(),
            r.bom_ref.clone(),
        ];
        s.push_str(
            &fields
                .iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        s.push('\n');
    }
    s
}

/// True for a service that is an interface record.
pub fn is_interface(s: &CryptoService) -> bool {
    s.properties
        .iter()
        .any(|p| p.name == format!("{PROP}interfaceType"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(is_network("api.example.com:443"));
        assert!(is_network("https://api.example.com:8443/x"));
        assert!(!is_network("s3://bucket"));
        assert_eq!(host_of("host://web-1/ssh_host_key"), "web-1");
        assert_eq!(
            kms_store_of("arn:aws:kms:us-east-1:123:key/abc"),
            "arn:aws:kms:us-east-1:123"
        );
        assert_eq!(
            kms_store_of("https://vault.example/keys/api"),
            "https://vault.example"
        );
        assert_eq!(endpoint_iri("C:/My Files/a.jks"), "C:/My%20Files/a.jks");
        assert_eq!(endpoint_iri("10.0.0.5:1792"), "//10.0.0.5:1792");
        assert_eq!(kb_id("OpenSSL"), Some("openssl"));
        assert_eq!(kb_id("ring"), None);
    }
}
