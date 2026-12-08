//! The CBOM document model: CycloneDX 1.6, emitted strictly to the official
//! JSON schema (validated in `tests/cyclonedx_schema.rs`).
//!
//! QuantaWatch-specific data (posture score, PQC status, sighting sources) is
//! carried the way CycloneDX intends extensions to be carried — as namespaced
//! `properties` (`quantawatch:*`) — so any CycloneDX tool (Dependency-Track,
//! cbomkit, cyclonedx-cli) accepts the document. The Rust types keep those
//! values typed (`posture`, `posture_score`, `pqc_status`); the mapping to and
//! from `properties` happens at the serde boundary.
//!
//! The one deliberate exception is the signed attestation quote, which lives in
//! the top-level `x-quantawatch-attestation` member (see [`Attestation`]). The
//! quote's `bomDigest` is computed over the document *without* that member, and
//! that document is strictly schema-valid; `GET /api/cbom?format=cyclonedx`
//! serves it without the envelope.

use chrono::{DateTime, Utc};
use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `$schema` of the CycloneDX version this crate emits.
pub const CYCLONEDX_SCHEMA: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
/// CycloneDX `specVersion` this crate emits.
pub const CYCLONEDX_SPEC_VERSION: &str = "1.6";
/// Namespace prefix of every QuantaWatch CycloneDX property.
pub const PROP_NS: &str = "quantawatch";
/// Per-component property: PQC readiness (`pqc_ready`, `hybrid`, ...).
pub const PROP_PQC_STATUS: &str = "quantawatch:pqcStatus";
/// Per-component property: posture score 0-100.
pub const PROP_POSTURE_SCORE: &str = "quantawatch:postureScore";
/// Per-component property (repeated): a discovery source that saw the asset,
/// e.g. `tls-endpoint`, `kubernetes-secret`, `aws-acm`, `import:cbomkit`.
pub const PROP_SOURCE: &str = "quantawatch:source";
/// Per-library property (repeated): one FIPS-build / FIPS-mode signal a
/// scanner or host agent reported for the module, as JSON (`kind`, `scope`
/// `module` | `os-policy`, `module`, `name`, `version`, `basis` `measured` |
/// `inferred`, `evidence`, `source`, `enabled`). Module assurance reads
/// these; only a measured module signal can confirm the FIPS build.
pub const PROP_FIPS_SIGNAL: &str = "quantawatch:fips:signal";

/// [`PROP_FIPS_SIGNAL`] properties for a scanner's `fips_signals` JSON array.
pub fn fips_signal_properties(json_array: &str) -> Vec<Property> {
    let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(json_array.trim()) else {
        return Vec::new();
    };
    v.iter()
        .filter(|s| s.get("kind").and_then(|k| k.as_str()).is_some())
        .map(|s| Property::new(PROP_FIPS_SIGNAL, s.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// Facts the CycloneDX 1.6 component model has no field for: provenance,
// implementation, ownership context. Documented in [`crate::semantics`]
// (judgements such as lifecycle are *not* properties: they are dated
// `annotations`) and [`crate::coverage`] (document-level completeness).
// ---------------------------------------------------------------------------

/// Per-component property (repeated): how the asset is known —
/// `observed` (a scanner / connector / agent saw it in use) or
/// `inferred-from-library:<library bom-ref>` (only implied by a library's
/// catalogued capabilities; never seen in use).
pub const PROP_PROVENANCE: &str = "quantawatch:provenance";
/// Per-algorithm property (repeated): `bom-ref` of a library component that
/// provides (implements) the algorithm — the reverse of that library's
/// `dependencies[].provides` edge.
pub const PROP_PROVIDED_BY: &str = "quantawatch:providedBy";
/// Who operates the deployed asset (from the `assets:` business context), or
/// `unassigned`. Repeated when the asset is shared.
pub const PROP_OWNER: &str = "quantawatch:owner";
/// Application / service the asset serves, or `unassigned`. Repeated when shared.
pub const PROP_APPLICATION: &str = "quantawatch:application";
/// Business criticality of the most critical application the asset serves:
/// `critical` | `high` | `medium` | `low` | `unknown`.
pub const PROP_CRITICALITY: &str = "quantawatch:criticality";
/// Deployment environment (e.g. `production`), or `unknown`. Repeated when shared.
pub const PROP_ENVIRONMENT: &str = "quantawatch:environment";
/// Business service the asset supports (e.g. a CMDB service), when the
/// business context names one. Repeated when shared.
pub const PROP_BUSINESS_SERVICE: &str = "quantawatch:businessService";
/// Provenance of the owner / application / criticality / environment
/// context: `config` (the `assets:` section), `cmdb:<name>`, or
/// `config+cmdb:<name>`. Present only when a declared asset matched.
pub const PROP_CONTEXT_SOURCE: &str = "quantawatch:contextSource";

fn default_schema() -> String {
    CYCLONEDX_SCHEMA.to_string()
}

/// Top-level CBOM document (CycloneDX 1.6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoBom {
    #[serde(rename = "$schema", default = "default_schema")]
    pub schema: String,
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: BomMetadata,
    #[serde(default)]
    pub components: Vec<CryptoComponent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<CryptoService>,
    /// The crypto dependency graph: certificate -> signature algorithm and
    /// public key, protocol -> cipher-suite algorithms, library -> provided
    /// algorithms (`provides`), service -> protocol.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<Dependency>,
    /// What was assessed and how completely (CycloneDX `compositions`): one
    /// entry per discovery scope, so an absent asset reads as "not assessed"
    /// or "assessed, none found" rather than as silence. See
    /// [`crate::coverage`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compositions: Vec<Composition>,
    /// Judgements about the inventory (CycloneDX `annotations`): dated,
    /// attributed verdicts such as an asset's lifecycle under a crypto policy,
    /// kept apart from the observed facts in `components`. See
    /// [`crate::semantics`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<Annotation>,
    /// Posture summary, serialized as the document's `quantawatch:posture:*`
    /// properties.
    #[serde(
        rename = "properties",
        with = "posture_props",
        default = "PostureSummary::empty"
    )]
    pub posture: PostureSummary,
    #[serde(
        rename = "x-quantawatch-attestation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub attestation: Option<Attestation>,
}

impl CryptoBom {
    /// Look up a component by `bom-ref`.
    pub fn component(&self, bom_ref: &str) -> Option<&CryptoComponent> {
        self.components.iter().find(|c| c.bom_ref == bom_ref)
    }

    /// The document as strict CycloneDX 1.6 JSON: everything except the
    /// `x-quantawatch-attestation` envelope member. This is exactly the value
    /// an attestation's `bomDigest` is computed over.
    pub fn to_cyclonedx_value(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.remove("x-quantawatch-attestation");
        }
        v
    }

    /// Drop every judgement (`annotations`), leaving only observed facts and
    /// their context: what a supplier publishes so each consuming
    /// organization can add its own dated judgements.
    pub fn into_facts_only(mut self) -> Self {
        self.annotations.clear();
        self
    }
}
/// A signed attestation quote over the CBOM, binding the inventory to the
/// gateway's PQC identity plus platform measurements. This is the software
/// stand-in for a hardware QuantaTPM quote (same interface; honestly labelled).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    /// e.g. "software-ml-dsa-65" (vs. a future "quantatpm-hardware").
    pub attestation_type: String,
    pub algorithm: String,
    pub signer_fingerprint: String,
    /// SHA3-256 of the canonical CBOM payload that was quoted.
    pub bom_digest: String,
    pub nonce: String,
    /// PCR-style platform measurements folded into the quote.
    pub measurements: Vec<Measurement>,
    /// Hex ML-DSA-65 signature over the quote payload.
    pub signature: String,
    /// Hex ML-DSA-65 verifying key, so the quote can be independently checked.
    pub public_key: String,
    pub signed_at: DateTime<Utc>,
    pub note: String,
    /// Certificate chain from the signing key up to a trust anchor. Empty for
    /// the software provider (self-attested); for a hardware-rooted provider it
    /// chains the Attestation Key (AK) → platform → root so a verifier can
    /// establish that the quote came from a genuine, certified platform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain: Vec<AttestationCert>,
    /// A genuine TPM 2.0 quote (provider `tpm2`): PCRs 0-7 signed by a
    /// TPM-resident attestation key, with `qualifyingData = SHA-256(quote
    /// payload)` so it is bound to this exact ML-DSA-65 signed quote. Verified
    /// offline by `qw_tpm::verify_quote` / `qw verify-attestation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_quote: Option<qw_tpm::TpmQuote>,
    /// Confidential-computing evidence (providers `nitro`, `sev-snp`, `tdx`):
    /// an AWS Nitro Enclaves attestation document whose `nonce`, or an AMD
    /// SEV-SNP report or Intel TDX quote whose `REPORT_DATA`, is
    /// SHA-256(quote payload). Verified offline by `qw_tee::verify_evidence` /
    /// `qw verify-attestation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_evidence: Option<qw_tee::TeeEvidence>,
}

/// One link in an attestation key's certificate chain. Each link binds a
/// subject public key to an issuer and is signed by that issuer's key; the
/// issuer's key is the `subject` of the next link up, until a self-signed root
/// that the verifier can pin as a trust anchor. This is the post-quantum
/// analogue of a TPM AK / EK / vendor-CA chain (all signatures ML-DSA-65).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationCert {
    /// Subject role: "ak" (leaf, signs quotes) | "platform" | "root".
    pub role: String,
    /// SHA3-256 fingerprint of the subject public key.
    pub subject_fingerprint: String,
    /// Hex ML-DSA-65 subject public key.
    pub subject_public_key: String,
    /// SHA3-256 fingerprint of the issuer key (== subject for a self-signed root).
    pub issuer_fingerprint: String,
    /// Hex ML-DSA-65 signature by the issuer over this cert's signed content.
    pub signature: String,
}

impl AttestationCert {
    /// Canonical bytes an issuer signs to certify this subject.
    pub fn signed_content(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}",
            self.role, self.subject_fingerprint, self.subject_public_key
        )
        .into_bytes()
    }
}

/// Verify an attestation certificate chain: the leaf must certify
/// `ak_pubkey_hex` (the quote-signing key), every link must be validly signed
/// by the link above it, and the top must be a self-signed root. Returns the
/// root fingerprint — a trust anchor the caller can pin — or an error naming the
/// first broken link. This is what turns "trust the gateway's self-signed key"
/// into "verify a chain rooted in a hardware/vendor trust anchor".
pub fn verify_cert_chain(chain: &[AttestationCert], ak_pubkey_hex: &str) -> Result<String, String> {
    if chain.is_empty() {
        return Err("empty certificate chain".into());
    }
    // The leaf must certify the key that signed the quote.
    if chain[0].subject_public_key != ak_pubkey_hex {
        return Err("leaf certificate does not certify the quote-signing key".into());
    }
    for (i, cert) in chain.iter().enumerate() {
        // Integrity: the subject fingerprint must match the subject key bytes.
        let subj_bytes = hex::decode(&cert.subject_public_key)
            .map_err(|_| format!("cert {i}: bad subject public key hex"))?;
        if qw_crypto::sha3_256_hex(&subj_bytes) != cert.subject_fingerprint {
            return Err(format!(
                "cert {i}: subject fingerprint does not match subject key"
            ));
        }
        // The issuer's verifying key is the subject of the link above, or —
        // at the top — this cert itself (a self-signed root).
        let issuer_pubkey_hex = if i + 1 < chain.len() {
            let parent = &chain[i + 1];
            if parent.subject_fingerprint != cert.issuer_fingerprint {
                return Err(format!(
                    "cert {i}: issuer fingerprint does not match the parent's subject"
                ));
            }
            &parent.subject_public_key
        } else {
            if cert.issuer_fingerprint != cert.subject_fingerprint {
                return Err("root certificate is not self-signed".into());
            }
            &cert.subject_public_key
        };
        let issuer_bytes = hex::decode(issuer_pubkey_hex)
            .map_err(|_| format!("cert {i}: bad issuer public key hex"))?;
        let sig =
            hex::decode(&cert.signature).map_err(|_| format!("cert {i}: bad signature hex"))?;
        if !qw_crypto::verify(&issuer_bytes, &cert.signed_content(), &sig).unwrap_or(false) {
            return Err(format!(
                "cert {i}: signature does not verify under the issuer key"
            ));
        }
    }
    Ok(chain[chain.len() - 1].subject_fingerprint.clone())
}

#[cfg(test)]
mod attestation_tests {
    use super::*;
    use qw_crypto::SigningKeyPair;

    /// Issue a cert: `issuer` certifies `subject` in the given role.
    fn issue(role: &str, subject: &SigningKeyPair, issuer: &SigningKeyPair) -> AttestationCert {
        let subject_pk = subject.verifying_key_bytes();
        let issuer_pk = issuer.verifying_key_bytes();
        let mut cert = AttestationCert {
            role: role.into(),
            subject_fingerprint: qw_crypto::sha3_256_hex(&subject_pk),
            subject_public_key: hex::encode(&subject_pk),
            issuer_fingerprint: qw_crypto::sha3_256_hex(&issuer_pk),
            signature: String::new(),
        };
        cert.signature = hex::encode(issuer.sign(&cert.signed_content()).unwrap());
        cert
    }

    /// A two-link chain: AK certified by a self-signed root.
    fn synthetic_chain() -> (SigningKeyPair, Vec<AttestationCert>) {
        let root = SigningKeyPair::generate().unwrap();
        let ak = SigningKeyPair::generate().unwrap();
        let ak_cert = issue("ak", &ak, &root);
        let root_cert = issue("root", &root, &root); // self-signed
        (ak, vec![ak_cert, root_cert])
    }

    #[test]
    fn valid_chain_verifies_and_returns_root_fp() {
        let (ak, chain) = synthetic_chain();
        let ak_hex = hex::encode(ak.verifying_key_bytes());
        let root_fp = verify_cert_chain(&chain, &ak_hex).expect("chain should verify");
        assert_eq!(root_fp, chain[1].subject_fingerprint);
    }

    #[test]
    fn rejects_chain_for_a_different_ak() {
        let (_ak, chain) = synthetic_chain();
        let other = SigningKeyPair::generate().unwrap();
        let other_hex = hex::encode(other.verifying_key_bytes());
        assert!(verify_cert_chain(&chain, &other_hex).is_err());
    }

    #[test]
    fn rejects_tampered_leaf_signature() {
        let (ak, mut chain) = synthetic_chain();
        let ak_hex = hex::encode(ak.verifying_key_bytes());
        // Flip a hex nibble in the leaf signature.
        let sig = &mut chain[0].signature;
        let last = sig.pop().unwrap();
        sig.push(if last == '0' { '1' } else { '0' });
        assert!(verify_cert_chain(&chain, &ak_hex).is_err());
    }

    #[test]
    fn rejects_non_self_signed_root() {
        let (ak, mut chain) = synthetic_chain();
        let ak_hex = hex::encode(ak.verifying_key_bytes());
        // Break the root's self-signed property.
        chain[1].issuer_fingerprint = "deadbeef".into();
        assert!(verify_cert_chain(&chain, &ak_hex).is_err());
    }

    #[test]
    fn rejects_empty_chain() {
        assert!(verify_cert_chain(&[], "abcd").is_err());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Measurement {
    pub name: String,
    pub value: String,
}

/// CycloneDX `metadata`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BomMetadata {
    pub timestamp: DateTime<Utc>,
    /// Lifecycle phase the inventory describes (`discovery` for scans).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycles: Vec<Lifecycle>,
    pub tools: BomTools,
    /// The subject the document describes (CycloneDX `metadata.component`):
    /// for a tenant CBOM, the deployment, with the PKIC CBOM WG subject facts
    /// (`pkic:profile:subjectType`, `subjectIdentifier`, `coverage`). Absent
    /// when the document declares no interfaces (see [`crate::interfaces`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<MetadataComponent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
}

/// CycloneDX `metadata.component`: the minimal component QuantaWatch emits
/// as a document's subject.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref", default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lifecycle {
    pub phase: String,
}

/// CycloneDX 1.5+ `metadata.tools` object form.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BomTools {
    #[serde(default)]
    pub components: Vec<ToolInfo>,
}

/// A tool that produced the BOM, as a CycloneDX component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    #[serde(rename = "type")]
    pub tool_type: String,
    #[serde(rename = "bom-ref", default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<OrganizationalEntity>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrganizationalEntity {
    pub name: String,
}

/// A CycloneDX name/value property.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Property {
    pub name: String,
    #[serde(default)]
    pub value: String,
}

impl Property {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// A CycloneDX component: a `cryptographic-asset` (algorithm, certificate,
/// protocol, related crypto material) or a crypto `library`.
///
/// `posture_score` and `pqc_status` serialize as the `quantawatch:postureScore`
/// / `quantawatch:pqcStatus` properties; `properties` holds the rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(into = "WireComponent", from = "WireComponent")]
pub struct CryptoComponent {
    pub bom_ref: String,
    /// CycloneDX component type: `cryptographic-asset` or `library`.
    pub component_type: String,
    pub name: String,
    pub version: Option<String>,
    pub description: Option<String>,
    /// Package URL, for library components.
    pub purl: Option<String>,
    /// Content digests (CycloneDX `hashes`), e.g. a model file's SHA-256.
    pub hashes: Vec<ComponentHash>,
    /// CycloneDX 1.6 `modelCard`, for `machine-learning-model` components.
    pub model_card: Option<serde_json::Value>,
    pub crypto_properties: Option<CryptoProperties>,
    pub evidence: Option<ComponentEvidence>,
    pub posture_score: f64,
    pub pqc_status: PqcStatus,
    /// Additional `quantawatch:*` (or imported third-party) properties.
    pub properties: Vec<Property>,
}

impl CryptoComponent {
    /// The CycloneDX `cryptoProperties.assetType`, or `library`.
    pub fn asset_type(&self) -> &str {
        self.crypto_properties
            .as_ref()
            .map(|c| c.asset_type.as_str())
            .unwrap_or(self.component_type.as_str())
    }

    /// Discovery sources (`quantawatch:source`) that saw this asset.
    pub fn sources(&self) -> Vec<&str> {
        self.properties
            .iter()
            .filter(|p| p.name == PROP_SOURCE)
            .map(|p| p.value.as_str())
            .collect()
    }

    /// Every place the asset was seen.
    pub fn occurrences(&self) -> &[Occurrence] {
        self.evidence
            .as_ref()
            .map(|e| e.occurrences.as_slice())
            .unwrap_or(&[])
    }
}

/// A CycloneDX `hash` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHash {
    /// `SHA-256`, `SHA-384`, ...
    pub alg: String,
    /// Lowercase hex digest.
    pub content: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireComponent {
    #[serde(rename = "type")]
    component_type: String,
    #[serde(rename = "bom-ref", default)]
    bom_ref: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<ComponentHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_card: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crypto_properties: Option<CryptoProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<ComponentEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
}

impl From<CryptoComponent> for WireComponent {
    fn from(c: CryptoComponent) -> Self {
        let mut properties = vec![
            Property::new(PROP_PQC_STATUS, c.pqc_status.to_string()),
            Property::new(PROP_POSTURE_SCORE, fmt_num(c.posture_score)),
        ];
        properties.extend(c.properties);
        WireComponent {
            component_type: c.component_type,
            bom_ref: c.bom_ref,
            name: c.name,
            version: c.version,
            description: c.description,
            purl: c.purl,
            hashes: c.hashes,
            model_card: c.model_card,
            crypto_properties: c.crypto_properties,
            evidence: c.evidence,
            properties,
        }
    }
}

impl From<WireComponent> for CryptoComponent {
    fn from(w: WireComponent) -> Self {
        let (ext, properties) = split_ext(w.properties, &[PROP_PQC_STATUS, PROP_POSTURE_SCORE]);
        let pqc_status = ext
            .get(PROP_PQC_STATUS)
            .and_then(|v| parse_pqc_status(v))
            .unwrap_or(PqcStatus::Unknown);
        let posture_score = ext
            .get(PROP_POSTURE_SCORE)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or_else(|| crate::PostureEngine::score_pqc_status(&pqc_status));
        CryptoComponent {
            bom_ref: w.bom_ref,
            component_type: w.component_type,
            name: w.name,
            version: w.version,
            description: w.description,
            purl: w.purl,
            hashes: w.hashes,
            model_card: w.model_card,
            crypto_properties: w.crypto_properties,
            evidence: w.evidence,
            posture_score,
            pqc_status,
            properties,
        }
    }
}

/// Parse a `PqcStatus` from its snake_case string form.
pub fn parse_pqc_status(s: &str) -> Option<PqcStatus> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
}

/// Render a number for a property value: integral values without a trailing
/// `.0`, others as-is.
pub(crate) fn fmt_num(v: f64) -> String {
    format!("{v}")
}

/// Pull the named extension properties out of `props`, returning them as a
/// map plus the remaining properties in their original order.
fn split_ext(props: Vec<Property>, names: &[&str]) -> (BTreeMap<String, String>, Vec<Property>) {
    let mut ext = BTreeMap::new();
    let mut rest = Vec::new();
    for p in props {
        if names.contains(&p.name.as_str()) && !ext.contains_key(&p.name) {
            ext.insert(p.name, p.value);
        } else {
            rest.push(p);
        }
    }
    (ext, rest)
}

/// CycloneDX `cryptoProperties`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProperties {
    /// `algorithm` | `certificate` | `protocol` | `related-crypto-material`.
    pub asset_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_properties: Option<CertificateProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
    /// Object identifier of the algorithm / asset, dotted notation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

/// CycloneDX `cryptoProperties.algorithmProperties`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AlgorithmProperties {
    /// drbg | mac | block-cipher | stream-cipher | signature | hash | pke | xof
    /// | kdf | key-agree | kem | ae | combiner | other | unknown
    pub primitive: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation_platform: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certification_level: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crypto_functions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_security_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_quantum_security_level: Option<u8>,
}

/// CycloneDX `cryptoProperties.certificateProperties`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CertificateProperties {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_valid_before: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_valid_after: Option<DateTime<Utc>>,
    /// `bom-ref` of the signature algorithm component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm_ref: Option<String>,
    /// `bom-ref` of the subject public key (related-crypto-material) component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_public_key_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_extension: Option<String>,
}

/// CycloneDX `cryptoProperties.relatedCryptoMaterialProperties`. QuantaWatch
/// never populates `value` — key material is described, never exported.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RelatedCryptoMaterialProperties {
    /// private-key | public-key | secret-key | key | ... | other | unknown
    #[serde(rename = "type")]
    pub material_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secured_by: Option<SecuredBy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecuredBy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_ref: Option<String>,
}

/// CycloneDX `cryptoProperties.protocolProperties`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    /// tls | ssh | ipsec | ike | sstp | wpa | other | unknown
    #[serde(rename = "type")]
    pub protocol_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cipher_suites: Vec<CipherSuite>,
    /// Algorithms negotiated outside any cipher suite (e.g. the TLS 1.3 key
    /// exchange group, SSH host-key / kex algorithms).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crypto_ref_array: Vec<String>,
}

/// CycloneDX `cipherSuite`: the suite plus `bom-ref`s of its algorithms.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CipherSuite {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    /// IANA code points, e.g. `0x13,0x02`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
}

/// CycloneDX component `evidence`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ComponentEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity: Vec<IdentityEvidence>,
    /// Every sighting of the asset: file + line, `host:port`, cloud resource.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub occurrences: Vec<Occurrence>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityEvidence {
    /// group | name | version | purl | cpe | omniborId | swhid | swid | hash
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concluded_value: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<IdentityMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityMethod {
    /// source-code-analysis | binary-analysis | manifest-analysis |
    /// ast-fingerprint | hash-comparison | instrumentation | dynamic-analysis |
    /// filename | attestation | other
    pub technique: String,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Occurrence {
    /// A file path, `host:port`, or cloud resource identifier.
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// How it was seen: `source=<kind>; scanner=<id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_context: Option<String>,
}

/// CycloneDX `dependencies[]` entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Dependency {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
}

/// CycloneDX `compositions[]` entry: how complete the inventory of the
/// listed `assemblies` (components found) and the `dependencies` relationships
/// of the listed refs is.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Composition {
    #[serde(rename = "bom-ref", default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    /// `complete` | `incomplete` | `incomplete_*` | `unknown` | `not_specified`.
    pub aggregate: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assemblies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
}

/// CycloneDX `annotations[]` entry: a dated statement by an annotator about
/// the `subjects` (bom-refs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Annotation {
    #[serde(rename = "bom-ref", default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    pub subjects: Vec<String>,
    pub annotator: Annotator,
    pub timestamp: DateTime<Utc>,
    pub text: String,
}

/// CycloneDX annotator: exactly one of an organization or a service (the two
/// forms QuantaWatch emits).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Annotator {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<OrganizationalEntity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<AnnotatorService>,
}

/// The minimal CycloneDX service that made an annotation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnnotatorService {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl Annotator {
    pub fn organization(name: &str) -> Self {
        Annotator {
            organization: Some(OrganizationalEntity { name: name.into() }),
            service: None,
        }
    }

    pub fn service(name: &str) -> Self {
        Annotator {
            organization: None,
            service: Some(AnnotatorService {
                name: name.into(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
        }
    }

    /// The annotator's display name.
    pub fn name(&self) -> &str {
        self.organization
            .as_ref()
            .map(|o| o.name.as_str())
            .or_else(|| self.service.as_ref().map(|s| s.name.as_str()))
            .unwrap_or("unknown")
    }
}

/// A live endpoint service (AI provider API). Its TLS facts serialize as
/// `quantawatch:*` properties; the negotiated protocol is a separate
/// `protocol` component the service depends on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(into = "WireService", from = "WireService")]
pub struct CryptoService {
    pub bom_ref: String,
    pub name: String,
    pub endpoints: Vec<String>,
    pub authenticated: bool,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub pqc_status: PqcStatus,
    pub posture_score: f64,
    /// Additional `quantawatch:*` properties (discovery source, owner, ...).
    pub properties: Vec<Property>,
}

impl CryptoService {
    /// Discovery sources (`quantawatch:source`) that saw this service.
    pub fn sources(&self) -> Vec<&str> {
        self.properties
            .iter()
            .filter(|p| p.name == PROP_SOURCE)
            .map(|p| p.value.as_str())
            .collect()
    }
}

const PROP_TLS_VERSION: &str = "quantawatch:tlsVersion";
const PROP_CIPHER_SUITE: &str = "quantawatch:cipherSuite";

#[derive(Serialize, Deserialize)]
struct WireService {
    #[serde(rename = "bom-ref", default)]
    bom_ref: String,
    name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<String>,
    #[serde(default)]
    authenticated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
}

impl From<CryptoService> for WireService {
    fn from(s: CryptoService) -> Self {
        let mut properties = Vec::new();
        if let Some(v) = s.tls_version {
            properties.push(Property::new(PROP_TLS_VERSION, v));
        }
        if let Some(v) = s.cipher_suite {
            properties.push(Property::new(PROP_CIPHER_SUITE, v));
        }
        properties.push(Property::new(PROP_PQC_STATUS, s.pqc_status.to_string()));
        properties.push(Property::new(PROP_POSTURE_SCORE, fmt_num(s.posture_score)));
        properties.extend(s.properties);
        WireService {
            bom_ref: s.bom_ref,
            name: s.name,
            endpoints: s.endpoints,
            authenticated: s.authenticated,
            properties,
        }
    }
}

impl From<WireService> for CryptoService {
    fn from(w: WireService) -> Self {
        let (ext, rest) = split_ext(
            w.properties,
            &[
                PROP_TLS_VERSION,
                PROP_CIPHER_SUITE,
                PROP_PQC_STATUS,
                PROP_POSTURE_SCORE,
            ],
        );
        let pqc_status = ext
            .get(PROP_PQC_STATUS)
            .and_then(|v| parse_pqc_status(v))
            .unwrap_or(PqcStatus::Unknown);
        CryptoService {
            bom_ref: w.bom_ref,
            name: w.name,
            endpoints: w.endpoints,
            authenticated: w.authenticated,
            tls_version: ext.get(PROP_TLS_VERSION).cloned(),
            cipher_suite: ext.get(PROP_CIPHER_SUITE).cloned(),
            pqc_status,
            posture_score: ext
                .get(PROP_POSTURE_SCORE)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0),
            properties: rest,
        }
    }
}

/// `PostureSummary` <-> the document's `quantawatch:posture:*` properties.
mod posture_props {
    use super::*;
    use serde::{Deserializer, Serializer};

    const P: &str = "quantawatch:posture:";

    pub fn serialize<S: Serializer>(p: &PostureSummary, s: S) -> Result<S::Ok, S::Error> {
        to_properties(p).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PostureSummary, D::Error> {
        let props = Vec::<Property>::deserialize(d)?;
        Ok(from_properties(&props))
    }

    pub fn to_properties(p: &PostureSummary) -> Vec<Property> {
        let mut out = vec![
            Property::new(format!("{P}overallScore"), fmt_num(p.overall_score)),
            Property::new(format!("{P}totalAssets"), p.total_assets.to_string()),
            Property::new(format!("{P}calculatedAt"), p.calculated_at.to_rfc3339()),
        ];
        for (status, n) in &p.by_status {
            out.push(Property::new(format!("{P}status:{status}"), n.to_string()));
        }
        for c in &p.by_category {
            out.push(Property::new(
                format!("{P}category:{}:score", c.category),
                fmt_num(c.score),
            ));
            out.push(Property::new(
                format!("{P}category:{}:assetCount", c.category),
                c.asset_count.to_string(),
            ));
        }
        for pr in &p.by_provider {
            out.push(Property::new(
                format!("{P}provider:{}:score", pr.provider),
                fmt_num(pr.score),
            ));
            if let Some(v) = &pr.tls_version {
                out.push(Property::new(
                    format!("{P}provider:{}:tlsVersion", pr.provider),
                    v.clone(),
                ));
            }
            out.push(Property::new(
                format!("{P}provider:{}:pqcStatus", pr.provider),
                pr.pqc_status.to_string(),
            ));
        }
        out
    }

    pub fn from_properties(props: &[Property]) -> PostureSummary {
        let mut s = PostureSummary::empty();
        for prop in props {
            let Some(key) = prop.name.strip_prefix(P) else {
                continue;
            };
            let v = prop.value.as_str();
            if key == "overallScore" {
                s.overall_score = v.parse().unwrap_or(0.0);
            } else if key == "totalAssets" {
                s.total_assets = v.parse().unwrap_or(0);
            } else if key == "calculatedAt" {
                if let Ok(t) = DateTime::parse_from_rfc3339(v) {
                    s.calculated_at = t.with_timezone(&Utc);
                }
            } else if let Some(status) = key.strip_prefix("status:") {
                s.by_status
                    .insert(status.to_string(), v.parse().unwrap_or(0));
            } else if let Some(rest) = key.strip_prefix("category:") {
                let Some((cat, field)) = rest.rsplit_once(':') else {
                    continue;
                };
                let idx = match s.by_category.iter().position(|c| c.category == cat) {
                    Some(i) => i,
                    None => {
                        s.by_category.push(CategoryScore {
                            category: cat.to_string(),
                            score: 0.0,
                            asset_count: 0,
                        });
                        s.by_category.len() - 1
                    }
                };
                match field {
                    "score" => s.by_category[idx].score = v.parse().unwrap_or(0.0),
                    "assetCount" => s.by_category[idx].asset_count = v.parse().unwrap_or(0),
                    _ => {}
                }
            } else if let Some(rest) = key.strip_prefix("provider:") {
                let Some((name, field)) = rest.rsplit_once(':') else {
                    continue;
                };
                let idx = match s.by_provider.iter().position(|p| p.provider == name) {
                    Some(i) => i,
                    None => {
                        s.by_provider.push(ProviderScore {
                            provider: name.to_string(),
                            score: 0.0,
                            tls_version: None,
                            pqc_status: PqcStatus::Unknown,
                        });
                        s.by_provider.len() - 1
                    }
                };
                match field {
                    "score" => s.by_provider[idx].score = v.parse().unwrap_or(0.0),
                    "tlsVersion" => s.by_provider[idx].tls_version = Some(v.to_string()),
                    "pqcStatus" => {
                        s.by_provider[idx].pqc_status =
                            parse_pqc_status(v).unwrap_or(PqcStatus::Unknown)
                    }
                    _ => {}
                }
            }
        }
        s
    }
}

pub use posture_props::{
    from_properties as posture_from_properties, to_properties as posture_to_properties,
};

/// Posture summary (QuantaWatch extension)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureSummary {
    pub overall_score: f64,
    pub total_assets: u32,
    /// BTreeMap, not HashMap: Rust randomizes HashMap iteration per process, so
    /// a HashMap here made the serialized CBOM differ on every run.
    pub by_status: BTreeMap<String, u32>,
    pub by_category: Vec<CategoryScore>,
    pub by_provider: Vec<ProviderScore>,
    pub calculated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScore {
    pub category: String,
    pub score: f64,
    pub asset_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderScore {
    pub provider: String,
    pub score: f64,
    pub tls_version: Option<String>,
    pub pqc_status: PqcStatus,
}

/// Provider crypto info captured from live traffic
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCryptoInfo {
    pub provider_name: String,
    pub endpoint: String,
    pub tls_version: String,
    pub cipher_suite: String,
    pub pqc_status: PqcStatus,
    pub last_seen: DateTime<Utc>,
    /// Key-exchange group the gateway's upstream TLS stack negotiates with
    /// this provider (e.g. `X25519MLKEM768`), measured with a hybrid-
    /// preferred handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_exchange_group: Option<String>,
}

impl PostureSummary {
    /// An empty summary (no assets), stamped now.
    pub fn empty() -> Self {
        PostureSummary {
            overall_score: 0.0,
            total_assets: 0,
            by_status: BTreeMap::new(),
            by_category: Vec::new(),
            by_provider: Vec::new(),
            calculated_at: Utc::now(),
        }
    }
}
