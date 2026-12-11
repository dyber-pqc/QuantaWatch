//! Coverage: what was assessed, and how completely.
//!
//! In a CBOM, silence is ambiguous: no keys listed can mean "there are no
//! keys", "we looked and found none", or "we never looked at key storage". The
//! document therefore declares its coverage with CycloneDX 1.6
//! `compositions`, one per **discovery scope** (bom-ref
//! `composition/scope/<scope>`), whose `assemblies` are the components found
//! through that scope and whose `dependencies` are the ones among them with
//! observed dependency edges. The `aggregate` says how complete that is:
//!
//! | aggregate       | meaning here                                                                 |
//! |-----------------|------------------------------------------------------------------------------|
//! | `complete`      | the scope was assessed and every run over its targets finished without error: no further assets are *known* to exist there. Detection is still bounded by what the scanner recognizes (e.g. the dependency scanner's catalogue of crypto packages). |
//! | `incomplete`    | assessed, but some runs failed / partially failed, the source only samples (passive traffic sees only connections that happened), or merged inputs covered the scope differently |
//! | `unknown`       | **not assessed** (empty `assemblies`; the scope is listed in `quantawatch:coverage:notAssessedScopes`) — or, with non-empty `assemblies`, assets reached us from the scope without a record of how the assessment ran |
//! | `not_specified` | assets imported from another tool's document (`import:<label>` scopes): the producer's completeness claim, if any, is in that document |
//!
//! A further composition, `composition/library-capabilities` (`incomplete`),
//! covers the `provides` edges of library components: they come from a
//! catalogue of each library's typical algorithms, not from observing use.
//!
//! Document `metadata.properties` spell out the answer for a reader who does
//! not walk compositions: `quantawatch:coverage:assessedScopes`,
//! `quantawatch:coverage:notAssessedScopes`, and the same per asset category
//! (`...:assessedCategories` / `...:notAssessedCategories`, e.g. `key-storage`
//! is not assessed unless a keystore or KMS/HSM source ran).

use std::collections::{BTreeMap, BTreeSet};

use qw_scanner::{ScanResult, ScanStatus};

use crate::model::*;

/// The discovery scopes, in document order, with what each covers.
pub const SCOPES: &[(&str, &str)] = &[
    ("tls", "TLS endpoints (tls, starttls, rdp, network probes)"),
    ("ssh", "SSH endpoints"),
    (
        "passive",
        "passively observed TLS traffic (gateway in-path, passive sensor)",
    ),
    (
        "certificate-files",
        "certificate files and Certificate Transparency logs",
    ),
    ("pki", "certificates issued by the built-in QuantaWatch PKI"),
    ("dependencies", "dependency manifests"),
    ("code", "source code"),
    ("images", "container images and OCI registries"),
    ("binaries", "binaries and installed packages"),
    ("keystores", "keystore files (JKS, PKCS#12, PEM key stores)"),
    (
        "firmware",
        "firmware images (UEFI capsules and flash images, signed EFI binaries, U-Boot FIT, embedded Linux)",
    ),
    ("kms", "cloud KMS, HSMs and key vaults"),
    (
        "cloud",
        "cloud and Kubernetes certificate stores, load-balancer TLS policies",
    ),
    ("data-at-rest", "data-store encryption at rest"),
    (
        "host-agent",
        "host agents (boot chain, disk encryption, SSH host keys, libraries)",
    ),
];

/// Asset categories a reader asks about, and the scopes that assess them.
pub const CATEGORIES: &[(&str, &[&str])] = &[
    (
        "network-protocols",
        &["tls", "ssh", "passive", "cloud", "host-agent"],
    ),
    (
        "certificates",
        &[
            "tls",
            "certificate-files",
            "pki",
            "cloud",
            "keystores",
            "firmware",
            "host-agent",
        ],
    ),
    (
        "software-libraries",
        &[
            "dependencies",
            "images",
            "binaries",
            "firmware",
            "host-agent",
        ],
    ),
    ("source-code", &["code"]),
    ("key-storage", &["keystores", "kms"]),
    ("data-at-rest", &["data-at-rest", "host-agent"]),
];

pub const PROP_ASSESSED_SCOPES: &str = "quantawatch:coverage:assessedScopes";
pub const PROP_NOT_ASSESSED_SCOPES: &str = "quantawatch:coverage:notAssessedScopes";
pub const PROP_ASSESSED_CATEGORIES: &str = "quantawatch:coverage:assessedCategories";
pub const PROP_NOT_ASSESSED_CATEGORIES: &str = "quantawatch:coverage:notAssessedCategories";
/// bom-ref prefix of a scope composition.
pub const SCOPE_REF_PREFIX: &str = "composition/scope/";
/// bom-ref of the library-capabilities composition.
pub const LIBRARY_CAPABILITIES_REF: &str = "composition/library-capabilities";

/// CycloneDX `aggregateType` values QuantaWatch emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Aggregate {
    Complete,
    Incomplete,
    Unknown,
    NotSpecified,
}

impl Aggregate {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Unknown => "unknown",
            Self::NotSpecified => "not_specified",
        }
    }

    /// Parse any CycloneDX aggregate; the `incomplete_*` refinements read as
    /// `incomplete`.
    pub fn parse(s: &str) -> Self {
        match s {
            "complete" => Self::Complete,
            "unknown" => Self::Unknown,
            "not_specified" | "" => Self::NotSpecified,
            _ => Self::Incomplete,
        }
    }

    /// Two assessments of one scope: agreeing stays, anything else is
    /// `incomplete`.
    fn combine(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self::Incomplete
        }
    }
}

/// The scope of a scanner id.
pub fn scope_of_scanner(scanner_id: &str) -> &'static str {
    match scanner_id {
        "tls" | "starttls" | "rdp" | "network" => "tls",
        "ssh" => "ssh",
        "certificate" | "ct" => "certificate-files",
        "dependency" => "dependencies",
        "code" | "code_ast" => "code",
        "image" | "oci" | "oci_registry" => "images",
        "binary" => "binaries",
        "keystore" => "keystores",
        "firmware" => "firmware",
        "data_at_rest" => "data-at-rest",
        "passive_tls" | "passive" => "passive",
        _ => "other",
    }
}

/// The scope of a discovery source (`quantawatch:source` value).
pub fn scope_of_source(source: &str) -> String {
    let s = source;
    let scope = if s.starts_with("import:") {
        return s.to_string();
    } else if s == "ssh-endpoint" {
        "ssh"
    } else if s == "host-agent" || s == "endpoint-agent" {
        "host-agent"
    } else if s == "ai-provider-traffic" || s.starts_with("passive") {
        "passive"
    } else if s.ends_with("-endpoint") || s == "network-host" {
        "tls"
    } else if s == "certificate-file" || s == "ct-log" || s == "crt-sh" {
        "certificate-files"
    } else if s == "quantawatch-pki" {
        "pki"
    } else if s == "dependency-manifest" {
        "dependencies"
    } else if s == "source-code" {
        "code"
    } else if s == "container-image" || s.starts_with("oci") {
        "images"
    } else if s == "binary" {
        "binaries"
    } else if s == "keystore" {
        "keystores"
    } else if s == "firmware" {
        "firmware"
    } else if s.contains("kms")
        || s.contains("hsm")
        || s.contains("key-vault")
        || s == "aws-acm-pca"
    {
        "kms"
    } else if ["kubernetes", "k8s", "aws", "azure", "gcp"]
        .iter()
        .any(|p| s.starts_with(p))
    {
        "cloud"
    } else if s == "data-store" {
        "data-at-rest"
    } else {
        "other"
    };
    scope.to_string()
}

/// Which scopes were assessed, and how completely. Scopes absent from the
/// map were not assessed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    scopes: BTreeMap<String, Aggregate>,
}

impl Coverage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `scope` was assessed with completeness `aggregate`
    /// (repeated assessments combine: any disagreement is `incomplete`).
    pub fn assess(&mut self, scope: &str, aggregate: Aggregate) {
        self.scopes
            .entry(scope.to_string())
            .and_modify(|a| *a = a.combine(aggregate))
            .or_insert(aggregate);
    }

    /// Record one scanner run in `scope`.
    pub fn record_run(&mut self, scope: &str, ok: bool) {
        self.assess(
            scope,
            if ok {
                Aggregate::Complete
            } else {
                Aggregate::Incomplete
            },
        );
    }

    /// Record the runs behind a set of scan results.
    pub fn record_scan_results(&mut self, results: &[ScanResult]) {
        for r in results {
            self.record_run(
                scope_of_scanner(&r.scanner_id),
                matches!(r.status, ScanStatus::Completed) && r.error.is_none(),
            );
        }
    }

    /// The aggregate of an assessed scope; `None` = not assessed.
    pub fn get(&self, scope: &str) -> Option<Aggregate> {
        self.scopes.get(scope).copied()
    }

    /// Recover the coverage a QuantaWatch document declared. A document with
    /// no coverage (an older or foreign CBOM) yields an empty coverage.
    pub fn from_bom(bom: &CryptoBom) -> Coverage {
        let not_assessed: BTreeSet<&str> = bom
            .metadata
            .properties
            .iter()
            .filter(|p| p.name == PROP_NOT_ASSESSED_SCOPES)
            .flat_map(|p| p.value.split(',').map(str::trim))
            .collect();
        let mut c = Coverage::new();
        for comp in &bom.compositions {
            let Some(scope) = comp
                .bom_ref
                .as_deref()
                .and_then(|r| r.strip_prefix(SCOPE_REF_PREFIX))
            else {
                continue;
            };
            if not_assessed.contains(scope) {
                continue;
            }
            c.assess(scope, Aggregate::parse(&comp.aggregate));
        }
        c
    }

    /// The coverage of several merged documents. A scope every input
    /// assessed identically keeps that aggregate; a scope no input assessed
    /// stays unassessed; any other mix (assessed by some inputs only, or with
    /// different completeness) is `incomplete` — the merged inventory covers
    /// that scope for part of what it describes. An `import:<label>` scope
    /// belongs to the one input that carries it.
    pub fn merge(inputs: &[Coverage]) -> Coverage {
        let all: BTreeSet<&String> = inputs.iter().flat_map(|c| c.scopes.keys()).collect();
        let mut out = Coverage::new();
        for scope in all {
            let vals: Vec<Option<Aggregate>> = inputs.iter().map(|c| c.get(scope)).collect();
            let present: Vec<Aggregate> = vals.iter().flatten().copied().collect();
            let agg = if scope.starts_with("import:") || present.len() == vals.len() {
                present
                    .iter()
                    .copied()
                    .reduce(Aggregate::combine)
                    .unwrap_or(Aggregate::NotSpecified)
            } else {
                Aggregate::Incomplete
            };
            out.scopes.insert(scope.clone(), agg);
        }
        out
    }

    /// The scope of every component and service, by its discovery sources.
    fn members<'a>(
        components: &'a [CryptoComponent],
        services: &'a [CryptoService],
    ) -> BTreeMap<String, BTreeSet<&'a str>> {
        let mut m: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        let comps = components.iter().map(|c| (c.bom_ref.as_str(), c.sources()));
        let svcs = services.iter().map(|s| (s.bom_ref.as_str(), s.sources()));
        for (r, sources) in comps.chain(svcs) {
            for s in sources {
                m.entry(scope_of_source(s)).or_default().insert(r);
            }
        }
        m
    }

    /// Scopes in document order: the vocabulary, then any other scope that
    /// was recorded or has members.
    fn ordered_scopes(&self, members: &BTreeMap<String, BTreeSet<&str>>) -> Vec<String> {
        let mut out: Vec<String> = SCOPES.iter().map(|(s, _)| s.to_string()).collect();
        let extra: BTreeSet<&String> = self
            .scopes
            .keys()
            .chain(members.keys())
            .filter(|s| !SCOPES.iter().any(|(v, _)| v == s))
            .collect();
        out.extend(extra.into_iter().cloned());
        out
    }

    /// The effective aggregate of a scope given its members; `None` = not
    /// assessed.
    fn effective(&self, scope: &str, has_members: bool) -> Option<Aggregate> {
        match self.get(scope) {
            Some(a) => Some(a),
            None if !has_members => None,
            None if scope.starts_with("import:") => Some(Aggregate::NotSpecified),
            None => Some(Aggregate::Unknown),
        }
    }

    /// The CycloneDX `compositions` for a document with these contents.
    pub fn compositions(
        &self,
        components: &[CryptoComponent],
        services: &[CryptoService],
        deps: &[Dependency],
    ) -> Vec<Composition> {
        let members = Self::members(components, services);
        let with_edges: BTreeSet<&str> = deps
            .iter()
            .filter(|d| !d.depends_on.is_empty())
            .map(|d| d.reference.as_str())
            .collect();
        let empty = BTreeSet::new();
        let mut out = Vec::new();
        for scope in self.ordered_scopes(&members) {
            let m = members.get(&scope).unwrap_or(&empty);
            let aggregate = self
                .effective(&scope, !m.is_empty())
                .unwrap_or(Aggregate::Unknown);
            out.push(Composition {
                bom_ref: Some(format!("{SCOPE_REF_PREFIX}{scope}")),
                aggregate: aggregate.as_str().to_string(),
                assemblies: m.iter().map(|s| s.to_string()).collect(),
                dependencies: m
                    .iter()
                    .filter(|r| with_edges.contains(*r))
                    .map(|s| s.to_string())
                    .collect(),
            });
        }
        let libraries: BTreeSet<&str> = components
            .iter()
            .filter(|c| c.component_type == "library")
            .map(|c| c.bom_ref.as_str())
            .collect();
        let providers: Vec<String> = deps
            .iter()
            .filter(|d| !d.provides.is_empty() && libraries.contains(d.reference.as_str()))
            .map(|d| d.reference.clone())
            .collect();
        if !providers.is_empty() {
            out.push(Composition {
                bom_ref: Some(LIBRARY_CAPABILITIES_REF.into()),
                aggregate: Aggregate::Incomplete.as_str().into(),
                assemblies: Vec::new(),
                dependencies: providers,
            });
        }
        out
    }

    /// The `metadata.properties` naming assessed / not-assessed scopes and
    /// asset categories.
    pub fn metadata_properties(
        &self,
        components: &[CryptoComponent],
        services: &[CryptoService],
    ) -> Vec<Property> {
        let members = Self::members(components, services);
        let assessed: Vec<String> = self
            .ordered_scopes(&members)
            .into_iter()
            .filter(|s| {
                self.effective(s, members.get(s).is_some_and(|m| !m.is_empty()))
                    .is_some()
            })
            .collect();
        let not_assessed: Vec<&str> = SCOPES
            .iter()
            .map(|(s, _)| *s)
            .filter(|s| !assessed.iter().any(|a| a == s))
            .collect();
        let (cat_yes, cat_no): (Vec<&str>, Vec<&str>) =
            CATEGORIES.iter().map(|(c, _)| *c).partition(|c| {
                CATEGORIES
                    .iter()
                    .find(|(n, _)| n == c)
                    .is_some_and(|(_, scopes)| {
                        scopes.iter().any(|s| assessed.iter().any(|a| a == s))
                    })
            });
        let list = |v: Vec<&str>| {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.join(",")
            }
        };
        vec![
            Property::new(
                PROP_ASSESSED_SCOPES,
                list(assessed.iter().map(String::as_str).collect()),
            ),
            Property::new(PROP_NOT_ASSESSED_SCOPES, list(not_assessed)),
            Property::new(PROP_ASSESSED_CATEGORIES, list(cat_yes)),
            Property::new(PROP_NOT_ASSESSED_CATEGORIES, list(cat_no)),
        ]
    }
}

/// Is this one of the coverage metadata properties (recomputed on build)?
pub fn is_coverage_property(name: &str) -> bool {
    matches!(
        name,
        PROP_ASSESSED_SCOPES
            | PROP_NOT_ASSESSED_SCOPES
            | PROP_ASSESSED_CATEGORIES
            | PROP_NOT_ASSESSED_CATEGORIES
    )
}

/// Per-scope coverage of a document as `scope -> aggregate`, with
/// `not-assessed` for scopes it lists as such (for diffs).
pub fn summary(bom: &CryptoBom) -> BTreeMap<String, String> {
    let not_assessed: BTreeSet<&str> = bom
        .metadata
        .properties
        .iter()
        .filter(|p| p.name == PROP_NOT_ASSESSED_SCOPES)
        .flat_map(|p| p.value.split(',').map(str::trim))
        .collect();
    bom.compositions
        .iter()
        .filter_map(|c| {
            let scope = c.bom_ref.as_deref()?.strip_prefix(SCOPE_REF_PREFIX)?;
            let v = if not_assessed.contains(scope) {
                "not-assessed".to_string()
            } else {
                c.aggregate.clone()
            };
            Some((scope.to_string(), v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_parse_and_combine() {
        assert_eq!(Aggregate::parse("complete"), Aggregate::Complete);
        assert_eq!(
            Aggregate::parse("incomplete_first_party_only"),
            Aggregate::Incomplete
        );
        assert_eq!(
            Aggregate::Complete.combine(Aggregate::Complete),
            Aggregate::Complete
        );
        assert_eq!(
            Aggregate::Complete.combine(Aggregate::Unknown),
            Aggregate::Incomplete
        );
    }

    #[test]
    fn sources_map_to_scopes() {
        for (src, scope) in [
            ("tls-endpoint", "tls"),
            ("rdp-endpoint", "tls"),
            ("ssh-endpoint", "ssh"),
            ("dependency-manifest", "dependencies"),
            ("kubernetes-secret", "cloud"),
            ("aws-kms", "kms"),
            ("azure-key-vault", "kms"),
            ("aws-acm", "cloud"),
            ("ai-provider-traffic", "passive"),
            ("container-image", "images"),
            ("import:cbomkit", "import:cbomkit"),
            ("something-else", "other"),
        ] {
            assert_eq!(scope_of_source(src), scope, "{src}");
        }
    }

    #[test]
    fn merge_with_different_coverage_is_incomplete() {
        let mut a = Coverage::new();
        a.record_run("dependencies", true);
        a.record_run("tls", true);
        let mut b = Coverage::new();
        b.record_run("dependencies", true);
        b.assess("import:x", Aggregate::NotSpecified);
        let m = Coverage::merge(&[a, b]);
        assert_eq!(m.get("dependencies"), Some(Aggregate::Complete));
        assert_eq!(m.get("tls"), Some(Aggregate::Incomplete), "only one input");
        assert_eq!(m.get("import:x"), Some(Aggregate::NotSpecified));
        assert_eq!(m.get("kms"), None);
    }

    #[test]
    fn a_failed_run_makes_the_scope_incomplete() {
        let mut c = Coverage::new();
        c.record_run("tls", true);
        c.record_run("tls", false);
        assert_eq!(c.get("tls"), Some(Aggregate::Incomplete));
    }
}
