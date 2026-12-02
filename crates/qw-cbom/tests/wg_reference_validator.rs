//! The Rust validator reproduces the PKI Consortium CBOM WG's reference
//! validator (`validate_cbom.py`) on the WG's own example documents.
//!
//! Fixtures under `tests/fixtures/pkic/` are vendored unchanged from
//! `pkic/cbom@6938d23` (`docs/methodology/examples/`, MIT, see its
//! `LICENSE`); `expected-reports.json` holds the verdict and every rule row
//! the WG validator produced for them (its `demo-reports.json`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use qw_cbom::profile;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pkic")
}

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixtures().join(name)).unwrap()).unwrap()
}

/// (interface, rule id, ok, state) — the WG report's view of one row.
type Row = (String, String, bool, String);

#[test]
fn reproduces_the_wg_reference_validator_on_the_wg_examples() {
    let expected = load("expected-reports.json");
    let mut checked = 0;
    for r in expected["reports"].as_array().unwrap() {
        let p = match r["profileId"].as_str().unwrap() {
            "pkic.example.interface-disclosure" => profile::load_builtin("baseline").unwrap(),
            "pkic.example.pqc-migration" => profile::load_builtin("pkic-pqc-migration").unwrap(),
            other => panic!("no built-in profile for {other}"),
        };
        let doc = load(r["document"].as_str().unwrap());
        let report = profile::validate(&doc, &p);
        let id = r["id"].as_str().unwrap();
        assert_eq!(
            serde_json::to_value(report.verdict).unwrap(),
            r["verdict"],
            "{id}: verdict"
        );
        let want: BTreeSet<Row> = r["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x[0].as_str().unwrap().to_string(),
                    x[1].as_str().unwrap().to_string(),
                    x[2].as_bool().unwrap(),
                    x.get(3).and_then(Value::as_str).unwrap_or("").to_string(),
                )
            })
            .collect();
        let mut got: BTreeSet<Row> = BTreeSet::new();
        for x in &report.product {
            got.insert((String::new(), x.id.clone(), x.ok, String::new()));
        }
        for x in &report.references {
            got.insert((String::new(), x.id.clone(), x.ok, x.state.clone()));
        }
        for i in &report.interfaces {
            for x in &i.rows {
                got.insert((i.interface_id.clone(), x.id.clone(), x.ok, x.state.clone()));
            }
        }
        // The WG report leaves out rows that do not apply; everything else
        // must match row for row.
        let missing: Vec<&Row> = want.difference(&got).collect();
        assert!(missing.is_empty(), "{id}: rows differ: {missing:#?}");
        let extra: Vec<&Row> = got.difference(&want).filter(|r| r.3 != "n/a").collect();
        assert!(extra.is_empty(), "{id}: unexpected rows: {extra:#?}");
        checked += 1;
    }
    assert_eq!(checked, 5);
}

#[test]
fn legacy_and_target_carriers_get_the_same_verdict() {
    let p = profile::load_builtin("baseline").unwrap();
    let legacy = profile::validate(&load("cbom-keycloak-product-1.7.cdx.json"), &p);
    let target = profile::validate(&load("cbom-keycloak-product.cdx.json"), &p);
    assert_eq!(legacy.format.status, "legacy");
    assert_eq!(target.format.status, "target");
    assert_eq!(legacy.verdict, target.verdict);
    assert!(legacy.conforms);
}

#[test]
fn a_carrier_below_the_minimum_is_refused_not_failed() {
    let p = profile::load_builtin("baseline").unwrap();
    let mut doc = load("cbom-keycloak-product-1.7.cdx.json");
    doc["specVersion"] = Value::String("1.5".into());
    let r = profile::validate(&doc, &p);
    assert_eq!(r.verdict, profile::Verdict::Refused);
    assert_eq!(r.exit_code(), 4);
    assert!(r.product.is_empty());
}
