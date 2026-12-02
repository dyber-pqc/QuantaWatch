//! Vendor-neutral hardware upgrade recommendations.
//!
//! Some quantum exposure cannot be fixed with a configuration change or a
//! library upgrade: the algorithm is fixed in silicon or ROM, the device has
//! left vendor support, or the hardware cannot run the OS release that carries
//! post-quantum crypto. This crate decides, per device, whether the gap is
//! `replace`, `software-upgradable` or `unknown`, from a data-driven rules file
//! where every rule cites a public vendor or standards document
//! ([`rules::BUILTIN_RULES`]); times the action against the device's refresh
//! date and the CNSA 2.0 transition dates ([`lifecycle`]); and states what a
//! replacement must be able to do as capability requirements - never brands or
//! products ([`recommend`], [`procurement`]).

pub mod engine;
pub mod facts;
pub mod lifecycle;
pub mod procurement;
pub mod recommend;
pub mod rules;

pub use engine::{Assessment, Engine, Finding, HardwareConfig, Summary};
pub use facts::{Device, DeviceOverride, Facts, TenantHardware};
pub use procurement::RequirementsDoc;
pub use recommend::{Catalog, CatalogEntry, Recommendation};
pub use rules::{RuleSet, Verdict};
