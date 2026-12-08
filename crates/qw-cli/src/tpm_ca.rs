//! `qw tpm-ca …` — build the TPM vendor CA bundle that `qw tpm-enroll
//! --ek-roots` (and the gateway) verify EK certificates against.
//!
//! QuantaWatch ships no vendor CAs. Download Microsoft's TrustedTpm.cab
//! (https://go.microsoft.com/fwlink/?linkid=2097925), check its signature,
//! and import it; or import a vendor's own CA files.

use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum TpmCaAction {
    /// Import TPM vendor root and intermediate CA certificates into an EK CA
    /// bundle directory: Microsoft's TrustedTpm.cab, a directory (e.g. the
    /// extracted cabinet), or a single .crt / .cer / .der / .pem / .p7b file.
    /// Every certificate is parsed; self-signed ones become trust anchors.
    Import {
        /// TrustedTpm.cab, a directory, or a certificate file
        source: PathBuf,
        /// Bundle directory to write (created if needed; existing files are
        /// kept, identical certificates are not written twice)
        #[arg(short, long, default_value = "tpm-ek-cas")]
        out: PathBuf,
        /// Vendor folder name for a single file (default "imported") or for
        /// files at the top level of a cabinet / directory
        #[arg(long)]
        vendor: Option<String>,
        /// List every imported certificate
        #[arg(long)]
        verbose: bool,
        /// Print the full JSON report
        #[arg(long)]
        json: bool,
    },
}

pub fn run(action: TpmCaAction) -> Result<()> {
    match action {
        TpmCaAction::Import {
            source,
            out,
            vendor,
            verbose,
            json,
        } => import(source, out, vendor, verbose, json),
    }
}

fn import(
    source: PathBuf,
    out: PathBuf,
    vendor: Option<String>,
    verbose: bool,
    json: bool,
) -> Result<()> {
    let report = qw_tpm::ca_bundle::import(&source, &out, vendor.as_deref())
        .map_err(|e| anyhow::anyhow!(e))?;
    // The bundle must load the way `tpm-enroll --ek-roots` will load it.
    let store = qw_tpm::EkTrustStore::load(&out).map_err(|e| anyhow::anyhow!(e))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let kind = match report.source_kind {
        qw_tpm::ca_bundle::SourceKind::Cabinet => {
            format!("cabinet, {}", report.compression.join("/"))
        }
        qw_tpm::ca_bundle::SourceKind::Directory => "directory".into(),
        qw_tpm::ca_bundle::SourceKind::File => "file".into(),
    };
    println!(
        "Imported TPM EK CA certificates from {} ({kind}, {} files read) into {}",
        report.source, report.files_seen, report.output
    );
    if let Some(h) = &report.source_sha256 {
        println!("  source SHA-256 {h}");
    }
    let w = report
        .vendors
        .iter()
        .map(|v| v.vendor.len())
        .max()
        .unwrap_or(6)
        .max(6);
    println!(
        "\n  {:<w$}  {:>5}  {:>13}  {:>7}  {:>7}",
        "vendor", "roots", "intermediates", "expired", "skipped"
    );
    for v in &report.vendors {
        println!(
            "  {:<w$}  {:>5}  {:>13}  {:>7}  {:>7}",
            v.vendor, v.roots, v.intermediates, v.expired, v.skipped
        );
    }
    println!(
        "  {:<w$}  {:>5}  {:>13}  {:>7}  {:>7}",
        "total",
        report.roots(),
        report.intermediates(),
        report.expired(),
        report.skipped()
    );
    let new = report.certificates.iter().filter(|c| c.written).count();
    println!(
        "\n  {new} certificate file(s) written, {} already present, {} duplicate(s) in the source",
        report.certificates.len() - new,
        report.duplicates
    );
    println!(
        "  bundle now holds {} root(s) and {} intermediate(s)",
        store.roots.len(),
        store.intermediates.len()
    );
    if verbose {
        for c in &report.certificates {
            println!(
                "  {:<12} {:<45} until {}{}  {}",
                c.role,
                c.subject,
                c.not_after,
                if c.expired { " (EXPIRED)" } else { "" },
                c.file
            );
        }
    }
    if !report.notes.is_empty() {
        println!("\nnotes:");
        for n in &report.notes {
            println!("  - {n}");
        }
    }
    println!(
        "\nUse it with: qw tpm-enroll --ek-roots {} ...",
        report.output
    );
    Ok(())
}
