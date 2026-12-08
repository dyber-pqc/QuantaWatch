//! `qw migration …` — the post-quantum migration program from the command line:
//! the hybrid interop canary, the wave plan and its entry gates, the burn-down
//! backfill, the CNSA 2.0 / NIST IR 8547 timelines, and the OMB M-23-02
//! inventory export. Plan, gate, backfill and export use the gateway's store
//! offline (SQLite directory or postgres:// URL); only backfill writes to it.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;

use qw_cbom::migration_program::{hints_for, system_context_for, DeclaredAsset};

#[derive(Subcommand)]
pub enum MigrationAction {
    /// Test whether a server's path tolerates hybrid (X25519MLKEM768) before
    /// requiring it: classical, hybrid-preferred and hybrid-only handshakes.
    Canary {
        /// host[:port] (default port 443)
        target: String,
        /// Per-handshake timeout in seconds
        #[arg(long, default_value_t = 10)]
        timeout: u64,
        /// Print the full JSON report
        #[arg(long)]
        json: bool,
    },
    /// Show the dependency-ordered migration waves for a tenant.
    Plan {
        #[command(flatten)]
        src: StoreArgs,
        /// Timeline: cnsa2 | nist-ir-8547 | omb-m-26-15 (default: the tenant's saved setting)
        #[arg(long)]
        timeline: Option<String>,
        /// Print the full JSON program
        #[arg(long)]
        json: bool,
    },
    /// Check each wave's entry gate (the interop canary) against the stored
    /// canary results. Exits 3 when a gated wave is blocked.
    Gate {
        #[command(flatten)]
        src: StoreArgs,
        /// Only this wave (e.g. w4-servers)
        #[arg(long)]
        wave: Option<String>,
        /// Print the gates as JSON
        #[arg(long)]
        json: bool,
    },
    /// Rebuild burn-down points from the scans the store holds from before
    /// snapshots began. Idempotent; never touches a live snapshot; every point
    /// it writes is marked derived (source: backfill).
    Backfill {
        #[command(flatten)]
        src: StoreArgs,
        /// Show what would be written without writing it
        #[arg(long)]
        dry_run: bool,
        /// Print the full result as JSON
        #[arg(long)]
        json: bool,
    },
    /// List the bundled migration timelines and their sources.
    Timelines,
    /// Export the OMB M-23-02 quantum-vulnerable cryptographic system inventory.
    ExportM2302 {
        #[command(flatten)]
        src: StoreArgs,
        /// csv | json
        #[arg(long, default_value = "csv")]
        format: String,
        /// Include asset locations and finding ids (agency-internal copy only)
        #[arg(long)]
        internal: bool,
        /// Only systems in the memo's scope (high-impact, HVA, PKI, flagged)
        #[arg(long)]
        in_scope_only: bool,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
pub struct StoreArgs {
    /// Store location: the gateway's store directory (holding quantawatch.db)
    /// or a postgres:// URL
    #[arg(long, default_value = "./data")]
    data: String,
    /// Tenant to read
    #[arg(long, default_value = "default")]
    tenant: String,
    /// Gateway config (quantawatch.yaml) for the `assets:` business and
    /// federal context (owners, criticality, FISMA ids)
    #[arg(long)]
    config: Option<PathBuf>,
}

fn open_store(data: &str) -> Result<qw_store::Store> {
    if data.starts_with("postgres://") || data.starts_with("postgresql://") {
        qw_store::Store::open_postgres(data)
    } else {
        let p = PathBuf::from(data);
        let db = if p.extension().is_some_and(|e| e == "db") {
            p
        } else {
            p.join("quantawatch.db")
        };
        anyhow::ensure!(db.exists(), "no store at {} (use --data)", db.display());
        qw_store::Store::open(&db)
    }
}

fn load_config_doc(config: &Option<PathBuf>) -> Result<Option<serde_yaml::Value>> {
    let Some(path) = config else {
        return Ok(None);
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(
        serde_yaml::from_str(&text).context("parsing config YAML")?,
    ))
}

fn load_assets(config: &Option<PathBuf>) -> Result<Vec<DeclaredAsset>> {
    match load_config_doc(config)?
        .as_ref()
        .and_then(|d| d.get("assets"))
    {
        Some(v) => Ok(serde_yaml::from_value(v.clone()).context("parsing `assets:`")?),
        None => Ok(Vec::new()),
    }
}

/// Gateway-wide wave entry rules: `migration.waves.<id>.entry` in the config.
fn load_wave_rules(config: &Option<PathBuf>) -> Result<BTreeMap<String, qw_cbom::WaveEntryRule>> {
    let doc = load_config_doc(config)?;
    let Some(waves) = doc
        .as_ref()
        .and_then(|d| d.get("migration"))
        .and_then(|m| m.get("waves"))
        .and_then(|w| w.as_mapping())
    else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (k, v) in waves {
        let Some(id) = k.as_str() else { continue };
        if let Some(entry) = v.get("entry") {
            let rule: qw_cbom::WaveEntryRule = serde_yaml::from_value(entry.clone())
                .with_context(|| format!("parsing `migration.waves.{id}.entry`"))?;
            out.insert(id.to_string(), rule);
        }
    }
    Ok(out)
}

/// The tenant's program from the store, offline (no HNDL ranking).
fn offline_program(
    store: &qw_store::Store,
    tenant: &str,
    assets: &[DeclaredAsset],
    settings: &qw_cbom::ProgramSettings,
) -> qw_cbom::MigrationProgram {
    let findings = store.all_findings(tenant);
    // The attack-path graph lives in the gateway; offline, HNDL exposure is
    // not applied to the within-wave ranking.
    let hndl = HashMap::new();
    qw_cbom::build_migration_program(
        &findings,
        |f| hints_for(assets, &hndl, f),
        settings,
        chrono::Utc::now(),
    )
}

pub async fn run(action: MigrationAction) -> Result<()> {
    match action {
        MigrationAction::Canary {
            target,
            timeout,
            json,
        } => {
            let report =
                qw_scanner::canary::run_canary(&target, Duration::from_secs(timeout.max(1))).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_canary(&report);
            }
            if !report.safe_to_require_hybrid {
                std::process::exit(2);
            }
        }
        MigrationAction::Plan {
            src,
            timeline,
            json,
        } => {
            let store = open_store(&src.data)?;
            let assets = load_assets(&src.config)?;
            let rules = load_wave_rules(&src.config)?;
            let mut settings = store.migration_settings(&src.tenant);
            if let Some(t) = timeline {
                anyhow::ensure!(
                    qw_cbom::migration_timeline(&t).is_some(),
                    "unknown timeline '{t}' (cnsa2 | nist-ir-8547 | omb-m-26-15)"
                );
                settings.timeline = t;
            }
            let mut program = offline_program(&store, &src.tenant, &assets, &settings);
            qw_cbom::apply_entry_gates(
                &mut program,
                &rules,
                &store.list_canaries(&src.tenant),
                chrono::Utc::now(),
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&program)?);
            } else {
                print_program(&program);
            }
        }
        MigrationAction::Gate { src, wave, json } => {
            let store = open_store(&src.data)?;
            let assets = load_assets(&src.config)?;
            let rules = load_wave_rules(&src.config)?;
            let settings = store.migration_settings(&src.tenant);
            let program = offline_program(&store, &src.tenant, &assets, &settings);
            let canaries = store.list_canaries(&src.tenant);
            let now = chrono::Utc::now();
            let ids: Vec<String> = match &wave {
                Some(w) => {
                    anyhow::ensure!(
                        qw_cbom::migration_program::wave_ids().contains(&w.as_str()),
                        "unknown wave '{w}' ({})",
                        qw_cbom::migration_program::wave_ids().join(" | ")
                    );
                    vec![w.clone()]
                }
                None => program.waves.iter().map(|w| w.id.clone()).collect(),
            };
            let gates: Vec<qw_cbom::EntryGate> = ids
                .iter()
                .map(|id| {
                    let rule = qw_cbom::migration_gate::effective_rule(&settings, &rules, id);
                    qw_cbom::migration_gate::evaluate_gate(
                        id,
                        program.waves.iter().find(|w| &w.id == id),
                        &rule,
                        settings.gate_overrides.get(id),
                        &canaries,
                        now,
                    )
                })
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&gates)?);
            } else {
                for g in &gates {
                    print_gate(g);
                }
            }
            if gates.iter().any(|g| g.blocking) {
                std::process::exit(3);
            }
        }
        MigrationAction::Backfill { src, dry_run, json } => {
            let store = open_store(&src.data)?;
            let assets = load_assets(&src.config)?;
            let settings = store.migration_settings(&src.tenant);
            let cutoff = store.first_live_migration_snapshot(&src.tenant);
            let scans = store.list_scans(&src.tenant, 1_000_000);
            let findings = store.all_findings(&src.tenant);
            let hndl = HashMap::new();
            let plan = qw_cbom::plan_migration_backfill(
                &scans,
                &findings,
                |f| hints_for(&assets, &hndl, f),
                &settings,
                cutoff,
            );
            let write = if dry_run || plan.points.is_empty() {
                qw_store::DerivedWrite::default()
            } else {
                store.insert_derived_migration_snapshots(&src.tenant, &plan.points)
            };
            let summary =
                plan.summary((!dry_run).then_some((write.inserted, write.already_present)));
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tenant": src.tenant,
                        "dryRun": dry_run,
                        "noOlderData": plan.no_older_data(),
                        "summary": summary,
                        "inserted": write.inserted,
                        "alreadyPresent": write.already_present,
                        "refused": write.refused,
                        "plan": plan,
                    }))?
                );
            } else {
                print_backfill(&plan, dry_run, &summary);
            }
        }
        MigrationAction::Timelines => {
            for t in qw_cbom::migration_timelines() {
                println!("{} — {}", t.id, t.name);
                for c in &t.categories {
                    println!(
                        "  {:<28} start/prefer by {:<10}  complete by {}",
                        c.id,
                        c.start_by
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "-".into()),
                        c.complete_by
                    );
                }
                for s in &t.sources {
                    println!("  source: {} ({}) {}", s.title, s.date, s.url);
                }
                println!();
            }
        }
        MigrationAction::ExportM2302 {
            src,
            format,
            internal,
            in_scope_only,
            output,
        } => {
            let store = open_store(&src.data)?;
            let assets = load_assets(&src.config)?;
            let findings = store.all_findings(&src.tenant);
            let opts = qw_cbom::M2302Options {
                include_internal: internal,
                in_scope_only,
            };
            let inv = qw_cbom::build_m2302(
                &findings,
                |f| system_context_for(&assets, f),
                opts,
                chrono::Utc::now(),
            );
            let text = match format.as_str() {
                "json" => serde_json::to_string_pretty(&inv)?,
                "csv" => qw_cbom::m2302_to_csv(&inv, internal),
                other => anyhow::bail!("unknown format '{other}' (csv | json)"),
            };
            match output {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    eprintln!(
                        "Wrote {} cryptographic system(s) across {} system(s) to {}",
                        inv.cryptographic_systems,
                        inv.systems,
                        p.display()
                    );
                }
                None => print!("{text}"),
            }
            for c in &inv.incomplete {
                eprintln!("incomplete: {} missing {}", c.system, c.missing.join(", "));
            }
        }
    }
    Ok(())
}

fn print_canary(r: &qw_scanner::canary::CanaryReport) {
    println!("Interop canary: {}:{}  ({})", r.host, r.port, r.tested_at);
    println!(
        "  {:<17} {:<14} {:>6} {:>4}  {:<16} {:<5} {:>7}",
        "probe", "outcome", "CH B", "segs", "group", "HRR", "ms"
    );
    for p in &r.probes {
        println!(
            "  {:<17} {:<14} {:>6} {:>4}  {:<16} {:<5} {:>7}",
            p.name,
            format!("{:?}", p.outcome),
            p.client_hello_bytes,
            p.client_hello_segments,
            p.negotiated_group.clone().unwrap_or_else(|| "-".into()),
            if p.hello_retry_request { "yes" } else { "no" },
            p.elapsed_ms
        );
        if let Some(e) = &p.error {
            println!("      {e}");
        }
    }
    for o in &r.observations {
        println!("  - {o}");
    }
    println!("Verdict: {:?}", r.verdict);
    println!("  {}", r.summary);
}

fn print_gate(g: &qw_cbom::EntryGate) {
    let state = if g.blocking {
        "BLOCKED"
    } else if g.override_.is_some() && !g.satisfied {
        "overridden"
    } else if g.satisfied {
        "pass"
    } else {
        "advisory"
    };
    println!(
        "[{}] entry gate: require_canary={} max_age={}d -> {state}",
        g.wave_id,
        g.require_canary.label(),
        g.max_canary_age_days
    );
    for t in &g.targets {
        println!(
            "  {:<40} {:<9} {}",
            t.target,
            format!("{:?}", t.state).to_lowercase(),
            t.tested_at
                .map(|d| d.date_naive().to_string())
                .unwrap_or_else(|| "-".into())
        );
    }
    if !g.satisfied {
        for r in &g.reasons {
            println!("  - {r}");
        }
    }
    if let Some(o) = &g.override_ {
        println!(
            "  override by {} until {}: {}",
            o.by,
            o.expires_at.date_naive(),
            o.reason
        );
    }
}

fn print_backfill(p: &qw_cbom::BackfillPlan, dry_run: bool, summary: &str) {
    println!(
        "Burn-down backfill ({}) — timeline {}, before {}",
        if dry_run { "dry run" } else { "write" },
        p.timeline,
        p.cutoff
            .map(|c| c.to_rfc3339())
            .unwrap_or_else(|| "now (no live snapshots yet)".into())
    );
    for s in &p.points {
        println!(
            "  {}  {:>5} assets  {:>5} items  derived",
            s.timestamp.date_naive(),
            s.remaining_assets,
            s.remaining_items
        );
    }
    for s in &p.skipped {
        println!("  {}  skipped: {}", s.date, s.reason);
    }
    println!("{summary}");
}

fn print_program(p: &qw_cbom::MigrationProgram) {
    println!(
        "Migration program — timeline {} | {} items on {} assets | {:.1} person-days | start {} -> projected {}",
        p.timeline.name,
        p.total_items,
        p.total_assets,
        p.total_effort_days,
        p.program_start,
        p.projected_completion
    );
    for w in &p.waves {
        println!(
            "\n[{}] {}{}{}",
            w.id,
            w.name,
            if w.at_risk {
                "  ** AT RISK: cannot finish by deadline **"
            } else {
                ""
            },
            if w.milestone_overdue {
                "  (interim milestone passed)"
            } else {
                ""
            }
        );
        println!(
            "  {} assets, {} items, {:.1} days ({:.1} wks) | {} -> {} | deadline {} ({})",
            w.asset_count,
            w.item_count,
            w.effort_days,
            w.duration_weeks,
            w.scheduled_start,
            w.scheduled_end,
            w.deadline,
            w.deadline_category
        );
        if !w.depends_on.is_empty() {
            println!("  depends on: {}", w.depends_on.join(", "));
        }
        println!(
            "  owners: {}",
            w.owners
                .iter()
                .map(|o| format!("{} ({:.1}d)", o.owner, o.effort_days))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for r in &w.risk_reasons {
            println!("  ! {r}");
        }
        if let Some(g) = &w.entry_gate {
            println!(
                "  entry gate ({}): {}{}",
                g.require_canary.label(),
                if g.blocking {
                    "BLOCKED — "
                } else if g.satisfied {
                    "pass — "
                } else {
                    ""
                },
                g.summary()
            );
        }
        for i in w.items.iter().take(5) {
            println!(
                "    {:>5.1}  {:<40} {} -> {}",
                i.priority_score, i.asset, i.current_algorithm, i.target_algorithm
            );
        }
        if w.items.len() > 5 {
            println!("    … {} more", w.items.len() - 5);
        }
    }
}
