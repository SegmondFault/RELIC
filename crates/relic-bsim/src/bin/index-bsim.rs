//! One-shot importer for RELIC `BSim` sparse vectors.

use std::{path::PathBuf, process::ExitCode};

use clap::Parser;
use postgres::NoTls;
use relic_bsim::{IndexReport, StoreOutcome, index_bundle, list_bundle_ids};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(about = "Parse BSim bundles and build the RELIC sparse-vector index")]
struct Arguments {
    #[arg(long, env = "RELIC_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    /// One `BSim` bundle ID. Mutually exclusive with --all.
    #[arg(long)]
    bundle: Option<Uuid>,
    /// Every `BSim` object that has bundle metadata, in creation order.
    #[arg(long)]
    all: bool,
    /// Root containing relative bundle storage paths, and the parent of
    /// absolute fixture paths.
    #[arg(long, env = "RELIC_BSIM_ROOT", default_value = "/srv/relic-data")]
    bsim_root: PathBuf,
    /// Delete and reinsert the derived signatures for a bundle.
    #[arg(long)]
    reindex: bool,
    /// Parse and validate only; write nothing to PostgreSQL.
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of bundles with --all.
    #[arg(long, default_value_t = 0)]
    limit: usize,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("relic-index-bsim: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    if arguments.bundle.is_some() == arguments.all {
        return Err("choose exactly one of --bundle or --all".into());
    }
    let mut client = postgres::Client::connect(&arguments.database_url, NoTls)?;
    let ids = if let Some(bundle) = arguments.bundle {
        vec![bundle]
    } else {
        let mut ids = list_bundle_ids(&mut client)?;
        if arguments.limit > 0 {
            ids.truncate(arguments.limit);
        }
        ids
    };
    if ids.is_empty() {
        println!("no BSim bundles with bundle metadata");
        return Ok(());
    }

    let mut failures = 0_usize;
    for bsim_id in ids {
        match index_bundle(
            &mut client,
            bsim_id,
            &arguments.bsim_root,
            arguments.reindex,
            arguments.dry_run,
        ) {
            Ok(report) => print_report(&report, arguments.dry_run),
            Err(error) => {
                failures += 1;
                eprintln!("{bsim_id}: {error}");
            }
        }
    }
    if failures > 0 {
        return Err(format!("{failures} bundle(s) failed").into());
    }
    Ok(())
}

fn print_report(report: &IndexReport, dry_run: bool) {
    let outcome = match report.outcome {
        StoreOutcome::Indexed => "indexed",
        StoreOutcome::Skipped => "skipped",
    };
    println!(
        "{}",
        json!({
            "bsim_id": report.bsim_id.to_string(),
            "source_sha256": report.source_sha256,
            "archive_sha256": report.archive_sha256,
            "settings": report.settings,
            "weights_sha256": report.weights_sha256,
            "signatures": report.signature_count,
            "vectors": report.distinct_vector_count,
            "features": report.feature_entry_count,
            "outcome": if dry_run { "validated" } else { outcome },
        })
    );
}
