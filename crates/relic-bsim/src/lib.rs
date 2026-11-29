//! Ghidra `BSim` bundle parsing and sparse-vector index import for RELIC.

mod bundle;
mod signature;
mod store;
mod vector;
mod weights;

use std::path::Path;

use postgres::Client;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub use bundle::{BundleError, BundleMeta, ParsedBundle, SignatureVector, parse_bundle};
pub use signature::{Signature, SignatureError};
pub use store::{StoreError, StoreOutcome, StoreResult, write_bundle};
pub use vector::{Vector, VectorError, VectorFeature};
pub use weights::{WeightError, WeightScheme, parse_configuration, parse_weights};

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("database operation failed: {0}")]
    Database(#[from] postgres::Error),
    #[error("BSim object {0} does not exist")]
    UnknownBundle(Uuid),
    #[error("BSim object {0} has no bundle metadata")]
    NotBundle(Uuid),
    #[error("BSim object JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bundle parse failed: {0}")]
    Bundle(#[from] BundleError),
    #[error("vector index write failed: {0}")]
    Store(#[from] StoreError),
}

#[derive(Clone, Debug)]
pub struct IndexReport {
    pub bsim_id: Uuid,
    pub source_sha256: String,
    pub archive_sha256: String,
    pub settings: i32,
    pub weights_sha256: String,
    pub signature_count: u64,
    pub distinct_vector_count: u64,
    pub feature_entry_count: u64,
    pub outcome: StoreOutcome,
}

/// Parse one `BSim` bundle and, unless `dry_run`, write its derived index.
///
/// # Errors
///
/// Returns an error for a missing/unknown `BSim` object, a non-bundle object,
/// malformed bundle data, or a database write failure.
pub fn index_bundle(
    client: &mut Client,
    bsim_id: Uuid,
    bsim_root: &Path,
    reindex: bool,
    dry_run: bool,
) -> Result<IndexReport, IndexError> {
    let row = client
        .query_opt(
            "SELECT object_data::text, sha256::text
               FROM catalogue.bsim WHERE bsim_id = $1",
            &[&bsim_id],
        )?
        .ok_or(IndexError::UnknownBundle(bsim_id))?;
    let object_text: String = row.get(0);
    let source_sha256: String = row.get(1);
    let value: Value = serde_json::from_str(&object_text)?;
    if value.get("bundle").is_none() {
        return Err(IndexError::NotBundle(bsim_id));
    }
    let bundle = parse_bundle(bsim_root, &source_sha256, &value)?;
    let report = IndexReport {
        bsim_id,
        source_sha256,
        archive_sha256: bundle.meta.sha256.clone(),
        settings: bundle.settings,
        weights_sha256: bundle.weights.weights_sha256.clone(),
        signature_count: bundle.signature_count(),
        distinct_vector_count: bundle.distinct_vector_count(),
        feature_entry_count: bundle.feature_entry_count,
        outcome: StoreOutcome::Skipped,
    };
    if dry_run {
        return Ok(report);
    }
    let stored = write_bundle(client, bsim_id, &report.source_sha256, &bundle, reindex)?;
    Ok(IndexReport {
        outcome: stored.outcome,
        ..report
    })
}

/// Bundles with a canonical bundle digest, in creation order.
///
/// # Errors
///
/// Returns a database error.
pub fn list_bundle_ids(client: &mut Client) -> Result<Vec<Uuid>, postgres::Error> {
    Ok(client
        .query(
            "SELECT bsim_id FROM catalogue.bsim
              WHERE bundle_sha256 IS NOT NULL
              ORDER BY created_at, bsim_id",
            &[],
        )?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}
