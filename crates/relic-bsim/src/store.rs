//! PostgreSQL writes for the derived `BSim` vector index.

use std::io::Write;

use postgres::{Client, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::bundle::ParsedBundle;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database operation failed: {0}")]
    Database(#[from] postgres::Error),
    #[error("writing COPY stream failed: {0}")]
    Copy(#[from] std::io::Error),
    #[error("{context}: {source}")]
    Context {
        context: &'static str,
        #[source]
        source: postgres::Error,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreOutcome {
    Indexed,
    Skipped,
}

#[derive(Clone, Debug)]
pub struct StoreResult {
    pub outcome: StoreOutcome,
    pub vectors: u64,
    pub signatures: u64,
    pub features: u64,
}

/// Write one parsed bundle into the derived index.
///
/// # Errors
///
/// Returns an error if the transaction, COPY staging or SQL insert fails.
#[allow(clippy::too_many_lines)]
pub fn write_bundle(
    client: &mut Client,
    bsim_id: Uuid,
    source_sha256: &str,
    bundle: &ParsedBundle,
    reindex: bool,
) -> Result<StoreResult, StoreError> {
    let mut transaction = client.transaction()?;
    context(
        transaction.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended('RELIC:bsim-index:' || $1, 0))",
            &[&bsim_id.to_string()],
        ),
        "acquire BSim index lock",
    )?;

    let existing = context(
        transaction.query_opt(
            "SELECT status, source_sha256::text, archive_sha256::text
               FROM catalogue.bsim_index_state WHERE bsim_id = $1",
            &[&bsim_id],
        ),
        "read BSim index state",
    )?;
    if !reindex && let Some(row) = &existing {
        let status: String = row.get(0);
        let source: String = row.get(1);
        let archive: String = row.get(2);
        if status == "indexed" && source == source_sha256 && archive == bundle.meta.sha256 {
            transaction.commit()?;
            return Ok(StoreResult {
                outcome: StoreOutcome::Skipped,
                vectors: bundle.distinct_vector_count(),
                signatures: bundle.signature_count(),
                features: bundle.feature_entry_count,
            });
        }
    }

    context(
        transaction.execute(
            "DELETE FROM catalogue.bsim_signature WHERE bsim_id = $1",
            &[&bsim_id],
        ),
        "delete old BSim signatures",
    )?;

    context(
        transaction.execute(
            "INSERT INTO catalogue.bsim_weight_scheme
                 (weights_sha256, name, scale, addend, idf_weights, tf_weights)
             VALUES ($1::text::catalogue.sha256_hex, $2, $3, $4, $5, $6)
             ON CONFLICT (weights_sha256) DO NOTHING",
            &[
                &bundle.weights.weights_sha256,
                &bundle.weights.name,
                &bundle.weights.scale,
                &bundle.weights.addend,
                &bundle.weights.idf_weights,
                &bundle.weights.tf_weights,
            ],
        ),
        "insert weight scheme",
    )?;

    for (hash, count) in &bundle.weights.idf_lookup {
        context(
            transaction.execute(
                "INSERT INTO catalogue.bsim_idf_lookup
                     (weights_sha256, feature_hash, count)
                 VALUES ($1::text::catalogue.sha256_hex, $2::bigint::catalogue.bsim_feature_hash, $3)
                 ON CONFLICT (weights_sha256, feature_hash) DO NOTHING",
                &[
                    &bundle.weights.weights_sha256,
                    &i64::from(*hash),
                    count,
                ],
            ),
            "insert BSim IDF lookup",
        )?;
    }

    transaction.batch_execute(
        "CREATE TEMP TABLE bsim_vector_stage (
             vector_sha256 text NOT NULL,
             weights_sha256 text NOT NULL,
             settings integer NOT NULL,
             feature_count integer NOT NULL,
             hash_count integer NOT NULL,
             norm double precision NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE bsim_feature_stage (
             vector_sha256 text NOT NULL,
             feature_hash bigint NOT NULL,
             tf smallint NOT NULL,
             idf_count integer NOT NULL,
             coefficient double precision NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE bsim_signature_stage (
             vector_sha256 text NOT NULL,
             executable_md5 text NOT NULL,
             input_name text,
             language_id text,
             compiler_spec_id text,
             function_name text,
             entry_address numeric,
             callgraph_edge_count integer NOT NULL,
             flags integer
         ) ON COMMIT DROP;",
    )?;

    copy_vectors(&mut transaction, bundle)?;
    copy_features(&mut transaction, bundle)?;
    copy_signatures(&mut transaction, bundle)?;

    transaction.execute(
        "INSERT INTO catalogue.bsim_vector
             (vector_sha256, weights_sha256, settings, feature_count, hash_count, norm)
         SELECT vector_sha256::catalogue.sha256_hex,
                weights_sha256::catalogue.sha256_hex,
                settings, feature_count, hash_count, norm
           FROM bsim_vector_stage
         ON CONFLICT (vector_sha256) DO NOTHING",
        &[],
    )?;

    transaction.execute(
        "INSERT INTO catalogue.bsim_vector_feature
             (bsim_vector_id, feature_hash, tf, idf_count, coefficient)
         SELECT vector.bsim_vector_id,
                stage.feature_hash::catalogue.bsim_feature_hash,
                stage.tf, stage.idf_count, stage.coefficient
           FROM bsim_feature_stage AS stage
           JOIN catalogue.bsim_vector AS vector USING (vector_sha256)
         ON CONFLICT DO NOTHING",
        &[],
    )?;

    transaction.execute(
        "INSERT INTO catalogue.bsim_signature
             (bsim_id, bsim_vector_id, executable_md5, input_name, language_id,
              compiler_spec_id, function_name, entry_address, callgraph_edge_count, flags)
         SELECT $1, vector.bsim_vector_id,
                stage.executable_md5::catalogue.md5_hex,
                stage.input_name, stage.language_id, stage.compiler_spec_id,
                stage.function_name, stage.entry_address,
                stage.callgraph_edge_count, stage.flags
           FROM bsim_signature_stage AS stage
           JOIN catalogue.bsim_vector AS vector USING (vector_sha256)
         ON CONFLICT (bsim_id, executable_md5, function_name, entry_address) DO NOTHING",
        &[&bsim_id],
    )?;

    context(
        transaction.execute(
            "INSERT INTO catalogue.bsim_index_state
             (bsim_id, source_sha256, archive_sha256, archive_md5, content_sha256,
              semantic_sha256, weights_sha256, settings, member_count, program_count,
              signature_count, distinct_vector_count, feature_entry_count, status,
              error, indexed_at, updated_at)
         VALUES ($1,
                 $2::text::catalogue.sha256_hex,
                 $3::text::catalogue.sha256_hex,
                 $4::text::catalogue.md5_hex,
                 $5::text::catalogue.sha256_hex,
                 $6::text::catalogue.sha256_hex,
                 $7::text::catalogue.sha256_hex,
                 $8, $9::bigint, $10::bigint, $11, $12, $13, 'indexed', NULL,
                 clock_timestamp(), clock_timestamp())
         ON CONFLICT (bsim_id) DO UPDATE SET
             source_sha256 = EXCLUDED.source_sha256,
             archive_sha256 = EXCLUDED.archive_sha256,
             archive_md5 = EXCLUDED.archive_md5,
             content_sha256 = EXCLUDED.content_sha256,
             semantic_sha256 = EXCLUDED.semantic_sha256,
             weights_sha256 = EXCLUDED.weights_sha256,
             settings = EXCLUDED.settings,
             member_count = EXCLUDED.member_count,
             program_count = EXCLUDED.program_count,
             signature_count = EXCLUDED.signature_count,
             distinct_vector_count = EXCLUDED.distinct_vector_count,
             feature_entry_count = EXCLUDED.feature_entry_count,
             status = 'indexed',
             error = NULL,
             indexed_at = clock_timestamp(),
             updated_at = clock_timestamp()",
            &[
                &bsim_id,
                &source_sha256,
                &bundle.meta.sha256,
                &bundle.meta.md5,
                &bundle.meta.content_sha256,
                &bundle.semantic_sha256,
                &bundle.weights.weights_sha256,
                &bundle.settings,
                &i64::try_from(bundle.member_count).unwrap_or(i64::MAX),
                &i64::try_from(bundle.program_count).unwrap_or(i64::MAX),
                &i64::try_from(bundle.signature_count()).unwrap_or(i64::MAX),
                &i64::try_from(bundle.distinct_vector_count()).unwrap_or(i64::MAX),
                &i64::try_from(bundle.feature_entry_count).unwrap_or(i64::MAX),
            ],
        ),
        "insert BSim index state",
    )?;

    transaction.commit()?;
    Ok(StoreResult {
        outcome: StoreOutcome::Indexed,
        vectors: bundle.distinct_vector_count(),
        signatures: bundle.signature_count(),
        features: bundle.feature_entry_count,
    })
}

fn copy_vectors(
    transaction: &mut Transaction<'_>,
    bundle: &ParsedBundle,
) -> Result<(), StoreError> {
    let mut writer = transaction.copy_in("COPY bsim_vector_stage FROM STDIN")?;
    for vector in bundle.vectors.values() {
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}\t{}",
            vector.vector_sha256,
            vector.weights_sha256,
            vector.settings,
            vector.feature_count,
            vector.hash_count,
            vector.norm
        )?;
    }
    writer.finish()?;
    Ok(())
}

fn copy_features(
    transaction: &mut Transaction<'_>,
    bundle: &ParsedBundle,
) -> Result<(), StoreError> {
    let mut writer = transaction.copy_in("COPY bsim_feature_stage FROM STDIN")?;
    for vector in bundle.vectors.values() {
        for feature in &vector.features {
            writeln!(
                writer,
                "{}\t{}\t{}\t{}\t{}",
                vector.vector_sha256,
                feature.hash,
                feature.tf,
                feature.idf_count,
                feature.coefficient
            )?;
        }
    }
    writer.finish()?;
    Ok(())
}

fn copy_signatures(
    transaction: &mut Transaction<'_>,
    bundle: &ParsedBundle,
) -> Result<(), StoreError> {
    let mut writer = transaction.copy_in("COPY bsim_signature_stage FROM STDIN")?;
    for item in &bundle.signatures {
        let signature = &item.signature;
        writeln!(
            writer,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            item.vector_sha256,
            signature.executable_md5,
            optional_text(signature.input_name.as_deref()),
            optional_text(signature.language_id.as_deref()),
            optional_text(signature.compiler_spec_id.as_deref()),
            optional_text(signature.function_name.as_deref()),
            signature
                .entry_address
                .map_or_else(|| "\\N".to_owned(), |value| value.to_string()),
            signature.callgraph_edge_count,
            signature
                .flags
                .map_or_else(|| "\\N".to_owned(), |value| value.to_string())
        )?;
    }
    writer.finish()?;
    Ok(())
}

fn optional_text(value: Option<&str>) -> String {
    value.map_or_else(|| "\\N".to_owned(), copy_text)
}

fn copy_text(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn context<T>(result: Result<T, postgres::Error>, label: &'static str) -> Result<T, StoreError> {
    result.map_err(|source| StoreError::Context {
        context: label,
        source,
    })
}
