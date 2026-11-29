-- RELIC migration 010: BSim sparse-vector index and cosine search.
--
-- A catalogue.bsim row is a signed bundle object. The bundle archive contains
-- Ghidra BSim signature XML files, a weight scheme and a semantic summary.
-- This migration stores the derived, rebuildable vector/signature index. It
-- does not create new signed evidence and does not append to the integrity
-- chain.
--
-- The two-sparse-vector representation is deliberately relational: one
-- bsim_vector row per unique (weights, settings, sorted hash/TF list), and one
-- bsim_vector_feature row per non-zero dimension. Cosine similarity is exact
-- over the weighted vectors.

\set ON_ERROR_STOP on

BEGIN;

SET ROLE relic_owner;
SET search_path = catalogue, public;

-- ---------------------------------------------------------------------------
-- Domains and weight schemes
-- ---------------------------------------------------------------------------

CREATE DOMAIN bsim_feature_hash AS bigint
    CHECK (VALUE BETWEEN 0 AND 4294967295);

CREATE TABLE bsim_weight_scheme (
    weights_sha256 sha256_hex PRIMARY KEY,
    name text,
    scale double precision NOT NULL CHECK (scale > 0 AND scale < 'Infinity' AND scale <> 'NaN'),
    addend double precision NOT NULL CHECK (addend <> 'NaN'),
    idf_weights double precision[] NOT NULL
        CHECK (cardinality(idf_weights) = 512),
    tf_weights double precision[] NOT NULL
        CHECK (cardinality(tf_weights) = 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

COMMENT ON TABLE bsim_weight_scheme IS
    'One parsed Ghidra BSim weights.xml scheme. idf_weights are the XML values; bsim_coefficient applies sqrt(scale) as Ghidra does.';
COMMENT ON COLUMN bsim_weight_scheme.idf_weights IS
    '512 raw <idf> values from weights.xml, indexed from 1 in SQL.';
COMMENT ON COLUMN bsim_weight_scheme.tf_weights IS
    '64 raw <tf> values from weights.xml, indexed from 1 in SQL.';

CREATE TABLE bsim_idf_lookup (
    weights_sha256 sha256_hex NOT NULL
        REFERENCES bsim_weight_scheme(weights_sha256) ON DELETE RESTRICT,
    feature_hash bsim_feature_hash NOT NULL,
    count integer NOT NULL CHECK (count >= 0),
    PRIMARY KEY (weights_sha256, feature_hash)
);

COMMENT ON TABLE bsim_idf_lookup IS
    'The 1,000-entry idflookup from a Ghidra weights.xml. Missing hashes have count 0.';

-- ---------------------------------------------------------------------------
-- Sparse vectors
-- ---------------------------------------------------------------------------

CREATE TABLE bsim_vector (
    bsim_vector_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    vector_sha256 sha256_hex NOT NULL UNIQUE,
    weights_sha256 sha256_hex NOT NULL
        REFERENCES bsim_weight_scheme(weights_sha256) ON DELETE RESTRICT,
    settings integer NOT NULL CHECK (settings >= 0),
    feature_count integer NOT NULL CHECK (feature_count > 0),
    hash_count integer NOT NULL CHECK (hash_count >= feature_count),
    norm double precision NOT NULL
        CHECK (norm > 0 AND norm < 'Infinity' AND norm <> 'NaN'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

COMMENT ON TABLE bsim_vector IS
    'One unique weighted Ghidra BSim vector. Identical feature/TF sets under the same weights and settings share a row.';

CREATE TABLE bsim_vector_feature (
    bsim_vector_id uuid NOT NULL
        REFERENCES bsim_vector(bsim_vector_id) ON DELETE CASCADE,
    feature_hash bsim_feature_hash NOT NULL,
    tf smallint NOT NULL CHECK (tf BETWEEN 1 AND 63),
    idf_count integer NOT NULL CHECK (idf_count BETWEEN 0 AND 511),
    coefficient double precision NOT NULL
        CHECK (coefficient > 0
           AND coefficient < 'Infinity'
           AND coefficient <> 'NaN'),
    PRIMARY KEY (bsim_vector_id, feature_hash)
);

COMMENT ON TABLE bsim_vector_feature IS
    'One non-zero sparse dimension: Ghidra feature hash, effective TF, capped IDF lookup count and final coefficient.';

CREATE INDEX bsim_vector_feature_hash_idx
    ON bsim_vector_feature (feature_hash, bsim_vector_id)
    INCLUDE (coefficient);
CREATE INDEX bsim_vector_weights_idx ON bsim_vector (weights_sha256);

-- ---------------------------------------------------------------------------
-- Function signatures inside bundles
-- ---------------------------------------------------------------------------

CREATE TABLE bsim_signature (
    bsim_signature_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    bsim_id uuid NOT NULL
        REFERENCES bsim(bsim_id) ON DELETE RESTRICT,
    bsim_vector_id uuid NOT NULL
        REFERENCES bsim_vector(bsim_vector_id) ON DELETE RESTRICT,
    executable_md5 md5_hex NOT NULL,
    input_name text,
    language_id text,
    compiler_spec_id text,
    function_name text,
    entry_address numeric(20, 0)
        CHECK (entry_address IS NULL OR entry_address >= 0),
    callgraph_edge_count integer NOT NULL DEFAULT 0
        CHECK (callgraph_edge_count >= 0),
    flags integer,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (bsim_id, executable_md5, function_name, entry_address)
);

COMMENT ON TABLE bsim_signature IS
    'One Ghidra function signature occurrence inside a BSim bundle. The vector is shared by identical signatures and the bundle is the evidence.';

CREATE INDEX bsim_signature_bsim_idx ON bsim_signature (bsim_id, bsim_signature_id);
CREATE INDEX bsim_signature_vector_idx ON bsim_signature (bsim_vector_id, bsim_signature_id);
CREATE INDEX bsim_signature_executable_idx ON bsim_signature (executable_md5, bsim_signature_id);
CREATE INDEX bsim_signature_name_idx ON bsim_signature (function_name, bsim_signature_id);

CREATE TABLE bsim_signature_function (
    bsim_signature_id uuid NOT NULL
        REFERENCES bsim_signature(bsim_signature_id) ON DELETE CASCADE,
    function_id uuid NOT NULL,
    binary_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (bsim_signature_id, function_id, binary_id),
    FOREIGN KEY (function_id, binary_id)
        REFERENCES function_record(function_id, binary_id) ON DELETE RESTRICT
);

COMMENT ON TABLE bsim_signature_function IS
    'Optional exact mapping from one BSim signature occurrence to one RELIC Function occurrence. A match is evidence, not an automatic identity claim.';

-- ---------------------------------------------------------------------------
-- Index state
-- ---------------------------------------------------------------------------

CREATE TABLE bsim_index_state (
    bsim_id uuid PRIMARY KEY
        REFERENCES bsim(bsim_id) ON DELETE RESTRICT,
    source_sha256 sha256_hex NOT NULL,
    archive_sha256 sha256_hex NOT NULL,
    archive_md5 md5_hex NOT NULL,
    content_sha256 sha256_hex,
    semantic_sha256 sha256_hex,
    weights_sha256 sha256_hex
        REFERENCES bsim_weight_scheme(weights_sha256) ON DELETE RESTRICT,
    settings integer,
    member_count integer,
    program_count integer,
    signature_count bigint,
    distinct_vector_count bigint,
    feature_entry_count bigint,
    status text NOT NULL CHECK (status IN ('indexed', 'error')),
    error text,
    indexed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

COMMENT ON TABLE bsim_index_state IS
    'Derived-index status for one BSim bundle. source_sha256 is the signed BSim object digest; archive_sha256 is the bundle file digest.';

CREATE INDEX bsim_index_state_status_idx ON bsim_index_state (status, updated_at);

-- BSim bundle uploads also use submission.object_sha256. The migration-008
-- constraint allowed it for FIDBF only.
ALTER TABLE submission DROP CONSTRAINT submission_check;
ALTER TABLE submission
    ADD CONSTRAINT submission_object_kind_check CHECK (
        (kind = 'fidbf' AND object_sha256 IS NOT NULL)
        OR kind = 'bsim'
        OR (kind = 'provenance' AND object_sha256 IS NULL)
    );
COMMENT ON COLUMN submission.object_sha256 IS
    'FIDBF or BSim staged object digest. NULL for non-bundle BSim and provenance.';

-- A convenience derived digest for upload deduplication and importer lookup.
-- Non-bundle BSim objects leave it NULL.
ALTER TABLE bsim
    ADD COLUMN bundle_sha256 sha256_hex
    GENERATED ALWAYS AS (
        (object_data #>> '{bundle,sha256}')::sha256_hex
    ) STORED;

CREATE INDEX bsim_bundle_sha256_idx ON bsim (bundle_sha256)
    WHERE bundle_sha256 IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Coefficient and cosine functions
-- ---------------------------------------------------------------------------

CREATE FUNCTION bsim_coefficient(
    weights_sha256 sha256_hex,
    feature_hash bsim_feature_hash,
    tf smallint
)
RETURNS double precision
LANGUAGE sql
STABLE
STRICT
SET search_path = catalogue, pg_temp
AS $$
    SELECT
        (scheme.idf_weights[
            least(coalesce(lookup.count, 0), 511) + 1
        ] * sqrt(scheme.scale))
        * scheme.tf_weights[least(greatest(tf, 1), 63)]
      FROM bsim_weight_scheme AS scheme
      LEFT JOIN bsim_idf_lookup AS lookup
        ON lookup.weights_sha256 = scheme.weights_sha256
       AND lookup.feature_hash = $2
     WHERE scheme.weights_sha256 = $1
$$;

COMMENT ON FUNCTION bsim_coefficient(sha256_hex, bsim_feature_hash, smallint) IS
    'Ghidra BSim coefficient: XML IDF[count capped 511] * sqrt(scale) * XML TF[min(tf,63)-1].';

CREATE FUNCTION sparse_cosine(
    left_hashes bigint[],
    left_weights double precision[],
    right_hashes bigint[],
    right_weights double precision[]
)
RETURNS double precision
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = catalogue, pg_temp
AS $$
DECLARE
    left_norm double precision;
    right_norm double precision;
    dot_product double precision;
BEGIN
    IF cardinality(left_hashes) <> cardinality(left_weights)
       OR cardinality(right_hashes) <> cardinality(right_weights) THEN
        RAISE EXCEPTION 'sparse vector array lengths do not match'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM unnest(left_weights) AS w(value)
         WHERE w.value IS NULL
            OR w.value <= 0
            OR w.value = 'Infinity'
            OR w.value = 'NaN'
    ) OR EXISTS (
        SELECT 1
          FROM unnest(right_weights) AS w(value)
         WHERE w.value IS NULL
            OR w.value <= 0
            OR w.value = 'Infinity'
            OR w.value = 'NaN'
    ) THEN
        RAISE EXCEPTION 'sparse vector weights must be finite and positive'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    WITH left_vector AS (
        SELECT hash, sum(weight) AS weight
          FROM unnest(left_hashes, left_weights) AS item(hash, weight)
         GROUP BY hash
    ),
    right_vector AS (
        SELECT hash, sum(weight) AS weight
          FROM unnest(right_hashes, right_weights) AS item(hash, weight)
         GROUP BY hash
    ),
    norms AS (
        SELECT
            sqrt((SELECT sum(weight * weight) FROM left_vector)) AS left_norm,
            sqrt((SELECT sum(weight * weight) FROM right_vector)) AS right_norm
    ),
    dot AS (
        SELECT coalesce(sum(l.weight * r.weight), 0) AS value
          FROM left_vector AS l
          JOIN right_vector AS r USING (hash)
    )
    SELECT norms.left_norm, norms.right_norm, dot.value
      INTO left_norm, right_norm, dot_product
      FROM norms, dot;

    IF left_norm = 0 OR right_norm = 0 THEN
        RETURN NULL;
    END IF;
    RETURN dot_product / (left_norm * right_norm);
END;
$$;

COMMENT ON FUNCTION sparse_cosine(bigint[], double precision[], bigint[], double precision[]) IS
    'Cosine similarity of two sparse vectors given as parallel hash/weight arrays.';

CREATE FUNCTION bsim_cosine_signatures(
    left_signature_id uuid,
    right_signature_id uuid
)
RETURNS double precision
LANGUAGE sql
STABLE
STRICT
SET search_path = catalogue, pg_temp
AS $$
    SELECT CASE
        WHEN left_vector.norm = 0 OR right_vector.norm = 0 THEN NULL
        ELSE coalesce(sum(left_feature.coefficient * right_feature.coefficient), 0)
             / (left_vector.norm * right_vector.norm)
    END
      FROM bsim_signature AS left_signature
      JOIN bsim_signature AS right_signature
        ON right_signature.bsim_signature_id = $2
      JOIN bsim_vector AS left_vector
        ON left_vector.bsim_vector_id = left_signature.bsim_vector_id
      JOIN bsim_vector AS right_vector
        ON right_vector.bsim_vector_id = right_signature.bsim_vector_id
      LEFT JOIN bsim_vector_feature AS left_feature
        ON left_feature.bsim_vector_id = left_vector.bsim_vector_id
      LEFT JOIN bsim_vector_feature AS right_feature
        ON right_feature.bsim_vector_id = right_vector.bsim_vector_id
       AND right_feature.feature_hash = left_feature.feature_hash
     WHERE left_signature.bsim_signature_id = $1
     GROUP BY left_vector.norm, right_vector.norm
$$;

CREATE FUNCTION bsim_nearest_signatures(
    query_hashes bigint[],
    query_weights double precision[],
    result_limit integer DEFAULT 20,
    min_similarity double precision DEFAULT 0,
    probe_features integer DEFAULT 64
)
RETURNS TABLE (
    bsim_signature_id uuid,
    bsim_id uuid,
    bsim_vector_id uuid,
    similarity double precision,
    shared_features bigint,
    executable_md5 text,
    input_name text,
    language_id text,
    compiler_spec_id text,
    function_name text,
    entry_address numeric,
    callgraph_edge_count integer
)
LANGUAGE plpgsql
STABLE
SET search_path = catalogue, pg_temp
AS $$
DECLARE
    query_norm double precision;
BEGIN
    IF cardinality(query_hashes) <> cardinality(query_weights)
       OR coalesce(cardinality(query_hashes), 0) = 0 THEN
        RAISE EXCEPTION 'query vectors must be non-empty and the same length'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF result_limit < 1 OR result_limit > 1000 THEN
        RAISE EXCEPTION 'result_limit must be between 1 and 1000'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF min_similarity < 0 OR min_similarity > 1 THEN
        RAISE EXCEPTION 'min_similarity must be between 0 and 1'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF probe_features IS NOT NULL AND probe_features < 1 THEN
        RAISE EXCEPTION 'probe_features must be NULL or positive'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM unnest(query_weights) AS w(value)
         WHERE w.value IS NULL
            OR w.value <= 0
            OR w.value = 'Infinity'
            OR w.value = 'NaN'
    ) THEN
        RAISE EXCEPTION 'query weights must be finite and positive'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH q AS (
        SELECT hash, sum(weight) AS weight
          FROM unnest(query_hashes, query_weights) AS item(hash, weight)
         GROUP BY hash
    ),
    qnorm AS (
        SELECT sqrt(sum(weight * weight)) AS norm FROM q
    ),
    probe AS (
        SELECT hash AS feature_hash
          FROM q
         ORDER BY weight DESC, hash
         LIMIT CASE
             WHEN probe_features IS NULL THEN (SELECT count(*) FROM q)
             ELSE probe_features
         END
    ),
    candidates AS (
        SELECT DISTINCT feature.bsim_vector_id
          FROM bsim_vector_feature AS feature
          JOIN probe USING (feature_hash)
    ),
    scores AS (
        SELECT
            candidate.bsim_vector_id,
            sum(q.weight * feature.coefficient)
                / (qnorm.norm * vector.norm) AS similarity,
            count(*) AS shared_features
          FROM candidates AS candidate
          JOIN bsim_vector AS vector
            ON vector.bsim_vector_id = candidate.bsim_vector_id
          JOIN bsim_vector_feature AS feature
            ON feature.bsim_vector_id = candidate.bsim_vector_id
          JOIN q ON q.hash = feature.feature_hash
          CROSS JOIN qnorm
         GROUP BY candidate.bsim_vector_id, vector.norm, qnorm.norm
    )
    SELECT
        signature.bsim_signature_id,
        signature.bsim_id,
        signature.bsim_vector_id,
        score.similarity,
        score.shared_features,
        signature.executable_md5::text,
        signature.input_name,
        signature.language_id,
        signature.compiler_spec_id,
        signature.function_name,
        signature.entry_address,
        signature.callgraph_edge_count
      FROM scores AS score
      JOIN bsim_signature AS signature
        ON signature.bsim_vector_id = score.bsim_vector_id
     WHERE score.similarity >= min_similarity
     ORDER BY score.similarity DESC, signature.bsim_signature_id
     LIMIT result_limit;
END;
$$;

COMMENT ON FUNCTION bsim_nearest_signatures(bigint[], double precision[], integer, double precision, integer) IS
    'Exact cosine re-ranking over candidates found by the highest-weight query features. Pass probe_features NULL for an exact all-feature candidate scan.';

CREATE FUNCTION bsim_nearest_signature(
    target_signature_id uuid,
    result_limit integer DEFAULT 20,
    min_similarity double precision DEFAULT 0,
    probe_features integer DEFAULT 64
)
RETURNS TABLE (
    bsim_signature_id uuid,
    bsim_id uuid,
    bsim_vector_id uuid,
    similarity double precision,
    shared_features bigint,
    executable_md5 text,
    input_name text,
    language_id text,
    compiler_spec_id text,
    function_name text,
    entry_address numeric,
    callgraph_edge_count integer
)
LANGUAGE sql
STABLE
STRICT
SET search_path = catalogue, pg_temp
AS $$
    WITH target AS (
        SELECT bsim_vector_id
          FROM bsim_signature
         WHERE bsim_signature_id = $1
    ),
    query AS (
        SELECT feature.feature_hash AS hash, feature.coefficient AS weight
          FROM bsim_vector_feature AS feature
          JOIN target USING (bsim_vector_id)
    ),
    arrays AS (
        SELECT
            array_agg(hash ORDER BY hash) AS hashes,
            array_agg(weight ORDER BY hash) AS weights
          FROM query
    )
    SELECT nearest.*
      FROM arrays
      CROSS JOIN LATERAL bsim_nearest_signatures(
          arrays.hashes,
          arrays.weights,
          $2,
          $3,
          $4
      ) AS nearest
     WHERE nearest.bsim_signature_id <> $1
$$;

COMMENT ON FUNCTION bsim_nearest_signature(uuid, integer, double precision, integer) IS
    'Nearest BSim signatures to one stored signature, excluding that exact signature occurrence.';

CREATE FUNCTION bsim_nearest_hashes(
    weights_sha256 sha256_hex,
    query_hashes bigint[],
    query_tfs smallint[],
    result_limit integer DEFAULT 20,
    min_similarity double precision DEFAULT 0,
    probe_features integer DEFAULT 64
)
RETURNS TABLE (
    bsim_signature_id uuid,
    bsim_id uuid,
    bsim_vector_id uuid,
    similarity double precision,
    shared_features bigint,
    executable_md5 text,
    input_name text,
    language_id text,
    compiler_spec_id text,
    function_name text,
    entry_address numeric,
    callgraph_edge_count integer
)
LANGUAGE plpgsql
STABLE
SET search_path = catalogue, pg_temp
AS $$
BEGIN
    IF cardinality(query_hashes) <> cardinality(query_tfs)
       OR coalesce(cardinality(query_hashes), 0) = 0 THEN
        RAISE EXCEPTION 'query hashes and TFs must be non-empty and the same length'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM bsim_weight_scheme AS scheme
         WHERE scheme.weights_sha256 = $1
    ) THEN
        RAISE EXCEPTION 'unknown BSim weight scheme %', $1
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH q AS (
        SELECT
            item.hash,
            bsim_coefficient($1, item.hash::bsim_feature_hash, item.tf) AS weight
          FROM unnest(query_hashes, query_tfs) AS item(hash, tf)
    ),
    arrays AS (
        SELECT
            array_agg(hash ORDER BY hash) AS hashes,
            array_agg(weight ORDER BY hash) AS weights
          FROM q
         WHERE weight IS NOT NULL AND weight > 0
    )
    SELECT nearest.*
      FROM arrays
      CROSS JOIN LATERAL bsim_nearest_signatures(
          arrays.hashes,
          arrays.weights,
          result_limit,
          min_similarity,
          probe_features
      ) AS nearest;
END;
$$;

COMMENT ON FUNCTION bsim_nearest_hashes(sha256_hex, bigint[], smallint[], integer, double precision, integer) IS
    'Build coefficients from a raw Ghidra hash/TF vector using a stored weight scheme, then search.';

-- ---------------------------------------------------------------------------
-- Read views
-- ---------------------------------------------------------------------------

CREATE VIEW bsim_signature_view AS
SELECT
    signature.bsim_signature_id,
    signature.bsim_id,
    signature.bsim_vector_id,
    bundle.object_data #>> '{library}' AS library,
    bundle.object_data #>> '{library_version}' AS library_version,
    bundle.object_data #>> '{route_id}' AS route_id,
    bundle.object_data #>> '{treatment_id}' AS treatment_id,
    bundle.object_data #>> '{exact_identity}' AS exact_identity,
    coalesce((bundle.object_data #>> '{test_only}')::boolean, false) AS test_only,
    coalesce((bundle.object_data #>> '{signature_valid}')::boolean, false) AS signature_valid,
    signature.executable_md5,
    signature.input_name,
    signature.language_id,
    signature.compiler_spec_id,
    signature.function_name,
    signature.entry_address,
    signature.callgraph_edge_count,
    vector.feature_count,
    vector.hash_count,
    vector.norm,
    target_is_revoked('bsim', signature.bsim_id) AS revoked
FROM bsim_signature AS signature
JOIN bsim AS bundle USING (bsim_id)
JOIN bsim_vector AS vector USING (bsim_vector_id);

CREATE VIEW bsim_index_status AS
SELECT
    bundle.bsim_id,
    bundle.bundle_sha256,
    bundle.object_data #>> '{bundle,storage_path}' AS storage_path,
    bundle.sha256 AS source_sha256,
    state.status,
    state.indexed_at,
    state.signature_count,
    state.distinct_vector_count,
    state.feature_entry_count,
    state.error,
    CASE
        WHEN bundle.bundle_sha256 IS NULL THEN 'not_bundle'
        WHEN state.bsim_id IS NULL THEN 'pending'
        WHEN state.source_sha256 <> bundle.sha256
          OR state.archive_sha256 <> bundle.bundle_sha256 THEN 'stale'
        ELSE state.status
    END AS index_state
FROM bsim AS bundle
LEFT JOIN bsim_index_state AS state USING (bsim_id);

-- ---------------------------------------------------------------------------
-- Access
-- ---------------------------------------------------------------------------

GRANT SELECT ON
    bsim_weight_scheme, bsim_idf_lookup, bsim_vector, bsim_vector_feature,
    bsim_signature, bsim_signature_function, bsim_index_state,
    bsim_signature_view, bsim_index_status
TO relic_app, relic_worker, relic_auditor;

REVOKE INSERT, UPDATE, DELETE ON
    bsim_weight_scheme, bsim_idf_lookup, bsim_vector, bsim_vector_feature,
    bsim_signature, bsim_signature_function, bsim_index_state
FROM relic_app;

GRANT EXECUTE ON FUNCTION
    bsim_coefficient(sha256_hex, bsim_feature_hash, smallint),
    sparse_cosine(bigint[], double precision[], bigint[], double precision[]),
    bsim_cosine_signatures(uuid, uuid),
    bsim_nearest_signatures(bigint[], double precision[], integer, double precision, integer),
    bsim_nearest_signature(uuid, integer, double precision, integer),
    bsim_nearest_hashes(sha256_hex, bigint[], smallint[], integer, double precision, integer)
TO relic_app, relic_worker, relic_auditor;

RESET ROLE;

COMMIT;
