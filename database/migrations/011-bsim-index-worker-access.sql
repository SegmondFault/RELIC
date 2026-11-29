-- Permit the isolated RELIC worker to maintain the derived BSim vector index.
--
-- The admitted BSim object remains append-only evidence. These tables are a
-- rebuildable search index derived from that evidence, so the indexer needs a
-- deliberately narrower mutable privilege set than it has on catalogue data.

\set ON_ERROR_STOP on

BEGIN;

SET ROLE relic_owner;
SET search_path = catalogue, public;

GRANT INSERT ON
    bsim_weight_scheme,
    bsim_idf_lookup,
    bsim_vector,
    bsim_vector_feature,
    bsim_signature,
    bsim_index_state
TO relic_worker;

-- Re-indexing replaces the signature occurrences for one admitted bundle and
-- refreshes only that bundle's derived index status.
GRANT DELETE ON bsim_signature TO relic_worker;
GRANT UPDATE ON bsim_index_state TO relic_worker;

RESET ROLE;

COMMIT;
