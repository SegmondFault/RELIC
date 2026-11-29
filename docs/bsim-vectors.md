# BSim sparse vectors and cosine similarity

RELIC stores the Ghidra BSim signature corpus as a derived, rebuildable
PostgreSQL index. The signed `catalogue.bsim` object remains the evidence; the
vector tables are an index over the bundle it names.

## Model

A `catalogue.bsim` row is a bundle, not a single vector. One OpenSSL fixture
bundle contains:

```text
1,076 executable signature files
15,106 function signatures
7,520 unique weighted vectors
438,787 signature feature entries
```

The vector layer has these tables:

| Table | Meaning |
| --- | --- |
| `bsim_weight_scheme` | Parsed `profile/weights.xml` scale, IDF/TF arrays. |
| `bsim_idf_lookup` | The 1,000 feature-hash counts from the weight file. |
| `bsim_vector` | One unique weighted sparse vector, keyed by `vector_sha256`. |
| `bsim_vector_feature` | One non-zero dimension: hash, TF, capped IDF count and coefficient. |
| `bsim_signature` | One Ghidra function occurrence inside a bundle, linked to a vector. |
| `bsim_signature_function` | Optional exact mapping to a RELIC Function occurrence. |
| `bsim_index_state` | Source/archive digests, counts, index status and error. |

`bsim.bundle_sha256` is a generated column extracted from the signed
`object_data`, used for upload deduplication and importer selection.

Vectors are deduplicated by a canonical SHA-256 over:

```text
RELIC:bsim-vector:v1
weights_sha256
settings
sorted (feature hash, effective TF) pairs
```

The weight scheme is part of the identity because the same hash/TF set has
different coefficients under a different scheme.

## How BSim differs from FIDBF

Both object types use the same evidence pattern: the payload stays in a
content-addressed file store, while PostgreSQL holds signed metadata and
searchable rows.

```text
FIDBF:
upload object
  → submit signed manifest
  → admit: insert structured rows
  → download from disk

BSim:
upload archive
  → submit signed BSim object
  → admit: insert BSim metadata + integrity
  → index: parse archive, insert signatures and vectors
  → download from disk
```

The difference is only this:

- **FIDBF** already has a structured manifest. Admission can insert the
  source, binary and function rows directly.
- **BSim** contains Ghidra XML inside a `.tar.zst`. Admission stores the
  archive and the signed BSim object, but it does not parse every signature.
  A separate indexing step does that and builds the similarity tables.

So:

```text
FIDBF = object on disk + structured rows in DB
BSim  = archive on disk + signed metadata in DB + derived vector index in DB
```

| Data | Location |
| --- | --- |
| Raw `.tar.zst` archive | `RELIC_BSIM_ROOT`, normally `/srv/relic-data` |
| Signed BSim JSON, hashes, signature, source, submitter | `catalogue.bsim` |
| Pending submission | `catalogue.submission` |
| Parsed function signatures | `catalogue.bsim_signature` |
| Sparse vectors and coefficients | `catalogue.bsim_vector`, `bsim_vector_feature` |
| Index status and counts | `catalogue.bsim_index_state` |

The archive itself is never inserted into PostgreSQL. This keeps binary
evidence in a deduplicated file store and lets the vector index be rebuilt
from the archive if necessary. The reverse is not true: the archive cannot be
rebuilt from the vector index, so the archive store must be backed up.

## What is a BSim vector?

A BSim bundle is not one vector. It is a container holding many function
signatures and their metadata:

```text
BSim bundle (.tar.zst)
├── content-manifest.json
├── profile/configuration.xml
├── profile/weights.xml
├── semantic-summary.json
└── signatures/sigs_*
      └── many fdesc entries
            ├── metadata: function name, address, calls, executable
            ├── lshcosine: sparse hash/TF vector   ← becomes a bsim_vector
            └── no lshcosine: imported/library entry, skipped
```

A function signature with `lshcosine` is converted into a weighted sparse
vector. Cosine similarity is calculated between those **per-function**
vectors, not between whole bundles.

```text
Ghidra signature
  → hash + TF features
  → apply weights
  → coefficient per feature
  → sparse vector + norm
  → cosine similarity
```

Identical signatures share one `bsim_vector` row. One pilot bundle contained
15,106 signatures but only 7,520 unique vectors.

The database stores:

| Table | Meaning |
| --- | --- |
| `bsim_vector` | One unique weighted sparse vector |
| `bsim_vector_feature` | One non-zero dimension: hash, TF, coefficient |
| `bsim_signature` | One function occurrence inside a bundle, linked to a vector |
| `bsim_index_state` | Whether the bundle has been parsed and indexed |

“Indexed” means the archive has been parsed and these derived rows exist.
It does not mean a normal PostgreSQL B-tree index.

| Index state | Meaning |
| --- | --- |
| `pending` | Archive is admitted, but vectors have not been built. |
| `indexed` | Parsed and searchable; cosine queries work. |
| `stale` | The signed object or archive changed and the index needs rebuilding. |
| `error` | Indexing was attempted and failed. |
| `not_bundle` | A BSim row with no bundle archive. |

Bundle-to-bundle similarity is not implemented: a bundle contains many
vectors, so comparing two bundles would need an aggregation rule such as
best function pairs, a centroid, or another bundle-level representation.

## Cosine similarity

The final coefficient is exactly Ghidra's:

```text
idf_index = min(idf_lookup_count(hash), 511)
tf_index  = min(tf, 63) - 1
coefficient = (raw_idf[idf_index] * sqrt(scale)) * raw_tf[tf_index]
norm = sqrt(sum(coefficient^2))
similarity = sum(a_i * b_i) / (norm_a * norm_b)
```

SQL functions:

```text
bsim_coefficient(weights_sha256, feature_hash, tf)
sparse_cosine(hashes[], weights[], hashes[], weights[])
bsim_cosine_signatures(left_signature_id, right_signature_id)
bsim_nearest_signatures(query_hashes[], query_weights[], limit, min_similarity, probe_features)
bsim_nearest_signature(target_signature_id, limit, min_similarity, probe_features)
bsim_nearest_hashes(weights_sha256, hashes[], tfs[], limit, min_similarity, probe_features)
```

`bsim_nearest_signatures` finds candidates through the highest-weight query
features, then computes exact cosine over every matching feature of each
candidate. `probe_features = NULL` uses every query feature for candidate
generation.

Read views:

- `bsim_signature_view` includes library, route, treatment, executable,
  function, vector counts/norm, `test_only`, `signature_valid` and `revoked`.
- `bsim_index_status` reports `not_bundle`, `pending`, `stale`, `indexed` or
  `error` for each BSim object.

## Uploading a BSim bundle

The bundle archive is uploaded separately from its signed metadata:

```text
PUT /v1/bsim-objects/{sha256}
POST /v1/bsim
```

The API stages the raw `.tar.zst`, verifies the body SHA-256, and stores the
signed BSim object for `relic-admit`. The signed object must include the
canonical path:

```text
bsim/sha256/<first two hex>/<sha256>.tar.zst
```

`relic-admit` verifies the staged archive size, SHA-256 and MD5, moves it to
`RELIC_BSIM_ROOT`, then admits the `bsim` row, function links and integrity
entry.

A minimal signed object leaves `functions` empty:

```json
{
  "bundle": {
    "schema_version": "fidb-bsim-signature-bundle/v1",
    "storage_path": "bsim/sha256/ab/abcdef....tar.zst",
    "sha256": "abcdef....",
    "md5": "abcdef....",
    "bytes": 1711813,
    "content_sha256": "abcdef....",
    "member_count": 1080
  },
  "library": "openssl",
  "route_id": "linux-x86-64-gcc-12",
  "treatment_id": "baseline_o2",
  "test_only": false,
  "signature_valid": true
}
```

Upload and stage it with:

```bash
curl -X PUT \
  -H "Authorization: Bearer $TOKEN" \
  --data-binary @bundle.tar.zst \
  "https://$RELIC_HOST/v1/bsim-objects/$SHA256"

echo '[]' > empty-functions.json
relic-sign-challenge sign-bsim \
  --analyst-id "$ANALYST_ID" \
  --source-id "$SOURCE_ID" \
  --object bsim-object.json \
  --functions empty-functions.json \
  --bsim-id "$BSIM_ID" \
  --analyst-key "$ANALYST_KEY" > signed-bsim.json

curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @signed-bsim.json \
  "https://$RELIC_HOST/v1/bsim"
```

A bundle-level BSim object may have **zero** function links. The vector index
records all signatures; `bsim_signature_function` can map individual
signatures to Functions later when exact identity is known.

## Importing an indexed bundle

Run the importer against an already admitted BSim object:

```bash
relic-index-bsim \
  --database-url 'host=/var/run/postgresql dbname=relic user=relic_owner' \
  --bundle a45c3dce-9910-50b4-99dc-054e9393b61c \
  --bsim-root /srv/relic-data
```

Useful options:

- `--dry-run` parses and validates the bundle, printing counts, but writes
  nothing.
- `--all` imports every BSim object with bundle metadata.
- `--limit N` limits `--all`.
- `--reindex` deletes and rebuilds the derived signatures for the bundle.

The importer verifies the archive and content manifest, parses all signature
XML, builds vectors, writes one bundle per transaction, and updates
`bsim_index_state`. It is idempotent: an already indexed, unchanged bundle is
reported as `skipped`.

The importer is owner-run for the POC. It does not mint evidence or append to
the integrity chain.

## Test fixture recovery

The previous test-only OpenSSL cohort can be restored from the manifest kept
beside the objects. This is not a production submission path and uses 64-byte
placeholder signatures:

```bash
python3 scripts/load-bsim-fixtures.py \
  --manifest /srv/relic-data/bsim/openssl-3.5.8-full-width-correlation-test-v1/manifest.json \
  --output /tmp/load-bsim-fixtures.sql

runuser -u postgres -- psql -d relic -v ON_ERROR_STOP=1 \
  -f /tmp/load-bsim-fixtures.sql
```

The generated rows retain `test_only: true` and `signature_valid: false` from
the manifest. Do not present them as production evidence.

The fixture archives use legacy absolute paths. The download route accepts
them only when they resolve inside `RELIC_BSIM_ROOT`; new uploads use the
canonical relative path.

## Read API

```text
GET /v1/bsim/{bsim_id}/signatures
GET /v1/bsim/{bsim_id}/index-status
GET /v1/bsim/{bsim_id}/download
GET /v1/bsim-signatures/{signature_id}
GET /v1/bsim-signatures/{signature_id}/similar
GET /v1/bsim-signatures/{left}/cosine/{right}
```

The similar route accepts `limit`, `min_similarity`, `probe_features` and
`exact`. Its default candidate discovery is accelerated and therefore may
miss a signature that overlaps only outside the highest-weight probe
features. Scoring of every discovered candidate is exact. Set `exact=true`
to use every query feature for exhaustive candidate discovery. The response
contains the same bundle/signature metadata as the single-signature route,
plus `similarity` and `shared_features`.

The download route streams the exact `.tar.zst` archive from
`RELIC_BSIM_ROOT`, with `X-Content-SHA256` and `X-Content-MD5`. It works
before indexing and follows the FIDBF download rules: `410` once revoked,
unless the caller is a Moderator; `429` past the per-account download limit.

## Scale

The complete 222-bundle fixture cohort contains approximately:

- 5.7 million signatures;
- 2.38 million unique vectors;
- 100 million stored feature entries;
- an estimated 15–20 GB of tables and indexes.

The first pilot imports one bundle. That validates:

- 15,106 signatures;
- 7,520 unique vectors;
- 438,787 feature entries;
- archive and content-manifest integrity;
- cosine self-match and nearest-neighbour search.

The vector feature rows for the pilot are 380,117 because they are stored once
per unique vector; the 438,787 count is per signature occurrence.

After the one-bundle pilot, import a small set of routes to test
cross-architecture/compiler matching, then expand to the full cohort.

## Current limitations

- The complete 222-bundle corpus has not been imported into the live database.
- `bsim_signature_function` is intentionally unpopulated for the object-file
  fixtures; exact Function identity is not known.
- The fixture signatures are invalid test placeholders; the vector index does
  not turn them into production-valid BSim evidence.
- The weight scheme is parsed from the bundle; vectors from a different scheme
  are kept distinct.
