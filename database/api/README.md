# RELIC API

## Roles (RBAC)

Every application identity is a row in `catalogue.user_public` with one
permanent Ed25519 public key. Human accounts have exactly one role
(`account_role`).

| Role | Capabilities |
|---|---|
| Viewer | Read catalogue data and submit signed flags |
| Analyst | Submit signed corpus objects, classifications and flag responses; request revocations |
| Moderator | Review registrations and approve/reject revocation requests |
| Infrastructure admin | Operate PostgreSQL/server; not a RELIC application identity |

### Rules

- **Roles are exclusive, not ranked.** The database checks for an exact role,
  so a moderator cannot submit corpus data and an analyst cannot raise a flag.
- **System accounts** (`owner_type = 'system'`, no role) belong to the
  integrity and MMR workers. They sign chain entries and checkpoints and cannot
  use any route.
- **Infrastructure admins** have server access but no RELIC identity. Server
  access never lets anyone sign as a user.
- **Revoked accounts** keep their history but cannot sign anything new.
  Revocation happens through the revocation routes, not by deleting rows.
- **A login does not authorise a write; the signature does.** A session token
  only decides which routes a caller can reach. Every signed write carries the
  claimed User ID and a signature. The server must verify that signature with
  the key registered for *that* User ID, over the operation's versioned,
  domain-separated canonical bytes, inside the same transaction as the insert.
  Keys supplied in the request are never trusted.

## Database logins

| Login | Used by | May write |
|---|---|---|
| `relic_owner` | Migrations and the database operator (NOLOGIN; reached with `SET ROLE`) | Everything. Owns the schema. Creates the first Moderator and system accounts, and is the only one allowed to revoke a system account. |
| `relic_app` | This API (`RELIC_DATABASE_URL`) | Inserts only what its routes write: challenges, registration requests, first approvals, revocations, flags and responses, licence assertions and classifications; each further submission route grants its own table. New tables are read-only for it by default. Accounts only through `decide_registration()`. Never the integrity chain or MMR checkpoints; cannot read contact details. No `DELETE` anywhere. |
| `relic_worker` | `relic-ingest-fidbf`, `relic-chain-bsim`, `relic-checkpoint-mmr`, `relic-index-bsim` | Appends admitted corpus evidence, integrity entries and checkpoints. It may rebuild only the derived BSim sparse-vector index: insert its index rows, replace one bundle's signature occurrences, and refresh that bundle's index status. Reads catalogue data, never contact details, registration requests or login challenges. |
| `relic_auditor` | `relic-verify` (e.g. from cron) | Nothing; read-only transactions by default. Reads everything it re-verifies (including registration requests and their challenges), never `user_private`. |

Deployment (PostgreSQL on the host, reached through its Unix socket; workers by
peer authentication): [`docs/deployment.md`](../../docs/deployment.md).

The database checks who a row names and its shape, not its signature. Only the
workers, which hold the system keys, may append system-signed evidence; for
user-signed rows the API is trusted to verify, and `relic-verify` re-checks
them afterwards.
`tests/test_database_roles.py` pins both privilege sets.

## Endpoints

Application routes live under `/v1`. List routes accept `limit` (1–500,
default 100) and `offset` (≥ 0).

**Legend:** *Any* = any active human account. *Signed* = the body carries an
Ed25519 signature verified against the claimed user's registered key.

### Health

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/healthz` | none | Liveness probe. Returns `{"status": "ok"}`. Not versioned. |

### Authentication and accounts

There are no passwords. A user proves possession of their registered Ed25519
key by signing a single-use server challenge; message formats are specified in
[`docs/authentication.md`](../../docs/authentication.md), and
`relic-sign-challenge` (in `crates/relic-ingest`) produces the signed bodies.

| Method | Path | Role | Description |
|---|---|---|---|
| `POST` | `/v1/auth/challenge` | none | Issue a single-use challenge (`purpose`: `login` or `registration`). Expires after `RELIC_CHALLENGE_TTL_SECONDS` (default 120 s). Bound to no account, so it reveals nothing about which accounts exist. |
| `POST` | `/v1/auth/login` | none | `{challenge_id, public_key, signature}`: exchange a signed login challenge for a bearer token (HS256, `RELIC_JWT_TTL_SECONDS`, default 8 h). The account is found by its public key; `/v1/me` returns the User ID. Without a valid signature every failure is the same `401`; with one, a pending or rejected registration or a revoked account is reported as `403`. Only active human accounts get a token. |
| `GET` | `/v1/me` | Any | The caller's User ID, role, owner type and public key. |
| `POST` | `/v1/accounts` | none | Submit a registration request: the applicant's own public key, account details and a signature over a registration challenge (proof of possession). Returns `202 Accepted`; the request stays pending until a moderator signs an approval. RELIC never generates or receives private keys. |
| `GET` | `/v1/registrations` | Moderator | Registration requests, oldest first. `status` = `pending` (default), `approved` or `rejected`. Includes name, organisation and email, which no other route exposes. |
| `GET` | `/v1/registrations/{id}` | Moderator | One request, in the exact shape `relic-sign-challenge decide-registration` signs, with `approvals_required` and the first `approvals` so far. |
| `POST` | `/v1/registrations/{id}/decision` | Moderator · Signed | Approve or reject a pending request: `{moderator_id, decision, signature}`. `moderator_id` must be the caller. The signature covers the stored request and the verdict. Approval creates the account and returns its `user_id`. **A Moderator registration needs two different Moderators:** the first approval is stored and answered `202 {status: "awaiting_second_approval", approvals}`; the same Moderator again is `409`; the second approval creates the account. One rejection is final. Final: a second decision is `409`. |

Every authenticated request re-reads the account, so an approved revocation
invalidates live tokens immediately. Challenges are consumed before the
signature is checked: a failed attempt cannot be retried with the same
challenge.

**Rate limits** (per client address, per process): 10 challenge or login
requests per minute, 5 registrations per hour, 300 requests per minute
overall. Exceeding them returns `429` with `Retry-After`.

### Catalogue (read)

All `GET`, all *Any* role: a valid bearer token is required. All routes below
are implemented.

**Conventions**

- **Cursor paging.** Lists are ordered by primary key; request the next page
  with `after=<last id of this page>` and `limit` (1–500, default 100). An
  empty page is the end. No totals are returned. (`/v1/users`,
  `/v1/registrations` and `/v1/revocations` still use `limit`/`offset`.)
- **Encoding.** Signatures and keys are lowercase hex; digests exactly as
  stored. `NUMERIC(20,0)` addresses (`entry_point`, `image_base`,
  `virtual_address`) and `NUMERIC(5,4)` confidences are decimal **strings**,
  so no client loses precision above 2^53.
- **`revoked`** is `true` when an approved revocation targets that exact
  object. It is not inherited: functions of a revoked FIDBF are not marked.
- **Not returned:** internal `storage_path` values, ever. Large JSON
  (`object_data` of BSim and provenance, classification `evidence`) only on
  the single-object route; provenance lists show `has_object_data`.
- Signatures are returned as stored and are **not re-verified** by these
  routes. The database only accepts 64-byte signatures; checking one needs the
  signer's key from `/v1/users/{id}` and the canonical bytes.

| Path | Filters | Returns |
|---|---|---|
| `/v1/users`, `/v1/users/{user_id}` | — | Public identity: User ID, role, owner type, public key (hex), created-at and whether the account is revoked. Never name, email or organisation. |
| `/v1/sources`, `/v1/sources/{id}` | — | Where binaries and objects came from, including the ecological/artificial flag. |
| `/v1/batches`, `/v1/batches/{id}` | — | Signed batches covering binary and function records. |
| `/v1/binaries`, `/v1/binaries/{id}` | `batch_id`, `source_id`, `sha256`, `md5` | Binary metadata and SHA-256/MD5. Binary bytes are never stored. |
| `/v1/functions`, `/v1/functions/{id}` | `binary_id`, `fidbf_id` | Functions within a binary, with FID full/specific hashes. |
| `/v1/fidbf`, `/v1/fidbf/{id}` | `binary_id`, `source_id`, `sha256` | FIDBF object metadata: hashes, submitter, signature. |
| `/v1/fidbf/{id}/download` | — | The FIDBF object's exact bytes, with `X-Content-SHA256` and `X-Content-MD5` to check them. `404` for one admitted before the object store existed; `410` once revoked (Moderators can still download it); `429` past 120 downloads per account per hour. |
| `/v1/bsim`, `/v1/bsim/{id}` | `source_id`, `sha256` | BSim similarity objects; `object_data` and the signed `object_json` on `/{id}` only. |
| `/v1/bsim/{id}/download` | — | The bundle archive's exact bytes, with `X-Content-SHA256` and `X-Content-MD5`. `404` when the object has no bundle or the archive is missing; `410` once revoked (Moderators can still download it); `429` past 120 downloads per account per hour. |
| `/v1/bsim/{id}/signatures` | `executable_md5`, `function_name` | Signature occurrences in one BSim bundle; `after` pages by signature ID. |
| `/v1/bsim/{id}/index-status` | — | Whether the bundle is `not_bundle`, `pending`, `stale`, `indexed` or `error`. |
| `/v1/bsim-signatures/{id}` | — | One signature: bundle/route/executable/function metadata and vector counts. |
| `/v1/bsim-signatures/{id}/similar` | `limit`, `min_similarity`, `probe_features` | Nearest signatures by weighted cosine similarity. |
| `/v1/bsim-signatures/{a}/cosine/{b}` | — | Exact weighted cosine between two signatures. |
| `/v1/function-bsim` | `function_id`, `binary_id`, `bsim_id` | Which functions each BSim object describes. |
| `/v1/provenance`, `/v1/provenance/{id}` | `source_id`, `fidbf_id`, `bsim_id`, `binary_id` | OCSF-style provenance seals; `object_data` and the signed `object_json` on `/{id}` only. |
| `/v1/license-assertions`, `/v1/license-assertions/{id}` | `source_id`, `binary_id` | Signed SPDX licence claims on one source or one binary, with `target_type` and `target_id` as signed. |
| `/v1/classifications`, `/v1/classifications/{id}` | `target_type`, `target_id` | Signed labels on binaries, functions or behavioural compositions; `evidence` and the signed `evidence_json` on `/{id}` only. |
| `/v1/software-components`, `/v1/software-components/{id}` | `purl` | Signed software identities (library, application, runtime...). Not a claim about any binary. |
| `/v1/software-releases`, `/v1/software-releases/{id}` | `component_id`, `source_id` | Signed releases of a component; version and source may be unknown. `ancestor_revoked` when the component or source is revoked. |
| `/v1/binary-component-assertions`, `/v1/binary-component-assertions/{id}` | `binary_id`, `software_release_id` | Signed claims of how a binary relates to a release. `ancestor_revoked` when the binary, release, its component or the evidence is revoked. |
| `/v1/behavioural-compositions`, `/v1/behavioural-compositions/{id}` | `member_type` + `member_id` (compositions containing that binary or function) | Signed sets or sequences of binaries and functions; `members` on `/{id}` only. `ancestor_revoked` when a member or the evidence is revoked. |
| `/v1/flags`, `/v1/flags/{id}` | `target_type`, `target_id` | Viewer flags on objects, accounts, flags or responses, in the exact shape `respond-flag` signs. |
| `/v1/flag-responses`, `/v1/flag-responses/{id}` | `flag_id` | Analyst responses to flags. |
| `/v1/revocations`, `/v1/revocations/{id}` | see Revocations | Revocation requests and moderator decisions. |
| `/v1/integrity`, `/v1/integrity/{id}` | `source_id` | The append-only, system-signed integrity chain, in insertion order (integer IDs, `after` is an integer). |
| `/v1/mmr-checkpoints`, `/v1/mmr-checkpoints/{id}` | — | Signed Merkle Mountain Range checkpoints over the chain (integer IDs). |
| `/v1/mmr-checkpoints/latest` | — | The checkpoint covering the most integrity rows; `404` before the first. |
| `/v1/integrity/{id}/proof` | `checkpoint_id` (default: the newest checkpoint in a format the server can prove) | An inclusion proof: the sibling hashes that lead from the entry's `chain_hash` to a peak of a signed checkpoint. Check it offline, together with `/v1/integrity/{id}`, with `relic-verify-proof --entry` ([`docs/integrity-mmr.md`](../../docs/integrity-mmr.md#inclusion-proofs)). `409` the entry is not covered (yet); `501` the checkpoint's format is unknown (checked first); `503` the entry sits in a peak above `RELIC_PROOF_MAX_PEAK_LEAVES` (the detail names an older checkpoint that can prove it, if any), or `RELIC_PROOF_MAX_CONCURRENT` proofs are already being built (with `Retry-After`); `429` past `RELIC_PROOF_RATE_LIMIT_PER_MINUTE` proofs per account. |

### Corpus submissions

Every submission route is implemented. Each is atomic: the object, its
related rows and (for FIDBF, BSim and provenance) its integrity-chain entry
commit together or not at all. An identical retry returns the original result
(`200`); the same ID with different content is a conflict (`409`). Signed
formats: [`docs/authentication.md`](../../docs/authentication.md#licence-assertion).

Claims (licence assertions, classifications, components, releases,
component assertions, compositions) are verified and stored by the API
(`201`); `relic-sign-challenge assert-license`, `classify`,
`create-component`, `create-release`, `assert-component` and `compose`
produce the bodies.

FIDBF, BSim and provenance each take an integrity-chain entry, which only
the host's `relic-admit` worker can sign (the API never holds the integrity
key). The API checks them and **stages** them (`202`, with a `status_url`);
`relic-admit` verifies the signatures and admits or rejects them
([`docs/workers.md`](../../docs/workers.md#admission-through-the-api-relic-admit)).
Sources and batches are admitted only as part of a FIDBF manifest. Bodies:
`relic-sign-fidbf --canonical-storage-path`, `relic-sign-challenge sign-bsim`
and `sign-provenance`.

| Method | Path | Role | Description |
|---|---|---|---|
| `PUT` | `/v1/fidbf-objects/{sha256}` | Analyst | The FIDBF object's raw bytes (with `Content-Length`), before its manifest. Streamed to staging while hashed; the body must match `{sha256}`. At most 64 MiB, two uploads at a time per Analyst (eight overall) and 1 GiB per Analyst per 24 h. `201` staged; `200` already staged; `411` no length; `413` too large; `422` digest mismatch or empty; `429` too many uploads or budget used up; `503` too many uploads overall; `507` staging full. |
| `PUT` | `/v1/bsim-objects/{sha256}` | Analyst | The BSim `.tar.zst` bundle's raw bytes (with `Content-Length`), before `POST /v1/bsim`. Streamed to staging while hashed; the body must match `{sha256}`. At most 256 MiB. The signed BSim object must name `bsim/sha256/<first two>/<sha256>.tar.zst` and carry the same digest. Same status codes as the FIDBF upload. |
| `POST` | `/v1/fidbf` | Analyst · Signed | The signed manifest from `relic-sign-fidbf`: source, batch, binary, functions and FIDBF, admitted together with one integrity entry. `fidbf.storage_path` must be `<first two hex digits>/<sha256>.fidbf`. `202` staged (the submission ID is `fidbf_id`); `200` identical retry; `403` not the caller; `409` ID reused; `422` invalid or object not uploaded. At most 4 MiB. |
| `POST` | `/v1/bsim` | Analyst · Signed | `{bsim_id, analyst_id, source_id, object_json, functions: [{function_id, binary_id}], signature}`: a BSim object (JSON object as a string, signed and stored verbatim; its SHA-256 and MD5 are of that text) and 0 to 10,000 functions it describes. If `object_json.bundle` is present, the matching archive must first be uploaded with `PUT /v1/bsim-objects/{sha256}`; its canonical relative `storage_path` and digest must match. A bundle-level object may have no function links, in which case the vector index still records every signature. Same status codes as `/v1/fidbf`. |
| `POST` | `/v1/provenance` | Analyst · Signed | `{provenance_id, analyst_id, source_id, fidbf_id?, bsim_id?, binary_id?, schema_name?, schema_version?, object_json, signature}`: a provenance seal for at least one of FIDBF, BSim or binary, stored verbatim (so `unmapped.relic` stays intact). Same status codes. |
| `GET` | `/v1/submissions`, `/v1/submissions/{id}` | Analyst (own) · Moderator (any, by ID) | Staged submissions: `status` (`pending`, `admitted`, `rejected`), `result` (IDs, digests, integrity entry) or `error`. Filter `status`; page with `after`. Others' submissions are `404`. |
| `POST` | `/v1/license-assertions` | Analyst · Signed | `{license_assertion_id, analyst_id, target_type (source\|binary), target_id, spdx_expression, basis, confidence?, evidence_provenance_id?, signature}`: claim an SPDX licence. `confidence` has exactly four decimals. Immutable: corrections are a new assertion plus a revocation. `403` bad signature; `409` ID reused or target revoked; `422` invalid expression, unknown target or evidence. |
| `POST` | `/v1/classifications` | Analyst · Signed | `{classification_id, analyst_id, target_type (binary\|function\|behavioural_composition), target_id, label, confidence?, misp_universe?, misp_uuid?, evidence_json?, signature}`: label one object. `evidence_json` is a JSON object as a string, signed and stored verbatim (the parsed `evidence` is stored too). Immutable. Same status codes. |
| `POST` | `/v1/software-components` | Analyst · Signed | `{component_id, analyst_id, name, component_kind, namespace?, purl?, signature}`: name a component. `purl` must be a package URL (`pkg:type/...`). Immutable. `403` bad signature; `409` ID reused. |
| `POST` | `/v1/software-releases` | Analyst · Signed | `{software_release_id, analyst_id, component_id, version?, source_id?, signature}`: a release of a component. `409` ID reused, or the component or source is revoked; `422` unknown component or source. |
| `POST` | `/v1/binary-component-assertions` | Analyst · Signed | `{binary_component_assertion_id, analyst_id, binary_id, software_release_id, relationship, basis, confidence?, evidence_provenance_id?, signature}`: `relationship` is `build_of`, `statically_contains`, `dynamically_links`, `derived_from` or `other`. `409` ID reused, or the binary, release or its component is revoked; `422` unknown binary, release or evidence. |
| `POST` | `/v1/behavioural-compositions` | Analyst · Signed | `{behavioural_composition_id, analyst_id, name, description?, evidence_provenance_id?, members: [{target_type (binary\|function), target_id, member_role, sequence_number?}], signature}`: 1 to 500 distinct members, signed together with the composition in any order; each `sequence_number` at most once. Written with all its members in one transaction; the database refuses members added later. `409` ID reused, or a member or the evidence revoked; `422` unknown member or evidence. |

### Flags

| Method | Path | Role | Description |
|---|---|---|---|
Implemented. Signed formats: [`docs/authentication.md`](../../docs/authentication.md#flag);
`relic-sign-challenge flag` and `respond-flag` produce the bodies. A flag has
no status: Analysts answer it, and act on it by requesting a revocation of its
target (or of the flag). Flags and responses are append-only.

| Method | Path | Role | Description |
|---|---|---|---|
| `POST` | `/v1/flags` | Viewer · Signed | `{flag_id, viewer_id, target_type, target_id, note, signature}`: flag a catalogue object, an account, a flag or a flag response. `viewer_id` must be the caller; `flag_id` is a fresh UUID chosen by the client. `201` created; `200` identical retry; `403` bad signature; `409` ID reused with other content, target already flagged by this Viewer, or target revoked; `422` unknown target. |
| `POST` | `/v1/flags/{flag_id}/responses` | Analyst · Signed | `{flag_response_id, analyst_id, note, signature}`, signed over the flag as stored and the response. A flag can have many responses. `201`; `200` identical retry; `403` bad signature; `404` unknown flag; `409` ID reused with other content, or the flag is revoked. |

### Revocations

Implemented. Signed formats: [`docs/authentication.md`](../../docs/authentication.md#revocation-request);
`relic-sign-challenge request-revocation` and `decide-revocation` produce the bodies;
`decide-revocation` verifies the stored request with the requester's registered
key and shows the target before it signs.

| Method | Path | Role | Description |
|---|---|---|---|
| `GET` | `/v1/revocations` | Any | Requests and decisions, oldest first. Filters: `status` (`pending`, `approved`, `rejected`), `target_type`, `target_id`. Both signatures are returned as hex for offline re-verification. |
| `GET` | `/v1/revocations/{id}` | Any | One request, in the exact shape `decide-revocation` signs, with `approvals_required` and the first `approvals` so far. |
| `POST` | `/v1/revocations` | Analyst (entries) · Moderator (accounts) · Signed | `{revocation_id, requester_id, target_type, target_id, reason, signature}`: an Analyst requests revocation of a catalogue entry; a Moderator files the revocation of an account (`target_type = user`, never their own). Anything else is `403`. `requester_id` must be the caller; `revocation_id` is a fresh UUID chosen by the client. `201` created; `200` identical retry; `403` bad signature or a system account as target (operator only); `409` ID reused with other content, target already has an open request, or target already revoked; `422` unknown target. |
| `POST` | `/v1/revocations/{id}/decision` | Moderator · Signed | `{moderator_id, decision, signature}`: approve or reject a pending request, including one the Moderator filed (one Moderator revokes a Viewer or Analyst). `moderator_id` must be the caller; never for the Moderator's own account (`403`). Final: a second decision is `409`. Stays decidable if the requester has since been revoked. **Revoking a Moderator account needs two different Moderators** (neither the target): the first approval is answered `202`, the second revokes; one rejection is final. An approved account revocation blocks that account's tokens and logins immediately. |

Nothing is deleted. A revoked object or account remains visible, marked as
revoked.
