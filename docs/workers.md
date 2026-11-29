# Worker boundaries

RELIC keeps evidence-producing duties separate so that each service has a
small, auditable responsibility. PostgreSQL stores and constrains results; it
does not launch worker processes and does not hold a private signing key.

The hashing, integrity-envelope and MMR-frontier libraries are implemented and
covered by deterministic tests. The first FIDBF path includes separate
client-side signing and server-side PostgreSQL ingestion binaries. The MMR now
has a one-shot PostgreSQL reconciliation command, `relic-checkpoint-mmr`; an
always-on service still requires reviewed service supervision, runtime identity
and production key custody.

## FIDBF submission boundary

`relic-sign-fidbf` runs on the analyst's machine. It verifies the exact FIDBF
bytes against the unsigned manifest, loads the analyst's private key locally,
and emits a signed manifest containing no private material or local object
path. The analyst key is an encrypted OpenSSH Ed25519 key created with
`ssh-keygen`; see [Analyst signing keys](analyst-keys.md).

`relic-ingest-fidbf` runs at the trusted ingestion boundary. It receives that
signed manifest plus the separately staged FIDBF, looks up the analyst's public
key in `catalogue.user_public`, verifies all analyst signatures, and admits the
complete source/batch/binary/FIDBF/function set with one integrity entry in one
serializable transaction. Its command line has no analyst-private-key option.

The integrity-system private key is different: it belongs to the narrowly
scoped server worker and signs the RELIC integrity envelope after the analyst
submission has verified.

## Admission through the API (`relic-admit`)

The API never holds the integrity key, so it cannot admit anything that takes
an integrity-chain entry. For FIDBF, BSim and provenance it only stages:

1. the Analyst uploads a FIDBF object (`PUT /v1/fidbf-objects/{sha256}`),
   which the API streams into the staging directory while hashing;
2. the Analyst posts the signed manifest, BSim object or provenance seal;
   the API checks its shape and that the caller is the Analyst it names,
   stores it verbatim in `catalogue.submission` and answers `202`;
3. `relic-admit`, on the host as `relic_worker` with the integrity key, takes
   one pending submission at a time and, in one serializable transaction,
   verifies every signature with the Analyst's registered key, admits the
   rows with their integrity entry and marks the submission `admitted`, or
   marks it `rejected` with the reason. A FIDBF object is copied into the
   content-addressed store (`<first two hex digits>/<sha256>.fidbf`) and
   checked against the signed digests on the way.

Everything staged is untrusted: the API that wrote it may be compromised.
`relic-admit` requires a submission to name its own object and Analyst, and
opens a staged file without following links and only if it is a plain,
single-link file, so a staged link cannot publish a host file (a private key,
say) as a FIDBF object. `relic_app` can insert submissions but not change
them; `relic_worker` can change only a submission's outcome, and only once.

## Database login

The workers connect as `relic_worker`, never as the API's `relic_app`
(`relic-verify` uses its own read-only `relic_auditor`), through the local Unix
socket with peer authentication, so neither role has a password. Set-up:
[`docs/deployment.md`](deployment.md).

```bash
export RELIC_DATABASE_URL='host=/var/run/postgresql dbname=relic user=relic_worker'
```

`relic_worker` may append FIDBF admissions (source, batch, binary, FIDBF,
functions), BSim objects with their function links, provenance seals,
integrity entries and MMR checkpoints, record submission outcomes, and read
catalogue data;
it cannot update or delete anything, or read contact details, registration
requests or login challenges. `relic_app` cannot append integrity entries or
checkpoints, so a compromised API cannot add forged system-signed rows to the
chain. PostgreSQL requires every stored signature to be 64 bytes but does not
verify signatures; the system keys stay with the workers.

## Proof verifier (`relic-verify-proof`)

A client that wants to check that an integrity entry is covered by a signed MMR
checkpoint does not need the database. It takes three documents from the API
(the proof, the checkpoint it names and the integrity entry) and the MMR
system account's public key and user id from the operator's pin, never from
the API. `relic-verify-proof` recomputes the entry's chain hash from its
fields, verifies the checkpoint's Ed25519 signature and that the proof leads
from that chain hash to one of the checkpoint's peaks. Exit status `0`
verified, `1` not verified (including unusable server responses), `2` bad
command line or unreadable file. It lives in the database-free `relic-proof`
crate: `cargo build --release -p relic-proof`. See
[`docs/integrity-mmr.md`](integrity-mmr.md#inclusion-proofs).

## Verifier (`relic-verify`)

PostgreSQL checks roles, lengths and who a row names, but not signatures.
`relic-verify` re-checks everything from the stored rows alone, in one
read-only snapshot, as `relic_auditor`:

- registration proofs (applicant key over the challenge), registration
  decisions and first approvals, and that each approved account matches its
  request; a Moderator approved without a second Moderator is a failure;
- revocation requests, decisions and first approvals;
- flags and flag responses;
- licence assertions and classifications;
- software components and releases, binary-component assertions, and
  behavioural compositions together with their stored members;
- every source signature, and every FIDBF admission rebuilt from its source,
  batch, binary, function and FIDBF rows (all three analyst signatures);
- every BSim object (with its stored function links) and provenance seal:
  the Analyst's signature, and that the stored digests are those of the
  stored text;
- the integrity chain: one linear chain from one genesis, every chain hash and
  system signature, and that every entry commits to a stored FIDBF admission,
  BSim object or provenance seal;
- every MMR checkpoint against the MMR rebuilt from the chain, and its
  system signature.

Provenance stored only as an external path (legacy, no signed format) and
accounts created by the operator are counted as not checkable. Exit status: `0`
verified, `1` at least one failure, `2` could not run. `--json` for machines,
`--quiet` prints only failures and warnings.

```cron
# /etc/cron.d/relic-verify: hourly; cron mails any output, --quiet prints only problems.
# Peer authentication over the Unix socket: no password (see docs/deployment.md).
15 * * * *  ns  RELIC_DATABASE_URL='host=/var/run/postgresql dbname=relic user=relic_auditor' /srv/relic/target/release/relic-verify --quiet
```

Run it on the database host, outside the API's container, so a compromised
API cannot silence it. Like the other Rust tools it does not speak TLS to
PostgreSQL: it connects through the local Unix socket only. It detects; it does not repair: rows are append-only, and the
response to a failure is to revoke the forged row or account and investigate.
Locally: `scripts/local-dev.sh verify`.

## BSim bundle boundary

A BSim object is a signed JSON document that names a `.tar.zst` signature
bundle. The raw bundle is uploaded separately:

`PUT /v1/bsim-objects/{sha256}` stages the bytes; `POST /v1/bsim` stages the
signed object and its optional Function links. The API verifies the upload
digest and the signed canonical storage path. `relic-admit` verifies the
archive size, SHA-256 and MD5, moves it to `RELIC_BSIM_ROOT` at
`bsim/sha256/<first two>/<sha256>.tar.zst`, and admits the BSim and integrity
rows atomically. The API serves admitted archives read-only from the same
root at `GET /v1/bsim/{bsim_id}/download`.

The BSim object may have zero Function links when the bundle describes a
whole executable/signature set. Individual signatures can be mapped to RELIC
Functions later through `bsim_signature_function`.

## BSim vector indexer

`relic-index-bsim` is a one-shot worker. It reads an admitted bundle, verifies
its content manifest and Ghidra weights, parses every signature, and writes
the derived `bsim_vector`, `bsim_vector_feature`, `bsim_signature` and
`bsim_index_state` rows. It is owner-run for the POC and writes only derived
data; it never appends to the integrity chain.

The index is rebuildable from the signed bundle. `--dry-run` validates one
bundle without writing; `--all` and `--limit` support staged corpus imports;
`--reindex` replaces the derived signatures for one bundle.

## Object worker

`relic-object-worker` calculates or independently verifies content digests at
ingestion:

- SHA-256 and compatibility-only MD5 are calculated together from one exact
  byte stream; MD5 is never used as an integrity or signature primitive;

- FIDBF and provenance digests cover the exact stored object bytes;
- BSim digests cover the agreed canonical serialization of `object_data`;
- batch digests cover a canonical, deterministically ordered manifest; and
- binary digests are verified while bytes are transiently available, where
  possible. Binary bytes are not retained by RELIC.

An imported historical record whose bytes are unavailable can carry a supplied
digest, but that limitation must remain visible rather than being described as
independently verified.

## Integrity worker

`relic-integrity-worker` serializes the accepted integrity envelope under a
versioned canonical format, calculates `record_hash` and `chain_hash`, signs
that exact envelope with the integrity system identity, and appends one row to
the non-forking integrity chain.

Only one sequencer may append at a time. The worker must lock, re-read the
current chain tip, hash and sign, then insert atomically. It must never repair a
conflict by overwriting existing evidence.

The database transaction is all-or-nothing and uses this order:

1. acquire the integrity-sequencer lock and re-read the tip;
2. insert or verify the authoritative object row;
3. insert any required relationship row, including `function_bsim`;
4. calculate and sign the complete integrity envelope; and
5. insert the integrity row and commit.

Any failure rolls back every database row from that attempt. No authoritative
row may be accepted with a null, placeholder or pending digest/signature.
Object storage is staged separately: upload to a temporary name, hash and
verify it, move it to its immutable content-addressed name, then begin the
database transaction. A failed transaction can therefore leave only an
unreferenced immutable object, which is safe for a later audited cleanup.

## MMR worker

`relic-checkpoint-mmr` consumes ordered integrity-chain rows, performs
domain-separated leaf, internal-node and peak-commitment hashing, and inserts
an immutable signed `mmr_checkpoint`. It does not change the integrity chain.

Every invocation rebuilds the chain from genesis and strictly verifies the
latest stored frontier, commitment and signature before advancing. If the
checkpoint already covers the current chain, the verified result is returned
without another insertion.

Only one checkpoint sequencer may advance a format version at a time. The
worker must be able to reconstruct and compare the expected frontier before it
continues from a stored checkpoint.

In production it runs every hour from a systemd timer; the units, the
freshness query and the public-key pinning procedure are in
[`deployment.md`](deployment.md#hourly-mmr-checkpoint-systemd-timer).

## Legacy BSim chain reconciliation

`relic-chain-bsim` is a one-shot migration worker for BSim rows admitted before
atomic BSim ingestion existed. It does not create or modify BSim objects. In one
serializable transaction it locks the integrity sequencer, verifies the
integrity-system identity/key, calculates a domain-separated canonical record
hash for each uncovered BSim row, signs and appends the corresponding integrity
entries, and commits once. Exact reruns are idempotent because already-covered
canonical record hashes are skipped.

This command is not a substitute for the public BSim API. New BSim submissions
must verify the analyst signature and insert the BSim plus its integrity entry
atomically. The reconciliation worker exists only to make retained POC evidence
cryptographically reachable without rewriting those authoritative BSim rows.

## Hashing and signing

Hashing and signing are implemented in shared Rust library code so that workers
use identical canonical encodings and test vectors. They are not delegated to
PostgreSQL. PostgreSQL may validate relationships and recompute narrowly
defined checks, but it is not the source of cryptographic truth.

Version 1 uses SHA-256 and Ed25519. Canonical hashes use explicit domain tags,
big-endian fixed-width integers and length-prefixed variable-width fields.
Changing an algorithm, field set, field order, encoding or domain tag requires
a new format version and test vectors.

The private system keys remain outside PostgreSQL and outside this repository,
readable only by the relevant unprivileged service account. Each producing
worker signs its own canonical result:

- the integrity worker signs the complete integrity envelope, including the
  preceding chain hash; and
- the MMR worker signs the checkpoint format version, covered extent, ordered
  peaks, commitment, system identity and explicit timestamp.

The corresponding public key remains in `catalogue.user_public`. Integrity and
MMR duties should use distinct system accounts and keys so either authority can
be replaced without impersonating the other.

For every analyst- or moderator-signed operation, the worker must resolve the
claimed User ID to its immutable `catalogue.user_public.public_key` and verify
the operation's domain-separated canonical payload with that exact key. It
must never trust a request-supplied verification key, search for some other key
that happens to verify, or treat login authentication as proof that a payload
was signed. Identity, active role, registered key, payload and signature are a
single fail-closed admission check performed inside the transaction.

## Admission and checkpoint timing

Integrity admission is synchronous and complete before a record is accepted.
MMR construction is derived, asynchronous work: it consumes only committed
integrity entries, and an MMR delay never permits an unhashed or unsigned
authoritative row. A checkpoint is inserted atomically after its frontier has
been independently reconstructed and signed.

## Future Bloom-filter worker

The planned [`relic-bloom-worker`](bloom-filters.md) is downstream of a verified
MMR checkpoint and produces immutable, signed, content-addressed read
accelerators. It never participates in admission, integrity sequencing or MMR
construction. It uses a separate system identity and fails back to PostgreSQL
if its exact namespace/checkpoint artifact cannot be verified. Its staged
implementation gates are documented in
[`bloom-filter-implementation-plan.md`](bloom-filter-implementation-plan.md).
