Whoever you are, you're here very early... As its early, but I didn't want to leave this blank I had a chabot generate the below, cursed at it, and then rewrote it. Mostly. Consider yourself forewarned.

# RELIC

**Reproducible Evidence for Lineage and Integrity of Code**

First and foremost, this is currently a research project, and Cardboard Aided Design - the parts fit, but nothing is tested or validated. Yet.

RELIC exists to make bounded, evidence backed assertions about the **legitimacy, heritage and origin of functions within binaries**.

It combines BSim data, FIDBF records, reproducible provenance and a small supporting layer of machine learning. 

Initial corpus I hope to be nearly every C library, HPC willing. Primarily I'm generating from per lane (arch, os, compiler, optimisation, starsign...)  builds of public available source code via FIDBF-gen, to create a provenance tracked ground truth, though I hope to incorporate some ecological bins from online sources, malicious and otherwise.

## Bounding bounded assertion means

An assertion made through RELIC is limited by:

- the coverage and quality of the corpus;
- the provenance of the submitted data;
- the reproducibility of the analysis;
- the strength of the observed function relationships;
- the confidence and limitations of any model involved.
- Estimations on the distinguishability of a specific or full (fidb) hash (yes they collide - though rarely and usually inconsequentially) and BSIMs

The system should preserve the evidence behind an assertion so that another analyst can inspect it, reproduce it and reach their own conclusion.

## Evidence

RELIC brings together:

- **BSim** objects describing function-level similarity;
- **FIDBF** objects associated with analysed binaries;
- binary and function hashes;
- source and provenance records;
- signed submissions and moderation actions;
- reproducibility evidence;
- supporting machine-learning results.
- signed, evidence-backed Source and Binary licensing assertions.

## Current status

RELIC is an early proof of concept.

The repository currently contains:

- a PostgreSQL 15+ schema;
- application access rules;
- foundational Rust submission types and validation;
- client-side analyst signing and atomic PostgreSQL FIDBF ingestion;
- the working schema and implementation plan;
- encrypted database/object/key backup and restore tooling;
- BSim bundle upload/download, sparse-vector storage, cosine search and a one-shot Rust indexer;
- a root-only server update script.

The API, object-storage integration, matching services, proof API and
machine-learning components are still to be implemented. The first FIDBF
ingestion adapter is implemented as a reviewed CLI boundary; it is not yet the
public API.

## Design principles

- Assertions must remain traceable to their evidence.
- SHA-256 provides the primary content identity.
- MD5 is retained because I don't want (or know how) to rewrite GHIDRA.
- Binary bytes are not stored.
- Binary and function records are covered by signed batches.
- Independently submitted objects and moderation actions carry their own signatures.
- Sources and provenance are recorded separately.
- FIDBF and BSim data may be absent.
- Provenance stores OCSF-style JSON seals while retaining `unmapped.relic` for lossless build recipes and evidence.
- Uncertainty and missing evidence must remain visible.

The ecological/artificial distinction and the recommended cell-seal JSON fields
are documented in [`docs/provenance.md`](docs/provenance.md).

Optional SPDX licensing assertions are documented in
[`docs/licensing.md`](docs/licensing.md). They are additive and do not require
existing Sources, Binaries or signed Batches to be rewritten.

The additive Binary/library distinction and signed component claims are
documented in [`docs/software-components.md`](docs/software-components.md).

Emergent behaviour that belongs to a combination rather than one Function or
Binary is represented by optional behavioural compositions, documented in
[`docs/behavioural-compositions.md`](docs/behavioural-compositions.md).

## Repository structure

```text
crates/     Small Rust domain components (including relic-bsim)
database/   PostgreSQL schema and access policy
docs/       Design notes and visual explainers (BSim format/vector docs included)
design/     Working schema and implementation plan
backup/     Backup scripts, systemd units and operator docs
scripts/    Controlled operational scripts
```

## FIDBF submissions

The server treats an FIDBF as an opaque object and does not run Ghidra. The
analyst supplies every FIDBF and associated function column required by the
submission. The analyst signs the canonical submission on their own machine;
the server receives no analyst private key. The Rust ingestion adapter verifies
the object, signatures, hashes, required values and cross-record binary
identity before persisting the complete admission atomically.

See [`docs/api-handoff.md`](docs/api-handoff.md) for the BYO-key registration
contract and the atomic API boundary.

Automatic extraction from an FIDBF is a deferred stretch goal.

Items shown in parentheses in the implementation plan are stretch goals.

## Integrity service

The append-only integrity layer includes
an eight-step **MMR visual explainer** showing how permanent leaf indexes and
peaks evolve as records are appended.

See [`docs/integrity-mmr.md`](docs/integrity-mmr.md). The immutable checkpoint
schema and a working PostgreSQL checkpoint worker. Inclusion proofs are served by
`GET /v1/integrity/{id}/proof` and checked offline by `relic-verify-proof`.

The deliberately separate object, integrity-chain and MMR worker boundaries
are documented in [`docs/workers.md`](docs/workers.md). Their pure calculation
and signature code is implemented and tested. FIDBF admission has a client
signer and PostgreSQL adapter, and `relic-checkpoint-mmr` reconstructs, verifies,
signs and stores real MMR frontiers from the database integrity chain.

## BSim vectors

The BSim object layer and the derived sparse-vector layer are separate. The
signed BSim bundle remains the evidence; `relic-index-bsim` derives unique
weighted vectors, signature rows and cosine-search metadata from it.

See [`docs/bsim-vectors.md`](docs/bsim-vectors.md) for the schema, cosine
functions, importer and read API, and
[`docs/bsim-bundle-format.md`](docs/bsim-bundle-format.md) for the observed
Ghidra/FIDB bundle format.

## Backups

The backup tooling is under [`backup/`](backup/) and is documented in
[`backup/docs/backups.md`](backup/docs/backups.md). A database dump alone is not a complete
RELIC backup: the encrypted run also covers the FIDBF/provenance object roots,
the root-only system keys, PostgreSQL configuration and the manifest tying the
Git commit and migrations to the dump.

The VPS backup job runs as root from a systemd timer, encrypts every artifact
with `age`, and pushes the completed run to a restricted rsync account on a
separate backup host. The upload account cannot read or delete archived runs;
retention runs on the backup host. The VPS/backup-host operator checklist is
[`backup/docs/backup-handoff.md`](backup/docs/backup-handoff.md). It covers key generation,
the restricted SSH account, the configuration file, the systemd units, the
first backup, retention and the restore drill.

## Planned Bloom-filter acceleration

The future [checkpoint-qualified Bloom-filter design](docs/bloom-filters.md)
defines separate, domain-separated filters for exact binary, function, BSim,
FIDBF and provenance identities. PostgreSQL remains authoritative: a verified
negative applies only to the manifest's exact namespace and MMR checkpoint; a
positive means possibly present and requires authoritative confirmation. The
worker, registry and API are not implemented or production ready.

## Contributing

Create a branch for each change and submit it as a pull request into `main`.

```bash
git switch -c feature/short-description

# Make and review the changes

git add .
git commit -m "Describe the change"
git push -u origin feature/short-description
```

Do not commit:

- binary samples;
- credentials or private keys;
- database contents;
- object-storage contents;
- server addresses or personal information.

## Server updates

Approved changes are merged into `main`.

The server updater fetches and fast-forwards the shared checkout at `/srv/relic`. It refuses to run as a non-root user or when the server checkout contains uncommitted changes.

Database changes are deliberately applied separately. After updating the
checkout, run `scripts/apply-database-migrations.sh` as root. It installs the
MMR checkpoint, BSim membership, licensing, inline OCSF provenance,
software-component, behavioural-composition and BSim sparse-vector changes
once, preserving existing records and safely reporting changes already
present.

## Licence

RELIC is licensed under the Apache License 2.0. See
[`LICENSE`](LICENSE).
