# API and RBAC handoff — for the Luxembourgeoisie

This is the contract the API must preserve. It describes boundaries, not a
permission to weaken the PostgreSQL constraints or bypass the Rust canonical
encodings.

## Existing POC identity

One throwaway analyst identity is already registered for the initial canary:

- User ID: `744ab74c-f1d6-421a-a417-6030ef9e8606`
- role: `analyst`
- owner type: `human`
- Ed25519 public key: `06a4279b7054e66435315b690286e9df72f098e541f4b70c4d1349b2d28ae1bc`
- SSH fingerprint: `SHA256:hzRFwpshycFFfT3WTWZGJFwbVTZ37hcRDWq8U/oJdUs`

This is an application identity, not a PostgreSQL login. The private key and
its passphrase are deliberately absent from the repository and database.

## BYO-key registration

Analysts create their own Ed25519 keypair locally, as an encrypted OpenSSH key
generated with `ssh-keygen` (see [Analyst signing keys](analyst-keys.md)).
RELIC never assigns, generates, receives or recovers the private half.

The intended multi-party flow is:

1. The prospective analyst requests a short-lived registration challenge.
2. Their client submits the chosen public key, required account details and a
   domain-separated signature over the challenge. This proves possession of
   the matching private key without disclosing it.
3. The request remains pending and cannot sign admissible corpus data.
4. An active moderator reviews it and signs an approve/reject decision.
5. Approval atomically creates the `user_public`/`user_private` account and
   closes the request. Rejection creates no active identity.

Pending requests must not be inserted into `catalogue.user_public`; that table
contains active identities. The RBAC/API work therefore needs an explicit
pending-registration store and signed moderator decision. The exact HTTP route
names are an API choice, but the state transition is not.

One User ID has one permanent public key. If the key is lost or compromised,
the account is revoked and a fresh registration creates a fresh User ID. Names,
email addresses and organisations may repeat; they are not identity keys.

Password handling is analogous only at the secrecy boundary: the server stores
a password hash, never the password. For signatures, the server stores the
public verification key, never the private signing key.

## Submission boundary

An analyst prepares and signs the canonical source, batch and FIDBF records on
their own machine. The API receives only:

- the signed manifest;
- the public User ID;
- the analyst-supplied columns; and
- the separately staged opaque object.

The API must verify proof-of-possession at registration and signatures at every
submission. Authentication alone is not a substitute for verifying the
submission signature.

### Mandatory identity-to-signature check

Every signed write must carry a claimed RELIC User ID. Before admitting any
row, the trusted ingestion boundary must:

1. load that exact User ID from `catalogue.user_public`;
2. reject an unknown or revoked account;
3. require the role and owner type authorised for the operation;
4. require a 32-byte Ed25519 public key;
5. reconstruct the versioned, domain-separated canonical bytes for the
   operation; and
6. verify the supplied signature with the public key registered against that
   User ID.

Success means all six checks passed. A valid signature made by a different
registered user is still a rejection: the claimed User ID, registered public
key and signing private key must describe the same identity. The API must not
accept a public key supplied in the request as a substitute for the registered
key, and it must not fall back to “any known key that verifies”.

This rule applies independently to FIDBF, BSim and provenance submissions,
registration proof-of-possession, analyst revocation requests, moderator
decisions, user flags and analyst responses. Each operation needs its own
versioned domain tag and canonical field set. Reusing a valid signature from a
different operation or format must fail.

The current Rust FIDBF ingester is the executable reference: it performs the
identity lookup, role/revocation checks and source, batch and FIDBF signature
verification inside the same serializable transaction. Future API routes and
the BSim adapter must call an equivalent trusted verifier before inserting any
authoritative row; checking only that `signature` is non-empty is insufficient.

Required negative acceptance tests for every signed route are:

- correct User ID and matching key succeeds;
- correct User ID with a signature from another key fails;
- another User ID with the otherwise-valid signature fails;
- altered canonical content fails;
- a signature copied from another operation/domain fails;
- an unknown, revoked or incorrectly-role-scoped identity fails; and
- every failure leaves the authoritative and integrity tables unchanged.

New provenance submissions store their OCSF-style seal directly in
`catalogue.provenance.object_data`. The API must require an object-valued JSON
document, preserve the submitted OCSF version, and verify SHA-256 plus the
compatibility MD5 against the agreed canonical JSON serialization before
admission. RELIC-specific build recipe fields remain below `unmapped.relic`;
the API must not silently discard unmapped evidence.

Binary/component claims use the same signed-write rule. Components, releases
and `binary_component_assertion` rows are each signed by their Analyst and
written by their own route; the assertion's signature covers the Binary ID,
release ID, relationship, basis, confidence, optional evidence-provenance ID
and analyst identity. A component row without an assertion does not establish
that a Binary contains that software.

Behavioural compositions follow the same signed, atomic admission boundary.
The composition and every Binary/Function member are signed together and
written in one transaction; the database refuses members added later, so the
membership a classification refers to cannot change. The classification
(`POST /v1/classifications`) applies only to the composition: it must not be
copied to individual members. A changed member set is a new composition
followed by ordinary revocation of the superseded one.

## Atomic admission

One FIDBF admission is one atomic unit. A FIDBF may represent one binary
(legacy manifest v1) or an ordered aggregate of binaries (manifest v2):

`Source + Batch + Binaries + FIDBF + Binary membership + Functions + Integrity entry`

Aggregate manifests carry `binaries[]` and `memberships[]`. Membership ordinal
is contiguous from zero, `domain_path` identifies the corresponding Ghidra
program, and every function names the member `binary_id` it belongs to. RELIC
preserves `fidbf.binary_id` only as a nullable compatibility pointer to the
first member; `catalogue.fidbf_binary_membership` is authoritative. Legacy v1
canonical bytes remain unchanged so existing signed manifests still verify.

The required sequence is:

1. Stage the object under a temporary name outside the database transaction.
2. Hash and verify the exact staged bytes; move them to an immutable
   content-addressed location.
3. Start a serializable database transaction and acquire the single integrity
   sequencer lock.
4. Re-check the analyst identity, role, revocation status, registered public
   key and all analyst signatures inside that transaction.
5. Re-check the integrity-system identity/key and current chain tip.
6. Insert every authoritative row, construct and sign the integrity envelope,
   then insert its chain row.
7. Commit once. Any error rolls back every database row from the attempt.

No authoritative row may be committed with a null, placeholder or pending
digest/signature. A failed transaction may leave only an unreferenced immutable
staged object, which is safe for an audited cleanup.

Exact retries should be idempotent: the same signed request returns the original
committed result; reuse of an ID or idempotency key with different content is a
conflict. The API should never turn a uniqueness error into a partial retry.

MMR checkpoints are asynchronous derivations over committed integrity rows.
They are not part of admission and their delay must never permit an unsigned or
unhashed authoritative row.

## Initial canary scope

Only two deliberately selected legacy batches (the planned batch 0 and batch 1
canaries) should be translated and admitted before the real API is available.
The full corpus waits for the API and object-storage path. Selecting these two
canaries is a separate operator decision; their numeric position is not itself
authority to ingest them.

The legacy translator lives in FIDB-POC-unified, not in this repository.
