# Deployment: one server, PostgreSQL on the host, API in Docker

```
internet ──443──▶ Caddy ──internal network──▶ API ──Unix socket──▶ PostgreSQL (host, 127.0.0.1 only)
                                               │  ▲                ▲
                          writes /var/lib/relic/staging            │ Unix socket, peer auth
                          reads  /srv/relic-objects (read-only)    │
                          reads  /srv/relic-data (read-only)       │
                                                                   │
              relic-admit, relic-checkpoint-mmr, relic-verify, ────┘
              relic-ingest-fidbf, relic-chain-bsim (host)
```

- PostgreSQL keeps listening on `127.0.0.1` only. No database port is opened
  to Docker or the network: the API reaches PostgreSQL through its Unix
  socket, which `docker-compose.yml` mounts read-only into the container.
- The API's Docker network is `internal`: the container can talk to Caddy and
  the socket, nothing else. A compromised API cannot reach the internet.
- The Rust tools run on the host as the operator's user (e.g. `ns`) and log in
  by peer authentication: no worker or auditor password exists to be stolen.
- `pg_hba.conf` refuses every RELIC login over TCP, so a stolen password is
  useless from anywhere but the socket.
- The API never holds the integrity key. FIDBF, BSim and provenance
  submissions (each takes an integrity-chain entry) are staged by the API and
  admitted by `relic-admit` on the host, which verifies every signature.

`scripts/test-infrastructure.sh` builds exactly this layout in a temporary
directory and checks it end to end (see the end of this page).

## 1. PostgreSQL (host)

`postgresql.conf`: keep the defaults this layout relies on.

```
listen_addresses = 'localhost'                     # never '*'
unix_socket_directories = '/var/run/postgresql'    # Debian default
password_encryption = scram-sha-256
```

`pg_hba.conf`: put these lines **above** the distribution's
`local all all peer` line (the first matching line wins). Leave the
distribution's lines for `postgres` as they are.

```
# TYPE  DATABASE  USER                                  ADDRESS  METHOD
local   relic     relic_worker,relic_auditor                     peer map=relic
local   relic     relic_app                                      scram-sha-256
host    all       relic_app,relic_worker,relic_auditor  all      reject
```

`pg_ident.conf`: which OS users may act as the worker and auditor roles.

```
# MAPNAME  SYSTEM-USERNAME  PG-USERNAME
relic      ns               relic_worker
relic      ns               relic_auditor
```

To separate duties, create dedicated OS users (e.g. `relic-worker`,
`relic-verify`) and map each only to its role.

Apply with `sudo systemctl reload postgresql`.

## 2. Roles

Migration 008 creates `relic_worker` and `relic_auditor` without login rights.
With peer authentication they need no password:

```sql
ALTER ROLE relic_worker LOGIN;
ALTER ROLE relic_auditor LOGIN;
ALTER ROLE relic_app LOGIN PASSWORD '<long random password>';
```

## 3. API (`database/api/.env`)

```
RELIC_HOST=<public host name>
RELIC_DATABASE_URL=postgresql://relic_app:<password>@/relic?host=/var/run/postgresql
RELIC_JWT_SECRET=<at least 32 random characters>
# Optional: the API reads BSim archives from this path for downloads.
# RELIC_BSIM_ROOT=/srv/relic-data
```

URL-encode the password if it contains `@`, `/`, `:` or `%`. If the socket is
elsewhere, set `RELIC_PG_SOCKET_DIR` for `docker compose`; the container
always sees it at `/var/run/postgresql`. Then:

```bash
cd /srv/relic/database/api && docker compose up -d --build
```

## 4. Rust tools on the host

Connection string (key-value form, socket, no password):

```bash
export RELIC_DATABASE_URL='host=/var/run/postgresql dbname=relic user=relic_worker'
target/release/relic-ingest-fidbf --manifest signed.json --fidbf-object object.fidbf \
    --integrity-system-user-id "$INTEGRITY_UID" --integrity-key /var/lib/relic/keys/integrity_ed25519
target/release/relic-checkpoint-mmr --system-user-id "$MMR_UID" --key /var/lib/relic/keys/mmr_ed25519
```

`relic-verify` uses `user=relic_auditor`; see `docs/workers.md` for cron.

### System keys

The integrity and MMR private keys live in `/var/lib/relic/keys`, where the
backup (`backup/`, `RELIC_KEYS_DIR`) expects them. Only the user that runs the
workers may read them; the backup runs as root and reads them regardless:

```bash
sudo install -d -m 0700 -o ns -g ns /var/lib/relic/keys
sudo install -m 0600 -o ns -g ns integrity_ed25519 mmr_ed25519 /var/lib/relic/keys/
```

With a dedicated worker user (see section 1), give the directory to that user
instead of `ns`. The API never reads these keys, and the directory is not
mounted into any container.

### Hourly MMR checkpoint (systemd timer)

An integrity entry gets an inclusion proof only once a signed checkpoint
covers it; until then `GET /v1/integrity/{id}/proof` answers `409`. So
`relic-checkpoint-mmr` runs every hour. It is safe to run often: when the
latest checkpoint already covers the whole chain it verifies it and exits
without inserting anything, and a run can never overlap the previous one
(one `oneshot` unit). Every run rebuilds the chain from genesis, which is cheap
at today's size; revisit the interval if the chain grows into millions of rows.

`/etc/relic/mmr.env` (mode 0600, owner `ns`):

```
RELIC_DATABASE_URL=host=/var/run/postgresql dbname=relic user=relic_worker
RELIC_MMR_SYSTEM_USER_ID=<MMR system account>
RELIC_MMR_KEY=/var/lib/relic/keys/mmr_ed25519
# RELIC_MMR_KEY_PASSPHRASE_FILE=/var/lib/relic/keys/mmr_ed25519.pass   (only if the key has a passphrase)
```

`/etc/systemd/system/relic-checkpoint-mmr.service`:

```ini
[Unit]
Description=RELIC MMR checkpoint (one run)
After=postgresql.service

[Service]
Type=oneshot
User=ns
EnvironmentFile=/etc/relic/mmr.env
ExecStart=/srv/relic/target/release/relic-checkpoint-mmr
TimeoutStartSec=30min
NoNewPrivileges=true
ProtectSystem=strict
PrivateTmp=true
```

`/etc/systemd/system/relic-checkpoint-mmr.timer`:

```ini
[Unit]
Description=Hourly RELIC MMR checkpoint

[Timer]
OnCalendar=hourly
AccuracySec=1m
# Run once at boot if the machine was off at the scheduled time.
Persistent=true
Unit=relic-checkpoint-mmr.service

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl start relic-checkpoint-mmr.service    # first run now; prints the checkpoint as JSON
sudo systemctl enable --now relic-checkpoint-mmr.timer
systemctl list-timers relic-checkpoint-mmr.timer     # next and last run
journalctl -u relic-checkpoint-mmr -n 50
```

A failed run leaves the unit in the `failed` state and the previous checkpoint
untouched, so the next run simply tries again. To check that checkpoints keep
up, run this as `relic_auditor` from the hourly `relic-verify` cron job or any
monitoring that can run SQL, and **alert when `oldest_uncovered_age` is over 2
hours**:

```sql
-- Entries no checkpoint covers yet, how long the oldest of them has waited,
-- and the age of the newest checkpoint. Only format 1 is checkpointed today.
WITH latest AS (
    SELECT last_integrity_id, created_at
      FROM catalogue.mmr_checkpoint
     WHERE format_version = 1
     ORDER BY leaf_count DESC
     LIMIT 1
)
SELECT count(*) AS uncovered_entries,
       now() - min(i.created_at) AS oldest_uncovered_age,
       now() - (SELECT created_at FROM latest) AS checkpoint_age
  FROM catalogue.integrity AS i
 WHERE i.integrity_id > coalesce((SELECT last_integrity_id FROM latest), 0);
```

Alert on the age of the oldest waiting entry, not on the count: with steady
admissions and an hourly run, some entries are almost always waiting for the
next run, so `uncovered_entries` is rarely 0 even when everything works. An
entry waits at most about one interval plus the run itself, so
`oldest_uncovered_age` over 2 hours means at least one run is missing or
failing; it is `NULL` when nothing waits, and before the first checkpoint it
measures the whole chain. `checkpoint_age` alone means little, since it also
grows whenever nothing new was admitted. The query relies on integrity ids
following the chain, which migration 009 enforces.

### Pinning the MMR public key

An inclusion proof shows that an entry is in a checkpoint **signed by the key
you give the verifier**. If a client takes that key from the same API that
serves the proof, whoever controls the API can serve its own key, checkpoint
and proof together, and everything verifies. The key must come from somewhere
the API does not control: the operator publishes a *pin* once, and verifiers
keep it.

The pin is the MMR system account's user id **and** its Ed25519 public key
(64 lowercase hex characters). Verifiers pass both: `--public-key` checks the
signature, `--system-uid` checks that the checkpoint names that account.

Operator, once, when the key is created. On the host, derive the key from the
private key file. `ssh-keygen` asks for the passphrase if the key has one;
do not pass it with `-P`, which shows it in the process list:

```bash
ssh-keygen -y -f /var/lib/relic/keys/mmr_ed25519 \
    | awk '{print $2}' | base64 -d | tail -c 32 | od -An -v -tx1 | tr -d ' \n'; echo
```

Then check that it is the key the database knows for the MMR account. Both
commands must print the same 64 characters (the worker also refuses to run
with a key that does not match its registered account):

```bash
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/users/$MMR_UID" | jq -r .public_key
```

Each installation generates its own key during its initial setup, so the pin
belongs to that installation's operator, not to this repository. Give it
directly to each partner that verifies proofs, by a channel other than the
API, and publish it where they can find it independently of the API (the
operator's own site or configuration repository).
[`mmr-public-key.md`](mmr-public-key.md) has the template, the two-person
check, how to hand the pin over and what to do when the key changes or leaks.
A change of the published pin is a security event, not routine news.

Verifier: always pass the pinned values, never ones read from the API, and the
entry the proof is about (`GET /v1/integrity/{id}`), so that the proof is tied
to that entry's source and record rather than to a hash the server reported:

```bash
PIN_KEY=<64 hex characters from the operator>
PIN_UID=<MMR system user id from the operator>
relic-verify-proof --proof proof.json --checkpoint checkpoint.json --entry entry.json \
    --public-key "$PIN_KEY" --system-uid "$PIN_UID"
```

A pin has no expiry that a verifier could enforce: a checkpoint's timestamp is
signed by the same key, so whoever holds a key can sign checkpoints dated
whenever they like. Trust in a key ends only when its pin is withdrawn, which
is why a key change follows
[the procedure in `mmr-public-key.md`](mmr-public-key.md#when-the-key-changes).
It has not been rehearsed end to end, and key custody and rotation as a whole
remain an open decision in
[`integrity-mmr.md`](integrity-mmr.md#decisions-still-open).

## 5. Object storage and `relic-admit`

The API stages uploaded FIDBF objects and BSim bundles in
`/var/lib/relic/staging` (its only writable mount), serves admitted FIDBF
objects from `/srv/relic-objects`, and serves admitted BSim archives from
`/srv/relic-data` (both mounted read-only). `relic-admit` reads the staging
directory and writes both stores. The BSim `.tar.zst` archives remain on disk;
PostgreSQL stores the signed BSim object and the derived vector index.
**Give staging a filesystem of its own.** The API caps staging at 4 GiB,
but a compromised API ignores its own cap; on a separate, fixed-size
filesystem it can fill only that, never the disk PostgreSQL writes to. A
loop-mounted image needs no repartitioning:

```bash
sudo install -d -m 0700 /var/lib/relic
sudo fallocate -l 5G /var/lib/relic/staging.img          # a little above the 4 GiB cap
sudo mkfs.ext4 -q -m 0 /var/lib/relic/staging.img
sudo install -d /var/lib/relic/staging
echo '/var/lib/relic/staging.img /var/lib/relic/staging ext4 loop,nodev,nosuid,noexec 0 2' \
    | sudo tee -a /etc/fstab
sudo mount /var/lib/relic/staging
findmnt /var/lib/relic/staging      # must show its own ext4 filesystem, not /
```

The container runs as uid 10001; give it the staging directory with the
worker's group, so the worker can read and remove what it staged:

```bash
sudo chown 10001:ns /var/lib/relic/staging && sudo chmod 2770 /var/lib/relic/staging  # setgid: files get group ns
sudo install -d -o ns -g ns -m 0755 /srv/relic-objects          # the API only reads it
sudo install -d -o ns -g ns -m 0755 /srv/relic-data             # BSim/provenance bundles; admission writes
```

(With a dedicated worker user, use its group and owner instead of `ns`.) If
any directory lives elsewhere, set `RELIC_STAGING_DIR`, `RELIC_FIDBF_ROOT`
and `RELIC_BSIM_ROOT` for `docker compose`; the container always sees them at
these paths. The backup (`RELIC_FIDBF_ROOT` and `RELIC_PROVENANCE_ROOT` there
too) covers both stores; the staging area holds only uploads not yet admitted.

`relic-admit` runs as a service. `/etc/relic/admit.env` (mode 0600, owner
`ns`):

```
RELIC_DATABASE_URL=host=/var/run/postgresql dbname=relic user=relic_worker
RELIC_INTEGRITY_SYSTEM_USER_ID=<integrity system account>
RELIC_INTEGRITY_KEY=/var/lib/relic/keys/integrity_ed25519
RELIC_BSIM_ROOT=/srv/relic-data
RELIC_MAX_BSIM_BUNDLE_BYTES=268435456
```

`/etc/systemd/system/relic-admit.service`:

```ini
[Unit]
Description=RELIC admission of staged FIDBF, BSim and provenance submissions
After=postgresql.service

[Service]
User=ns
EnvironmentFile=/etc/relic/admit.env
ExecStart=/srv/relic/target/release/relic-admit --poll-seconds 5
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/relic/staging /srv/relic-objects /srv/relic-data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now relic-admit`. It handles one submission at a
time, prints one line per outcome (`journalctl -u relic-admit`), retries a
transient failure up to five times, and removes staged uploads abandoned for
more than 24 hours. It refuses to start unless its integrity account exists,
is an active system account and matches its key. A rejected submission's
reason, shown to the submitter, never includes PostgreSQL's detail (which
can name other rows); the worker's log keeps it.

Upload and download limits (the API's `.env`; defaults shown):

| Setting | Default | Effect |
|---|---|---|
| `RELIC_MAX_OBJECT_BYTES` | 64 MiB | one FIDBF upload |
| `RELIC_MAX_BSIM_BUNDLE_BYTES` | 256 MiB | one BSim bundle upload; Caddy allows up to 256 MiB on `/v1/bsim-objects/*` |
| `RELIC_MAX_STAGING_BYTES` | 4 GiB | all staged uploads, the incoming one included (`507`) |
| `RELIC_MAX_UPLOADS_PER_ANALYST` | 2 | uploads in progress per Analyst (`429`) |
| `RELIC_MAX_UPLOADS_TOTAL` | 8 | uploads in progress overall (`503`) |
| `RELIC_UPLOAD_BYTES_PER_ANALYST_PER_DAY` | 1 GiB | bytes one Analyst may upload in 24 h (`429`) |
| `RELIC_DOWNLOAD_RATE_LIMIT_PER_HOUR` | 120 | FIDBF and BSim downloads per account (`429`) |

Caddy drops a client that takes more than 10 s to send its headers or more
than `RELIC_READ_BODY_TIMEOUT` (default 5 minutes, set for `docker compose`)
to send its body, so slow clients cannot hold the API's connections; raise
it if Analysts upload large objects over slow links. The in-process limits
assume one API worker process, like the rate limits.

## 6. Check it

On the server (or any machine with Docker and the PostgreSQL server
binaries), without touching the production database:

```bash
RELIC_TEST_PG_BIN=/usr/lib/postgresql/<version>/bin scripts/test-infrastructure.sh
```

It starts its own PostgreSQL with the configuration above on port 55440 (only
in a temporary directory), runs the production compose file as project
`relic-infra-test` with Caddy on `127.0.0.1:18443` and a local CA, and checks:
loopback-only listening; every RELIC login refused over TCP; peer and
password logins over the socket; the API container without internet, without
TCP to PostgreSQL and with read-only socket and object-store mounts; TLS and security headers
through Caddy; registration and the two-Moderator flow; FIDBF admission as
`relic_worker` (and its refusal as `relic_app`); signed claims; a FIDBF
upload, BSim object and provenance seal through Caddy, admitted by
`relic-admit`, and the FIDBF downloaded back byte for byte; a full staging
area refusing an upload, a stalled upload dropped by Caddy, and the
per-account download limit; an MMR
checkpoint; and `relic-verify` passing, then catching a forged row. Everything
is removed afterwards (`RELIC_TEST_KEEP=1` keeps it for inspection).
