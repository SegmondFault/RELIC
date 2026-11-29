-- Model the real Ghidra FIDBF shape: one opaque file may contain many Binary
-- programs.  Existing one-binary rows are preserved as ordinal-zero members.

\set ON_ERROR_STOP on

BEGIN;

SET ROLE relic_owner;
SET search_path = catalogue, public;

CREATE TABLE fidbf_binary_membership (
    fidbf_id uuid NOT NULL
        REFERENCES fidbf(fidbf_id) ON DELETE RESTRICT,
    binary_id uuid NOT NULL
        REFERENCES binary_record(binary_id) ON DELETE RESTRICT,
    domain_path text,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    PRIMARY KEY (fidbf_id, binary_id),
    UNIQUE (fidbf_id, ordinal),
    UNIQUE NULLS NOT DISTINCT (fidbf_id, domain_path)
);

COMMENT ON TABLE fidbf_binary_membership IS
    'Ordered membership of Binary programs in one aggregate FIDBF object.';
COMMENT ON COLUMN fidbf_binary_membership.domain_path IS
    'Analyst supplied FID domain/program identity inside the opaque FIDBF; nullable for legacy rows.';

INSERT INTO fidbf_binary_membership (fidbf_id, binary_id, domain_path, ordinal)
SELECT fidbf_id, binary_id, NULL, 0
FROM fidbf
WHERE binary_id IS NOT NULL
ON CONFLICT (fidbf_id, binary_id) DO NOTHING;

ALTER TABLE function_record
    DROP CONSTRAINT function_record_fidbf_id_binary_id_fkey;
ALTER TABLE function_record
    ADD CONSTRAINT function_record_fidbf_membership_fkey
    FOREIGN KEY (fidbf_id, binary_id)
    REFERENCES fidbf_binary_membership(fidbf_id, binary_id)
    ON DELETE RESTRICT;

ALTER TABLE fidbf ALTER COLUMN binary_id DROP NOT NULL;
COMMENT ON COLUMN fidbf.binary_id IS
    'Deprecated compatibility pointer to the first member. Use fidbf_binary_membership for the complete set.';

-- Historical aggregate exports retain each member's SHA-256 and domain path,
-- but intentionally do not retain every member byte. Do not invent MD5 or
-- size values during a provenance-preserving import.
ALTER TABLE binary_record ALTER COLUMN content_md5 DROP NOT NULL;
ALTER TABLE binary_record ALTER COLUMN size_bytes DROP NOT NULL;
COMMENT ON COLUMN binary_record.content_md5 IS
    'Compatibility digest when the exact Binary bytes are retained; nullable for historical aggregate evidence.';
COMMENT ON COLUMN binary_record.size_bytes IS
    'Exact Binary size when the bytes are retained; nullable for historical aggregate evidence.';

GRANT SELECT ON fidbf_binary_membership TO relic_worker;
GRANT INSERT ON fidbf_binary_membership TO relic_worker;
GRANT SELECT ON fidbf_binary_membership TO relic_auditor;
REVOKE UPDATE, DELETE ON fidbf_binary_membership FROM relic_app;

RESET ROLE;

COMMIT;
