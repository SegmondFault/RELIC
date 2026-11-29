#!/usr/bin/env python3
"""Generate SQL that restores the test-only OpenSSL BSim bundle rows.

The fixture manifest lives beside the bundle archives, for example:

    /srv/relic-data/bsim/openssl-3.5.8-full-width-correlation-test-v1/manifest.json

This tool is for recovering the previous test cohort. It is not a production
submission path and it does not create valid analyst signatures. It writes the
canonical object_json, verifies the manifest's SHA-256/MD5, and uses a 64-byte
test-only placeholder signature so the rows satisfy the current schema.

Usage:
    python3 scripts/load-bsim-fixtures.py \
        --manifest /path/to/manifest.json \
        --output /tmp/load-bsim-fixtures.sql

    runuser -u postgres -- psql -d relic -v ON_ERROR_STOP=1 \
        -f /tmp/load-bsim-fixtures.sql
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_ANALYST_KEY = "06a4279b7054e66435315b690286e9df72f098e541f4b70c4d1349b2d28ae1bc"
ZERO_SIGNATURE = "00" * 64


def sql_text(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def sql_json(value: Any) -> str:
    return sql_text(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True))


def digest(value: bytes) -> tuple[str, str]:
    return hashlib.sha256(value).hexdigest(), hashlib.md5(value, usedforsecurity=False).hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    objects = manifest.get("objects")
    if not isinstance(objects, list) or not objects:
        raise ValueError("manifest.objects must be a non-empty list")
    return manifest


def build_sql(manifest: dict[str, Any], analyst_key: str) -> tuple[str, int, int]:
    analyst_id = manifest["analyst_user_id"]
    source_id = manifest["source_id"]
    objects = manifest["objects"]
    first_created = objects[0]["created_at"]
    lines = [
        "-- RELIC test-only BSim fixture restoration.",
        "-- Generated from the fixture manifest; contains no valid signatures.",
        "BEGIN;",
        "",
        "INSERT INTO catalogue.user_public (user_id, public_key, role, owner_type)",
        f"VALUES ({sql_text(analyst_id)}::uuid, decode({sql_text(analyst_key)}, 'hex'),",
        "        'analyst', 'human')",
        "ON CONFLICT (user_id) DO NOTHING;",
        "",
        "INSERT INTO catalogue.source",
        "    (source_id, name, source_type, reference, snapshot_version, retrieved_at,",
        "     is_ecological, submitted_by_analyst_id, signature)",
        "VALUES (",
        f"    {sql_text(source_id)}::uuid,",
        f"    {sql_text('OpenSSL 3.5.8 full-width BSim correlation test cohort')},",
        f"    {sql_text('BSIM-TEST-FIXTURE')},",
        f"    {sql_text('FIDB-POC-unified sealed OpenSSL BSim lineage')},",
        f"    {sql_text('openssl-3.5.8-full-width-v1')},",
        f"    {sql_text(first_created)}::timestamptz,",
        f"    FALSE, {sql_text(analyst_id)}::uuid, decode({sql_text(ZERO_SIGNATURE)}, 'hex')",
        ") ON CONFLICT (source_id) DO NOTHING;",
        "",
    ]
    bsim_count = 0
    provenance_count = 0
    for item in objects:
        object_data = item["object_data"]
        canonical = json.dumps(
            object_data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        object_sha, object_md5 = digest(canonical)
        if object_sha != item["object_sha256"] or object_md5 != item["object_md5"]:
            raise ValueError(
                f"object {item['bsim_id']} canonical digest does not match the manifest"
            )
        bundle = object_data["bundle"]
        bsim_id = item["bsim_id"]
        provenance_id = item["provenance_id"]
        created_at = item["created_at"]
        object_text = canonical.decode("utf-8")
        lines.extend(
            [
                "INSERT INTO catalogue.bsim",
                "    (bsim_id, object_data, object_json, sha256, md5, created_at,",
                "     submitted_by_user_id, signature, source_id)",
                "VALUES (",
                f"    {sql_text(bsim_id)}::uuid,",
                f"    {sql_json(object_data)}::jsonb,",
                f"    {sql_text(object_text)},",
                f"    {sql_text(object_sha)},",
                f"    {sql_text(object_md5)},",
                f"    {sql_text(created_at)}::timestamptz,",
                f"    {sql_text(analyst_id)}::uuid,",
                f"    decode({sql_text(ZERO_SIGNATURE)}, 'hex'),",
                f"    {sql_text(source_id)}::uuid",
                ") ON CONFLICT (bsim_id) DO NOTHING;",
                "",
                "INSERT INTO catalogue.provenance",
                "    (provenance_id, bsim_id, schema_name, schema_version, storage_path,",
                "     sha256, md5, created_at, submitted_by_user_id, signature, source_id)",
                "VALUES (",
                f"    {sql_text(provenance_id)}::uuid,",
                f"    {sql_text(bsim_id)}::uuid,",
                f"    {sql_text('fidb-bsim-signature-bundle')},",
                f"    {sql_text('v1')},",
                f"    {sql_text(item['storage_path'])},",
                f"    {sql_text(bundle['sha256'])},",
                f"    {sql_text(bundle['md5'])},",
                f"    {sql_text(created_at)}::timestamptz,",
                f"    {sql_text(analyst_id)}::uuid,",
                f"    decode({sql_text(ZERO_SIGNATURE)}, 'hex'),",
                f"    {sql_text(source_id)}::uuid",
                ") ON CONFLICT (provenance_id) DO NOTHING;",
                "",
            ]
        )
        bsim_count += 1
        provenance_count += 1
    lines.extend(["COMMIT;", ""])
    return "\n".join(lines), bsim_count, provenance_count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--analyst-public-key",
        default=DEFAULT_ANALYST_KEY,
        help="32-byte lowercase hex public key for the fixture analyst",
    )
    arguments = parser.parse_args()
    try:
        manifest = load_manifest(arguments.manifest)
        sql, bsim_count, provenance_count = build_sql(
            manifest, arguments.analyst_public_key
        )
    except (KeyError, TypeError, ValueError, OSError) as error:
        print(f"load-bsim-fixtures: {error}", file=sys.stderr)
        return 1
    arguments.output.write_text(sql, encoding="utf-8")
    print(
        f"Wrote {bsim_count} BSim and {provenance_count} provenance rows to "
        f"{arguments.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
