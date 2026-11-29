"""Read-only BSim vector API and bundle staging."""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from api.main import create_app
from api.routers.submissions import _bsim_bundle

from .conftest import login, make_settings


def _digest(text: str) -> tuple[str, str]:
    data = text.encode()
    return hashlib.sha256(data).hexdigest(), hashlib.md5(data, usedforsecurity=False).hexdigest()


def _source(database, analyst) -> uuid.UUID:
    source_id = uuid.uuid4()
    database.execute(
        "INSERT INTO catalogue.source"
        " (source_id, name, source_type, retrieved_at, submitted_by_analyst_id, signature)"
        " VALUES (%s, 'bsim-download-test', 'BSIM-TEST', clock_timestamp(), %s, %s)",
        (source_id, analyst.user_id, b"\x00" * 64),
    )
    return source_id


def _bundle_object(data: bytes, storage_path: str) -> dict:
    return {
        "bundle": {
            "schema_version": "fidb-bsim-signature-bundle/v1",
            "storage_path": storage_path,
            "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "bytes": len(data),
            "content_sha256": "e" * 64,
            "member_count": 1,
        },
        "library": "testlib",
        "test_only": True,
        "signature_valid": False,
    }


def _insert_bsim(database, analyst, source_id, bsim_id, object_data: dict) -> str:
    object_text = json.dumps(object_data, separators=(",", ":"), sort_keys=True)
    object_sha, object_md5 = _digest(object_text)
    database.execute(
        "INSERT INTO catalogue.bsim"
        " (bsim_id, object_data, object_json, sha256, md5, submitted_by_user_id, signature, source_id)"
        " VALUES (%s, %s::jsonb, %s, %s, %s, %s, %s, %s)",
        (
            bsim_id,
            object_text,
            object_text,
            object_sha,
            object_md5,
            analyst.user_id,
            b"\x00" * 64,
            source_id,
        ),
    )
    return object_text


def test_bsim_signature_and_similarity_routes(client, database):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}

    source_id = uuid.uuid4()
    bsim_id = uuid.uuid4()
    vector_id = uuid.uuid4()
    first_signature = uuid.uuid4()
    second_signature = uuid.uuid4()
    weights = "a" * 64
    vector_sha = "b" * 64
    object_text = json.dumps(
        {
            "bundle": {"sha256": "c" * 64},
            "library": "testlib",
            "route_id": "test-route",
            "treatment_id": "test-treatment",
            "test_only": True,
            "signature_valid": False,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    object_sha, object_md5 = _digest(object_text)

    database.execute(
        "INSERT INTO catalogue.source"
        " (source_id, name, source_type, retrieved_at, submitted_by_analyst_id, signature)"
        " VALUES (%s, 'bsim-vector-test', 'BSIM-TEST', clock_timestamp(), %s, %s)",
        (source_id, analyst.user_id, b"\x00" * 64),
    )
    database.execute(
        "INSERT INTO catalogue.bsim"
        " (bsim_id, object_data, object_json, sha256, md5, submitted_by_user_id, signature, source_id)"
        " VALUES (%s, %s::jsonb, %s, %s, %s, %s, %s, %s)",
        (
            bsim_id,
            object_text,
            object_text,
            object_sha,
            object_md5,
            analyst.user_id,
            b"\x00" * 64,
            source_id,
        ),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_weight_scheme"
        " (weights_sha256, name, scale, addend, idf_weights, tf_weights)"
        " VALUES (%s, 'test', 1.0, 0.0,"
        " array_fill(1.0::float8, ARRAY[512]), array_fill(1.0::float8, ARRAY[64]))",
        (weights,),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_vector"
        " (bsim_vector_id, vector_sha256, weights_sha256, settings, feature_count, hash_count, norm)"
        " VALUES (%s, %s, %s, 77, 2, 2, sqrt(2.0))",
        (vector_id, vector_sha, weights),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_vector_feature"
        " (bsim_vector_id, feature_hash, tf, idf_count, coefficient)"
        " VALUES (%s, 1, 1, 0, 1.0), (%s, 2, 1, 0, 1.0)",
        (vector_id, vector_id),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_signature"
        " (bsim_signature_id, bsim_id, bsim_vector_id, executable_md5,"
        "  function_name, entry_address, callgraph_edge_count)"
        " VALUES (%s, %s, %s, %s, 'one', 4096, 2),"
        "        (%s, %s, %s, %s, 'two', 8192, 0)",
        (
            first_signature,
            bsim_id,
            vector_id,
            "d" * 32,
            second_signature,
            bsim_id,
            vector_id,
            "d" * 32,
        ),
    )

    response = client.get(f"/v1/bsim/{bsim_id}/signatures", headers=headers)
    assert response.status_code == 200, response.text
    signatures = response.json()
    assert len(signatures) == 2
    assert signatures[0]["library"] == "testlib"
    assert signatures[0]["test_only"] is True
    assert signatures[0]["signature_valid"] is False

    response = client.get(f"/v1/bsim-signatures/{first_signature}", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["function_name"] == "one"
    assert response.json()["entry_address"] == "4096"

    response = client.get(
        f"/v1/bsim-signatures/{first_signature}/cosine/{first_signature}",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert abs(response.json()["similarity"] - 1.0) < 1e-9

    response = client.get(
        f"/v1/bsim-signatures/{first_signature}/similar?min_similarity=0.5",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    matches = response.json()
    assert len(matches) == 1
    assert matches[0]["function_name"] == "two"
    assert abs(matches[0]["similarity"] - 1.0) < 1e-9

    response = client.get(f"/v1/bsim/{bsim_id}/index-status", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["index_state"] == "pending"


def test_bsim_similarity_exact_mode_finds_low_weight_overlap(client, database):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}
    source_id, bsim_id = uuid.uuid4(), uuid.uuid4()
    target_vector, candidate_vector = uuid.uuid4(), uuid.uuid4()
    target_signature, candidate_signature = uuid.uuid4(), uuid.uuid4()
    weights = "d" * 64
    database.execute(
        "INSERT INTO catalogue.source"
        " (source_id, name, source_type, retrieved_at, submitted_by_analyst_id, signature)"
        " VALUES (%s, 'exact-search-test', 'BSIM-TEST', clock_timestamp(), %s, %s)",
        (source_id, analyst.user_id, b"\x00" * 64),
    )
    object_text = '{"library":"exact-search-test"}'
    object_sha, object_md5 = _digest(object_text)
    database.execute(
        "INSERT INTO catalogue.bsim"
        " (bsim_id, object_data, object_json, sha256, md5, submitted_by_user_id, signature, source_id)"
        " VALUES (%s, %s::jsonb, %s, %s, %s, %s, %s, %s)",
        (
            bsim_id,
            object_text,
            object_text,
            object_sha,
            object_md5,
            analyst.user_id,
            b"\x00" * 64,
            source_id,
        ),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_weight_scheme"
        " (weights_sha256, name, scale, addend, idf_weights, tf_weights)"
        " VALUES (%s, 'test', 1.0, 0.0,"
        " array_fill(1.0::float8, ARRAY[512]), array_fill(1.0::float8, ARRAY[64]))",
        (weights,),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_vector"
        " (bsim_vector_id, vector_sha256, weights_sha256, settings, feature_count, hash_count, norm)"
        " VALUES (%s, %s, %s, 77, 65, 65, sqrt(257.0)),"
        "        (%s, %s, %s, 77, 1, 1, 1.0)",
        (target_vector, "e" * 64, weights, candidate_vector, "f" * 64, weights),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_vector_feature"
        " (bsim_vector_id, feature_hash, tf, idf_count, coefficient)"
        " SELECT %s, feature, 1, 0, CASE WHEN feature = 65 THEN 1.0 ELSE 2.0 END"
        " FROM generate_series(1, 65) AS feature",
        (target_vector,),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_vector_feature"
        " (bsim_vector_id, feature_hash, tf, idf_count, coefficient)"
        " VALUES (%s, 65, 1, 0, 1.0)",
        (candidate_vector,),
    )
    database.execute(
        "INSERT INTO catalogue.bsim_signature"
        " (bsim_signature_id, bsim_id, bsim_vector_id, executable_md5, function_name)"
        " VALUES (%s, %s, %s, %s, 'target'), (%s, %s, %s, %s, 'candidate')",
        (
            target_signature,
            bsim_id,
            target_vector,
            "d" * 32,
            candidate_signature,
            bsim_id,
            candidate_vector,
            "e" * 32,
        ),
    )

    approximate = client.get(
        f"/v1/bsim-signatures/{target_signature}/similar", headers=headers
    )
    assert approximate.status_code == 200, approximate.text
    approximate_ids = {
        row["bsim_signature_id"] for row in approximate.json()
    }
    assert str(candidate_signature) not in approximate_ids

    exact = client.get(
        f"/v1/bsim-signatures/{target_signature}/similar?exact=true", headers=headers
    )
    assert exact.status_code == 200, exact.text
    exact_ids = {row["bsim_signature_id"] for row in exact.json()}
    assert str(candidate_signature) in exact_ids

    excessive = client.get(
        f"/v1/bsim-signatures/{target_signature}/similar?probe_features=4097",
        headers=headers,
    )
    assert excessive.status_code == 422


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("content_sha256", None),
        ("content_sha256", "not-a-digest"),
        ("member_count", None),
        ("member_count", 0),
    ],
)
def test_bsim_bundle_metadata_is_validated_before_staging(field, value):
    bundle = _bundle_object(b"bundle", "bsim/sha256/00/placeholder.tar.zst")["bundle"]
    if value is None:
        bundle.pop(field)
    else:
        bundle[field] = value
    with pytest.raises(HTTPException) as error:
        _bsim_bundle(json.dumps({"bundle": bundle}))
    assert error.value.status_code == 422


def test_bsim_bundle_upload_staging(client, database):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}
    body = b"test BSim bundle bytes"
    sha = hashlib.sha256(body).hexdigest()
    response = client.put(f"/v1/bsim-objects/{sha}", content=body, headers=headers)
    assert response.status_code == 201, response.text
    assert response.json()["sha256"] == sha
    assert response.json()["size_bytes"] == len(body)

    response = client.put(f"/v1/bsim-objects/{sha}", content=body, headers=headers)
    assert response.status_code == 200, response.text

    wrong = "0" * 64
    response = client.put(f"/v1/bsim-objects/{wrong}", content=body, headers=headers)
    assert response.status_code == 422, response.text


def test_bsim_bundle_download_serves_canonical_and_legacy_paths(
    client, database, object_dirs
):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}
    source_id = _source(database, analyst)

    data = b"canonical BSim bundle bytes"
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()
    storage_path = f"bsim/sha256/{sha256[:2]}/{sha256}.tar.zst"
    archive = object_dirs.bsim_store / storage_path
    archive.parent.mkdir(parents=True, exist_ok=True)
    archive.write_bytes(data)
    bsim_id = uuid.uuid4()
    _insert_bsim(
        database, analyst, source_id, bsim_id, _bundle_object(data, storage_path)
    )

    response = client.get(f"/v1/bsim/{bsim_id}/download", headers=headers)
    assert response.status_code == 200, response.text
    assert response.content == data
    assert response.headers["content-length"] == str(len(data))
    assert response.headers["x-content-sha256"] == sha256
    assert response.headers["x-content-md5"] == md5
    assert response.headers["etag"] == f'"{sha256}"'
    assert response.headers["content-disposition"] == (
        f'attachment; filename="{bsim_id}.tar.zst"'
    )

    legacy_data = b"legacy fixture BSim bundle bytes"
    legacy_sha256 = hashlib.sha256(legacy_data).hexdigest()
    legacy_archive = (
        object_dirs.bsim_store
        / "bsim"
        / "openssl-3.5.8-full-width-correlation-test-v1"
        / "objects"
        / f"{uuid.uuid4()}.tar.zst"
    )
    legacy_archive.parent.mkdir(parents=True, exist_ok=True)
    legacy_archive.write_bytes(legacy_data)
    legacy_id = uuid.uuid4()
    _insert_bsim(
        database,
        analyst,
        source_id,
        legacy_id,
        _bundle_object(legacy_data, str(legacy_archive)),
    )

    response = client.get(f"/v1/bsim/{legacy_id}/download", headers=headers)
    assert response.status_code == 200, response.text
    assert response.content == legacy_data
    assert response.headers["x-content-sha256"] == legacy_sha256


def test_bsim_download_refuses_missing_nonbundle_and_escaping_archives(
    client, database, object_dirs
):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}
    source_id = _source(database, analyst)

    nonbundle_id = uuid.uuid4()
    _insert_bsim(
        database, analyst, source_id, nonbundle_id, {"library": "testlib"}
    )
    assert client.get(
        f"/v1/bsim/{nonbundle_id}/download", headers=headers
    ).status_code == 404

    missing_id = uuid.uuid4()
    missing_data = b"not stored"
    missing_sha256 = hashlib.sha256(missing_data).hexdigest()
    missing_path = f"bsim/sha256/{missing_sha256[:2]}/{missing_sha256}.tar.zst"
    _insert_bsim(
        database, analyst, source_id, missing_id, _bundle_object(missing_data, missing_path)
    )
    assert client.get(
        f"/v1/bsim/{missing_id}/download", headers=headers
    ).status_code == 404

    mismatch_id = uuid.uuid4()
    mismatch_data = b"declared size does not match"
    mismatch_sha256 = hashlib.sha256(mismatch_data).hexdigest()
    mismatch_path = f"bsim/sha256/{mismatch_sha256[:2]}/{mismatch_sha256}.tar.zst"
    mismatch_archive = object_dirs.bsim_store / mismatch_path
    mismatch_archive.parent.mkdir(parents=True, exist_ok=True)
    mismatch_archive.write_bytes(b"short")
    _insert_bsim(
        database,
        analyst,
        source_id,
        mismatch_id,
        _bundle_object(mismatch_data, mismatch_path),
    )
    assert client.get(
        f"/v1/bsim/{mismatch_id}/download", headers=headers
    ).status_code == 404

    outside = object_dirs.store / "outside.tar.zst"
    outside.write_bytes(b"outside the BSim root")
    outside_id = uuid.uuid4()
    _insert_bsim(
        database,
        analyst,
        source_id,
        outside_id,
        _bundle_object(b"outside the BSim root", str(outside)),
    )
    response = client.get(f"/v1/bsim/{outside_id}/download", headers=headers)
    assert response.status_code == 404
    assert str(outside) not in response.text

    assert client.get(
        f"/v1/bsim/{uuid.uuid4()}/download", headers=headers
    ).status_code == 404


def test_bsim_download_is_rate_limited_and_revoked(
    client, database, object_dirs
):
    analyst = database.create_user("analyst")
    headers = {"Authorization": f"Bearer {login(client, analyst)}"}
    source_id = _source(database, analyst)
    data = b"limited BSim bundle bytes"
    sha256 = hashlib.sha256(data).hexdigest()
    storage_path = f"bsim/sha256/{sha256[:2]}/{sha256}.tar.zst"
    archive = object_dirs.bsim_store / storage_path
    archive.parent.mkdir(parents=True, exist_ok=True)
    archive.write_bytes(data)
    bsim_id = uuid.uuid4()
    _insert_bsim(
        database, analyst, source_id, bsim_id, _bundle_object(data, storage_path)
    )
    url = f"/v1/bsim/{bsim_id}/download"

    settings = make_settings(
        database.app_url,
        staging_dir=object_dirs.staging,
        fidbf_root=object_dirs.store,
        bsim_root=object_dirs.bsim_store,
        download_rate_limit_per_hour=1,
    )
    with TestClient(create_app(settings)) as small:
        assert small.get(url, headers=headers).status_code == 200
        limited = small.get(url, headers=headers)
        assert limited.status_code == 429
        assert limited.headers["retry-after"]

    database.revoke(bsim_id, "bsim")
    gone = client.get(url, headers=headers)
    assert gone.status_code == 410
    moderator = database.create_user("moderator")
    moderator_headers = {"Authorization": f"Bearer {login(client, moderator)}"}
    assert client.get(url, headers=moderator_headers).content == data
