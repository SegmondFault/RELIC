# BSim bundle format

RELIC's `catalogue.bsim` object is an evidence container. A bundle produced by
FIDB/Ghidra is a `.tar.zst` archive whose manifest is described by the signed
`bsim.object_json`.

This document describes the format RELIC currently parses. The parser lives
in `crates/relic-bsim`.

## Signed object metadata

The BSim object contains a `bundle` object. The fields used by RELIC are:

```json
{
  "bundle": {
    "schema_version": "fidb-bsim-signature-bundle/v1",
    "storage_path": "bsim/sha256/2d/2d8b22...tar.zst",
    "sha256": "2d8b22b51037adfb1343c0450abe9f2eac8b799ee72ce5a180a185c0ba508863",
    "md5": "dda6b3a8002d5b39681348fd2a7b242e",
    "bytes": 1711813,
    "content_sha256": "3a7c4f818cc2456537d7487dc41d1fe0e7254237fcd89c2d67182e060a603748",
    "member_count": 1080
  }
}
```

For new signed submissions the storage path must be:

```text
bsim/sha256/<first two hex digits>/<sha256>.tar.zst
```

relative to `RELIC_BSIM_ROOT`, normally `/srv/relic-data`.

The older test fixtures use absolute storage paths under
`/srv/relic-data/bsim/openssl-.../objects/...`. The importer accepts those
fixture paths but the upload API requires the canonical relative form.

## Archive members

The bundle contains:

```text
content-manifest.json
profile/configuration.xml
profile/weights.xml
semantic-summary.json
signatures/sigs_<md5>
```

`content-manifest.json` lists every payload member with its byte size and
SHA-256. It is not itself listed in `members`. The archive's own SHA-256 and
MD5 must match the signed bundle metadata.

The bundle is a container, not a single vector. Each executable signature file
contains many `fdesc` function entries; entries with an `lshcosine` element
become sparse vectors, and entries without one are imported/library functions
that are skipped.

`profile/configuration.xml` names the settings and weight file. The common
values are:

```xml
<dbconfig>
  <info>
    <name>Medium No Size</name>
    <settings>0x4d</settings>
  </info>
  <weightsfile>lshweights_nosize.xml</weightsfile>
</dbconfig>
```

`profile/weights.xml` contains:

- a `settings` attribute that must equal `configuration.xml`;
- 512 raw `<idf>` values;
- 64 raw `<tf>` values;
- a 1,000-entry `<idflookup>` mapping feature hashes to normalized counts;
- `scale` and `addend` attributes used by Ghidra.

## Signature XML

Each `signatures/sigs_<md5>` file is a Ghidra `description` document:

```xml
<description layout_version="5" major="6" minor="1" settings="0x4d">
  <execlist>
    <exe>
      <md5>...</md5>
      <name>...</name>
      <arch>ARM:LE:32:v7</arch>
      <compiler>default</compiler>
    </exe>
    <fdesc name="function_name" addr="0x10198">
      <lshcosine>
        <hash>0x15503c</hash>
        <hash tf="4">0x545c6155</hash>
      </lshcosine>
      <call dest="other_function">...</call>
    </fdesc>
  </execlist>
</description>
```

Rules:

- `<hash tf="N">` defaults to TF 1.
- `N` is capped at 63, matching Ghidra's `HashEntry`.
- Hashes are unsigned 32-bit values.
- `fdesc` entries without `lshcosine` are imported/library functions and are
  not part of the vector corpus.
- `addr` may be absent for those non-vector entries; vector signatures may
  have a null address.
- `function_name` and `entry_address` are both part of the signature identity
  when an address is absent.

## Coefficient calculation

Ghidra's `WeightFactory.restoreXml` multiplies raw IDF values by
`sqrt(scale)`. The effective coefficient is:

```text
idf_index = min(idf_lookup[hash], 511)
tf_index  = min(tf, 63) - 1
coefficient = (raw_idf[idf_index] * sqrt(scale)) * raw_tf[tf_index]
norm = sqrt(sum(coefficient^2))
```

RELIC stores the capped lookup index and the final coefficient so a query does
not need to reparse the weight XML.

## Validation

The importer verifies:

- archive size, SHA-256 and MD5 against the signed metadata;
- `configuration.xml` and `weights.xml` settings agree;
- every `content-manifest.json` member's size and SHA-256;
- every signature file's settings against `configuration.xml`;
- parsed counts against `semantic-summary.json`:
  - `signature_count`
  - `unique_vector_count`
  - the sum of per-program `feature_entries`
  - `program_count`
- no omitted functions (`omitted_function_count = 0`).

The importer never extracts archive paths to the host filesystem. It reads
regular files from the tar stream, rejects absolute/traversal paths and
non-regular members, and limits per-member and total uncompressed sizes.
