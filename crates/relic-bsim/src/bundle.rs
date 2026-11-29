//! One Ghidra/FIDB `BSim` signature bundle.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

use md5::{Digest as _, Md5};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use thiserror::Error;

use crate::{
    signature::{Signature, parse_signature_file},
    vector::{Vector, VectorError},
    weights::{
        Configuration, WeightError, WeightScheme, parse_configuration, parse_weights, sha256_hex,
    },
};

const MAX_MEMBER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("BSim object has no bundle")]
    NotBundle,
    #[error("bundle metadata is invalid: {0}")]
    Metadata(String),
    #[error("bundle archive is missing: {0}")]
    ArchiveMissing(String),
    #[error("bundle archive escapes the object root: {0}")]
    ArchivePath(String),
    #[error("archive I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("archive is not valid zstd/tar: {0}")]
    Archive(String),
    #[error("archive digest mismatch")]
    ArchiveDigest,
    #[error("bundle size mismatch: metadata {expected}, file {actual}")]
    Size { expected: u64, actual: u64 },
    #[error("bundle content-manifest is invalid: {0}")]
    Manifest(String),
    #[error("bundle content member {0} does not match its manifest digest")]
    MemberDigest(String),
    #[error("bundle member is missing: {0}")]
    MemberMissing(String),
    #[error("bundle contains an unexpected member: {0}")]
    UnexpectedMember(String),
    #[error("weights error: {0}")]
    Weights(#[from] WeightError),
    #[error("signature error: {0}")]
    Signature(#[from] crate::signature::SignatureError),
    #[error("vector error: {0}")]
    Vector(#[from] VectorError),
    #[error("semantic summary is invalid: {0}")]
    Summary(String),
    #[error("semantic summary count mismatch: {0}")]
    Count(String),
    #[error("bundle schema version is unsupported: {0}")]
    Schema(String),
}

#[derive(Clone, Debug, Deserialize)]
pub struct BundleMeta {
    pub bytes: u64,
    pub content_sha256: String,
    pub md5: String,
    pub member_count: u64,
    pub schema_version: String,
    pub sha256: String,
    pub storage_path: String,
}

#[derive(Debug, Deserialize)]
struct BsimObjectData {
    bundle: Option<BundleMeta>,
}

#[derive(Debug, Deserialize)]
struct ContentManifest {
    content_sha256: String,
    members: Vec<ContentMember>,
}

#[derive(Debug, Deserialize)]
struct ContentMember {
    bytes: u64,
    path: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct SemanticSummary {
    #[serde(default)]
    omitted_function_count: u64,
    program_count: u64,
    programs: Vec<ProgramSummary>,
    #[serde(default)]
    semantic_sha256: Option<String>,
    signature_count: u64,
    unique_vector_count: u64,
    #[serde(default)]
    vector_hash_collision_count: u64,
}

#[derive(Debug, Deserialize)]
struct ProgramSummary {
    #[serde(default)]
    feature_entries: u64,
    signatures_emitted: u64,
    #[serde(default)]
    xml: Option<ProgramXml>,
}

#[derive(Debug, Deserialize)]
struct ProgramXml {
    member: String,
}

#[derive(Debug)]
pub struct SignatureVector {
    pub signature: Signature,
    pub vector_sha256: String,
}

#[derive(Debug)]
pub struct ParsedBundle {
    pub meta: BundleMeta,
    pub settings: i32,
    pub weights: WeightScheme,
    pub semantic_sha256: Option<String>,
    pub member_count: u64,
    pub program_count: u64,
    pub signatures: Vec<SignatureVector>,
    pub vectors: BTreeMap<String, Vector>,
    pub feature_entry_count: u64,
    pub vector_hash_collision_count: u64,
}

impl ParsedBundle {
    #[must_use]
    pub fn signature_count(&self) -> u64 {
        u64::try_from(self.signatures.len()).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn distinct_vector_count(&self) -> u64 {
        u64::try_from(self.vectors.len()).unwrap_or(u64::MAX)
    }
}

/// Parse and validate one bundle archive.
///
/// # Errors
///
/// Returns an error for malformed metadata, digests, archive members,
/// weights, signatures, or summary counts.
#[allow(clippy::too_many_lines)]
pub fn parse_bundle(
    root: &Path,
    source_sha256: &str,
    object_data: &Value,
) -> Result<ParsedBundle, BundleError> {
    let object: BsimObjectData = serde_json::from_value(object_data.clone())
        .map_err(|error| BundleError::Metadata(error.to_string()))?;
    let meta = object.bundle.ok_or(BundleError::NotBundle)?;
    if meta.schema_version != "fidb-bsim-signature-bundle/v1" {
        return Err(BundleError::Schema(meta.schema_version));
    }
    let archive = archive_path(root, &meta.storage_path)?;
    let metadata = std::fs::metadata(&archive)
        .map_err(|_| BundleError::ArchiveMissing(archive.display().to_string()))?;
    if metadata.len() != meta.bytes {
        return Err(BundleError::Size {
            expected: meta.bytes,
            actual: metadata.len(),
        });
    }
    let file = File::open(&archive)?;
    let mut decoder = zstd::Decoder::new(file)?;
    let mut tar = tar::Archive::new(&mut decoder);
    let mut members: HashMap<String, Vec<u8>> = HashMap::new();
    let mut total = 0_u64;
    for entry in tar
        .entries()
        .map_err(|error| BundleError::Archive(error.to_string()))?
    {
        let mut entry = entry.map_err(|error| BundleError::Archive(error.to_string()))?;
        let header = entry.header();
        let kind = header.entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(BundleError::Archive("non-regular archive member".into()));
        }
        let path = entry
            .path()
            .map_err(|error| BundleError::Archive(error.to_string()))?;
        let path = normalize_member(&path)?;
        if path == "content-manifest.json" && members.contains_key(&path) {
            return Err(BundleError::Archive("duplicate archive member".into()));
        }
        if header.size().unwrap_or(0) > MAX_MEMBER_BYTES {
            return Err(BundleError::Archive(format!(
                "archive member is larger than {MAX_MEMBER_BYTES} bytes: {path}"
            )));
        }
        let mut content = Vec::new();
        entry
            .read_to_end(&mut content)
            .map_err(|error| BundleError::Archive(error.to_string()))?;
        total = total.saturating_add(u64::try_from(content.len()).unwrap_or(u64::MAX));
        if total > MAX_UNCOMPRESSED_BYTES {
            return Err(BundleError::Archive(
                "uncompressed bundle is too large".into(),
            ));
        }
        if members.insert(path.clone(), content).is_some() {
            return Err(BundleError::Archive(format!(
                "duplicate archive member: {path}"
            )));
        }
    }

    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    {
        let mut file = File::open(&archive)?;
        let mut buffer = vec![0_u8; 1 << 16];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            sha.update(&buffer[..read]);
            md5.update(&buffer[..read]);
        }
    }
    let actual_sha = hex(&sha.finalize());
    let actual_md5 = hex(&md5.finalize());
    if actual_sha != meta.sha256 || actual_md5 != meta.md5 {
        return Err(BundleError::ArchiveDigest);
    }

    let manifest_bytes = members
        .get("content-manifest.json")
        .ok_or_else(|| BundleError::MemberMissing("content-manifest.json".into()))?;
    let manifest: ContentManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|error| BundleError::Manifest(error.to_string()))?;
    if manifest.content_sha256 != meta.content_sha256 {
        return Err(BundleError::Manifest(
            "content_sha256 does not match bundle metadata".into(),
        ));
    }
    let listed_members = u64::try_from(manifest.members.len()).unwrap_or(u64::MAX);
    if meta.member_count != listed_members && meta.member_count != listed_members.saturating_add(1)
    {
        return Err(BundleError::Manifest(format!(
            "member_count {} does not match {} listed members",
            meta.member_count, listed_members
        )));
    }
    for member in &manifest.members {
        let path = normalize_member(Path::new(&member.path))?;
        let content = members
            .get(&path)
            .ok_or_else(|| BundleError::MemberMissing(path.clone()))?;
        if u64::try_from(content.len()).unwrap_or(u64::MAX) != member.bytes
            || sha256_hex(content) != member.sha256
        {
            return Err(BundleError::MemberDigest(path));
        }
    }
    for path in members.keys() {
        if path == "content-manifest.json" {
            continue;
        }
        if !manifest.members.iter().any(|member| member.path == *path) {
            return Err(BundleError::UnexpectedMember(path.clone()));
        }
    }

    let config_bytes = members
        .get("profile/configuration.xml")
        .ok_or_else(|| BundleError::MemberMissing("profile/configuration.xml".into()))?;
    let configuration: Configuration = parse_configuration(config_bytes)?;
    let weights_bytes = members
        .get("profile/weights.xml")
        .ok_or_else(|| BundleError::MemberMissing("profile/weights.xml".into()))?;
    let weights = parse_weights(weights_bytes, &configuration)?;
    if weights.settings != configuration.settings {
        return Err(BundleError::Metadata(
            "profile settings disagree with weights".into(),
        ));
    }

    let summary_bytes = members
        .get("semantic-summary.json")
        .ok_or_else(|| BundleError::MemberMissing("semantic-summary.json".into()))?;
    let summary: SemanticSummary = serde_json::from_slice(summary_bytes)
        .map_err(|error| BundleError::Summary(error.to_string()))?;

    let mut declared_signature_members = HashSet::new();
    for member in &manifest.members {
        if let Some(name) = member.path.strip_prefix("signatures/") {
            declared_signature_members.insert(name.to_owned());
        }
    }
    for program in &summary.programs {
        if let Some(xml) = &program.xml
            && !declared_signature_members.contains(&xml.member)
        {
            return Err(BundleError::Summary(format!(
                "semantic summary names missing signature member {}",
                xml.member
            )));
        }
    }

    let mut signatures = Vec::new();
    let mut vectors = BTreeMap::new();
    let mut feature_entry_count = 0_u64;
    for member in &manifest.members {
        if !member.path.starts_with("signatures/") {
            continue;
        }
        let path = normalize_member(Path::new(&member.path))?;
        let bytes = members
            .get(&path)
            .ok_or_else(|| BundleError::MemberMissing(path.clone()))?;
        let file = parse_signature_file(bytes, weights.settings)?;
        for signature in file.signatures {
            feature_entry_count = feature_entry_count
                .saturating_add(u64::try_from(signature.features.len()).unwrap_or(u64::MAX));
            let vector = Vector::build(&signature, &weights)?;
            let vector_sha256 = vector.vector_sha256.clone();
            vectors.entry(vector_sha256.clone()).or_insert(vector);
            signatures.push(SignatureVector {
                signature,
                vector_sha256,
            });
        }
    }

    validate_summary(
        &summary,
        u64::try_from(signatures.len()).unwrap_or(u64::MAX),
        u64::try_from(vectors.len()).unwrap_or(u64::MAX),
        feature_entry_count,
    )?;
    if source_sha256.is_empty() {
        return Err(BundleError::Metadata("source digest is empty".into()));
    }

    Ok(ParsedBundle {
        meta: meta.clone(),
        settings: weights.settings,
        weights,
        semantic_sha256: summary.semantic_sha256,
        member_count: meta.member_count,
        program_count: summary.program_count,
        signatures,
        vectors,
        feature_entry_count,
        vector_hash_collision_count: summary.vector_hash_collision_count,
    })
}

fn validate_summary(
    summary: &SemanticSummary,
    signatures: u64,
    vectors: u64,
    feature_entries: u64,
) -> Result<(), BundleError> {
    let program_signatures: u64 = summary
        .programs
        .iter()
        .map(|program| program.signatures_emitted)
        .sum();
    if program_signatures != signatures {
        return Err(BundleError::Count(format!(
            "program signatures_emitted {program_signatures} != parsed {signatures}"
        )));
    }
    if summary.signature_count != signatures {
        return Err(BundleError::Count(format!(
            "signature_count {} != parsed {signatures}",
            summary.signature_count
        )));
    }
    if summary.unique_vector_count != vectors {
        return Err(BundleError::Count(format!(
            "unique_vector_count {} != parsed {vectors}",
            summary.unique_vector_count
        )));
    }
    let expected_entries: u64 = summary
        .programs
        .iter()
        .map(|program| program.feature_entries)
        .sum();
    if expected_entries != feature_entries {
        return Err(BundleError::Count(format!(
            "feature_entries {expected_entries} != parsed {feature_entries}"
        )));
    }
    if u64::try_from(summary.programs.len()).unwrap_or(u64::MAX) != summary.program_count {
        return Err(BundleError::Count(
            "program_count does not match programs".into(),
        ));
    }
    if summary.signature_count == 0 || summary.programs.is_empty() {
        return Err(BundleError::Count("bundle has no signatures".into()));
    }
    if summary.omitted_function_count != 0 {
        // Do not silently index a bundle whose summary says functions were
        // omitted; the vector corpus would be incomplete.
        return Err(BundleError::Count(format!(
            "semantic summary omitted {} function(s)",
            summary.omitted_function_count
        )));
    }
    Ok(())
}

fn archive_path(root: &Path, storage_path: &str) -> Result<PathBuf, BundleError> {
    let path = Path::new(storage_path);
    let archive = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    if !archive.starts_with(root) {
        return Err(BundleError::ArchivePath(storage_path.into()));
    }
    Ok(archive)
}

fn normalize_member(path: &Path) -> Result<String, BundleError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BundleError::Archive(format!(
                    "unsafe archive member path: {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(BundleError::Archive("empty archive member path".into()));
    }
    Ok(parts.join("/"))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").expect("writing to String");
    }
    out
}
