//! Canonical sparse-vector construction.

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::signature::Signature;
use crate::weights::WeightScheme;

#[derive(Debug, Error)]
pub enum VectorError {
    #[error("a vector has no features")]
    Empty,
    #[error("a vector norm is not finite")]
    InvalidNorm,
}

#[derive(Clone, Debug)]
pub struct VectorFeature {
    pub hash: u32,
    pub tf: i32,
    pub idf_count: i32,
    pub coefficient: f64,
}

#[derive(Clone, Debug)]
pub struct Vector {
    pub vector_sha256: String,
    pub weights_sha256: String,
    pub settings: i32,
    pub feature_count: i32,
    pub hash_count: i32,
    pub norm: f64,
    pub features: Vec<VectorFeature>,
}

impl Vector {
    /// Build a canonical weighted vector from one signature.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty vector or a non-finite/zero norm.
    pub fn build(signature: &Signature, weights: &WeightScheme) -> Result<Self, VectorError> {
        if signature.features.is_empty() {
            return Err(VectorError::Empty);
        }
        let mut features = Vec::with_capacity(signature.features.len());
        let mut hash_count = 0_i32;
        let mut squared = 0.0_f64;
        for &(hash, tf) in &signature.features {
            let idf_count = weights.idf_count(hash).clamp(0, 511);
            let coefficient = weights.coefficient(hash, tf);
            hash_count = hash_count.saturating_add(tf);
            squared += coefficient * coefficient;
            features.push(VectorFeature {
                hash,
                tf,
                idf_count,
                coefficient,
            });
        }
        let norm = squared.sqrt();
        if !norm.is_finite() || norm <= 0.0 {
            return Err(VectorError::InvalidNorm);
        }
        let vector_sha256 = vector_hash(
            &weights.weights_sha256,
            weights.settings,
            &signature.features,
        );
        Ok(Self {
            vector_sha256,
            weights_sha256: weights.weights_sha256.clone(),
            settings: weights.settings,
            feature_count: i32::try_from(features.len()).unwrap_or(i32::MAX),
            hash_count,
            norm,
            features,
        })
    }
}

/// Canonical identity of a weighted sparse vector.
///
/// The weight scheme and settings are part of the identity because the same
/// feature/TF set has different coefficients under another scheme.
#[must_use]
pub fn vector_hash(weights_sha256: &str, settings: i32, features: &[(u32, i32)]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"RELIC:bsim-vector:v1");
    hasher.update(weights_sha256.as_bytes());
    hasher.update(settings.to_be_bytes());
    hasher.update(
        u32::try_from(features.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (hash, tf) in features {
        hasher.update(hash.to_be_bytes());
        hasher.update(i32::to_be_bytes(*tf));
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").expect("writing to String");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn signature(features: Vec<(u32, i32)>) -> Signature {
        Signature {
            executable_md5: "0123456789abcdef0123456789abcdef".into(),
            input_name: None,
            language_id: None,
            compiler_spec_id: None,
            function_name: Some("f".into()),
            entry_address: Some(1),
            callgraph_edge_count: 0,
            flags: None,
            features,
        }
    }

    fn weights(settings: i32) -> WeightScheme {
        WeightScheme {
            weights_sha256: "a".repeat(64),
            name: None,
            settings,
            scale: 1.0,
            addend: 0.0,
            idf_weights: vec![1.0; 512],
            tf_weights: vec![1.0; 64],
            idf_lookup: HashMap::new(),
        }
    }

    #[test]
    fn canonical_vector_identity_includes_settings() {
        let vector = Vector::build(&signature(vec![(1, 1), (2, 2)]), &weights(77)).unwrap();
        assert_eq!(vector.feature_count, 2);
        assert_eq!(vector.hash_count, 3);
        assert!((vector.norm - 2.0_f64.sqrt()).abs() < 1e-12);
        let same = Vector::build(&signature(vec![(1, 1), (2, 2)]), &weights(77)).unwrap();
        assert_eq!(vector.vector_sha256, same.vector_sha256);
        let other_settings = Vector::build(&signature(vec![(1, 1), (2, 2)]), &weights(78)).unwrap();
        assert_ne!(vector.vector_sha256, other_settings.vector_sha256);
    }
}
