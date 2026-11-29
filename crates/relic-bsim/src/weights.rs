//! Ghidra `BSim` weight-scheme parsing.

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WeightError {
    #[error("malformed weights XML: {0}")]
    Xml(String),
    #[error("weights.xml has {found} IDF weights, expected 512")]
    IdfCount { found: usize },
    #[error("weights.xml has {found} TF weights, expected 64")]
    TfCount { found: usize },
    #[error("invalid weight value: {0}")]
    Value(String),
    #[error(
        "weights.xml settings {weights:#x} do not match configuration.xml settings {configuration:#x}"
    )]
    SettingsMismatch { configuration: i32, weights: i32 },
}

#[derive(Clone, Debug)]
pub struct WeightScheme {
    pub weights_sha256: String,
    pub name: Option<String>,
    pub settings: i32,
    pub scale: f64,
    pub addend: f64,
    pub idf_weights: Vec<f64>,
    pub tf_weights: Vec<f64>,
    pub idf_lookup: HashMap<u32, i32>,
}

impl WeightScheme {
    #[must_use]
    pub fn idf_count(&self, hash: u32) -> i32 {
        self.idf_lookup.get(&hash).copied().unwrap_or(0)
    }

    /// Ghidra coefficient: raw IDF[count] * sqrt(scale) * raw TF[tf - 1].
    #[must_use]
    pub fn coefficient(&self, hash: u32, tf: i32) -> f64 {
        let idf = usize::try_from(self.idf_count(hash).clamp(0, 511)).unwrap_or(0);
        let tf = usize::try_from(tf.clamp(1, 63)).unwrap_or(1);
        self.idf_weights[idf] * self.scale.sqrt() * self.tf_weights[tf - 1]
    }
}

#[derive(Debug)]
pub struct Configuration {
    pub name: Option<String>,
    pub settings: i32,
    pub weights_file: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").expect("writing to String");
    }
    out
}

/// Parse the bundle's `profile/configuration.xml`.
///
/// # Errors
///
/// Returns an error for malformed XML or a missing settings value.
pub fn parse_configuration(bytes: &[u8]) -> Result<Configuration, WeightError> {
    let text = std::str::from_utf8(bytes).map_err(|error| WeightError::Xml(error.to_string()))?;
    let document =
        roxmltree::Document::parse(text).map_err(|error| WeightError::Xml(error.to_string()))?;
    let root = document.root_element();
    let mut name = None;
    let mut settings = None;
    let mut weights_file = None;
    for node in root.descendants() {
        match node.tag_name().name() {
            "name" if name.is_none() => name = node.text().map(str::to_owned),
            "settings" if settings.is_none() => {
                settings = node.text().and_then(|value| parse_int(value.trim()));
            }
            "weightsfile" if weights_file.is_none() => {
                weights_file = node.text().map(str::to_owned);
            }
            _ => {}
        }
    }
    Ok(Configuration {
        name,
        settings: settings.ok_or_else(|| WeightError::Xml("missing settings".into()))?,
        weights_file,
    })
}

/// Parse the bundle's `profile/weights.xml` and compute its digest.
///
/// # Errors
///
/// Returns an error for malformed XML, wrong IDF/TF counts or invalid values.
pub fn parse_weights(
    bytes: &[u8],
    configuration: &Configuration,
) -> Result<WeightScheme, WeightError> {
    let text = std::str::from_utf8(bytes).map_err(|error| WeightError::Xml(error.to_string()))?;
    let document =
        roxmltree::Document::parse(text).map_err(|error| WeightError::Xml(error.to_string()))?;
    let root = document.root_element();
    let settings = root
        .attribute("settings")
        .and_then(parse_int)
        .ok_or_else(|| WeightError::Xml("missing weights.settings".into()))?;
    if settings != configuration.settings {
        return Err(WeightError::SettingsMismatch {
            configuration: configuration.settings,
            weights: settings,
        });
    }
    let factory = root
        .descendants()
        .find(|node| node.tag_name().name() == "weightfactory")
        .ok_or_else(|| WeightError::Xml("missing weightfactory".into()))?;
    let scale = attribute_f64(factory, "scale")?;
    let addend = attribute_f64(factory, "addend")?;

    let mut idf_weights = Vec::new();
    let mut tf_weights = Vec::new();
    for node in factory.children().filter(roxmltree::Node::is_element) {
        match node.tag_name().name() {
            "idf" => idf_weights.push(node_text_f64(node)?),
            "tf" => tf_weights.push(node_text_f64(node)?),
            _ => {}
        }
    }
    if idf_weights.len() != 512 {
        return Err(WeightError::IdfCount {
            found: idf_weights.len(),
        });
    }
    if tf_weights.len() != 64 {
        return Err(WeightError::TfCount {
            found: tf_weights.len(),
        });
    }

    let mut idf_lookup = HashMap::new();
    if let Some(lookup) = root
        .descendants()
        .find(|node| node.tag_name().name() == "idflookup")
    {
        for node in lookup.children().filter(roxmltree::Node::is_element) {
            if node.tag_name().name() != "hash" {
                continue;
            }
            let count = node
                .attribute("count")
                .and_then(|value| value.parse::<i32>().ok())
                .ok_or_else(|| WeightError::Value("idflookup count".into()))?;
            let hash = node
                .text()
                .and_then(|value| parse_hash(value.trim()))
                .ok_or_else(|| WeightError::Value("idflookup hash".into()))?;
            idf_lookup.insert(hash, count);
        }
    }

    Ok(WeightScheme {
        weights_sha256: sha256_hex(bytes),
        name: configuration.name.clone(),
        settings,
        scale,
        addend,
        idf_weights,
        tf_weights,
        idf_lookup,
    })
}

fn attribute_f64(node: roxmltree::Node<'_, '_>, name: &str) -> Result<f64, WeightError> {
    node.attribute(name)
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .ok_or_else(|| WeightError::Value(name.into()))
}

fn node_text_f64(node: roxmltree::Node<'_, '_>) -> Result<f64, WeightError> {
    node.text()
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .ok_or_else(|| WeightError::Value("numeric element".into()))
}

fn parse_int(value: &str) -> Option<i32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        i32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

pub fn parse_hash(value: &str) -> Option<u32> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u32::from_str_radix(value, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weights_xml() -> String {
        let mut xml =
            String::from("<weights settings=\"0x4d\"><weightfactory scale=\"4\" addend=\"0\">\n");
        for _ in 0..512 {
            xml.push_str(" <idf>1.0</idf>\n");
        }
        for _ in 0..64 {
            xml.push_str(" <tf>1.0</tf>\n");
        }
        xml.push_str(
            "</weightfactory><idflookup size=\"1\"><hash count=\"3\">0x1234abcd</hash></idflookup></weights>",
        );
        xml
    }

    #[test]
    fn parses_weights_and_applies_ghidra_scale() {
        let configuration = parse_configuration(
            b"<dbconfig><info><name>test</name><settings>0x4d</settings></info></dbconfig>",
        )
        .unwrap();
        let scheme = parse_weights(weights_xml().as_bytes(), &configuration).unwrap();
        assert_eq!(scheme.settings, 0x4d);
        assert_eq!(scheme.idf_weights.len(), 512);
        assert_eq!(scheme.tf_weights.len(), 64);
        assert_eq!(scheme.idf_count(0x1234_abcd), 3);
        assert!((scheme.coefficient(0x1234_abcd, 2) - 2.0).abs() < 1e-12);
        assert!((scheme.coefficient(0xffff_ffff, 1) - 2.0).abs() < 1e-12);
    }

    #[test]
    fn rejects_weights_with_different_settings() {
        let configuration =
            parse_configuration(b"<dbconfig><info><settings>0x4e</settings></info></dbconfig>")
                .unwrap();
        let error = parse_weights(weights_xml().as_bytes(), &configuration).unwrap_err();
        assert!(matches!(
            error,
            WeightError::SettingsMismatch {
                configuration: 0x4e,
                weights: 0x4d
            }
        ));
    }
}
