//! Parsing of Ghidra `BSim` signature XML files.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::weights::parse_hash;

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("malformed signature XML: {0}")]
    Xml(String),
    #[error("signature XML is missing {0}")]
    Missing(&'static str),
    #[error("signature XML settings {found} do not match profile settings {expected}")]
    Settings { found: i32, expected: i32 },
    #[error("invalid signature value: {0}")]
    Value(String),
    #[error("duplicate feature hash {0:#x} in one function signature")]
    DuplicateFeature(u32),
}

#[derive(Clone, Debug)]
pub struct Signature {
    pub executable_md5: String,
    pub input_name: Option<String>,
    pub language_id: Option<String>,
    pub compiler_spec_id: Option<String>,
    pub function_name: Option<String>,
    pub entry_address: Option<u64>,
    pub callgraph_edge_count: i32,
    pub flags: Option<i32>,
    pub features: Vec<(u32, i32)>,
}

#[derive(Debug)]
pub struct SignatureFile {
    pub signatures: Vec<Signature>,
}

pub fn parse_signature_file(
    bytes: &[u8],
    expected_settings: i32,
) -> Result<SignatureFile, SignatureError> {
    let text =
        std::str::from_utf8(bytes).map_err(|error| SignatureError::Xml(error.to_string()))?;
    let document =
        roxmltree::Document::parse(text).map_err(|error| SignatureError::Xml(error.to_string()))?;
    let root = document.root_element();
    if root.tag_name().name() != "description" {
        return Err(SignatureError::Missing("description"));
    }
    let settings = root
        .attribute("settings")
        .and_then(parse_decimal_or_hex)
        .ok_or(SignatureError::Missing("description.settings"))?;
    if settings != expected_settings {
        return Err(SignatureError::Settings {
            found: settings,
            expected: expected_settings,
        });
    }

    let executable_md5 =
        descendant_text(root, "exe", "md5").ok_or(SignatureError::Missing("exe.md5"))?;
    if executable_md5.len() != 32
        || !executable_md5
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SignatureError::Value("exe.md5".into()));
    }
    let input_name = descendant_text(root, "exe", "name");
    let language_id = descendant_text(root, "exe", "arch");
    let compiler_spec_id = descendant_text(root, "exe", "compiler");

    let mut signatures = Vec::new();
    for node in root
        .descendants()
        .filter(|node| node.tag_name().name() == "fdesc")
    {
        let function_name = node.attribute("name").map(str::to_owned);
        let entry_address = node.attribute("addr").and_then(parse_hash64);
        let callgraph_edge_count = i32::try_from(
            node.children()
                .filter(|child| child.is_element() && child.tag_name().name() == "call")
                .count(),
        )
        .unwrap_or(i32::MAX);
        let flags = node
            .children()
            .find(|child| child.is_element() && child.tag_name().name() == "flags")
            .and_then(|child| child.text())
            .and_then(|text| text.trim().parse::<i32>().ok());

        let Some(cosine) = node
            .children()
            .find(|child| child.is_element() && child.tag_name().name() == "lshcosine")
        else {
            // Ghidra emits fdesc entries for imported/library functions with
            // no BSim vector. They are not part of signatures_emitted.
            continue;
        };
        let mut features = BTreeMap::new();
        for entry in cosine
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "hash")
        {
            let hash = entry
                .text()
                .and_then(|value| parse_hash(value.trim()))
                .ok_or_else(|| SignatureError::Value("hash".into()))?;
            let tf = entry
                .attribute("tf")
                .map_or(Ok(1_i32), |value| {
                    value
                        .parse::<i32>()
                        .map_err(|_| SignatureError::Value("hash.tf".into()))
                })?
                .clamp(1, 63);
            if features.insert(hash, tf).is_some() {
                return Err(SignatureError::DuplicateFeature(hash));
            }
        }
        if features.is_empty() {
            return Err(SignatureError::Value("empty lshcosine".into()));
        }
        signatures.push(Signature {
            executable_md5: executable_md5.clone(),
            input_name: input_name.clone(),
            language_id: language_id.clone(),
            compiler_spec_id: compiler_spec_id.clone(),
            function_name,
            entry_address,
            callgraph_edge_count,
            flags,
            features: features.into_iter().collect(),
        });
    }
    Ok(SignatureFile { signatures })
}

fn descendant_text(root: roxmltree::Node<'_, '_>, parent: &str, child: &str) -> Option<String> {
    root.descendants()
        .find(|node| node.tag_name().name() == parent)
        .and_then(|node| {
            node.children()
                .find(|child_node| child_node.is_element() && child_node.tag_name().name() == child)
        })
        .and_then(|node| node.text())
        .map(str::to_owned)
}

fn parse_decimal_or_hex(value: &str) -> Option<i32> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        i32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn parse_hash64(value: &str) -> Option<u64> {
    let value = value.trim();
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u64::from_str_radix(value, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml() -> &'static str {
        r#"<description layout_version="5" major="6" minor="1" settings="0x4d">
        <execlist>
          <exe><md5>0123456789abcdef0123456789abcdef</md5><name>a.o</name><arch>x86:LE:32:default</arch><compiler>gcc</compiler></exe>
          <fdesc name="with_vector" addr="0x1000">
            <lshcosine><hash>0x1</hash><hash tf="4">0x2</hash></lshcosine>
            <call dest="other"/>
          </fdesc>
          <fdesc name="imported"><call dest="outside"/></fdesc>
        </execlist>
        </description>"#
    }

    #[test]
    fn skips_library_functions_without_a_vector() {
        let file = parse_signature_file(xml().as_bytes(), 0x4d).unwrap();
        assert_eq!(file.signatures.len(), 1);
        let signature = &file.signatures[0];
        assert_eq!(signature.function_name.as_deref(), Some("with_vector"));
        assert_eq!(signature.entry_address, Some(0x1000));
        assert_eq!(signature.callgraph_edge_count, 1);
        assert_eq!(signature.features, vec![(1, 1), (2, 4)]);
    }
}
