use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub const DEFAULT_COLLECTION_ID: &str = "Default";
pub const DEFAULT_COLLECTION_LABEL: &str = "Default";
pub const DEFAULT_ALIAS: &str = "default";
pub const METADATA_VERSION: u32 = 1;
pub const MAX_LABEL_BYTES: usize = 4096;
pub const MAX_ATTRIBUTES: usize = 256;
pub const MAX_ATTR_KEY_BYTES: usize = 256;
pub const MAX_ATTR_VALUE_BYTES: usize = 4096;
pub const MAX_COLLECTIONS: usize = 256;
pub const MAX_ITEMS_PER_COLLECTION: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Metadata {
    pub version: u32,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub collections: BTreeMap<String, CollectionMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionMeta {
    pub label: String,
    pub created: u64,
    pub modified: u64,
    #[serde(default)]
    pub items: BTreeMap<String, ItemMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemMeta {
    pub label: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    pub created: u64,
    pub modified: u64,
}

impl Metadata {
    pub fn new_default(now: u64) -> Self {
        let mut collections = BTreeMap::new();
        collections.insert(
            DEFAULT_COLLECTION_ID.to_string(),
            CollectionMeta {
                label: DEFAULT_COLLECTION_LABEL.to_string(),
                created: now,
                modified: now,
                items: BTreeMap::new(),
            },
        );
        let aliases =
            BTreeMap::from([(DEFAULT_ALIAS.to_string(), DEFAULT_COLLECTION_ID.to_string())]);
        Self {
            version: METADATA_VERSION,
            aliases,
            collections,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != METADATA_VERSION {
            return Err(Error::Store(format!(
                "unsupported metadata version {}",
                self.version
            )));
        }
        if self.collections.len() > MAX_COLLECTIONS {
            return Err(Error::Store("too many collections".into()));
        }
        for alias in self.aliases.keys() {
            validate_alias(alias)?;
        }
        for (id, collection) in &self.collections {
            validate_id(id)?;
            validate_label(&collection.label)?;
            if collection.items.len() > MAX_ITEMS_PER_COLLECTION {
                return Err(Error::Store(format!(
                    "collection '{id}' has too many items"
                )));
            }
            for (item_id, item) in &collection.items {
                validate_id(item_id)?;
                validate_label(&item.label)?;
                if item.attributes.len() > MAX_ATTRIBUTES {
                    return Err(Error::Store(format!(
                        "item '{item_id}' has too many attributes"
                    )));
                }
                for (key, value) in &item.attributes {
                    if key.len() > MAX_ATTR_KEY_BYTES || value.len() > MAX_ATTR_VALUE_BYTES {
                        return Err(Error::Store(format!(
                            "item '{item_id}' has an oversized attribute"
                        )));
                    }
                    if key.contains('\0') || value.contains('\0') {
                        return Err(Error::Store(format!(
                            "item '{item_id}' has a NUL attribute"
                        )));
                    }
                }
            }
        }
        for (alias, target) in &self.aliases {
            if !self.collections.contains_key(target) {
                return Err(Error::Store(format!(
                    "alias '{alias}' points to missing collection '{target}'"
                )));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| Error::Store(format!("cannot serialize metadata: {e}")))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let metadata: Self = serde_json::from_slice(bytes)
            .map_err(|e| Error::Store(format!("cannot parse metadata: {e}")))?;
        metadata.validate()?;
        Ok(metadata)
    }

    pub fn aliases_for(&self, collection_id: &str) -> Vec<String> {
        self.aliases
            .iter()
            .filter(|(_, target)| target.as_str() == collection_id)
            .map(|(alias, _)| alias.clone())
            .collect()
    }
}

pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        return Err(Error::InvalidInput("id must be 1..=64 bytes".into()));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(Error::InvalidInput(
            "id may contain only ASCII alphanumerics, '_' and '-'".into(),
        ));
    }
    if id == "." || id == ".." {
        return Err(Error::InvalidInput("invalid id".into()));
    }
    Ok(())
}

pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > 32 {
        return Err(Error::InvalidInput("alias must be 1..=32 bytes".into()));
    }
    if !alias
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::InvalidInput(
            "alias may contain only lowercase ASCII, digits and '_'".into(),
        ));
    }
    Ok(())
}

pub fn validate_label(label: &str) -> Result<()> {
    if label.len() > MAX_LABEL_BYTES {
        return Err(Error::InvalidInput("label is too long".into()));
    }
    if label.contains('\0') {
        return Err(Error::InvalidInput("label contains NUL".into()));
    }
    Ok(())
}

pub fn validate_attributes(attributes: &BTreeMap<String, String>) -> Result<()> {
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(Error::InvalidInput("too many attributes".into()));
    }
    for (key, value) in attributes {
        if key.len() > MAX_ATTR_KEY_BYTES || value.len() > MAX_ATTR_VALUE_BYTES {
            return Err(Error::InvalidInput(
                "attribute key or value is too long".into(),
            ));
        }
        if key.contains('\0') || value.contains('\0') {
            return Err(Error::InvalidInput("attribute contains NUL".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Metadata {
        Metadata::new_default(1)
    }

    #[test]
    fn default_is_valid_and_round_trips() {
        let m = meta();
        m.validate().unwrap();
        let json = m.to_json().unwrap();
        let parsed = Metadata::from_json(&json).unwrap();
        assert_eq!(m, parsed);
        assert_eq!(parsed.aliases["default"], "Default");
    }

    #[test]
    fn rejects_path_like_ids() {
        for id in ["", "..", "a/b", "a.b", "a b", "a\0b"] {
            assert!(validate_id(id).is_err(), "{id:?}");
        }
        for id in ["Default", "c_abc-123", "i_xyz"] {
            validate_id(id).unwrap();
        }
    }

    #[test]
    fn rejects_alias_with_uppercase_or_slash() {
        for alias in ["", "Default", "a/b", "a.b"] {
            assert!(validate_alias(alias).is_err(), "{alias:?}");
        }
        validate_alias("default").unwrap();
        validate_alias("my_alias_1").unwrap();
    }

    #[test]
    fn rejects_alias_to_missing_collection() {
        let mut m = meta();
        m.aliases.insert("dangling".into(), "Missing".into());
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_unknown_metadata_version() {
        let mut m = meta();
        m.version = 2;
        assert!(m.validate().is_err());
    }
}
