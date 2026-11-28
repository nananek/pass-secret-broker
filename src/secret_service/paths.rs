use zbus::{ObjectPath, OwnedObjectPath};

use crate::{store::validate_id, Error, Result};

pub const BASE: &str = "/org/freedesktop/secrets";
pub const EMPTY_PATH: &str = "/";

pub fn collection(id: &str) -> Result<OwnedObjectPath> {
    validate_id(id)?;
    parse(&format!("{BASE}/collection/{id}"))
}

pub fn item(collection_id: &str, item_id: &str) -> Result<OwnedObjectPath> {
    validate_id(collection_id)?;
    validate_id(item_id)?;
    parse(&format!("{BASE}/collection/{collection_id}/{item_id}"))
}

pub fn alias(alias: &str) -> Result<OwnedObjectPath> {
    crate::store::validate_alias(alias)?;
    parse(&format!("{BASE}/aliases/{alias}"))
}

pub fn alias_item(alias: &str, item_id: &str) -> Result<OwnedObjectPath> {
    crate::store::validate_alias(alias)?;
    validate_id(item_id)?;
    parse(&format!("{BASE}/aliases/{alias}/{item_id}"))
}

pub fn session(id: &str) -> Result<OwnedObjectPath> {
    validate_id(id)?;
    parse(&format!("{BASE}/session/{id}"))
}

pub fn empty() -> OwnedObjectPath {
    ObjectPath::try_from(EMPTY_PATH)
        .expect("static root path is valid")
        .into()
}

pub fn parse(raw: &str) -> Result<OwnedObjectPath> {
    ObjectPath::try_from(raw.to_string())
        .map(Into::into)
        .map_err(|e| Error::Internal(format!("invalid object path: {e}")))
}
