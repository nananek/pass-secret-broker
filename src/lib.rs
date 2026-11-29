// Error values carry zbus errors and diagnostic context; they are never
// used on a per-message hot path.
#![allow(clippy::result_large_err)]

pub mod broker;
pub mod config;
pub mod forward;
pub mod identity;
pub mod paths;
pub mod procfs;
pub mod provider;
pub mod provider_cmd;
pub mod provider_run;
pub mod registry;
pub mod secret_service;
pub mod store;

use std::path::Path;

pub use config::Config;
pub use paths::Paths;

/// Errors that are safe to show to an operator. Never place secret material in
/// these messages.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("D-Bus error: {0}")]
    Zbus(#[from] zbus::Error),
    #[error("D-Bus error: {0}")]
    Fdo(#[from] zbus::fdo::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("invalid app id: {0}")]
    InvalidAppId(String),
    #[error("registry error: {0}")]
    Registry(String),
    #[error("process lookup failed: {0}")]
    Proc(String),
    #[error("provider error: {0}")]
    Provider(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("gpg error: {0}")]
    Gpg(String),
    #[error("store is locked: {0}")]
    Locked(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// App ids become file names, socket names and systemd instance names.
/// Keep the alphabet deliberately small so that no component can escape its
/// directory or be parsed as an option.
pub fn validate_app_id(id: &str) -> Result<()> {
    if id.is_empty() {
        return Err(Error::InvalidAppId("empty".into()));
    }
    if id.len() > 64 {
        return Err(Error::InvalidAppId("longer than 64 bytes".into()));
    }
    if id.contains("..") {
        return Err(Error::InvalidAppId("contains '..'".into()));
    }
    let first = id.as_bytes()[0];
    if !first.is_ascii_alphanumeric() {
        return Err(Error::InvalidAppId(
            "must start with an ASCII alphanumeric character".into(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidAppId(
            "only ASCII alphanumerics, '.', '_' and '-' are allowed".into(),
        ));
    }
    Ok(())
}

pub fn expand_tilde(path: &Path) -> std::path::PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let Some(rest) = raw.strip_prefix("~/") else {
        return path.to_path_buf();
    };
    match std::env::var_os("HOME") {
        Some(home) => Path::new(&home).join(rest),
        None => path.to_path_buf(),
    }
}
