pub mod auth;
pub mod objects;
pub mod paths;
pub mod service;
pub mod session;
pub mod transfer;

use std::{path::PathBuf, sync::Arc};

use tracing::info;
use zbus::{connection::Builder, fdo::RequestNameFlags, names::WellKnownName};

use crate::{store::Store, validate_app_id, Error, Result};

pub const WELL_KNOWN_NAME: &str = "org.freedesktop.secrets";
pub const PRIVATE_BUS_ENV: &str = "PASS_SECRET_BROKER_BUS_ADDRESS";
pub const BROKER_PID_ENV: &str = "PASS_SECRET_BROKER_BROKER_PID";

/// Secret Service has its own error domain. In particular `IsLocked` tells a
/// client that the item exists but its key still needs the PGP card PIN;
/// returning a generic failure makes clients silently fall back to an empty
/// password.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
pub enum SecretError {
    #[zbus(error)]
    ZBus(zbus::Error),
    IsLocked(String),
}

impl From<zbus::fdo::Error> for SecretError {
    fn from(error: zbus::fdo::Error) -> Self {
        Self::ZBus(error.into())
    }
}

pub fn map_secret_store_error(error: Error) -> SecretError {
    match error {
        Error::Locked(message) => SecretError::IsLocked(message),
        other => SecretError::ZBus(session::map_store_error(other).into()),
    }
}

pub async fn run(app: String, store_path: PathBuf) -> Result<()> {
    validate_app_id(&app)?;
    let store = Arc::new(Store::open(store_path)?);
    // provider-run keeps DBUS_SESSION_BUS_ADDRESS on the real session bus so
    // that pinentry can reach the desktop. The private bus is explicit.
    let connection = match std::env::var(PRIVATE_BUS_ENV) {
        Ok(address) => Builder::address(address.as_str()).build().await?,
        Err(_) => Builder::session().build().await?,
    };
    let broker_pid = std::env::var(BROKER_PID_ENV)
        .map_err(|_| Error::Config(format!("{BROKER_PID_ENV} is not set")))?
        .parse::<u32>()
        .map_err(|_| Error::Config(format!("{BROKER_PID_ENV} is not a valid pid")))?;
    let auth = Arc::new(auth::BrokerAuth::new(&connection, broker_pid).await?);
    service::Service::init(store.clone(), auth, &connection).await?;

    let name = WellKnownName::try_from(WELL_KNOWN_NAME)
        .map_err(|e| Error::Internal(format!("invalid service name: {e}")))?;
    connection
        .request_name_with_flags(name, RequestNameFlags::DO_NOT_QUEUE)
        .await?;
    info!(
        "internal provider for '{}' owns {} on {}",
        app,
        WELL_KNOWN_NAME,
        connection.unique_name().map(|n| n.as_str()).unwrap_or("?")
    );

    std::future::pending::<()>().await;
    Ok(())
}
