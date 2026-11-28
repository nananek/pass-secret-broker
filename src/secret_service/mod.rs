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

pub async fn run(app: String, store_path: PathBuf) -> Result<()> {
    validate_app_id(&app)?;
    let store = Arc::new(Store::open(store_path)?);
    let connection = Builder::session().build().await?;
    service::Service::init(store.clone(), &connection).await?;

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
