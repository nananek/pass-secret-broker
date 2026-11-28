use std::path::PathBuf;

use crate::{secret_service, Result};

pub async fn run(app: String, store: PathBuf) -> Result<()> {
    secret_service::run(app, store).await
}
