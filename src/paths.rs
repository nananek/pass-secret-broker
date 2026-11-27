use std::{
    env,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use crate::{Error, Result};

/// Filesystem layout from ADR-001.
///
/// `PASS_SECRET_BROKER_RUNTIME_DIR` and `PASS_SECRET_BROKER_CONFIG` exist so
/// that each test run (and each unprivileged developer) can use an isolated
/// instance. In production the defaults apply.
#[derive(Debug, Clone)]
pub struct Paths {
    pub runtime_dir: PathBuf,
    pub registry_dir: PathBuf,
    pub config_path: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self> {
        let runtime_dir = match env::var_os("PASS_SECRET_BROKER_RUNTIME_DIR") {
            Some(value) => PathBuf::from(value),
            None => {
                let base = env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| {
                    Error::Config("XDG_RUNTIME_DIR is not set".into())
                })?;
                PathBuf::from(base).join("pass-secret-broker")
            }
        };

        let config_path = match env::var_os("PASS_SECRET_BROKER_CONFIG") {
            Some(value) => PathBuf::from(value),
            None => {
                let base = match env::var_os("XDG_CONFIG_HOME") {
                    Some(value) => PathBuf::from(value),
                    None => {
                        let home = env::var_os("HOME").ok_or_else(|| {
                            Error::Config(
                                "HOME and XDG_CONFIG_HOME are both unset".into(),
                            )
                        })?;
                        PathBuf::from(home).join(".config")
                    }
                };
                base.join("pass-secret-broker").join("apps.toml")
            }
        };

        let paths = Self {
            registry_dir: runtime_dir.join("registry"),
            runtime_dir,
            config_path,
        };
        paths.validate()?;
        Ok(paths)
    }

    fn validate(&self) -> Result<()> {
        if !self.runtime_dir.is_absolute() {
            return Err(Error::Config(format!(
                "runtime dir must be absolute: {}",
                self.runtime_dir.display()
            )));
        }
        Ok(())
    }

    /// Creates the runtime and registry directories with 0700 and verifies
    /// that they are real directories owned by this user. A sandbox never
    /// sees this directory; it is bind-mounted out.
    pub fn ensure_runtime(&self) -> Result<()> {
        ensure_private_dir(&self.runtime_dir)?;
        ensure_private_dir(&self.registry_dir)?;
        Ok(())
    }

    pub fn socket_path(&self, app: &str) -> PathBuf {
        self.runtime_dir.join(format!("{app}.bus"))
    }

    pub fn bus_config_path(&self, app: &str) -> PathBuf {
        self.runtime_dir.join(format!("{app}.bus.conf"))
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(Error::Config(format!(
                    "{} exists but is not a real directory",
                    path.display()
                )));
            }
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(Error::Config(format!(
                    "{} is not owned by this user",
                    path.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| {
                        Error::Config(format!(
                            "cannot tighten permissions on {}: {e}",
                            path.display()
                        ))
                    })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_is_inside_runtime_dir() {
        let paths = Paths {
            runtime_dir: PathBuf::from("/run/user/1000/pass-secret-broker"),
            registry_dir: PathBuf::from("/run/user/1000/pass-secret-broker/registry"),
            config_path: PathBuf::from("/home/u/.config/pass-secret-broker/apps.toml"),
        };
        assert_eq!(
            paths.socket_path("joplin"),
            PathBuf::from("/run/user/1000/pass-secret-broker/joplin.bus")
        );
    }
}
