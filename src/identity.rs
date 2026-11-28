use std::sync::Arc;

use tracing::{debug, warn};
use zbus::{
    fdo::DBusProxy,
    names::{BusName, UniqueName},
    Connection,
};

use crate::{config::Config, procfs, registry::Registry, Result};

/// A resolved Secret Service caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCaller {
    pub app: String,
    pub pid: u32,
}

/// Resolves a D-Bus sender to a configured app id.
///
/// Order is fixed by ADR-006 and ADR-009:
///   1. registry entry for the sender's process (sandbox wrapper), else
///   2. `[[direct]]` executable allowlist (unsandboxed desktop apps),
///   3. otherwise deny.
///
/// A present-but-invalid registry entry is a deny, not a fallback: a wrapper
/// that wrote a bad entry must be fixed, and silently falling back to the exe
/// rule would make the sandbox path weaker than the unsandboxed one.
#[derive(Clone)]
pub struct CallerResolver {
    config: Arc<Config>,
    registry: Registry,
    dbus: DBusProxy<'static>,
}

impl CallerResolver {
    pub async fn new(
        connection: &Connection,
        config: Arc<Config>,
        registry: Registry,
    ) -> Result<Self> {
        let dbus = DBusProxy::new(connection).await?;
        Ok(Self {
            config,
            registry,
            dbus,
        })
    }

    /// Returns the app id and caller PID, or `None` for any fail-closed
    /// denial. Internal failures are logged and also become `None`, so a
    /// broker bug cannot turn into an allow.
    pub async fn resolve(&self, sender: &UniqueName<'_>) -> Option<ResolvedCaller> {
        let bus_name = match BusName::try_from(sender.as_str()) {
            Ok(name) => name.to_owned(),
            Err(e) => {
                warn!("cannot construct bus name for {sender}: {e}");
                return None;
            }
        };

        let pid = match self.dbus.get_connection_unix_process_id(bus_name).await {
            Ok(pid) => pid,
            Err(e) => {
                warn!("GetConnectionUnixProcessID failed for {sender}: {e}");
                return None;
            }
        };

        if pid == 0 {
            warn!("caller {sender} reported pid 0");
            return None;
        }

        match self.registry.lookup(pid) {
            Ok(Some(entry)) => {
                if !self.config.allows_app(&entry.app) {
                    warn!(
                        "registry maps pid {pid} to app '{}' which is not configured",
                        entry.app
                    );
                    return None;
                }
                debug!("pid {pid} resolved via registry to '{}'", entry.app);
                return Some(ResolvedCaller {
                    app: entry.app,
                    pid,
                });
            }
            Ok(None) => {}
            Err(e) => {
                // Do not fall through to the exe allowlist.
                warn!("registry lookup failed for pid {pid}: {e}");
                return None;
            }
        }

        let (exe, source) = match procfs::executable_path_checked(pid) {
            Ok(resolved) => resolved,
            Err(e) => {
                debug!("cannot resolve executable for pid {pid}: {e}");
                return None;
            }
        };
        if source == procfs::ExeSource::Cmdline {
            // The path came from argv[0], which the same UID can set. Do not
            // log it: it is not a trusted filesystem path.
            debug!("pid {pid} is using the /proc/<pid>/cmdline fallback");
        }

        match self.config.direct_app_for_exe(&exe) {
            Some(app) => {
                if source == procfs::ExeSource::Exe {
                    debug!("pid {pid} resolved via exe {} to '{app}'", exe.display());
                } else {
                    debug!("pid {pid} resolved via cmdline fallback to '{app}'");
                }
                Some(ResolvedCaller {
                    app: app.to_string(),
                    pid,
                })
            }
            None => {
                if source == procfs::ExeSource::Exe {
                    debug!(
                        "pid {pid} ({}) is not registered and has no direct rule",
                        exe.display()
                    );
                } else {
                    debug!(
                        "pid {pid} is not registered and its cmdline fallback has no direct rule"
                    );
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn direct_rule_matches_only_exact_path() {
        let cfg = Config::parse(
            r#"
            [apps.thunar]
            [[direct]]
            exe = "/usr/bin/thunar"
            app = "thunar"
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.direct_app_for_exe(&PathBuf::from("/usr/bin/thunar")),
            Some("thunar")
        );
        assert_eq!(
            cfg.direct_app_for_exe(&PathBuf::from("/usr/bin/thunar-evil")),
            None
        );
        assert_eq!(cfg.direct_app_for_exe(&PathBuf::from("/tmp/thunar")), None);
    }
}
