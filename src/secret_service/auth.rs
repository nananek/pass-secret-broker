use std::{collections::HashMap, sync::Arc};

use tokio::sync::Mutex;
use zbus::{
    fdo::{self, DBusProxy},
    message::Header,
    names::{BusName, OwnedUniqueName},
    Connection,
};

use crate::{procfs, Error, Result};

/// Identifies the broker on the private provider bus.
///
/// The private bus socket may be reachable by a same-UID process (for example
/// when a sandbox exposes `$XDG_RUNTIME_DIR`). A path or UID check cannot
/// distinguish that process from the broker. The broker is the current owner
/// of `org.freedesktop.secrets` on the **session** bus, so provider-run reads
/// that owner's PID from the session bus and the provider accepts only calls
/// whose private-bus sender has the same PID and starttime.
#[derive(Debug)]
pub struct BrokerAuth {
    expected_pid: u32,
    expected_starttime: u64,
    dbus: DBusProxy<'static>,
    cache: Mutex<HashMap<OwnedUniqueName, u32>>,
}

impl BrokerAuth {
    pub async fn new(connection: &Connection, expected_pid: u32) -> Result<Self> {
        if expected_pid == 0 {
            return Err(Error::Provider(
                "broker pid must be greater than zero".into(),
            ));
        }
        let expected_starttime = procfs::starttime(expected_pid)
            .map_err(|e| Error::Provider(format!("cannot read broker starttime: {e}")))?;
        let dbus = DBusProxy::new(connection).await?;
        Ok(Self {
            expected_pid,
            expected_starttime,
            dbus,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Accepts only the broker connection. `None` is allowed for property
    /// getters invoked internally (for example from `PropertiesChanged`).
    pub async fn authorize(&self, header: Option<&Header<'_>>) -> fdo::Result<()> {
        let Some(header) = header else {
            return Ok(());
        };
        let Some(sender) = header.sender() else {
            return Err(fdo::Error::AccessDenied(
                "caller has no unique bus name".into(),
            ));
        };
        let sender = OwnedUniqueName::from(sender.clone());

        let cached = { self.cache.lock().await.get(&sender).copied() };
        let pid = match cached {
            Some(pid) => pid,
            None => {
                let name = BusName::try_from(sender.as_str())
                    .map_err(|_| fdo::Error::AccessDenied("invalid caller name".into()))?;
                let pid = self
                    .dbus
                    .get_connection_unix_process_id(name)
                    .await
                    .map_err(|_| {
                        fdo::Error::AccessDenied("cannot authenticate the caller".into())
                    })?;
                // Cache only the broker. A direct client can create many
                // connections; keeping their names would grow this map
                // without bound.
                if pid == self.expected_pid {
                    self.cache.lock().await.insert(sender, pid);
                }
                pid
            }
        };

        if pid != self.expected_pid {
            return Err(fdo::Error::AccessDenied(
                "caller is not the secret broker".into(),
            ));
        }
        // A recycled PID must not inherit the broker identity.
        if !matches!(procfs::starttime(pid), Ok(start) if start == self.expected_starttime) {
            return Err(fdo::Error::AccessDenied(
                "caller is not the current secret broker".into(),
            ));
        }
        Ok(())
    }
}

pub type SharedBrokerAuth = Arc<BrokerAuth>;
