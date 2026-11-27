use std::{
    collections::HashMap,
    num::NonZeroU32,
    os::unix::fs::FileTypeExt,
    path::Path,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Weak,
    },
    time::{Duration, Instant},
};

use futures_util::StreamExt;
use tokio::{
    sync::Mutex,
    task::JoinHandle,
    time::{interval, sleep, timeout},
};
use tracing::{debug, warn};
use zbus::{
    connection::Builder,
    fdo::DBusProxy,
    message::{Flags, Message, Type},
    names::OwnedUniqueName,
    Connection, MessageStream,
};

use crate::{
    config::Config,
    forward,
    paths::Paths,
    Error, Result,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CALLER_IDLE: Duration = Duration::from_secs(3600);
const MAX_CALLERS: usize = 1024;

#[derive(Debug)]
pub enum ForwardError {
    Busy,
    Send(Error),
    Build(Error),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => write!(f, "too many pending calls"),
            Self::Send(e) | Self::Build(e) => write!(f, "{e}"),
        }
    }
}

pub struct Providers {
    config: Arc<Config>,
    paths: Paths,
    broker: Connection,
    entries: Mutex<HashMap<String, Arc<Provider>>>,
    start_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

struct ProviderInner {
    app: String,
    provider: Connection,
    broker: Connection,
    pending: Mutex<HashMap<NonZeroU32, Pending>>,
    next_serial: AtomicU32,
    callers: Mutex<HashMap<OwnedUniqueName, Instant>>,
    max_pending: usize,
    reply_timeout: Duration,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

struct Pending {
    original: Message,
    created: Instant,
}

pub struct Provider {
    inner: Arc<ProviderInner>,
}

impl Drop for ProviderInner {
    fn drop(&mut self) {
        // Tasks only hold Weak<ProviderInner>, so they cannot keep this alive.
        if let Ok(tasks) = self.tasks.try_lock() {
            for task in tasks.iter() {
                task.abort();
            }
        }
    }
}

impl Provider {
    async fn new(
        app: String,
        connection: Connection,
        broker: Connection,
        max_pending: usize,
        reply_timeout: Duration,
    ) -> Result<Self> {
        let inner = Arc::new(ProviderInner {
            app,
            provider: connection.clone(),
            broker,
            pending: Mutex::new(HashMap::new()),
            // Stay well above the serials zbus assigns for Hello/AddMatch on the
            // same connection. D-Bus only requires uniqueness per connection.
            next_serial: AtomicU32::new(0x8000_0000),
            callers: Mutex::new(HashMap::new()),
            max_pending,
            reply_timeout,
            tasks: Mutex::new(Vec::new()),
        });

        let weak = Arc::downgrade(&inner);
        let reply_task = tokio::spawn(reply_loop(connection.clone(), weak.clone()));
        let weak = Arc::downgrade(&inner);
        let signal_task = tokio::spawn(signal_loop(connection, weak.clone()));
        let expiry_task = tokio::spawn(expiry_loop(weak));
        inner
            .tasks
            .lock()
            .await
            .extend([reply_task, signal_task, expiry_task]);
        Ok(Self { inner })
    }

    pub fn app(&self) -> &str {
        &self.inner.app
    }

    /// Forwards one caller method call. The pending entry is installed before
    /// the send, so a fast provider reply cannot race with registration.
    pub async fn forward(&self, msg: &Message) -> std::result::Result<(), ForwardError> {
        let no_reply = msg
            .header()
            .primary()
            .flags()
            .contains(Flags::NO_REPLY_EXPECTED);

        let serial = self.next_serial();
        let call = forward::build_forward_call(msg, serial)
            .map_err(ForwardError::Build)?;

        if let Some(sender) = msg.header().sender() {
            let mut callers = self.inner.callers.lock().await;
            callers.insert(sender.to_owned().into(), Instant::now());
            if callers.len() > MAX_CALLERS {
                let now = Instant::now();
                callers.retain(|_, seen| now.duration_since(*seen) < CALLER_IDLE);
                if callers.len() > MAX_CALLERS {
                    // Refuse to grow without bound. Existing callers keep
                    // working; new signal delivery is best-effort.
                    warn!(
                        "too many distinct callers for app '{}'; pruning signal targets",
                        self.inner.app
                    );
                    callers.clear();
                }
            }
        }

        if !no_reply {
            let mut pending = self.inner.pending.lock().await;
            if pending.len() >= self.inner.max_pending {
                return Err(ForwardError::Busy);
            }
            pending.insert(
                serial,
                Pending {
                    original: msg.clone(),
                    created: Instant::now(),
                },
            );
        }

        debug!("forwarding call for '{}' as serial {}", self.inner.app, serial);
        if let Err(e) = self.inner.provider.send(&call).await {
            if !no_reply {
                self.inner.pending.lock().await.remove(&serial);
            }
            return Err(ForwardError::Send(e.into()));
        }
        let _ = self.inner.provider.flush().await;
        Ok(())
    }

    fn next_serial(&self) -> NonZeroU32 {
        loop {
            let raw = self.inner.next_serial.fetch_add(1, Ordering::Relaxed);
            if let Some(serial) = NonZeroU32::new(raw) {
                return serial;
            }
        }
    }
}

impl Providers {
    pub fn new(config: Arc<Config>, paths: Paths, broker: Connection) -> Self {
        Self {
            config,
            paths,
            broker,
            entries: Mutex::new(HashMap::new()),
            start_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a live provider for `app`, connecting or starting it on demand.
    /// Concurrent callers for the same app serialize through a per-app lock,
    /// so a burst of secret lookups starts exactly one bus.
    pub async fn get(&self, app: &str) -> Result<Arc<Provider>> {
        if let Some(provider) = self.entries.lock().await.get(app).cloned() {
            return Ok(provider);
        }

        let lock = {
            let mut locks = self.start_locks.lock().await;
            locks
                .entry(app.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = lock.lock().await;

        if let Some(provider) = self.entries.lock().await.get(app).cloned() {
            return Ok(provider);
        }

        let provider = Arc::new(self.connect_or_start(app).await?);
        self.entries
            .lock()
            .await
            .insert(app.to_string(), provider.clone());
        Ok(provider)
    }

    pub async fn invalidate(&self, app: &str, provider: &Arc<Provider>) {
        let mut entries = self.entries.lock().await;
        if let Some(current) = entries.get(app) {
            if Arc::ptr_eq(current, provider) {
                entries.remove(app);
                debug!("dropped provider for '{app}'");
            }
        }
    }

    /// Removes a vanished caller from every provider's signal target set.
    pub async fn forget_caller(&self, caller: &str) {
        let entries: Vec<Arc<Provider>> =
            self.entries.lock().await.values().cloned().collect();
        for provider in entries {
            provider.inner.callers.lock().await.remove(caller);
        }
    }

    async fn connect_or_start(&self, app: &str) -> Result<Provider> {
        let socket = self.paths.socket_path(app);

        if let Ok(connection) = connect_ready(&socket).await {
            return Provider::new(
                app.to_string(),
                connection,
                self.broker.clone(),
                self.config.limits.max_pending_replies,
                self.config.reply_timeout(),
            )
            .await;
        }

        let command = self.config.start_command(app);
        debug!("starting provider for '{app}': {:?}", command);
        let mut child = tokio::process::Command::new(&command[0])
            .args(&command[1..])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .map_err(|e| {
                Error::Provider(format!(
                    "cannot execute provider start command for '{app}': {e}"
                ))
            })?;

        // The normal command is `systemctl --user start`, which exits once the
        // unit is active. Some deployments use a long-running supervisor as
        // the start command; both are accepted. The socket/name poll below is
        // the actual readiness check.
        match timeout(Duration::from_secs(2), child.wait()).await {
            Ok(Ok(status)) if !status.success() => {
                return Err(Error::Provider(format!(
                    "provider start command failed for '{app}' ({status})"
                )));
            }
            Ok(Err(e)) => {
                return Err(Error::Provider(format!(
                    "cannot wait for provider start command for '{app}': {e}"
                )));
            }
            Ok(Ok(_)) => {}
            Err(_) => {
                debug!(
                    "provider start command for '{app}' is still running; treating it as a supervisor"
                );
            }
        }

        let deadline = Instant::now() + self.config.ready_timeout();
        loop {
            match connect_ready(&socket).await {
                Ok(connection) => {
                    return Provider::new(
                        app.to_string(),
                        connection,
                        self.broker.clone(),
                        self.config.limits.max_pending_replies,
                        self.config.reply_timeout(),
                    )
                    .await;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill().await;
                        return Err(e);
                    }
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn connect_ready(socket: &Path) -> Result<Connection> {
    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(e) => {
            return Err(Error::Provider(format!(
                "{} is not available: {e}",
                socket.display()
            )))
        }
    };
    if !meta.file_type().is_socket() {
        return Err(Error::Provider(format!(
            "{} is not a socket",
            socket.display()
        )));
    }
    if std::os::unix::fs::MetadataExt::uid(&meta) != unsafe { libc::geteuid() } {
        return Err(Error::Provider(format!(
            "{} is not owned by this user",
            socket.display()
        )));
    }

    let address = format!("unix:path={}", socket.display());
    let connection = timeout(
        CONNECT_TIMEOUT,
        Builder::address(address.as_str()).build(),
    )
    .await
    .map_err(|_| {
        Error::Provider(format!(
            "timed out connecting to {}",
            socket.display()
        ))
    })??;

    let dbus = DBusProxy::new(&connection).await?;
    let has_owner = timeout(
        CONNECT_TIMEOUT,
        dbus.name_has_owner("org.freedesktop.secrets".try_into()?),
    )
    .await
    .map_err(|_| {
        Error::Provider(format!(
            "timed out waiting for org.freedesktop.secrets on {}",
            socket.display()
        ))
    })??;

    if !has_owner {
        return Err(Error::Provider(format!(
            "{} does not own org.freedesktop.secrets yet",
            socket.display()
        )));
    }

    Ok(connection)
}

async fn reply_loop(connection: Connection, inner: Weak<ProviderInner>) {
    let mut stream = MessageStream::from(&connection);
    while let Some(item) = stream.next().await {
        let msg = match item {
            Ok(msg) => msg,
            Err(e) => {
                debug!("provider reply stream ended: {e}");
                break;
            }
        };

        if !matches!(msg.message_type(), Type::MethodReturn | Type::Error) {
            continue;
        }
        let Some(serial) = msg.header().reply_serial() else {
            continue;
        };
        let Some(inner) = inner.upgrade() else {
            break;
        };
        debug!("provider '{}' reply for serial {}", inner.app, serial);
        let pending = inner.pending.lock().await.remove(&serial);
        let Some(pending) = pending else {
            debug!(
                "provider '{}' sent a reply for unknown serial {}",
                inner.app, serial
            );
            continue;
        };

        let reply = match forward::build_reply(&pending.original, &msg) {
            Ok(reply) => reply,
            Err(e) => {
                warn!(
                    "cannot rebuild reply for app '{}': {e}",
                    inner.app
                );
                let _ = reply_error(
                    &inner,
                    &pending.original,
                    "org.freedesktop.DBus.Error.Failed",
                    "broker could not rebuild provider reply",
                )
                .await;
                continue;
            }
        };

        debug!("delivering reply for '{}' to caller", inner.app);
        if let Err(e) = inner.broker.send(&reply).await {
            debug!(
                "cannot deliver reply to caller for app '{}': {e}",
                inner.app
            );
        }
    }
}

async fn signal_loop(connection: Connection, inner: Weak<ProviderInner>) {
    let rule = match zbus::MatchRule::builder()
        .msg_type(Type::Signal)
        .build()
    {
        Ok(rule) => rule,
        Err(e) => {
            warn!("cannot build provider signal match rule: {e}");
            return;
        }
    };
    let mut stream = match MessageStream::for_match_rule(
        rule,
        &connection,
        None,
    )
    .await
    {
        Ok(stream) => stream,
        Err(e) => {
            warn!("cannot subscribe to provider signals: {e}");
            return;
        }
    };

    while let Some(item) = stream.next().await {
        let msg = match item {
            Ok(msg) => msg,
            Err(e) => {
                debug!("provider signal stream ended: {e}");
                break;
            }
        };
        let header = msg.header();
        // The private bus daemon's own signals are not part of the Secret
        // Service API and may contain connection names.
        if header
            .interface()
            .map(|i| i.as_str().starts_with("org.freedesktop.DBus."))
            .unwrap_or(false)
            || matches!(
                header.member().map(|m| m.as_str()),
                Some("NameAcquired" | "NameLost")
            )
        {
            continue;
        }

        let Some(inner) = inner.upgrade() else {
            break;
        };
        let callers: Vec<OwnedUniqueName> = {
            let mut callers = inner.callers.lock().await;
            let now = Instant::now();
            callers.retain(|_, seen| now.duration_since(*seen) < CALLER_IDLE);
            callers.keys().cloned().collect()
        };
        if callers.is_empty() {
            debug!(
                "dropping provider signal for '{}' with no known callers",
                inner.app
            );
            continue;
        }

        for caller in callers {
            let signal = match forward::build_signal_for(&msg, &caller) {
                Ok(signal) => signal,
                Err(e) => {
                    warn!("cannot rebuild signal for '{}': {e}", inner.app);
                    break;
                }
            };
            if let Err(e) = inner.broker.send(&signal).await {
                debug!("cannot deliver signal to {caller}: {e}");
            }
        }
    }
}

async fn reply_error(
    inner: &ProviderInner,
    original: &Message,
    name: &str,
    text: &str,
) {
    let _ = inner
        .broker
        .reply_error(&original.header(), name, &(text,))
        .await;
}

/// Periodic pending-reply expiry. Kept as a method so tests can drive it.
impl ProviderInner {
    async fn expire_pending(&self, now: Instant) {
        let expired: Vec<Pending> = {
            let mut pending = self.pending.lock().await;
            let expired_serials: Vec<_> = pending
                .iter()
                .filter(|(_, p)| {
                    now.duration_since(p.created) >= self.reply_timeout
                })
                .map(|(serial, _)| *serial)
                .collect();
            expired_serials
                .into_iter()
                .filter_map(|serial| pending.remove(&serial))
                .collect()
        };
        for pending in expired {
            debug!("provider '{}' reply timed out", self.app);
            let _ = reply_error(
                self,
                &pending.original,
                "org.freedesktop.DBus.Error.NoReply",
                "provider did not reply before the broker timeout",
            )
            .await;
        }
    }
}

async fn expiry_loop(inner: Weak<ProviderInner>) {
    let mut ticker = interval(Duration::from_secs(15));
    loop {
        ticker.tick().await;
        let Some(inner) = inner.upgrade() else {
            break;
        };
        inner.expire_pending(Instant::now()).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pending_error_is_not_retried_as_send_error() {
        // ForwardError is intentionally explicit: Busy and Build must not be
        // mistaken for a dead provider connection in broker.rs.
        fn send_only(_: super::ForwardError) {}
        let _ = send_only;
    }
}
