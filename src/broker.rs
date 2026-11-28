use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};
use zbus::{
    connection::Builder,
    fdo,
    message::{Message, Type},
    names::UniqueName,
    Connection, MessageStream,
};

use crate::{
    config::Config,
    identity::{CallerResolver, ResolvedCaller},
    paths::Paths,
    provider::{ForwardError, Providers},
    registry::Registry,
    Error, Result,
};

/// Owns `org.freedesktop.secrets` and forwards each caller's messages to the
/// provider for the app that the caller was resolved to.
pub async fn run(config: Config, paths: Paths) -> Result<()> {
    paths.ensure_runtime()?;
    let config = Arc::new(config);

    let connection = Builder::session()
        .name("org.freedesktop.secrets")
        // Never hand the name to another connection and never steal it from
        // an existing owner. A broker that queued for the name would silently
        // run without serving; one that replaced the owner could be replaced
        // by any same-UID process.
        .allow_name_replacements(false)
        .replace_existing_names(false)
        .build()
        .await?;
    info!("owning org.freedesktop.secrets");

    let registry = Registry::new(paths.registry_dir.clone())?;
    let resolver = CallerResolver::new(&connection, config.clone(), registry).await?;
    let providers = Arc::new(Providers::new(
        config.clone(),
        paths.clone(),
        connection.clone(),
    ));

    spawn_name_owner_cleanup(&connection, providers.clone()).await?;

    let semaphore = Arc::new(Semaphore::new(config.limits.max_concurrent_calls));
    let mut stream = MessageStream::from(&connection);
    while let Some(item) = stream.next().await {
        let msg = match item {
            Ok(msg) => msg,
            Err(e) => {
                warn!("session bus stream ended: {e}");
                break;
            }
        };
        if msg.message_type() != Type::MethodCall {
            continue;
        }

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _ = reply(
                    &connection,
                    &msg,
                    fdo::Error::LimitsExceeded("broker is handling too many calls".into()),
                )
                .await;
                continue;
            }
        };

        let connection = connection.clone();
        let resolver = resolver.clone();
        let providers = providers.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_call(connection, resolver, providers, msg).await;
        });
    }

    info!("broker stopped");
    Ok(())
}

async fn handle_call(
    connection: Connection,
    resolver: CallerResolver,
    providers: Arc<Providers>,
    msg: Message,
) {
    let Some(sender) = msg.header().sender().cloned() else {
        debug!("dropping method call without a sender");
        return;
    };

    let header = msg.header();
    let method = header.member().map(|m| m.as_str()).unwrap_or("?");
    let path = header.path().map(|p| p.as_str()).unwrap_or("?");

    let resolved = match resolver.resolve(&sender).await {
        Some(resolved) => resolved,
        None => {
            info!(
                caller = %sender,
                method = %method,
                path = %path,
                "denying unregistered Secret Service caller"
            );
            let _ = reply(
                &connection,
                &msg,
                fdo::Error::AccessDenied(
                    "caller is not registered for a Secret Service app".into(),
                ),
            )
            .await;
            return;
        }
    };

    // Audit trail: record who called what, but never the message body. The
    // body carries labels, attributes and secrets.
    info!(
        app = %resolved.app,
        caller = %sender,
        pid = resolved.pid,
        method = %method,
        path = %path,
        "Secret Service call"
    );

    let app = resolved.app;

    let provider = match providers.get(&app).await {
        Ok(provider) => provider,
        Err(e) => {
            warn!("provider for '{app}' is unavailable: {e}");
            let _ = reply(
                &connection,
                &msg,
                fdo::Error::ServiceUnknown(format!("secret provider for '{app}' is unavailable")),
            )
            .await;
            return;
        }
    };

    match provider.forward(&msg).await {
        Ok(()) => {}
        Err(ForwardError::Busy) => {
            let _ = reply(
                &connection,
                &msg,
                fdo::Error::LimitsExceeded(
                    "too many pending Secret Service calls for this app".into(),
                ),
            )
            .await;
        }
        Err(ForwardError::Build(e)) => {
            warn!("cannot forward call for '{app}': {e}");
            let _ = reply(
                &connection,
                &msg,
                fdo::Error::Failed("broker could not forward the call".into()),
            )
            .await;
        }
        Err(ForwardError::Send(first)) => {
            warn!("sending to provider for '{app}' failed: {first}");
            providers.invalidate(&app, &provider).await;

            // One retry: the provider may have been restarted while the
            // broker was idle. A second failure is reported to the caller.
            let retried = match providers.get(&app).await {
                Ok(provider) => provider.forward(&msg).await,
                Err(e) => {
                    warn!("restarting provider for '{app}' failed: {e}");
                    Err(ForwardError::Send(e))
                }
            };
            match retried {
                Ok(()) => {}
                Err(_) => {
                    let _ = reply(
                        &connection,
                        &msg,
                        fdo::Error::Failed(format!("secret provider for '{app}' is unavailable")),
                    )
                    .await;
                }
            }
        }
    }
}

async fn reply(connection: &Connection, call: &Message, error: fdo::Error) -> Result<()> {
    if call
        .header()
        .primary()
        .flags()
        .contains(zbus::message::Flags::NO_REPLY_EXPECTED)
    {
        return Ok(());
    }
    connection
        .reply_dbus_error(&call.header(), error)
        .await
        .map_err(Error::from)
}

async fn spawn_name_owner_cleanup(
    connection: &Connection,
    providers: Arc<Providers>,
) -> Result<()> {
    let rule = zbus::MatchRule::builder()
        .msg_type(Type::Signal)
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .build()?;
    let mut stream = MessageStream::for_match_rule(rule, connection, None).await?;

    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let msg = match item {
                Ok(msg) => msg,
                Err(_) => break,
            };
            if msg.header().sender().map(|sender| sender.as_str()) != Some("org.freedesktop.DBus") {
                // Any peer can emit a signal with this interface/member. Only
                // the bus daemon's NameOwnerChanged may affect broker state.
                continue;
            }
            let Ok((name, _old, new)) = msg.body().deserialize::<(String, String, String)>() else {
                continue;
            };
            if new.is_empty() && name.starts_with(':') {
                providers.forget_caller(&name).await;
            }
        }
    });
    Ok(())
}

/// Kept for tests and for future logging without exposing the resolver.
pub async fn resolve_name<'a>(
    resolver: &CallerResolver,
    sender: &'a UniqueName<'a>,
) -> Option<ResolvedCaller> {
    resolver.resolve(sender).await
}
