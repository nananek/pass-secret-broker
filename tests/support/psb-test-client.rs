//! Test client for the broker integration tests.
//!
//! It connects to the session bus from a process whose PID is (optionally)
//! registered in the broker registry, performs one call, and prints a single
//! machine-readable line.

#[cfg(feature = "test-support")]
mod imp {
    use std::{
        collections::HashMap,
        time::Duration,
    };

    use clap::{Parser, Subcommand};
    use futures_util::StreamExt;
    use pass_secret_broker::{paths::Paths, registry::Registry};
    use zbus::{
        message::{Flags, Message, Type},
        OwnedObjectPath,
        Connection, MatchRule, MessageStream, Variant,
    };

    #[derive(Debug, Parser)]
    struct Args {
        #[arg(long)]
        app: String,
        /// Register this process's PID for `--app` before calling.
        #[arg(long)]
        register: bool,
        /// After registering, replace the entry with a stale starttime.
        #[arg(long)]
        stale_registry: bool,
        /// After registering, replace the entry with a symlink.
        #[arg(long)]
        symlink_registry: bool,
        #[command(subcommand)]
        mode: Mode,
    }

    #[derive(Debug, Subcommand)]
    enum Mode {
        Echo {
            #[arg(long, default_value = "hello")]
            text: String,
        },
        Search,
        GetSecret {
            #[arg(long, default_value = "/item/nobody/1")]
            path: String,
        },
        Complex,
        EchoVariant,
        NoReply,
        /// Subscribe to Ping, register the caller, trigger Emit, then print
        /// every signal received for --listen-ms.
        WatchEmit {
            #[arg(long, default_value_t = 1200)]
            listen_ms: u64,
        },
        /// Register, then send a spoofed org.freedesktop.DBus.NameOwnerChanged
        /// for this connection before listening. The broker must ignore it.
        WatchSpoof {
            #[arg(long, default_value_t = 1200)]
            listen_ms: u64,
        },
    }

    pub fn main() {
        let args = Args::parse();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let code = match runtime.block_on(run(args)) {
            Ok(()) => 0,
            Err(e) => {
                println!("CLIENT_ERROR {e}");
                1
            }
        };
        std::process::exit(code);
    }

    async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
        if args.register {
            let paths = Paths::from_env()?;
            let registry = Registry::new(paths.registry_dir)?;
            let pid = std::process::id();
            registry.register(pid, &args.app)?;

            if args.stale_registry {
                let path = registry.dir().join(pid.to_string());
                std::fs::write(&path, format!("1 {}\n", args.app))?;
                std::fs::set_permissions(
                    &path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )?;
            }
            if args.symlink_registry {
                use std::os::unix::fs::{symlink, PermissionsExt};
                let target = registry.dir().join(format!("target-{pid}"));
                let starttime = pass_secret_broker::procfs::starttime(pid)?;
                std::fs::write(
                    &target,
                    format!("{starttime} {}\n", args.app),
                )?;
                std::fs::set_permissions(
                    &target,
                    std::fs::Permissions::from_mode(0o600),
                )?;
                let entry = registry.dir().join(pid.to_string());
                let _ = std::fs::remove_file(&entry);
                symlink(&target, &entry)?;
            }
        }

        let connection = Connection::session().await?;
        match args.mode {
            Mode::Echo { text } => {
                let reply = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/test",
                        Some("org.example.Test"),
                        "Echo",
                        &(text,),
                    )
                    .await;
                match reply {
                    Ok(msg) => {
                        let body: String = msg.body().deserialize()?;
                        println!("OK {body}");
                    }
                    Err(e) => print_error(e),
                }
            }
            Mode::EchoVariant => {
                let map: HashMap<String, Variant<'static>> =
                    HashMap::from([("key".to_string(), Variant::from("value"))]);
                let reply = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/test",
                        Some("org.example.Test"),
                        "EchoVariant",
                        &(Variant::from(map),),
                    )
                    .await;
                match reply {
                    Ok(msg) => {
                        let body: String = msg.body().deserialize()?;
                        println!("OK {body}");
                    }
                    Err(e) => print_error(e),
                }
            }
            Mode::Search => {
                let reply = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/org/freedesktop/secrets",
                        Some("org.freedesktop.Secret.Service"),
                        "SearchItems",
                        &(HashMap::<String, String>::new(),),
                    )
                    .await;
                match reply {
                    Ok(msg) => {
                        let (unlocked, locked): (
                            Vec<OwnedObjectPath>,
                            Vec<OwnedObjectPath>,
                        ) = msg.body().deserialize()?;
                        let all: Vec<String> = unlocked
                            .iter()
                            .chain(locked.iter())
                            .map(|p| p.to_string())
                            .collect();
                        println!("ITEMS {}", all.join(","));
                    }
                    Err(e) => print_error(e),
                }
            }
            Mode::GetSecret { path } => {
                let path = OwnedObjectPath::try_from(path.as_str())?;
                let session = OwnedObjectPath::try_from(
                    "/org/freedesktop/secrets/session/1",
                )?;
                let reply = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        path.as_str(),
                        Some("org.freedesktop.Secret.Item"),
                        "GetSecret",
                        &(session,),
                    )
                    .await;
                match reply {
                    Ok(msg) => {
                        let (_session, bytes, content_type, _): (
                            OwnedObjectPath,
                            Vec<u8>,
                            String,
                            Vec<u8>,
                        ) = msg.body().deserialize()?;
                        println!(
                            "SECRET {} {}",
                            content_type,
                            String::from_utf8_lossy(&bytes)
                        );
                    }
                    Err(e) => print_error(e),
                }
            }
            Mode::Complex => {
                let map =
                    HashMap::from([("k".to_string(), "v".to_string())]);
                let paths = vec![OwnedObjectPath::try_from("/test/path")?];
                let bytes = vec![0u8, 1, 2, 255];
                let reply = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/test",
                        Some("org.example.Test"),
                        "Complex",
                        &(map, paths, bytes),
                    )
                    .await;
                match reply {
                    Ok(msg) => {
                        let (map, paths, bytes): (
                            HashMap<String, String>,
                            Vec<OwnedObjectPath>,
                            Vec<u8>,
                        ) = msg.body().deserialize()?;
                        println!(
                            "COMPLEX {} {} {}",
                            map["k"],
                            paths[0],
                            bytes
                                .iter()
                                .map(u8::to_string)
                                .collect::<Vec<_>>()
                                .join(":")
                        );
                    }
                    Err(e) => print_error(e),
                }
            }
            Mode::NoReply => {
                let msg = Message::method_call("/test", "Echo")
                    .interface("org.example.Test")
                    .destination("org.freedesktop.secrets")
                    .with_flags(Flags::NO_REPLY_EXPECTED)
                    .build(&("ignored",))?;
                connection.send(&msg).await?;
                connection.flush().await?;
                tokio::time::sleep(Duration::from_millis(400)).await;
                println!("SENT");
            }
            Mode::WatchEmit { listen_ms } => {
                let rule = MatchRule::builder()
                    .msg_type(Type::Signal)
                    .interface("org.example.Test")
                    .member("Ping")
                    .build()?;
                let mut signals =
                    MessageStream::for_match_rule(rule, &connection, None)
                        .await?;

                // Register this connection as a caller before the provider
                // emits. These calls may fail for an unregistered client; the
                // signal outcome is what the test inspects.
                let _ = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/test",
                        Some("org.example.Test"),
                        "Echo",
                        &("watch",),
                    )
                    .await;
                let deadline = tokio::time::Instant::now()
                    + Duration::from_millis(listen_ms);
                loop {
                    let remaining = deadline
                        .saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(remaining, signals.next()).await {
                        Ok(Some(Ok(msg))) => {
                            if let Ok((payload,)) =
                                msg.body().deserialize::<(String,)>()
                            {
                                println!("SIGNAL {payload}");
                            }
                        }
                        Ok(Some(Err(_))) | Ok(None) => break,
                        Err(_) => break,
                    }
                }
            }
            Mode::WatchSpoof { listen_ms } => {
                let rule = MatchRule::builder()
                    .msg_type(Type::Signal)
                    .interface("org.example.Test")
                    .member("Ping")
                    .build()?;
                let mut signals =
                    MessageStream::for_match_rule(rule, &connection, None)
                        .await?;

                let _ = connection
                    .call_method(
                        Some("org.freedesktop.secrets"),
                        "/test",
                        Some("org.example.Test"),
                        "Echo",
                        &("spoof",),
                    )
                    .await;

                let own = connection
                    .unique_name()
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let spoof = Message::signal(
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameOwnerChanged",
                )
                .build(&(own.as_str(), "", ""))?;
                connection.send(&spoof).await?;
                connection.flush().await?;

                let deadline = tokio::time::Instant::now()
                    + Duration::from_millis(listen_ms);
                loop {
                    let remaining = deadline
                        .saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(remaining, signals.next()).await {
                        Ok(Some(Ok(msg))) => {
                            if let Ok((payload,)) =
                                msg.body().deserialize::<(String,)>()
                            {
                                println!("SIGNAL {payload}");
                            }
                        }
                        Ok(Some(Err(_))) | Ok(None) => break,
                        Err(_) => break,
                    }
                }
            }
        }
        Ok(())
    }

    fn print_error(e: zbus::Error) {
        match e {
            zbus::Error::MethodError(name, _detail, _) => {
                println!("ERROR {name}");
            }
            other => println!("ERROR {other}"),
        }
    }
}

#[cfg(feature = "test-support")]
fn main() {
    imp::main();
}

#[cfg(not(feature = "test-support"))]
fn main() {
    eprintln!("psb-test-client requires --features test-support");
    std::process::exit(2);
}
