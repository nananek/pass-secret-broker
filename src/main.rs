#![allow(clippy::result_large_err)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use pass_secret_broker::{
    broker, config::Config, paths::Paths, provider_cmd, provider_run, registry::Registry, Error,
    Result,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "pass-secret-broker",
    version,
    about = "Per-app Secret Service isolation for sandboxed desktop apps"
)]
struct Cli {
    /// Override the apps.toml path (also PASS_SECRET_BROKER_CONFIG).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Own org.freedesktop.secrets and forward calls to per-app providers.
    Serve,
    /// Record xdg-dbus-proxy's PID for a sandboxed app.
    Register {
        #[arg(long)]
        app: String,
        #[arg(long)]
        pid: u32,
    },
    /// Best-effort removal of a registry entry written by a wrapper.
    Unregister {
        #[arg(long)]
        pid: u32,
    },
    /// Run the internal Secret Service provider on the private bus.
    Provider {
        #[arg(long)]
        app: String,
        /// Store root. Default: ~/.password-store/secret-service/<app>.
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Start a private bus and a provider (systemd ExecStart).
    ProviderRun {
        #[arg(long)]
        app: String,
        /// Override the private bus socket path.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Stop this supervisor when its parent dies (tests/dev; systemd
        /// deployments omit it).
        #[arg(long)]
        die_with_parent: bool,
        /// Broker PID for tests. Production reads the owner of
        /// org.freedesktop.secrets from the session bus.
        #[arg(long)]
        broker_pid: Option<u32>,
        /// Provider command. Everything after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Validate apps.toml and print a short summary.
    Check,
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("cannot build tokio runtime");

    let code = match runtime.block_on(dispatch(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pass-secret-broker: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn dispatch(cli: Cli) -> Result<i32> {
    let mut paths = Paths::from_env()?;
    if let Some(config) = cli.config {
        paths.config_path = config;
    }

    match cli.command {
        Command::Serve => {
            let config = Config::load(&paths.config_path)?;
            broker::run(config, paths).await?;
            Ok(0)
        }
        Command::Provider { app, store } => {
            let store = match store {
                Some(path) => path,
                None => {
                    let home = std::env::var_os("HOME").ok_or_else(|| {
                        Error::Config("HOME is unset and --store was not provided".into())
                    })?;
                    PathBuf::from(home)
                        .join(".password-store/secret-service")
                        .join(&app)
                }
            };
            provider_cmd::run(app, store).await?;
            Ok(0)
        }
        Command::Register { app, pid } => {
            paths.ensure_runtime()?;
            let registry = Registry::new(paths.registry_dir)?;
            registry.register(pid, &app)?;
            Ok(0)
        }
        Command::Unregister { pid } => {
            let registry = Registry::new(paths.registry_dir)?;
            registry.unregister(pid)?;
            Ok(0)
        }
        Command::ProviderRun {
            app,
            socket,
            die_with_parent,
            broker_pid,
            command,
        } => provider_run::run(app, socket, command, die_with_parent, broker_pid).await,
        Command::Check => {
            let config = Config::load(&paths.config_path)?;
            println!(
                "{} app(s), {} direct rule(s), config {}",
                config.apps.len(),
                config.direct.len(),
                paths.config_path.display()
            );
            Ok(0)
        }
    }
}

// Keep the Error import used in the public signature of dispatch's helpers.
#[allow(dead_code)]
fn _error_type(_: Error) {}
