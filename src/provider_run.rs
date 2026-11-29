use std::{
    io::Write,
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::{
    net::UnixStream,
    process::{Child, Command},
    time::{sleep, timeout},
};
use tracing::{debug, info, warn};
use zbus::{fdo::DBusProxy, names::BusName};

use crate::{
    paths::Paths,
    secret_service::{BROKER_PID_ENV, WELL_KNOWN_NAME},
    validate_app_id, Error, Result,
};

const BUS_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Starts a private dbus-daemon and a provider command, then supervises both.
///
/// This is the `ExecStart` of `pass-secret-provider@.service`. It deliberately
/// does not use shell expansion: the app id is validated and `command` is an
/// argv vector.
pub async fn run(
    app: String,
    socket: Option<PathBuf>,
    command: Vec<String>,
    die_with_parent: bool,
    broker_pid: Option<u32>,
) -> Result<i32> {
    validate_app_id(&app)?;
    if die_with_parent {
        install_parent_death_signal()?;
    }
    if command.is_empty() {
        return Err(Error::Config(
            "provider-run requires a command after '--'".into(),
        ));
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| Error::Internal(format!("cannot install SIGTERM handler: {e}")))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| Error::Internal(format!("cannot install SIGINT handler: {e}")))?;

    let paths = Paths::from_env()?;
    paths.ensure_runtime()?;
    let socket = socket.unwrap_or_else(|| paths.socket_path(&app));
    if socket.as_os_str().len() > 100 {
        return Err(Error::Config(format!(
            "private bus socket path is too long for D-Bus: {}",
            socket.display()
        )));
    }

    remove_stale_socket(&socket).await?;

    let config_path = paths.bus_config_path(&app);
    write_bus_config(&config_path, &socket)?;

    let mut daemon = Command::new("dbus-daemon")
        .arg("--config-file")
        .arg(&config_path)
        .arg("--nofork")
        .arg("--nopidfile")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| Error::Provider(format!("cannot start dbus-daemon: {e}")))?;

    if let Err(e) = wait_for_bus(&socket, &mut daemon).await {
        let _ = daemon.kill().await;
        cleanup(&socket, &config_path);
        return Err(e);
    }
    info!("private bus for '{app}' is ready at {}", socket.display());

    let broker_pid = match broker_pid {
        Some(pid) if pid > 0 => pid,
        Some(_) => {
            let _ = daemon.kill().await;
            cleanup(&socket, &config_path);
            return Err(Error::Config(
                "--broker-pid must be greater than zero".into(),
            ));
        }
        None => match session_broker_pid().await {
            Ok(pid) => pid,
            Err(e) => {
                let _ = daemon.kill().await;
                cleanup(&socket, &config_path);
                return Err(e);
            }
        },
    };

    let address = format!("unix:path={}", socket.display());
    let mut child = match Command::new(&command[0])
        .args(&command[1..])
        // Do not overwrite DBUS_SESSION_BUS_ADDRESS: gpg starts pinentry as a
        // child, and pinentry-gnome3 must talk to the real session bus even
        // though the provider itself uses the private one.
        .env(crate::secret_service::PRIVATE_BUS_ENV, &address)
        .env(BROKER_PID_ENV, broker_pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = daemon.kill().await;
            cleanup(&socket, &config_path);
            return Err(Error::Provider(format!(
                "cannot start provider command {}: {e}",
                command[0]
            )));
        }
    };

    let code = tokio::select! {
        status = child.wait() => {
            let status = status?;
            debug!("provider command exited with {status}");
            let _ = daemon.kill().await;
            status.code().unwrap_or(1)
        }
        status = daemon.wait() => {
            let status = status?;
            warn!("private bus daemon exited unexpectedly with {status}");
            let _ = child.kill().await;
            1
        }
        _ = sigterm.recv() => {
            warn!("SIGTERM received; stopping provider for '{app}'");
            let _ = child.kill().await;
            let _ = daemon.kill().await;
            143
        }
        _ = sigint.recv() => {
            warn!("SIGINT received; stopping provider for '{app}'");
            let _ = child.kill().await;
            let _ = daemon.kill().await;
            130
        }
    };

    // Reap both children so the supervisor does not leave zombies behind.
    let _ = timeout(Duration::from_secs(2), daemon.wait()).await;
    cleanup(&socket, &config_path);
    Ok(code)
}

fn install_parent_death_signal() -> Result<()> {
    // Test/dev deployments start this process from the broker. If the broker
    // dies, take the private bus and provider down with it. Production uses
    // systemd, which owns the process lifetime instead.
    let parent = unsafe { libc::getppid() };
    if parent == 1 {
        return Err(Error::Provider(
            "parent already exited before PR_SET_PDEATHSIG".into(),
        ));
    }
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(Error::Provider("cannot install parent-death signal".into()));
    }
    // Close the race where the parent died between the first getppid and
    // prctl: in that case the signal would be delivered to init instead.
    if unsafe { libc::getppid() } == 1 {
        return Err(Error::Provider(
            "parent exited while installing parent-death signal".into(),
        ));
    }
    Ok(())
}

/// Returns the PID of the current `org.freedesktop.secrets` owner.
///
/// This is the authority for the provider authentication: a sandboxed app can
/// reach the private bus socket, but it cannot become the owner of the service
/// name on the session bus while the broker is running.
async fn session_broker_pid() -> Result<u32> {
    let connection = timeout(Duration::from_secs(3), zbus::Connection::session())
        .await
        .map_err(|_| Error::Provider("timed out connecting to the session bus".into()))?
        .map_err(|e| Error::Provider(format!("cannot connect to the session bus: {e}")))?;
    let dbus = DBusProxy::new(&connection).await?;
    let name = BusName::try_from(WELL_KNOWN_NAME)
        .map_err(|e| Error::Internal(format!("invalid service name: {e}")))?;
    let owner = dbus.get_name_owner(name).await.map_err(|e| {
        Error::Provider(format!(
            "cannot find the secret broker on the session bus: {e}"
        ))
    })?;
    let owner = BusName::try_from(owner.as_str())
        .map_err(|e| Error::Internal(format!("invalid broker unique name: {e}")))?;
    let pid = dbus
        .get_connection_unix_process_id(owner)
        .await
        .map_err(|e| Error::Provider(format!("cannot read the broker pid: {e}")))?;
    if pid == 0 {
        return Err(Error::Provider(
            "the session bus returned broker pid 0".into(),
        ));
    }
    debug!("session broker pid is {pid}");
    Ok(pid)
}

async fn remove_stale_socket(socket: &Path) -> Result<()> {
    match std::fs::symlink_metadata(socket) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Error::Provider(format!(
                    "{} exists and is not a socket",
                    socket.display()
                )));
            }
            if UnixStream::connect(socket).await.is_ok() {
                return Err(Error::Provider(format!(
                    "{} is already in use by a live bus",
                    socket.display()
                )));
            }
            std::fs::remove_file(socket)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn write_bus_config(path: &Path, socket: &Path) -> Result<()> {
    let socket = xml_escape(&socket.to_string_lossy());
    let config = format!(
        r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={socket}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow own="org.freedesktop.secrets"/>
    <allow eavesdrop="false"/>
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Monitoring"/>
  </policy>
</busconfig>
"#
    );
    // Never follow a pre-existing symlink or hardlink. The runtime directory
    // is shared with the broker and, on a misconfigured sandbox, may be
    // writable by the app. Removing the old path first keeps rename semantics
    // out of the write path; create_new then fails closed if the name is
    // recreated as a symlink or FIFO between the two calls.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Provider(format!(
                "cannot replace {}: {e}",
                path.display()
            )))
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| Error::Provider(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(config.as_bytes())
        .map_err(|e| Error::Provider(format!("cannot write {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| Error::Provider(format!("cannot sync {}: {e}", path.display())))?;
    Ok(())
}

async fn wait_for_bus(socket: &Path, daemon: &mut Child) -> Result<()> {
    let deadline = tokio::time::Instant::now() + BUS_READY_TIMEOUT;
    loop {
        if let Ok(Some(status)) = daemon.try_wait() {
            return Err(Error::Provider(format!(
                "dbus-daemon exited before creating {}: {status}",
                socket.display()
            )));
        }
        if UnixStream::connect(socket).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::Provider(format!(
                "timed out waiting for {}",
                socket.display()
            )));
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn cleanup(socket: &Path, config: &Path) {
    let _ = std::fs::remove_file(socket);
    let _ = std::fs::remove_file(config);
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xml_metacharacters() {
        assert_eq!(
            xml_escape("/run/a&b/<c>/\"d\""),
            "/run/a&amp;b/&lt;c&gt;/&quot;d&quot;"
        );
    }

    #[test]
    fn bus_config_write_does_not_follow_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim");
        let link = tmp.path().join("testapp.bus.conf");
        std::fs::write(&victim, "ORIGINAL-CONTENT\n").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        write_bus_config(&link, Path::new("/run/user/1000/testapp.bus")).unwrap();

        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "ORIGINAL-CONTENT\n"
        );
        assert!(!std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::read_to_string(&link)
            .unwrap()
            .contains("<busconfig>"));
    }
}
