use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{procfs, validate_app_id, Error, Result};

const MAX_ENTRY_BYTES: u64 = 4096;

/// `$XDG_RUNTIME_DIR/pass-secret-broker/registry/<pid>`
///
/// The directory is 0700 and is never mounted into a sandbox. Entries are
/// written by the wrapper that launched `xdg-dbus-proxy`, and contain the
/// proxy's starttime so that a recycled PID cannot inherit an app identity.
#[derive(Debug, Clone)]
pub struct Registry {
    dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub starttime: u64,
    pub app: String,
}

impl Registry {
    pub fn new(dir: PathBuf) -> Result<Self> {
        let registry = Self { dir };
        registry.ensure_dir()?;
        Ok(registry)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ensure_dir(&self) -> Result<()> {
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) => {
                if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                    return Err(Error::Registry(format!(
                        "{} is not a real directory",
                        self.dir.display()
                    )));
                }
                if meta.uid() != unsafe { libc::geteuid() } {
                    return Err(Error::Registry(format!(
                        "{} is not owned by this user",
                        self.dir.display()
                    )));
                }
                if meta.permissions().mode() & 0o777 != 0o700 {
                    fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.dir)?;
                fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn entry_path(&self, pid: u32) -> PathBuf {
        self.dir.join(pid.to_string())
    }

    /// Registers `pid` for `app`. The starttime is read from /proc here, not
    /// accepted from the caller.
    pub fn register(&self, pid: u32, app: &str) -> Result<()> {
        if pid == 0 {
            return Err(Error::Registry("pid must be greater than zero".into()));
        }
        validate_app_id(app)?;
        let starttime = procfs::starttime(pid)
            .map_err(|e| Error::Registry(format!("cannot register pid {pid}: {e}")))?;

        self.ensure_dir()?;
        let final_path = self.entry_path(pid);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_path = self
            .dir
            .join(format!(".{pid}.{}.{nonce}.tmp", std::process::id()));

        let write_result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temp_path)?;
            writeln!(file, "{starttime} {app}")?;
            file.sync_all()?;
            fs::rename(&temp_path, &final_path)?;
            if let Ok(dir) = File::open(&self.dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }

    /// Returns `Ok(None)` for a missing or stale entry.
    ///
    /// A malformed entry, a symlink, a foreign owner or an oversized file is
    /// an error and therefore a deny: a corrupt registry is not a reason to
    /// guess an app identity.
    pub fn lookup(&self, pid: u32) -> Result<Option<Entry>> {
        if pid == 0 {
            return Ok(None);
        }
        let path = self.entry_path(pid);
        let file = match OpenOptions::new()
            .read(true)
            // A FIFO in the registry must not block the broker in open(2).
            // The regular-file check below rejects it before any read.
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(Error::Registry(format!(
                    "cannot open {}: {e}",
                    path.display()
                )))
            }
        };

        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(Error::Registry(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(Error::Registry(format!(
                "{} is not owned by this user",
                path.display()
            )));
        }
        if meta.len() > MAX_ENTRY_BYTES {
            return Err(Error::Registry(format!(
                "{} is larger than {MAX_ENTRY_BYTES} bytes",
                path.display()
            )));
        }

        let mut raw = String::new();
        file.take(MAX_ENTRY_BYTES + 1).read_to_string(&mut raw)?;
        if raw.len() as u64 > MAX_ENTRY_BYTES {
            return Err(Error::Registry(format!(
                "{} is larger than {MAX_ENTRY_BYTES} bytes",
                path.display()
            )));
        }

        let mut fields = raw.split_whitespace();
        let (Some(starttime_raw), Some(app), None) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::Registry(format!(
                "{} must contain exactly '<starttime> <app-id>'",
                path.display()
            )));
        };
        let starttime = starttime_raw.parse::<u64>().map_err(|_| {
            Error::Registry(format!("{} has a non-numeric starttime", path.display()))
        })?;
        validate_app_id(app).map_err(|_| {
            Error::Registry(format!("{} contains an invalid app id", path.display()))
        })?;

        if !procfs::starttime_matches(pid, starttime) {
            return Ok(None);
        }
        // The wrapper writes this entry for its own proxy. A recycled PID can
        // keep a stale entry alive, so also require the target to run as the
        // broker's effective UID before treating it as a caller.
        let same_uid = matches!(procfs::uid(pid), Ok(uid) if uid == unsafe { libc::geteuid() });
        if !same_uid {
            return Err(Error::Registry(format!(
                "pid {pid} is not running as this user"
            )));
        }

        Ok(Some(Entry {
            starttime,
            app: app.to_string(),
        }))
    }

    /// Best-effort removal used by wrappers on exit. Never follows symlinks.
    pub fn unregister(&self, pid: u32) -> Result<()> {
        if pid == 0 {
            return Ok(());
        }
        match fs::remove_file(self.entry_path(pid)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> (tempfile::TempDir, Registry) {
        let tmp = tempfile::tempdir().unwrap();
        let reg = Registry::new(tmp.path().join("registry")).unwrap();
        (tmp, reg)
    }

    #[test]
    fn round_trips_current_pid() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        reg.register(pid, "joplin").unwrap();
        let entry = reg.lookup(pid).unwrap().unwrap();
        assert_eq!(entry.app, "joplin");
        assert_eq!(entry.starttime, procfs::starttime(pid).unwrap());
        reg.unregister(pid).unwrap();
        assert!(reg.lookup(pid).unwrap().is_none());
    }

    #[test]
    fn rejects_invalid_app_ids() {
        let (_tmp, reg) = registry();
        assert!(reg.register(std::process::id(), "../evil").is_err());
    }

    #[test]
    fn stale_starttime_is_none() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        let path = reg.entry_path(pid);
        fs::write(&path, "1 joplin\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(reg.lookup(pid).unwrap().is_none());
    }

    #[test]
    fn malformed_entry_is_an_error() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        let path = reg.entry_path(pid);
        for content in [
            "",
            "nope",
            "1 joplin extra\n",
            "1 ../joplin\n",
            "abc joplin\n",
        ] {
            fs::write(&path, content).unwrap();
            assert!(reg.lookup(pid).is_err(), "{content:?}");
        }
    }

    #[test]
    fn oversized_entry_is_an_error() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        let path = reg.entry_path(pid);
        fs::write(&path, format!("1 {}\n", "a".repeat(5000))).unwrap();
        assert!(reg.lookup(pid).is_err());
    }

    #[test]
    fn symlink_entry_is_rejected() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        let target = reg.dir().join("target");
        fs::write(&target, "1 joplin\n").unwrap();
        std::os::unix::fs::symlink(&target, reg.entry_path(pid)).unwrap();
        assert!(reg.lookup(pid).is_err());
    }

    #[test]
    fn fifo_entry_is_rejected_without_blocking() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, sync::mpsc, time::Duration};

        let (_tmp, reg) = registry();
        let pid = std::process::id();
        let path = reg.entry_path(pid);
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let reg2 = reg.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(reg2.lookup(pid).is_err());
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)),
            Ok(true),
            "lookup must reject a FIFO without blocking"
        );
    }

    #[test]
    fn written_entry_is_private() {
        let (_tmp, reg) = registry();
        let pid = std::process::id();
        reg.register(pid, "joplin").unwrap();
        let mode = fs::metadata(reg.entry_path(pid))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
