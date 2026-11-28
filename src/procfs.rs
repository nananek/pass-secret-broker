use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{Error, Result};

/// Largest argv[0] accepted from `/proc/<pid>/cmdline`. Linux paths are
/// bounded by PATH_MAX, so anything larger is not a useful executable path.
const MAX_CMDLINE_ARGV0_BYTES: usize = 4096;
// Read one extra byte so that a NUL at exactly MAX_CMDLINE_ARGV0_BYTES is
// still visible and distinguishable from an unterminated entry.
const MAX_CMDLINE_READ_BYTES: usize = MAX_CMDLINE_ARGV0_BYTES + 1;

/// Where an executable path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeSource {
    /// `/proc/<pid>/exe` was readable.
    Exe,
    /// `/proc/<pid>/exe` was EACCES and `/proc/<pid>/cmdline` was used.
    Cmdline,
}

/// Reads a field from `/proc/<pid>/stat` after the comm field. The comm field
/// is enclosed in parentheses and may itself contain spaces and parentheses,
/// so split after the last `)`.
pub fn parse_starttime(stat: &str) -> Result<u64> {
    let close = stat
        .rfind(')')
        .ok_or_else(|| Error::Proc("malformed /proc/<pid>/stat: missing ')'".into()))?;
    let rest = stat[close + 1..].trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Fields after comm are: state(3) ppid(4) ... starttime(22).
    let raw = fields
        .get(19)
        .ok_or_else(|| Error::Proc("malformed /proc/<pid>/stat: too few fields".into()))?;
    raw.parse::<u64>()
        .map_err(|_| Error::Proc("malformed starttime in /proc/<pid>/stat".into()))
}

pub fn starttime(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| Error::Proc(format!("cannot read /proc/{pid}/stat: {e}")))?;
    parse_starttime(&stat)
}

/// Returns the effective UID from `/proc/<pid>/status`.
///
/// `/proc/<pid>/status` stays readable for processes of other users even when
/// `/proc/<pid>/exe` is not. The broker must compare this value before using
/// the cmdline fallback.
pub fn uid(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| Error::Proc(format!("cannot read /proc/{pid}/status: {e}")))?;
    parse_uid(&status)
}

fn parse_uid(status: &str) -> Result<u32> {
    let line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or_else(|| Error::Proc("malformed /proc/<pid>/status: missing Uid".into()))?;
    // Uid: real effective saved fs
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return Err(Error::Proc(
            "malformed /proc/<pid>/status: short Uid".into(),
        ));
    }
    fields[2]
        .parse::<u32>()
        .map_err(|_| Error::Proc("malformed /proc/<pid>/status: non-numeric Uid".into()))
}

fn ensure_same_uid(pid: u32) -> Result<()> {
    let uid = uid(pid)?;
    let euid = unsafe { libc::geteuid() };
    if uid != euid {
        return Err(Error::Proc(format!(
            "pid {pid} runs as uid {uid}, expected {euid}"
        )));
    }
    Ok(())
}

/// Verifies that the pid is still the same process that the caller saw when
/// the starttime was recorded.
pub fn starttime_matches(pid: u32, expected: u64) -> bool {
    matches!(starttime(pid), Ok(actual) if actual == expected)
}

/// Returns the executable path for a process, without the `(deleted)`
/// annotation the kernel appends when the file has been unlinked.
pub fn exe_path(pid: u32) -> Result<PathBuf> {
    read_exe_link(pid).map_err(|e| Error::Proc(format!("cannot read /proc/{pid}/exe: {e}")))
}

fn read_exe_link(pid: u32) -> std::io::Result<PathBuf> {
    let link = fs::read_link(format!("/proc/{pid}/exe"))?;
    Ok(strip_deleted(&link))
}

fn strip_deleted(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    match raw.strip_suffix(" (deleted)") {
        Some(stripped) => PathBuf::from(stripped),
        None => path.to_path_buf(),
    }
}

/// Reads argv[0] from `/proc/<pid>/cmdline`.
///
/// `/proc/<pid>/cmdline` is readable across a mount namespace in cases where
/// `/proc/<pid>/exe` is not. Only the first NUL-terminated argument is used.
/// Empty, non-UTF-8, non-absolute and oversized values are rejected: an
/// argv[0] that cannot be an executable path must not match a `[[direct]]`
/// rule.
pub fn cmdline_path(pid: u32) -> Result<PathBuf> {
    let path = format!("/proc/{pid}/cmdline");
    let file =
        fs::File::open(&path).map_err(|e| Error::Proc(format!("cannot read {path}: {e}")))?;
    let mut raw = Vec::new();
    file.take(MAX_CMDLINE_READ_BYTES as u64)
        .read_to_end(&mut raw)
        .map_err(|e| Error::Proc(format!("cannot read {path}: {e}")))?;
    parse_cmdline_argv0(&raw)
        .map_err(|reason| Error::Proc(format!("cannot parse {path}: {reason}")))
}

fn parse_cmdline_argv0(raw: &[u8]) -> std::result::Result<PathBuf, &'static str> {
    let Some(end) = raw.iter().position(|byte| *byte == 0) else {
        return Err(if raw.is_empty() {
            "empty cmdline"
        } else {
            "argv[0] is not NUL-terminated within the size limit"
        });
    };
    if end == 0 {
        return Err("empty argv[0]");
    }
    if end > MAX_CMDLINE_ARGV0_BYTES {
        return Err("argv[0] is longer than the size limit");
    }
    let arg0 = std::str::from_utf8(&raw[..end]).map_err(|_| "argv[0] is not valid UTF-8")?;
    let path = Path::new(arg0);
    if !path.is_absolute() {
        return Err("argv[0] is not an absolute path");
    }
    Ok(path.to_path_buf())
}

fn checked<T>(pid: u32, read: impl FnOnce(u32) -> Result<T>) -> Result<T> {
    ensure_same_uid(pid)?;
    let before = starttime(pid)?;
    let value = read(pid)?;
    let after = starttime(pid)?;
    if before != after {
        return Err(Error::Proc(format!("pid {pid} was reused during lookup")));
    }
    Ok(value)
}

/// Looks up the executable and checks that the starttime did not change while
/// we read it (PID reuse between the bus lookup and the /proc read).
pub fn exe_path_checked(pid: u32) -> Result<PathBuf> {
    checked(pid, exe_path)
}

pub fn cmdline_path_checked(pid: u32) -> Result<PathBuf> {
    checked(pid, cmdline_path)
}

/// Resolves the executable used for a `[[direct]]` rule.
///
/// The process must run as the broker's effective UID. `/proc/<pid>/exe` is
/// the primary source. When it is EACCES (for example a broker in a systemd
/// mount namespace looking at a process outside it), fall back to argv[0] in
/// `/proc/<pid>/cmdline`. Any other error, and any failed cmdline parse, is a
/// denial.
pub fn executable_path_checked(pid: u32) -> Result<(PathBuf, ExeSource)> {
    checked(pid, |pid| match read_exe_link(pid) {
        Ok(path) => Ok((path, ExeSource::Exe)),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            cmdline_path(pid).map(|path| (path, ExeSource::Cmdline))
        }
        Err(e) => Err(Error::Proc(format!("cannot read /proc/{pid}/exe: {e}"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_starttime_with_spaces_in_comm() {
        let stat =
            "1234 (weird ) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 3 4 5 6 7 8 987654 0 0";
        assert_eq!(parse_starttime(stat).unwrap(), 987654);
    }

    #[test]
    fn parses_own_starttime() {
        let pid = std::process::id();
        assert!(starttime(pid).unwrap() > 0);
    }

    #[test]
    fn rejects_truncated_stat() {
        assert!(parse_starttime("1 (x) S 1 2").is_err());
        assert!(parse_starttime("not a stat line").is_err());
    }

    #[test]
    fn parses_effective_uid() {
        let status = "Name:\tapp\nUid:\t1000\t1001\t1002\t1003\nGid:\t1000\n";
        assert_eq!(parse_uid(status).unwrap(), 1001);
        assert!(parse_uid("Name:\tapp\n").is_err());
        assert!(parse_uid("Uid:\t1000\t1001\n").is_err());
        assert!(parse_uid("Uid:\t1000\tx\t1002\t1003\n").is_err());
    }

    #[test]
    fn own_process_has_the_expected_uid() {
        ensure_same_uid(std::process::id()).unwrap();
    }

    #[test]
    fn reads_own_exe() {
        let exe = exe_path(std::process::id()).unwrap();
        assert!(exe.is_absolute());
        assert!(!exe.to_string_lossy().ends_with(" (deleted)"));
    }

    #[test]
    fn strips_deleted_suffix() {
        assert_eq!(
            strip_deleted(Path::new("/usr/bin/foo (deleted)")),
            PathBuf::from("/usr/bin/foo")
        );
    }

    #[test]
    fn parses_cmdline_argv0_and_ignores_later_arguments() {
        assert_eq!(
            parse_cmdline_argv0(b"/usr/lib/gvfsd-smb\0--help\0").unwrap(),
            PathBuf::from("/usr/lib/gvfsd-smb")
        );
        assert_eq!(
            parse_cmdline_argv0(b"/usr/bin/thunar\0").unwrap(),
            PathBuf::from("/usr/bin/thunar")
        );
    }

    #[test]
    fn rejects_invalid_cmdline_argv0() {
        for (raw, reason) in [
            (&b""[..], "empty cmdline"),
            (
                b"/usr/bin/app",
                "argv[0] is not NUL-terminated within the size limit",
            ),
            (b"\0args", "empty argv[0]"),
            (b"usr/bin/app\0", "argv[0] is not an absolute path"),
            (b"./app\0", "argv[0] is not an absolute path"),
            (b"/usr/bin/\xff\0", "argv[0] is not valid UTF-8"),
        ] {
            assert_eq!(
                parse_cmdline_argv0(raw).unwrap_err(),
                reason,
                "{raw:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_oversized_cmdline_argv0() {
        let mut raw = vec![b'a'; MAX_CMDLINE_ARGV0_BYTES + 1];
        raw[0] = b'/';
        raw.push(0);
        assert_eq!(
            parse_cmdline_argv0(&raw).unwrap_err(),
            "argv[0] is longer than the size limit"
        );
    }

    #[test]
    fn accepts_argv0_at_the_size_limit() {
        let mut raw = vec![b'a'; MAX_CMDLINE_ARGV0_BYTES];
        raw[0] = b'/';
        raw.push(0);
        assert_eq!(
            parse_cmdline_argv0(&raw).unwrap().as_os_str().len(),
            MAX_CMDLINE_ARGV0_BYTES
        );
    }
}
