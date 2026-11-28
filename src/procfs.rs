use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{Error, Result};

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

/// Verifies that the pid is still the same process that the caller saw when
/// the starttime was recorded.
pub fn starttime_matches(pid: u32, expected: u64) -> bool {
    matches!(starttime(pid), Ok(actual) if actual == expected)
}

/// Returns the executable path for a process, without the `(deleted)`
/// annotation the kernel appends when the file has been unlinked.
pub fn exe_path(pid: u32) -> Result<PathBuf> {
    let link = fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|e| Error::Proc(format!("cannot read /proc/{pid}/exe: {e}")))?;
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

/// Looks up the executable and checks that the starttime did not change while
/// we read it (PID reuse between the bus lookup and the /proc read).
pub fn exe_path_checked(pid: u32) -> Result<PathBuf> {
    let before = starttime(pid)?;
    let exe = exe_path(pid)?;
    let after = starttime(pid)?;
    if before != after {
        return Err(Error::Proc(format!("pid {pid} was reused during lookup")));
    }
    Ok(exe)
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
}
