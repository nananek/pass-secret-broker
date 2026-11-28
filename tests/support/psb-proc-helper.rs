//! Test process for `/proc/<pid>/{exe,cmdline}` fallback tests.
//!
//! `dumpable` leaves the process inspectable. `nondumpable` clears
//! PR_SET_DUMPABLE, which makes `/proc/<pid>/exe` EACCES while
//! `/proc/<pid>/cmdline` remains readable on Linux. The process waits for
//! stdin to close so that the test can clean it up by dropping the child.

use std::io::{Read, Write};

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let dumpable = match mode.as_str() {
        "dumpable" => 1,
        "nondumpable" => 0,
        _ => {
            eprintln!("usage: psb-proc-helper dumpable|nondumpable");
            std::process::exit(2);
        }
    };

    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, dumpable, 0, 0, 0) };
    if rc != 0 {
        eprintln!(
            "cannot set dumpable flag: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }

    println!("ready");
    let _ = std::io::stdout().flush();

    let mut buf = [0u8; 1];
    let _ = std::io::stdin().read(&mut buf);
}
