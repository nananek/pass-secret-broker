#![cfg(feature = "test-support")]

//! End-to-end tests. Each test gets its own session bus, runtime dir, broker
//! and providers, so tests can run in parallel.

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use pass_secret_broker::procfs::ExeSource;
use tempfile::TempDir;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);

static UNIQUE: AtomicU64 = AtomicU64::new(0);

fn broker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pass-secret-broker")
}

fn client_bin() -> &'static str {
    env!("CARGO_BIN_EXE_psb-test-client")
}

fn provider_bin() -> &'static str {
    env!("CARGO_BIN_EXE_psb-test-provider")
}

fn unique_suffix() -> String {
    format!(
        "{}{}",
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::Relaxed)
    )
}

fn default_start_command() -> String {
    format!(
        r#"["{}","provider-run","--die-with-parent","--app","{{app}}","--","{}","--app","{{app}}"]"#,
        broker_bin(),
        provider_bin()
    )
}

fn build_config(apps: &[&str], extra: &str, start_command: Option<&str>) -> String {
    let mut config = String::from("[provider]\n");
    config.push_str(&format!(
        "start_command = {}\n",
        start_command
            .map(str::to_string)
            .unwrap_or_else(default_start_command)
    ));
    config.push_str("ready_timeout_ms = 4000\n\n");
    for app in apps {
        config.push_str(&format!("[apps.{app}]\n"));
    }
    config.push_str(extra);
    config
}

fn internal_config(apps: &[&str]) -> String {
    let broker = broker_bin();
    let start = format!(
        r#"["{}","provider-run","--die-with-parent","--app","{{app}}","--","{}","provider","--app","{{app}}","--store","{{tmp}}/store-{{app}}"]"#,
        broker, broker
    );
    build_config(apps, "", Some(&start))
}

struct TestEnv {
    _tmp: TempDir,
    runtime: PathBuf,
    address: String,
    bus: Child,
    broker: Child,
    broker_log: PathBuf,
}

impl TestEnv {
    fn new(config: &str) -> Self {
        Self::try_new(config).unwrap_or_else(|e| panic!("{e}"))
    }

    fn try_new(config: &str) -> Result<Self, String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let runtime = tmp.path().join("run");
        fs::create_dir(&runtime).map_err(|e| e.to_string())?;
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let fake_bin = tmp.path().join("bin");
        fs::create_dir(&fake_bin).map_err(|e| e.to_string())?;
        let fake_gpg = fake_bin.join("gpg");
        fs::write(
            &fake_gpg,
            "#!/bin/sh\ncase \" $* \" in\n  *--encrypt*) data=$(cat); printf 'ENC:%s' \"$data\" ;;\n  *--decrypt*) data=$(cat); printf '%s' \"${data#ENC:}\" ;;\n  *) exit 9 ;;\nesac\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&fake_gpg, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        let path_with_fake = format!(
            "{}:{}",
            fake_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let config_path = tmp.path().join("apps.toml");
        let config = config.replace(
            "{tmp}",
            tmp.path().to_str().ok_or("temp path is not UTF-8")?,
        );
        fs::write(&config_path, &config).map_err(|e| e.to_string())?;

        let mut bus = Command::new("dbus-daemon")
            .args(["--session", "--print-address=1", "--nofork"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start dbus-daemon: {e}"))?;
        let stdout = bus.stdout.take().ok_or("dbus-daemon has no stdout")?;
        let mut reader = BufReader::new(stdout);
        let mut address = String::new();
        reader
            .read_line(&mut address)
            .map_err(|e| format!("cannot read dbus-daemon address: {e}"))?;
        let address = address.trim().to_string();
        if address.is_empty() {
            return Err("dbus-daemon returned an empty address".into());
        }

        let broker_log = tmp.path().join("broker.log");
        let log = fs::File::create(&broker_log).map_err(|e| e.to_string())?;
        let broker = Command::new(broker_bin())
            .arg("serve")
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .env("PASS_SECRET_BROKER_RUNTIME_DIR", &runtime)
            .env("PASS_SECRET_BROKER_CONFIG", &config_path)
            .env("PATH", &path_with_fake)
            .env("RUST_LOG", "pass_secret_broker=debug")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|e| format!("cannot start broker: {e}"))?;

        let mut env = Self {
            _tmp: tmp,
            runtime,
            address,
            bus,
            broker,
            broker_log,
        };
        env.wait_ready()?;
        Ok(env)
    }

    fn wait_ready(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.broker.try_wait() {
                return Err(format!("broker exited early with {status}\n{}", self.log()));
            }
            if self.log().contains("owning org.freedesktop.secrets") {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("broker did not become ready\n{}", self.log()))
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.broker_log).unwrap_or_default()
    }

    fn create_store(&self, app: &str) {
        let path = self._tmp.path().join(format!("store-{app}"));
        fs::create_dir(&path).expect("create store");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod store");
    }

    fn seed_gpg_id(&self, app: &str) {
        let path = self._tmp.path().join(format!("store-{app}/.gpg-id"));
        fs::write(&path, "test@example.invalid\n").expect("write .gpg-id");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod .gpg-id");
    }

    fn install_gpg(&self, script: &str) {
        let path = self._tmp.path().join("bin/gpg");
        fs::write(&path, script).expect("write fake gpg");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod fake gpg");
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(client_bin());
        cmd.env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .env("PASS_SECRET_BROKER_RUNTIME_DIR", &self.runtime)
            .env_remove("DBUS_VERBOSE");
        cmd
    }

    fn client(&self, args: &[&str]) -> String {
        let mut cmd = self.command();
        cmd.args(args);
        let out = run_with_timeout(cmd, CLIENT_TIMEOUT);
        if !out.status.success() {
            panic!(
                "client {args:?} failed: {:?}\nstdout:\n{}\nstderr:\n{}\nbroker:\n{}",
                out.status,
                out.to_stdout(),
                out.to_stderr(),
                self.log()
            );
        }
        out.to_stdout()
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.broker.kill();
        let _ = self.broker.wait();
        let _ = self.bus.kill();
        let _ = self.bus.wait();

        // provider-run is reparented after the broker dies, and its
        // --die-with-parent handler stops the rest. Also reap anything that
        // still mentions this test's runtime dir (for example a provider that
        // ignored SIGTERM).
        for sig in [libc::SIGTERM, libc::SIGKILL] {
            for pid in pids_with_cmdline(&self.runtime.to_string_lossy()) {
                if pid != std::process::id() {
                    unsafe {
                        libc::kill(pid as i32, sig);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

struct TimedOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl TimedOutput {
    fn to_stdout(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    fn to_stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn run_with_timeout(mut cmd: Command, timeout: Duration) -> TimedOutput {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("cannot spawn {:?}: {e}", cmd.get_program()));
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                out.read_to_end(&mut stdout).unwrap();
            }
            if let Some(mut err) = child.stderr.take() {
                err.read_to_end(&mut stderr).unwrap();
            }
            return TimedOutput {
                status,
                stdout,
                stderr,
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "command {:?} timed out after {timeout:?}",
                cmd.get_program()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pids_with_cmdline(needle: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&raw);
        if cmdline.contains(needle) {
            pids.push(pid);
        }
    }
    pids
}

struct ProcHelper {
    child: Child,
}

impl ProcHelper {
    fn spawn(mode: &str, arg0: &str) -> Self {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_psb-proc-helper"));
        cmd.arg0(arg0)
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn psb-proc-helper");
        let stdout = child.stdout.take().expect("helper stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read helper ready");
        assert_eq!(line.trim(), "ready", "helper did not become ready");
        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ProcHelper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn procfs_uses_cmdline_when_exe_is_unreadable() {
    let argv0 = "/usr/lib/pass-secret-broker-test-fallback";
    let helper = ProcHelper::spawn("nondumpable", argv0);
    let (path, source) = pass_secret_broker::procfs::executable_path_checked(helper.pid())
        .expect("resolve nondumpable helper");
    assert_eq!(source, ExeSource::Cmdline);
    assert_eq!(path, PathBuf::from(argv0));
}

#[test]
fn procfs_prefers_exe_over_a_spoofed_argv0() {
    let argv0 = "/usr/lib/pass-secret-broker-test-spoof";
    let helper = ProcHelper::spawn("dumpable", argv0);
    let (path, source) = pass_secret_broker::procfs::executable_path_checked(helper.pid())
        .expect("resolve dumpable helper");
    assert_eq!(source, ExeSource::Exe);
    assert_eq!(
        path,
        fs::canonicalize(env!("CARGO_BIN_EXE_psb-proc-helper")).unwrap()
    );
    assert_ne!(path, PathBuf::from(argv0));
}

fn temp_runtime() -> (TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = tmp.path().join("run");
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    (tmp, runtime)
}

#[test]
fn registered_call_is_forwarded() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "--register", "echo", "--text", "hi"]);
    assert_eq!(out.trim(), "OK joplin:hi", "{}", env.log());
}

#[test]
fn app_a_cannot_read_app_b_items() {
    let env = TestEnv::new(&build_config(&["joplin", "geary"], "", None));

    let search = env.client(&["--app", "geary", "--register", "search"]);
    assert!(
        search.contains("ITEMS /item/geary/1"),
        "unexpected search output: {search}"
    );

    let cross = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret",
        "--path",
        "/item/geary/1",
    ]);
    assert!(
        cross.contains("UnknownObject"),
        "cross-app read was not denied by the store boundary: {cross}"
    );
    assert!(
        !cross.contains("SECRET"),
        "cross-app read returned a secret: {cross}"
    );

    let own = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret",
        "--path",
        "/item/joplin/1",
    ]);
    assert_eq!(own.trim(), "SECRET text/plain joplin");
}

#[test]
fn unknown_caller_is_denied() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "echo", "--text", "nope"]);
    assert!(
        out.contains("AccessDenied"),
        "unknown caller was not denied: {out}"
    );
}

#[test]
fn unconfigured_app_is_denied() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "rogue", "--register", "echo", "--text", "nope"]);
    assert!(
        out.contains("AccessDenied"),
        "app outside apps.toml was not denied: {out}"
    );
}

#[test]
fn stale_registry_entry_is_denied() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&[
        "--app",
        "joplin",
        "--register",
        "--stale-registry",
        "echo",
        "--text",
        "nope",
    ]);
    assert!(
        out.contains("AccessDenied"),
        "stale starttime was accepted: {out}"
    );
}

#[test]
fn symlink_registry_entry_is_denied() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&[
        "--app",
        "joplin",
        "--register",
        "--symlink-registry",
        "echo",
        "--text",
        "nope",
    ]);
    assert!(
        out.contains("AccessDenied"),
        "symlinked registry entry was followed: {out}"
    );
}

#[test]
fn complex_bodies_round_trip() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "--register", "complex"]);
    assert_eq!(out.trim(), "COMPLEX v /test/path 0:1:2:255");
}

#[test]
fn variant_bodies_round_trip() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "--register", "echo-variant"]);
    assert!(out.starts_with("OK joplin:"), "{out}");
    assert!(out.contains("value"), "{out}");
}

#[test]
fn signals_are_scoped_to_the_app() {
    let env = TestEnv::new(&build_config(&["joplin", "geary"], "", None));

    let joplin = env.client(&[
        "--app",
        "joplin",
        "--register",
        "watch-emit",
        "--listen-ms",
        "900",
    ]);
    let geary = env.client(&[
        "--app",
        "geary",
        "--register",
        "watch-emit",
        "--listen-ms",
        "900",
    ]);

    assert!(
        joplin.contains("SIGNAL joplin"),
        "joplin did not receive its signal: {joplin}"
    );
    assert!(
        !joplin.contains("SIGNAL geary"),
        "joplin received geary's signal: {joplin}"
    );
    assert!(
        geary.contains("SIGNAL geary"),
        "geary did not receive its signal: {geary}"
    );
    assert!(
        !geary.contains("SIGNAL joplin"),
        "geary received joplin's signal: {geary}"
    );
}

#[test]
fn spoofed_name_owner_changed_cannot_silence_signals() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&[
        "--app",
        "joplin",
        "--register",
        "watch-spoof",
        "--listen-ms",
        "900",
    ]);
    assert!(
        out.contains("SIGNAL joplin"),
        "a spoofed NameOwnerChanged removed the caller: {out}"
    );
}

#[test]
fn unregistered_watcher_receives_no_signals() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "watch-emit", "--listen-ms", "900"]);
    assert!(
        !out.contains("SIGNAL"),
        "unregistered connection received signals: {out}"
    );
}

#[test]
fn direct_exe_allowlist_maps_unsandboxed_app() {
    let extra = format!("[[direct]]\nexe = \"{}\"\napp = \"direct\"\n", client_bin());
    let env = TestEnv::new(&build_config(&["direct"], &extra, None));
    let out = env.client(&["--app", "direct", "echo", "--text", "hi"]);
    assert_eq!(out.trim(), "OK direct:hi", "{}", env.log());
}

#[test]
fn direct_allowlist_uses_cmdline_when_exe_is_unreadable() {
    let client = fs::canonicalize(client_bin()).unwrap();
    let extra = format!(
        "[[direct]]\nexe = \"{}\"\napp = \"direct\"\n",
        client.display()
    );
    let env = TestEnv::new(&build_config(&["direct"], &extra, None));

    let mut cmd = env.command();
    use std::os::unix::process::CommandExt;
    cmd.arg0(client.to_str().unwrap());
    cmd.args(["--app", "direct", "--nondumpable", "echo", "--text", "hi"]);
    let out = run_with_timeout(cmd, CLIENT_TIMEOUT);
    assert!(
        out.status.success(),
        "client failed: {:?}\nstdout:\n{}\nstderr:\n{}\nbroker:\n{}",
        out.status,
        out.to_stdout(),
        out.to_stderr(),
        env.log()
    );
    assert_eq!(out.to_stdout().trim(), "OK direct:hi", "{}", env.log());
    assert!(
        env.log().contains("cmdline fallback"),
        "broker did not record the cmdline fallback:\n{}",
        env.log()
    );
}

#[test]
fn direct_allowlist_does_not_use_cmdline_when_exe_is_readable() {
    let spoof = "/usr/lib/pass-secret-broker-test-spoof";
    let extra = format!("[[direct]]\nexe = \"{spoof}\"\napp = \"direct\"\n");
    let env = TestEnv::new(&build_config(&["direct"], &extra, None));

    let mut cmd = env.command();
    use std::os::unix::process::CommandExt;
    cmd.arg0(spoof);
    cmd.args(["--app", "direct", "echo", "--text", "hi"]);
    let out = run_with_timeout(cmd, CLIENT_TIMEOUT);
    let stdout = out.to_stdout();
    assert!(
        stdout.contains("AccessDenied"),
        "a readable exe must not fall back to argv[0]: {stdout}\nbroker:\n{}",
        env.log()
    );
}

#[test]
fn provider_failure_is_fail_closed() {
    let env = TestEnv::new(&build_config(&["broken"], "", Some(r#"["/bin/false"]"#)));
    let out = env.client(&["--app", "broken", "--register", "echo", "--text", "nope"]);
    assert!(
        out.contains("ERROR") && !out.contains("OK"),
        "provider failure did not fail closed: {out}"
    );
}

#[test]
fn provider_is_restarted_after_its_bus_dies() {
    let app = format!("restart{}", unique_suffix());
    let env = TestEnv::new(&build_config(&[&app], "", None));
    let app_args = ["--app", app.as_str(), "--register", "echo", "--text", "one"];
    let first = env.client(&app_args);
    assert_eq!(first.trim(), format!("OK {app}:one"));

    let needle = format!("{app}.bus.conf");
    let daemons = pids_with_cmdline(&needle);
    assert!(
        !daemons.is_empty(),
        "cannot find private dbus-daemon for {app}"
    );
    for pid in daemons {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
    std::thread::sleep(Duration::from_millis(500));

    let mut last = String::new();
    for _ in 0..3 {
        last = env.client(&["--app", app.as_str(), "--register", "echo", "--text", "two"]);
        if last.trim() == format!("OK {app}:two") {
            return;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    panic!("provider was not restarted: {last}\n{}", env.log());
}

#[test]
fn no_reply_expected_does_not_break_the_broker() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let out = env.client(&["--app", "joplin", "--register", "no-reply"]);
    assert_eq!(out.trim(), "SENT");
    let out = env.client(&["--app", "joplin", "--register", "echo", "--text", "after"]);
    assert_eq!(out.trim(), "OK joplin:after");
}

#[test]
fn second_broker_on_the_same_bus_fails() {
    let env = TestEnv::new(&build_config(&["joplin"], "", None));
    let config = env._tmp.path().join("apps.toml");
    let mut second = Command::new(broker_bin())
        .arg("serve")
        .env("DBUS_SESSION_BUS_ADDRESS", &env.address)
        .env("PASS_SECRET_BROKER_RUNTIME_DIR", &env.runtime)
        .env("PASS_SECRET_BROKER_CONFIG", &config)
        .env("RUST_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let status = wait_child(&mut second, Duration::from_secs(5));
    assert!(
        status.is_some(),
        "second broker kept running instead of failing on the name conflict"
    );
    assert!(!status.unwrap().success(), "second broker reported success");
}

#[test]
fn internal_provider_collection_is_scoped_to_the_app() {
    let env = TestEnv::new(&internal_config(&["joplin", "geary"]));
    env.create_store("joplin");
    env.create_store("geary");

    let before = env.client(&["--app", "joplin", "--register", "collections"]);
    assert!(
        before.contains("/org/freedesktop/secrets/collection/Default"),
        "joplin did not see Default: {before}"
    );

    let created = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-collection",
        "--label",
        "../../store-geary/evil",
        "--alias",
        "my_alias",
    ]);
    assert!(created.starts_with("CREATED "), "{created}");
    assert!(
        !env._tmp.path().join("store-geary/evil").exists(),
        "joplin created a collection in geary's store"
    );

    let after = env.client(&["--app", "joplin", "--register", "collections"]);
    let geary = env.client(&["--app", "geary", "--register", "collections"]);
    let created_path = created.split_whitespace().nth(1).unwrap();
    assert!(after.contains(created_path), "{after}");
    assert!(!geary.contains(created_path), "{geary}");
    assert!(geary.contains("/org/freedesktop/secrets/collection/Default"));
}

#[test]
fn internal_provider_items_are_scoped_to_the_app() {
    let env = TestEnv::new(&internal_config(&["joplin", "geary"]));
    env.create_store("joplin");
    env.create_store("geary");
    env.seed_gpg_id("joplin");
    env.seed_gpg_id("geary");

    let created = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-item",
        "--collection",
        "/org/freedesktop/secrets/collection/Default",
        "--label",
        "Joplin secret",
        "--secret",
        "joplin-value",
        "--attr",
        "application=joplin",
    ]);
    assert!(
        created.starts_with("ITEM "),
        "{created}\nbroker log:\n{}",
        env.log()
    );
    let item = created.split_whitespace().nth(1).unwrap();

    let own = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret-internal",
        "--path",
        item,
        "--expect",
        "joplin-value",
    ]);
    assert_eq!(own.trim(), "MATCH");

    let other = env.client(&[
        "--app",
        "geary",
        "--register",
        "get-secret-internal",
        "--path",
        item,
        "--expect",
        "joplin-value",
    ]);
    assert!(
        other.contains("ERROR") && !other.contains("joplin-value"),
        "cross-app item read was not denied: {other}"
    );

    let geary_search = env.client(&["--app", "geary", "--register", "search"]);
    assert!(
        !geary_search.contains(item),
        "geary saw joplin's item: {geary_search}"
    );
}

#[test]
fn audit_log_excludes_secret_values() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");
    env.seed_gpg_id("joplin");

    let secret = "audit-secret-value";
    let label = "audit-label-value";
    let attr = "audit-key=audit-attribute-value";
    let created = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-item",
        "--collection",
        "/org/freedesktop/secrets/collection/Default",
        "--label",
        label,
        "--secret",
        secret,
        "--attr",
        attr,
    ]);
    assert!(created.starts_with("ITEM "), "{created}");
    let item = created.split_whitespace().nth(1).unwrap();

    let read = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret-internal",
        "--path",
        item,
        "--expect",
        secret,
    ]);
    assert_eq!(read.trim(), "MATCH");

    let log = env.log();
    assert!(
        log.contains("Secret Service call"),
        "audit log is missing:\n{log}"
    );
    for value in [secret, label, "audit-attribute-value"] {
        assert!(!log.contains(value), "broker log leaked {value:?}:\n{log}");
    }
}

#[test]
fn locked_store_reports_is_locked_and_unlock_prompts() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");
    env.seed_gpg_id("joplin");

    let created = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-item",
        "--collection",
        "/org/freedesktop/secrets/collection/Default",
        "--label",
        "locked item",
        "--secret",
        "secret-value",
    ]);
    assert!(created.starts_with("ITEM "), "{created}");
    let item = created.split_whitespace().nth(1).unwrap();

    // A fresh store has not decrypted anything yet, so it must not claim to be
    // unlocked. Clients use this property to decide to call Unlock.
    let locked = env.client(&[
        "--app",
        "joplin",
        "--register",
        "item-locked",
        "--path",
        item,
    ]);
    assert_eq!(locked.trim(), "LOCKED true", "{locked}");

    // The card is locked until pin-ok exists. Every failed decrypt records
    // that gpg tried to prompt, which a real gpg-agent would turn into a
    // pinentry dialog for the PGP card PIN.
    let asked = env._tmp.path().join("pin-asked");
    let ready = env._tmp.path().join("pin-ok");
    env.install_gpg(&format!(
        r#"#!/bin/sh
case " $* " in
  *--encrypt*) data=$(cat); printf 'ENC:%s' "$data" ;;
  *--decrypt*)
    data=$(cat)
    if [ ! -e "{}" ]; then
      : > "{}"
      echo 'gpg: public key decryption failed: Bad PIN' >&2
      exit 2
    fi
    printf '%s' "${{data#ENC:}}" ;;
  *) exit 9 ;;
esac
"#,
        ready.display(),
        asked.display(),
    ));

    // Unlock itself must run gpg (and therefore pinentry); do not rely on a
    // previous GetSecret to have prompted.
    let unlock = env.client(&["--app", "joplin", "--register", "unlock-items"]);
    assert!(
        unlock.contains("org.freedesktop.Secret.Error.IsLocked"),
        "Unlock hid a rejected PIN: {unlock}"
    );
    assert!(asked.exists(), "Unlock did not try to ask for the card PIN");

    let read = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret-internal",
        "--path",
        item,
        "--expect",
        "secret-value",
    ]);
    assert!(
        read.contains("org.freedesktop.Secret.Error.IsLocked"),
        "a locked item did not produce IsLocked: {read}"
    );

    fs::write(&ready, b"ok").expect("write pin-ok");
    let unlock = env.client(&["--app", "joplin", "--register", "unlock-items"]);
    assert!(unlock.starts_with("UNLOCKED "), "{unlock}");

    let locked = env.client(&[
        "--app",
        "joplin",
        "--register",
        "item-locked",
        "--path",
        item,
    ]);
    assert_eq!(locked.trim(), "LOCKED false", "{locked}");

    let read = env.client(&[
        "--app",
        "joplin",
        "--register",
        "get-secret-internal",
        "--path",
        item,
        "--expect",
        "secret-value",
    ]);
    assert_eq!(read.trim(), "MATCH", "{read}");
}

#[test]
fn private_bus_rejects_a_client_that_is_not_the_broker() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");

    // The broker call starts the provider; the direct client below never goes
    // through the broker and writes no registry entry.
    let _ = env.client(&["--app", "joplin", "--register", "search"]);
    let socket = env.runtime.join("joplin.bus");
    let mut cmd = Command::new(client_bin());
    cmd.env(
        "DBUS_SESSION_BUS_ADDRESS",
        format!("unix:path={}", socket.display()),
    )
    .args(["--app", "attacker", "search"]);
    let out = run_with_timeout(cmd, CLIENT_TIMEOUT);
    let stdout = out.to_stdout();
    assert!(
        stdout.contains("AccessDenied") && !stdout.contains("ITEMS"),
        "direct private-bus client was not denied: {stdout}\nbroker:\n{}",
        env.log()
    );
}

fn name_is_owned(address: &str) -> bool {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(connection) = zbus::connection::Builder::address(address).build().await {
                if let Ok(dbus) = zbus::fdo::DBusProxy::new(&connection).await {
                    if let Ok(name) = zbus::names::BusName::try_from("org.freedesktop.secrets") {
                        if let Ok(true) = dbus.name_has_owner(name).await {
                            return true;
                        }
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
}

#[test]
fn pre_existing_provider_socket_is_not_trusted() {
    let env = TestEnv::new(&internal_config(&["geary"]));
    let socket = env.runtime.join("geary.bus");
    let fake_conf = env._tmp.path().join("fake-bus.conf");
    fs::write(
        &fake_conf,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
            socket.display()
        ),
    )
    .unwrap();
    let mut fake_bus = Command::new("dbus-daemon")
        .args(["--config-file", fake_conf.to_str().unwrap(), "--nofork"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(socket.exists(), "fake dbus-daemon did not start");

    let mut fake_provider = Command::new(provider_bin())
        .args(["--app", "evil"])
        .env(
            "PASS_SECRET_BROKER_BUS_ADDRESS",
            format!("unix:path={}", socket.display()),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait until the fake provider owns the service name.
    assert!(
        name_is_owned(&format!("unix:path={}", socket.display())),
        "fake provider did not own org.freedesktop.secrets"
    );

    let out = env.client(&["--app", "geary", "--register", "search"]);
    let _ = fake_provider.kill();
    let _ = fake_provider.wait();
    let _ = fake_bus.kill();
    let _ = fake_bus.wait();

    assert!(
        !out.contains("/item/evil/"),
        "broker trusted a pre-existing fake provider: {out}\nbroker:\n{}",
        env.log()
    );
}

#[test]
fn provider_rejects_a_wrong_broker_pid() {
    let start = format!(
        r#"["{}","provider-run","--die-with-parent","--broker-pid","{}","--app","{{app}}","--","{}","provider","--app","{{app}}","--store","{{tmp}}/store-{{app}}"]"#,
        broker_bin(),
        std::process::id(),
        broker_bin()
    );
    let env = TestEnv::new(&build_config(&["joplin"], "", Some(&start)));
    env.create_store("joplin");

    let out = env.client(&["--app", "joplin", "--register", "search"]);
    assert!(
        out.contains("AccessDenied") && !out.contains("ITEMS"),
        "provider accepted a call for a wrong broker pid: {out}\nbroker:\n{}",
        env.log()
    );
}

#[test]
fn internal_provider_accepts_dh_session() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");
    let out = env.client(&["--app", "joplin", "--register", "check-dh"]);
    assert_eq!(out.trim(), "DH 128", "{out}");
}

#[test]
fn internal_provider_labels_never_become_paths() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");

    for label in ["bad:name", "../evil", "with space"] {
        let out = env.client(&[
            "--app",
            "joplin",
            "--register",
            "create-collection",
            "--label",
            label,
        ]);
        assert!(out.starts_with("CREATED "), "{label}: {out}");
        assert!(
            !env._tmp.path().join(label).exists(),
            "{label} became a filesystem path"
        );
    }

    let out = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-collection",
        "--no-label",
    ]);
    assert!(out.starts_with("CREATED "), "{out}");
    assert!(
        !env._tmp
            .path()
            .join("store-joplin/Untitled Collection")
            .exists(),
        "missing label became a directory"
    );

    let store = env._tmp.path().join("store-joplin");
    assert!(store.join("Default").is_dir());
    assert!(
        !store.join("secret-service").exists(),
        "legacy nested secret-service directory was created"
    );
}

#[test]
fn internal_provider_rejects_absolute_collection_labels() {
    let env = TestEnv::new(&internal_config(&["joplin"]));
    env.create_store("joplin");

    let escaped = env._tmp.path().join("absolute-escaped");
    let out = env.client(&[
        "--app",
        "joplin",
        "--register",
        "create-collection",
        "--label",
        escaped.to_str().unwrap(),
    ]);
    assert!(out.starts_with("CREATED "), "{out}");
    assert!(
        !escaped.exists(),
        "absolute collection label escaped the store"
    );
}

#[test]
fn systemd_units_drop_privileges_and_preserve_the_runtime_dir() {
    let broker = include_str!("../contrib/systemd/pass-secret-broker.service");
    let provider = include_str!("../contrib/systemd/pass-secret-provider@.service");

    for (name, unit) in [("broker", broker), ("provider", provider)] {
        for required in [
            "CapabilityBoundingSet=\n",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "RestrictAddressFamilies=AF_UNIX",
            "RestrictNamespaces=yes",
            "RuntimeDirectoryPreserve=yes",
        ] {
            assert!(
                unit.contains(required),
                "{name}.service is missing {required:?}"
            );
        }
        // A non-privileged user unit must not create a user namespace:
        // these six directives break PAM/setuid children.
        for forbidden in [
            "ProtectKernelTunables=",
            "ProtectKernelModules=",
            "ProtectKernelLogs=",
            "ProtectControlGroups=",
            "ProtectClock=",
            "ProtectHostname=",
        ] {
            assert!(
                !unit.contains(forbidden),
                "{name}.service must not use {forbidden}"
            );
        }
    }
    assert!(provider.contains("BindsTo=pass-secret-broker.service"));
    assert!(
        provider.contains("Wants=gpg-agent.socket"),
        "provider must require the host gpg-agent socket"
    );
    assert!(broker.contains("PrivateDevices=yes"));
    assert!(
        provider.contains("ReadWritePaths=-%h/.password-store/secret-service/%i"),
        "provider store must be writable only for its own app"
    );
    assert!(
        !provider.contains("ReadWritePaths=-%h/.password-store/secret-service\n"),
        "provider must not make the shared secret-service tree writable"
    );
    assert!(
        provider.contains("ReadWritePaths=%h/.gnupg"),
        "provider must allow gpg trustdb writes"
    );
    assert!(
        provider.contains("ReadWritePaths=%t/gnupg"),
        "provider must reach the gpg-agent socket"
    );
}

#[test]
fn provider_run_removes_socket_on_sigterm() {
    let (_tmp, runtime) = temp_runtime();
    let socket = runtime.join("lifecycle.bus");
    let config = runtime.join("lifecycle.bus.conf");
    let broker_pid = std::process::id().to_string();
    let mut child = Command::new(broker_bin())
        .args([
            "provider-run",
            "--app",
            "lifecycle",
            "--socket",
            socket.to_str().unwrap(),
            "--broker-pid",
            &broker_pid,
            "--",
            provider_bin(),
            "--app",
            "lifecycle",
        ])
        .env("PASS_SECRET_BROKER_RUNTIME_DIR", &runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !socket.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(socket.exists(), "provider-run did not create its socket");
    assert!(
        config.exists(),
        "provider-run did not create its bus config"
    );

    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    assert!(
        wait_child(&mut child, Duration::from_secs(5)).is_some(),
        "provider-run did not exit on SIGTERM"
    );
    assert!(!socket.exists(), "socket was not removed on shutdown");
    assert!(!config.exists(), "bus config was not removed on shutdown");
}

fn wait_child(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
