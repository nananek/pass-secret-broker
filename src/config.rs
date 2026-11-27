use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

use crate::{expand_tilde, validate_app_id, Error, Result};

/// `~/.config/pass-secret-broker/apps.toml`
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub apps: BTreeMap<String, AppConfig>,
    /// Sandbox-external desktop apps mapped by executable path.
    #[serde(default)]
    pub direct: Vec<DirectRule>,
    #[serde(default)]
    pub provider: ProviderConfig,
    /// Broker-side limits. Defaults are chosen for a desktop session.
    #[serde(default)]
    pub limits: LimitsConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Informational in the broker: the provider unit owns the store path.
    #[serde(default)]
    pub store: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectRule {
    pub exe: PathBuf,
    pub app: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// Command used when the private bus is not up yet. Each element may
    /// contain `{app}`; it is substituted literally, never through a shell.
    #[serde(default)]
    pub start_command: Option<Vec<String>>,
    #[serde(default = "default_ready_timeout_ms")]
    pub ready_timeout_ms: u64,
}

fn default_ready_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_max_pending")]
    pub max_pending_replies: usize,
    #[serde(default = "default_reply_timeout_ms")]
    pub reply_timeout_ms: u64,
    #[serde(default = "default_max_concurrent_calls")]
    pub max_concurrent_calls: usize,
}

fn default_max_pending() -> usize {
    1024
}

fn default_reply_timeout_ms() -> u64 {
    120_000
}

fn default_max_concurrent_calls() -> usize {
    128
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            start_command: None,
            ready_timeout_ms: default_ready_timeout_ms(),
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_pending_replies: default_max_pending(),
            reply_timeout_ms: default_reply_timeout_ms(),
            max_concurrent_calls: default_max_concurrent_calls(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!("cannot read {}: {e}", path.display()))
        })?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let mut config: Config = toml::from_str(raw)
            .map_err(|e| Error::Config(format!("cannot parse apps.toml: {e}")))?;
        config.normalize_and_validate()?;
        Ok(config)
    }

    fn normalize_and_validate(&mut self) -> Result<()> {
        for app in self.apps.keys() {
            validate_app_id(app)?;
        }

        let mut seen_exes = HashSet::new();
        for rule in &mut self.direct {
            validate_app_id(&rule.app)?;
            if !self.apps.contains_key(&rule.app) {
                return Err(Error::Config(format!(
                    "[[direct]] refers to app '{}' which is not in [apps]",
                    rule.app
                )));
            }
            rule.exe = expand_tilde(&rule.exe);
            if !rule.exe.is_absolute() {
                return Err(Error::Config(format!(
                    "[[direct]] exe must be absolute: {}",
                    rule.exe.display()
                )));
            }
            // Resolve now when possible, so that /proc/<pid>/exe comparisons
            // do not depend on the caller's cwd or symlink spelling.
            if let Ok(canonical) = rule.exe.canonicalize() {
                rule.exe = canonical;
            }
            if !seen_exes.insert(rule.exe.clone()) {
                return Err(Error::Config(format!(
                    "duplicate [[direct]] exe: {}",
                    rule.exe.display()
                )));
            }
        }

        if let Some(cmd) = &self.provider.start_command {
            if cmd.is_empty() {
                return Err(Error::Config(
                    "provider.start_command must not be empty".into(),
                ));
            }
            if cmd[0].is_empty() {
                return Err(Error::Config(
                    "provider.start_command[0] must not be empty".into(),
                ));
            }
        }

        if self.limits.max_pending_replies == 0 {
            return Err(Error::Config(
                "limits.max_pending_replies must be greater than zero".into(),
            ));
        }
        if self.limits.max_concurrent_calls == 0 {
            return Err(Error::Config(
                "limits.max_concurrent_calls must be greater than zero".into(),
            ));
        }

        Ok(())
    }

    pub fn app(&self, app: &str) -> Option<&AppConfig> {
        self.apps.get(app)
    }

    pub fn allows_app(&self, app: &str) -> bool {
        self.apps.contains_key(app)
    }

    pub fn direct_app_for_exe(&self, exe: &Path) -> Option<&str> {
        self.direct
            .iter()
            .find(|rule| rule.exe == exe)
            .map(|rule| rule.app.as_str())
    }

    pub fn ready_timeout(&self) -> Duration {
        Duration::from_millis(self.provider.ready_timeout_ms)
    }

    pub fn reply_timeout(&self) -> Duration {
        Duration::from_millis(self.limits.reply_timeout_ms)
    }

    pub fn start_command(&self, app: &str) -> Vec<String> {
        let template = self.provider.start_command.clone().unwrap_or_else(|| {
            vec![
                "systemctl".to_string(),
                "--user".to_string(),
                "start".to_string(),
                "pass-secret-provider@{app}.service".to_string(),
            ]
        });
        template
            .into_iter()
            .map(|arg| arg.replace("{app}", app))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_expected_app_ids() {
        for id in ["joplin", "geary", "com.poppingmoon.aria", "agy_x-1"] {
            validate_app_id(id).unwrap();
        }
    }

    #[test]
    fn rejects_path_like_app_ids() {
        for id in [
            "",
            "..",
            "../joplin",
            "/joplin",
            ".hidden",
            "a/b",
            "a b",
            "a\nb",
            "a@b",
            "-rf",
        ] {
            assert!(validate_app_id(id).is_err(), "{id:?} should be rejected");
        }
    }

    #[test]
    fn parses_minimal_config() {
        let cfg = Config::parse(
            r#"
            [apps.joplin]
            store = "~/.password-store/secret-service/joplin"
            "#,
        )
        .unwrap();
        assert!(cfg.allows_app("joplin"));
        assert!(!cfg.allows_app("geary"));
    }

    #[test]
    fn direct_rule_requires_known_app() {
        let err = Config::parse(
            r#"
            [apps.thunar]
            [[direct]]
            exe = "/usr/bin/thunar"
            app = "thunar"
            "#,
        );
        assert!(err.is_ok());

        let err = Config::parse(
            r#"
            [[direct]]
            exe = "/usr/bin/thunar"
            app = "thunar"
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not in [apps]"));
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = Config::parse(
            r#"
            [apps.joplin]
            stroe = "/typo"
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn expands_placeholders_without_shell() {
        let cfg = Config::parse(
            r#"
            [provider]
            start_command = ["echo", "{app}", "--app={app}"]
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.start_command("joplin"),
            vec!["echo", "joplin", "--app=joplin"]
        );
    }
}
