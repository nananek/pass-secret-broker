use std::{process::Stdio, time::Duration};

use tokio::{process::Command, time::timeout};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const MAX_SECRET_BYTES: usize = 1024 * 1024;
pub const MAX_STDERR_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct Gpg {
    pub recipients: Vec<String>,
    pub timeout: Duration,
}

impl Gpg {
    pub fn new(recipients: Vec<String>, timeout: Duration) -> Self {
        Self {
            recipients,
            timeout,
        }
    }

    pub async fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.recipients.is_empty() {
            return Err(Error::Store("no GPG recipients configured".into()));
        }
        if plaintext.len() > MAX_SECRET_BYTES {
            return Err(Error::InvalidInput("secret is too large".into()));
        }

        let mut command = Command::new("gpg");
        command.arg("--batch").arg("--yes").arg("--encrypt");
        for recipient in &self.recipients {
            command.arg(format!("--recipient={recipient}"));
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command
            .spawn()
            .map_err(|e| Error::Gpg(format!("cannot execute gpg: {e}")))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("gpg has no stdin".into()))?;
        let value = plaintext.to_vec();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(&value).await;
        });

        let output = match timeout(self.timeout, child.wait_with_output()).await {
            Ok(result) => result.map_err(|e| Error::Gpg(format!("cannot wait for gpg: {e}")))?,
            Err(_) => {
                return Err(Error::Gpg("gpg encryption timed out".into()));
            }
        };
        let _ = writer.await;

        if !output.status.success() {
            return Err(Error::Gpg(format!(
                "gpg encryption failed: {}",
                stderr(&output.stderr)
            )));
        }
        Ok(output.stdout)
    }

    pub async fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if ciphertext.len() > MAX_SECRET_BYTES {
            return Err(Error::InvalidInput("ciphertext is too large".into()));
        }

        let mut command = Command::new("gpg");
        command
            .arg("--decrypt")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command
            .spawn()
            .map_err(|e| Error::Gpg(format!("cannot execute gpg: {e}")))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("gpg has no stdin".into()))?;
        let value = ciphertext.to_vec();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(&value).await;
        });

        let output = match timeout(self.timeout, child.wait_with_output()).await {
            Ok(result) => result.map_err(|e| Error::Gpg(format!("cannot wait for gpg: {e}")))?,
            Err(_) => {
                return Err(Error::Gpg("gpg decryption timed out".into()));
            }
        };
        let _ = writer.await;

        if !output.status.success() {
            let detail = stderr(&output.stderr);
            if needs_unlock(&detail) {
                return Err(Error::Locked(format!(
                    "gpg could not unlock the secret key: {detail}"
                )));
            }
            return Err(Error::Gpg(format!("gpg decryption failed: {detail}")));
        }
        if output.stdout.len() > MAX_SECRET_BYTES {
            return Err(Error::Gpg("gpg returned an oversized secret".into()));
        }
        Ok(Zeroizing::new(output.stdout))
    }
}

fn stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars().take(MAX_STDERR_BYTES).collect()
}

/// GPG reports an unusable key (missing card, rejected/cancelled PIN, no
/// pinentry attached to the daemon) as a decryption failure. Treat those as a
/// lock, not as a generic error, so the Secret Service layer can return
/// `IsLocked` and the client asks for the PIN again.
fn needs_unlock(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    [
        "no pinentry",
        "inappropriate ioctl for device",
        "problem with the agent",
        "no passphrase given",
        "missing passphrase",
        "bad passphrase",
        "bad pin",
        "operation cancelled",
        "operation canceled",
        "no secret key",
    ]
    .iter()
    .any(|needle| detail.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_is_capped() {
        let raw = vec![b'x'; MAX_STDERR_BYTES * 2];
        assert_eq!(stderr(&raw).len(), MAX_STDERR_BYTES);
    }

    #[test]
    fn pinentry_failures_are_locked() {
        for detail in [
            "gpg: public key decryption failed: Inappropriate ioctl for device",
            "gpg: public key decryption failed: No pinentry",
            "gpg: public key decryption failed: Bad PIN",
            "gpg: public key decryption failed: Operation cancelled",
            "gpg: decryption failed: No secret key",
        ] {
            assert!(needs_unlock(detail), "{detail}");
        }
    }

    #[test]
    fn unrelated_failures_are_not_locked() {
        for detail in [
            "gpg: no valid OpenPGP data found",
            "gpg: decryption failed: Bad session key",
            "gpg: can't connect to the agent: IPC connect call failed",
        ] {
            assert!(!needs_unlock(detail), "{detail}");
        }
    }
}
