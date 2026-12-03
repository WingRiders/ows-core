//! The built `ows` run against a vault of its own.

use std::process::{Command, Output, Stdio};

/// A throwaway home directory, and the vault in it.
pub struct Vault {
    pub home: tempfile::TempDir,
}

impl Vault {
    pub fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
        }
    }

    pub fn run(&self, credential: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ows"))
            .args(args)
            .env_clear()
            .env("HOME", self.home.path())
            .env("OWS_PASSPHRASE", credential)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The stdout of a command that must succeed, run as the owner.
    pub fn ok(&self, args: &[&str]) -> String {
        let output = self.run("", args);
        assert!(output.status.success(), "{args:?}: {}", printed(&output));
        String::from_utf8(output.stdout).unwrap()
    }

    /// A token for `wallet`, under no policy.
    pub fn token(&self, wallet: &str) -> String {
        self.ok(&["key", "create", "--name", "t", "--wallet", wallet])
            .split_whitespace()
            .find(|word| word.starts_with("ows_key_"))
            .expect("a token")
            .to_string()
    }
}

/// Everything a command printed.
pub fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
