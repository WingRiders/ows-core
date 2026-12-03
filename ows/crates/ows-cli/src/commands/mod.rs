pub mod config;
pub mod derive;
pub mod fund;
pub mod generate;
pub mod info;
pub mod key;
pub mod pay;
pub mod policy;
pub mod send_transaction;
pub mod sign_message;
pub mod sign_transaction;
pub mod uninstall;
pub mod update;
pub mod wallet;

use crate::CliError;
use ows_signer::process_hardening::clear_env_var;
use ows_signer::SecretBytes;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

/// Read mnemonic from OWS_MNEMONIC env var (or LWS_MNEMONIC fallback) or stdin.
pub fn read_mnemonic() -> Result<Zeroizing<String>, CliError> {
    if let Some(value) = clear_env_var("OWS_MNEMONIC").or_else(|| clear_env_var("LWS_MNEMONIC")) {
        let trimmed = value.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed));
        }
    }

    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprint!("Enter mnemonic: ");
        io::stderr().flush().ok();
    }

    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let trimmed = line.trim().to_string();

    if trimmed.is_empty() {
        return Err(CliError::InvalidArgs(
            "no mnemonic provided (set OWS_MNEMONIC or pipe via stdin)".into(),
        ));
    }

    Ok(Zeroizing::new(trimmed))
}

/// Read a hex-encoded private key from OWS_PRIVATE_KEY env var (or LWS_PRIVATE_KEY fallback) or stdin.
pub fn read_private_key() -> Result<Zeroizing<String>, CliError> {
    if let Some(value) =
        clear_env_var("OWS_PRIVATE_KEY").or_else(|| clear_env_var("LWS_PRIVATE_KEY"))
    {
        let trimmed = value.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed));
        }
    }

    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprint!("Enter private key (hex): ");
        io::stderr().flush().ok();
    }

    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let trimmed = line.trim().to_string();

    if trimmed.is_empty() {
        return Err(CliError::InvalidArgs(
            "no private key provided (set OWS_PRIVATE_KEY or pipe via stdin)".into(),
        ));
    }

    Ok(Zeroizing::new(trimmed))
}

/// Take the passphrase from the OWS_PASSPHRASE env var (or LWS_PASSPHRASE fallback) without
/// prompting, removing it from the process environment. `None` when neither is set.
pub fn take_passphrase() -> Option<Zeroizing<String>> {
    clear_env_var("OWS_PASSPHRASE")
        .or_else(|| clear_env_var("LWS_PASSPHRASE"))
        .map(Zeroizing::new)
}

/// Read a passphrase from OWS_PASSPHRASE env var (or LWS_PASSPHRASE fallback) or prompt interactively.
pub fn read_passphrase() -> Zeroizing<String> {
    if let Some(value) = take_passphrase() {
        return value;
    }
    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprint!("Passphrase (empty for none): ");
        io::stderr().flush().ok();
        let mut line = String::new();
        stdin.lock().read_line(&mut line).unwrap_or(0);
        Zeroizing::new(line.trim().to_string())
    } else {
        Zeroizing::new(String::new())
    }
}

/// Take an API token out of the environment: when OWS_PASSPHRASE (or, unset, LWS_PASSPHRASE) holds
/// one, both variables are cleared and the token returned, so no process the command starts — a
/// policy executable above all — inherits it. An owner's passphrase, or nothing, is left where
/// [`resolve_signing_key`] reads it, and `None` returned. The signing commands call this first, to
/// pick the token path before any policy runs.
pub fn take_api_token() -> Option<Zeroizing<String>> {
    let holds_token = std::env::var("OWS_PASSPHRASE")
        .ok()
        .or_else(|| std::env::var("LWS_PASSPHRASE").ok())
        .is_some_and(|p| p.starts_with(ows_lib::key_store::TOKEN_PREFIX));
    if !holds_token {
        return None;
    }
    let ows = clear_env_var("OWS_PASSPHRASE");
    let lws = clear_env_var("LWS_PASSPHRASE");
    ows.or(lws).map(Zeroizing::new)
}

/// The JSON an argument names: the value itself when it starts with `{`, otherwise the contents of
/// the regular file at that path, at most [`MAX_JSON_FILE`] bytes of it.
pub fn json_arg(flag: &str, value: &str) -> Result<String, CliError> {
    if value.trim_start().starts_with('{') {
        return Ok(value.to_string());
    }
    read_json_file(value)
        .map_err(|e| CliError::InvalidArgs(format!("--{flag}: cannot read '{value}': {e}")))
}

/// Longest file an argument's JSON is read from. Typed data is a few KB.
const MAX_JSON_FILE: usize = 1024 * 1024;

fn read_json_file(path: &str) -> io::Result<String> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_string());
    let check_regular = |metadata: std::fs::Metadata| {
        if metadata.is_file() {
            Ok(())
        } else {
            Err(invalid("not a regular file"))
        }
    };
    // Checked before opening, since opening a pipe waits for its writer, and again on what was
    // opened. The size is counted while reading: a file can grow, and some report none.
    check_regular(std::fs::metadata(path)?)?;
    let file = std::fs::File::open(path)?;
    check_regular(file.metadata()?)?;
    let mut json = Vec::new();
    file.take(MAX_JSON_FILE as u64 + 1).read_to_end(&mut json)?;
    if json.len() > MAX_JSON_FILE {
        return Err(invalid("larger than 1 MiB"));
    }
    String::from_utf8(json).map_err(|_| invalid("not UTF-8"))
}

/// Resolve a wallet into the private key bytes for a specific chain.
///
/// Tries an empty passphrase first; if that fails, prompts the user.
/// Delegates to `ows_lib::decrypt_signing_key` for the actual decryption
/// and key derivation so the signing path is never duplicated.
pub fn resolve_signing_key(
    wallet_name: &str,
    chain_type: ows_core::ChainType,
    index: Option<u32>,
) -> Result<SecretBytes, CliError> {
    // Try empty passphrase first.
    match ows_lib::decrypt_signing_key(wallet_name, chain_type, "", index, None) {
        Ok(key) => return Ok(key),
        Err(ows_lib::OwsLibError::Crypto(_)) => {
            // Empty passphrase didn't work — prompt the user.
        }
        Err(e) => return Err(e.into()),
    }

    let passphrase = read_passphrase();
    Ok(ows_lib::decrypt_signing_key(
        wallet_name,
        chain_type,
        &passphrase,
        index,
        None,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The only test in this binary that sets OWS_PASSPHRASE or LWS_PASSPHRASE, so it runs alone on
    /// them.
    #[test]
    fn a_signing_command_takes_the_token_out_of_the_environment() {
        std::env::set_var("OWS_PASSPHRASE", "ows_key_secret-token");
        std::env::set_var("LWS_PASSPHRASE", "ows_key_legacy-token");
        let token = take_api_token().expect("the token");
        assert_eq!(token.as_str(), "ows_key_secret-token");
        assert!(std::env::var_os("OWS_PASSPHRASE").is_none());
        assert!(
            std::env::var_os("LWS_PASSPHRASE").is_none(),
            "the legacy variable goes with it"
        );

        std::env::set_var("LWS_PASSPHRASE", "ows_key_legacy-token");
        let token = take_api_token().expect("the legacy token");
        assert_eq!(token.as_str(), "ows_key_legacy-token");
        assert!(std::env::var_os("LWS_PASSPHRASE").is_none());

        // An owner's passphrase stays for the decryption, which reads and clears it itself.
        std::env::set_var("OWS_PASSPHRASE", "owner passphrase");
        assert!(take_api_token().is_none());
        assert_eq!(
            std::env::var("OWS_PASSPHRASE").as_deref(),
            Ok("owner passphrase")
        );
        std::env::remove_var("OWS_PASSPHRASE");

        assert!(take_api_token().is_none(), "nothing set, nothing taken");
    }

    fn typed_data(path: &std::path::Path) -> Result<String, String> {
        json_arg("typed-data", path.to_str().unwrap()).map_err(|e| e.to_string())
    }

    #[test]
    fn a_json_argument_is_itself_or_the_contents_of_a_regular_file() {
        let inline = " {\"a\": 1}";
        assert_eq!(json_arg("typed-data", inline).unwrap(), inline);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("grant.json");
        std::fs::write(&file, "{}").unwrap();
        assert_eq!(typed_data(&file).unwrap(), "{}");
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(typed_data(&link).unwrap(), "{}");
        }
        let missing = typed_data(&dir.path().join("none.json")).unwrap_err();
        assert!(missing.contains("--typed-data: cannot read"), "{missing}");
    }

    /// A device or a pipe has no end OWS could wait for: `/dev/zero` filled the memory.
    #[cfg(unix)]
    #[test]
    fn a_json_argument_that_is_no_regular_file_is_refused_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("null.json");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let pipe = dir.path().join("pipe.json");
        assert!(std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success());
        for path in ["/dev/null".into(), link, dir.path().into(), pipe] {
            // Opening a pipe no one writes to waits, so each case runs where it can be given up on.
            let (done, result) = std::sync::mpsc::channel();
            let asked = path.clone();
            std::thread::spawn(move || done.send(typed_data(&asked)));
            let refusal = result
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("{}: still reading", path.display()))
                .unwrap_err();
            assert!(refusal.contains("not a regular file"), "{refusal}");
        }
    }

    #[test]
    fn a_json_file_past_the_size_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("large.json");
        let of_size = |len: usize| {
            std::fs::write(&file, " ".repeat(len)).unwrap();
            typed_data(&file).map(|json| json.len())
        };
        assert_eq!(of_size(1024 * 1024), Ok(1024 * 1024));
        let refusal = of_size(1024 * 1024 + 1).unwrap_err();
        assert!(refusal.contains("larger than 1 MiB"), "{refusal}");
    }
}
