use std::io::IsTerminal;

use crate::audit;
use crate::CliError;
use zeroize::Zeroize;

pub fn create(name: &str, words: u32, show_mnemonic: bool) -> Result<(), CliError> {
    // Generate mnemonic, then import it to create the wallet
    let mut mnemonic_phrase = ows_lib::generate_mnemonic(words)?;
    let info = ows_lib::import_wallet_mnemonic(name, &mnemonic_phrase, None, Some(0), None)?;

    audit::log_wallet_created(&info);

    println!("Wallet created: {}", info.id);
    println!("Name:           {name}");
    println!();
    for acct in &info.accounts {
        println!("  {} → {}", acct.chain_id, acct.address);
        if !acct.derivation_path.is_empty() {
            println!("    Path: {}", acct.derivation_path);
        }
    }

    if show_mnemonic {
        eprintln!();
        eprintln!("⚠️  WARNING: The mnemonic below provides FULL ACCESS to this wallet.");
        eprintln!("⚠️  Store it securely offline. It will NOT be shown again.");
        eprintln!();
        println!("{mnemonic_phrase}");
    } else {
        eprintln!();
        eprintln!("Mnemonic encrypted and saved to vault.");
        eprintln!("Use --show-mnemonic at creation time if you need a backup copy.");
    }

    mnemonic_phrase.zeroize();
    Ok(())
}

/// `ows wallet create --key <curve> --bind <chain>:<network>:<address> [--scheme <scheme>]`: a
/// key-only wallet, printed as its name, its key's curve, its binding and its key's fingerprint,
/// labels padded to 13 columns.
pub fn create_key_only(
    name: &str,
    curve: ows_core::KeyCurve,
    bind: &str,
    scheme: Option<&str>,
) -> Result<(), CliError> {
    let info = ows_lib::create_key_only_wallet(name, curve, bind, scheme, None, None)?;
    audit::log_key_only_wallet_created(&info);

    let key = info.key.as_ref().expect("a key-only wallet lists its key");
    println!("{:<13}{}", "wallet", info.name);
    println!("{:<13}{}", "key", key.curve);
    if let Some(bind) = &key.bind {
        println!("{:<13}{}", "bind", bind);
    }
    println!("{:<13}{}", "fingerprint", key.fingerprint);
    Ok(())
}

pub fn import(
    name: &str,
    use_mnemonic: bool,
    use_private_key: bool,
    chain: Option<&str>,
    index: u32,
) -> Result<(), CliError> {
    // Read curve-specific keys from environment variables (cleared immediately after reading)
    let secp256k1_key = ows_signer::process_hardening::clear_env_var("OWS_SECP256K1_KEY");
    let ed25519_key = ows_signer::process_hardening::clear_env_var("OWS_ED25519_KEY");
    let ed25519_bip32_key = ows_signer::process_hardening::clear_env_var("OWS_ED25519_BIP32_KEY");
    let secp256k1_key = secp256k1_key.as_deref().filter(|s| !s.is_empty());
    let ed25519_key = ed25519_key.as_deref().filter(|s| !s.is_empty());
    let ed25519_bip32_key = ed25519_bip32_key.as_deref().filter(|s| !s.is_empty());

    let has_some_curve_keys =
        secp256k1_key.is_some() || ed25519_key.is_some() || ed25519_bip32_key.is_some();
    let has_all_curve_keys =
        secp256k1_key.is_some() && ed25519_key.is_some() && ed25519_bip32_key.is_some();

    // Must specify exactly one import mode: --mnemonic, --private-key, or all curve keys (via env)
    if use_mnemonic && (use_private_key || has_some_curve_keys) {
        return Err(CliError::InvalidArgs(
            "cannot combine --mnemonic with --private-key or curve-specific keys".into(),
        ));
    }
    if !use_mnemonic && !use_private_key && !has_all_curve_keys {
        return Err(CliError::InvalidArgs(
            "specify --mnemonic, --private-key, or set OWS_SECP256K1_KEY, OWS_ED25519_KEY, and OWS_ED25519_BIP32_KEY"
                .into(),
        ));
    }

    let info = if use_mnemonic {
        let phrase = super::read_mnemonic()?;
        ows_lib::import_wallet_mnemonic(name, &phrase, None, Some(index), None)?
    } else {
        // Read from env/stdin only when all curve keys are not already provided
        let private_key_hex = if has_all_curve_keys {
            zeroize::Zeroizing::new(String::new())
        } else {
            super::read_private_key()?
        };
        ows_lib::import_wallet_private_key(
            name,
            &private_key_hex,
            chain,
            None,
            None,
            secp256k1_key,
            ed25519_key,
            ed25519_bip32_key,
        )?
    };

    audit::log_wallet_imported(&info);

    println!("Wallet imported: {}", info.id);
    println!("Name:            {name}");
    println!();
    for acct in &info.accounts {
        println!("  {} → {}", acct.chain_id, acct.address);
        if !acct.derivation_path.is_empty() {
            println!("    Path: {}", acct.derivation_path);
        }
    }

    Ok(())
}

pub fn export(wallet_name: &str) -> Result<(), CliError> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::InvalidArgs(
            "wallet export requires an interactive terminal (do not pipe stdin)".into(),
        ));
    }

    // Try empty passphrase first, then prompt if it does not decrypt. Any other refusal (a wallet
    // that is not exportable) stands without asking for a passphrase.
    let mut exported = match ows_lib::export_wallet(wallet_name, None, None) {
        Ok(s) => s,
        Err(ows_lib::OwsLibError::Crypto(_)) => {
            let passphrase = super::read_passphrase();
            ows_lib::export_wallet(wallet_name, Some(&passphrase), None)?
        }
        Err(e) => return Err(e.into()),
    };

    let is_key_pair = exported.starts_with('{');
    eprintln!();
    if is_key_pair {
        eprintln!("WARNING: The private key below provides FULL ACCESS to this wallet.");
    } else {
        eprintln!("WARNING: The mnemonic below provides FULL ACCESS to this wallet.");
    }
    eprintln!("Do not share it. Store it securely offline.");
    eprintln!();
    println!("{exported}");
    exported.zeroize();

    let info = ows_lib::get_wallet(wallet_name, None)?;
    audit::log_wallet_exported(&info.id);
    Ok(())
}

pub fn delete(wallet_name: &str, confirm: bool) -> Result<(), CliError> {
    if !confirm {
        eprintln!("To delete a wallet, pass --confirm.");
        match ows_lib::get_wallet(wallet_name, None)
            .ok()
            .and_then(|info| info.key)
        {
            Some(key) => {
                eprintln!("{DELETES_KEY_ONLY}");
                if let Some(bind) = &key.bind {
                    eprintln!("{}", still_registered(bind));
                }
            }
            None => {
                eprintln!("Consider exporting it first: ows wallet export --wallet {wallet_name}")
            }
        }
        return Err(CliError::InvalidArgs(
            "--confirm is required to delete a wallet".into(),
        ));
    }

    let info = ows_lib::get_wallet(wallet_name, None)?;
    ows_lib::delete_wallet(wallet_name, None)?;
    audit::log_wallet_deleted(&info.id, &info.name);

    println!("Wallet deleted: {} ({})", info.id, info.name);
    if let Some(bind) = info.key.as_ref().and_then(|key| key.bind.as_deref()) {
        eprintln!("{}", still_registered(bind));
    }
    // The wallet is gone either way: keys that cannot be listed are a warning, not a failed delete.
    match ows_lib::key_store::list_api_keys(None) {
        Ok(keys) => {
            let naming: Vec<&str> = keys
                .iter()
                .filter(|key| key.wallet_ids.contains(&info.id))
                .map(|key| key.id.as_str())
                .collect();
            if !naming.is_empty() {
                eprintln!("{}", still_held(&naming));
            }
        }
        Err(e) => eprintln!(
            "warning: the API keys could not be listed ({e}). Any made for this wallet still holds an \
             encrypted copy of its secret until it is revoked (`ows key revoke`)."
        ),
    }
    Ok(())
}

/// What deleting a wallet leaves in the files of the API keys `ids`, which name it.
fn still_held(ids: &[&str]) -> String {
    format!(
        "note: API key files still hold an encrypted copy of this wallet's secret until they are \
         revoked (`ows key revoke --id <ID> --confirm`):\n  {}",
        ids.join("\n  ")
    )
}

/// What deleting a key-only wallet does to its key.
const DELETES_KEY_ONLY: &str =
    "Its key cannot be exported, and deleting the wallet deletes the owner's copy of it. Each API key \
     made for the wallet keeps a copy, encrypted under its token, until it is revoked (`ows key \
     list`, `ows key revoke`).";

/// What deleting a bound key leaves behind. Its authority lives where it was registered, at its
/// binding (a grant, a contract's key set), not in the vault, and OWS reads no chain to see whether
/// that registration was removed, so it warns every time.
fn still_registered(bind: &str) -> String {
    format!(
        "warning: this key is bound to {bind}. Deleting it does not revoke it: a grant or \
         registration made for it there stays on chain until it is revoked there, and OWS cannot \
         check whether it has been."
    )
}

pub fn rename(wallet_name: &str, new_name: &str) -> Result<(), CliError> {
    let info = ows_lib::get_wallet(wallet_name, None)?;
    ows_lib::rename_wallet(wallet_name, new_name, None)?;
    audit::log_wallet_renamed(&info.id, &info.name, new_name);

    println!("Wallet renamed: '{}' -> '{}'", info.name, new_name);
    Ok(())
}

pub fn list(json_output: bool) -> Result<(), CliError> {
    let wallets = ows_lib::list_wallets(None)?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&wallets)?);
        return Ok(());
    }
    if wallets.is_empty() {
        println!("No wallets found.");
        return Ok(());
    }

    for w in &wallets {
        println!("ID:      {}", w.id);
        println!("Name:    {}", w.name);
        println!("Secured: ✓ (encrypted)");
        for acct in &w.accounts {
            let label = ows_core::parse_chain(&acct.chain_id)
                .map(|c| format!(" ({})", c.name))
                .unwrap_or_default();
            println!("  {}{} → {}", acct.chain_id, label, acct.address);
        }
        if let Some(key) = &w.key {
            println!("  {} key → {}", key.curve, key.public_key);
            println!("  Fingerprint: {}", key.fingerprint);
            if let Some(bind) = &key.bind {
                println!("  Bind: {bind}");
            }
            for domain in &key.signs {
                println!("  Signs: {domain}");
            }
        }
        println!("Created: {}", w.created_at);
        println!();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deleting touches no API key file, so the key is not gone while one was made for the wallet.
    #[test]
    fn deleting_a_key_only_wallet_says_that_its_api_keys_keep_the_key() {
        assert!(DELETES_KEY_ONLY.contains("API key"), "{DELETES_KEY_ONLY}");
        assert!(DELETES_KEY_ONLY.contains("revoke"), "{DELETES_KEY_ONLY}");
        assert!(!DELETES_KEY_ONLY.contains("gone"), "{DELETES_KEY_ONLY}");
    }

    #[test]
    fn deleting_a_bound_key_warns_that_its_registration_stays_until_revoked() {
        let warning = still_registered("midnight:stagenet:1111");
        assert!(warning.starts_with("warning: this key is bound to midnight:stagenet:1111."));
        assert!(warning.contains("does not revoke it"));
        assert!(warning.contains("cannot check"));
    }
}
