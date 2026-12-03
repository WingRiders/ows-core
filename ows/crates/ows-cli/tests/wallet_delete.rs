//! What `ows wallet delete --confirm` says after the delete, and what it leaves alone.

use std::collections::BTreeMap;

use serde_json::Value;

mod common;
use common::{printed, Vault};

const NOTE: &str = "encrypted copy of this wallet's secret";

/// The API key files, by the key's id.
fn key_files(vault: &Vault) -> BTreeMap<String, String> {
    std::fs::read_dir(vault.home.path().join(".ows/keys"))
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .map(|text| {
            let key: Value = serde_json::from_str(&text).unwrap();
            (key["id"].as_str().unwrap().to_string(), text)
        })
        .collect()
}

#[test]
fn deleting_a_wallet_names_the_api_keys_that_keep_its_secret() {
    let vault = Vault::new();
    for wallet in ["a", "b"] {
        vault.ok(&["wallet", "create", "--name", wallet]);
    }
    vault.token("b");
    let of_b = key_files(&vault);
    vault.token("a");
    vault.ok(&[
        "key", "create", "--name", "both", "--wallet", "a", "--wallet", "b",
    ]);
    let files = key_files(&vault);
    assert_eq!(files.len(), 3);

    let output = vault.run("", &["wallet", "delete", "--wallet", "a", "--confirm"]);
    assert!(output.status.success(), "{}", printed(&output));
    let note = String::from_utf8(output.stderr).unwrap();
    assert!(note.contains(NOTE), "{note}");
    assert!(note.contains("ows key revoke"), "{note}");
    for id in files.keys() {
        // Each of the two keys that name the wallet, and not the one that does not.
        assert_eq!(note.contains(id), !of_b.contains_key(id), "{id}: {note}");
    }
    assert_eq!(key_files(&vault), files, "an API key file changed");
}

#[test]
fn deleting_a_wallet_no_api_key_names_says_nothing_of_them() {
    let vault = Vault::new();
    for wallet in ["a", "b"] {
        vault.ok(&["wallet", "create", "--name", wallet]);
    }
    for _ in 0..2 {
        // First with no API key at all, then with one for the other wallet.
        let output = vault.run("", &["wallet", "delete", "--wallet", "a", "--confirm"]);
        assert!(output.status.success(), "{}", printed(&output));
        assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
        vault.ok(&["wallet", "create", "--name", "a"]);
        vault.token("b");
    }
}

/// Without `--confirm` nothing is deleted, so no secret outlives its wallet yet.
#[test]
fn the_note_comes_only_after_the_delete() {
    let vault = Vault::new();
    vault.ok(&["wallet", "create", "--name", "a"]);
    vault.token("a");
    let output = vault.run("", &["wallet", "delete", "--wallet", "a"]);
    assert!(!output.status.success());
    assert!(!printed(&output).contains(NOTE), "{}", printed(&output));
}
