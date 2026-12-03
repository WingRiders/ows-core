//! Key-only wallets: one key drawn in the vault, no mnemonic and no accounts, created not
//! exportable, and kept off every path that needs a key derived per chain, owner and token alike.

use std::path::{Path, PathBuf};

use ows_core::{KeyCurve, KeyOnlyKey, KeyType, PolicyAction, PolicyRule};
use ows_signer::chains::midnight_jubjub::JubjubKey;
use ows_signer::{decrypt, CryptoEnvelope};

use crate::error::OwsLibError;
use crate::{key_ops, key_store, ops, policy_store, vault, WalletInfo};

pub(crate) fn create(vault: &Path, name: &str) -> WalletInfo {
    create_bound(vault, name, BIND)
}

/// A wallet whose record names no binding, which OWS never writes but may be handed.
pub(crate) fn store_unbound(vault: &Path, name: &str) {
    create(vault, name);
    let mut wallet = vault::load_wallet_by_name_or_id(name, Some(vault)).unwrap();
    let KeyType::KeyOnly(key) = &mut wallet.key_type else {
        panic!("a key-only wallet");
    };
    key.bind = None;
    vault::save_encrypted_wallet(&wallet, Some(vault)).unwrap();
}

pub(crate) fn public_key(wallet: &WalletInfo) -> String {
    wallet.key.as_ref().unwrap().public_key.clone()
}

/// An executable policy that records its input, then allows.
pub(crate) fn save_marker_policy(dir: &Path) -> (String, PathBuf) {
    let marker = dir.join("policy-ran");
    let script = dir.join("marker-policy.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > {}\necho '{{\"allow\": true}}'\n",
            marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let policy = ows_core::Policy {
        id: "marker".into(),
        name: "marker".into(),
        version: 1,
        created_at: "2026-11-30T10:00:00Z".into(),
        rules: vec![PolicyRule::AllowedChains {
            chain_ids: vec!["midnight:stagenet".into(), "eip155:1".into()],
        }],
        executable: Some(script.to_str().unwrap().into()),
        config: None,
        timeout_ms: None,
        action: PolicyAction::Deny,
    };
    policy_store::save_policy(&policy, Some(dir)).unwrap();
    (policy.id, marker)
}

fn assert_refused(result: Result<impl std::fmt::Debug, OwsLibError>, what: &str) {
    let err = result.expect_err(what).to_string();
    assert!(
        err.contains("holds a single jubjub key and no accounts")
            || err.contains("signs no EIP-712"),
        "{what}: unexpected error {err}"
    );
}

fn evm_typed_data() -> &'static str {
    r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"}],"Mail":[{"name":"contents","type":"string"}]},
        "primaryType":"Mail","domain":{"name":"Test"},"message":{"contents":"hi"}}"#
}

#[test]
fn a_key_only_wallet_holds_one_fresh_key_and_no_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create(dir.path(), "treasury-agent");

    assert!(wallet.accounts.is_empty());
    let key = wallet.key.clone().unwrap();
    assert_eq!(key.curve, KeyCurve::Jubjub);
    assert_eq!(key.public_key.len(), 128);
    assert_eq!(key.public_key, key.public_key.to_ascii_lowercase());
    let pk = &key.public_key;
    assert_eq!(
        key.fingerprint,
        format!(
            "{} {} … {} {}",
            &pk[..4],
            &pk[4..8],
            &pk[120..124],
            &pk[124..]
        )
    );

    // Listed without a credential, as any wallet is.
    assert_eq!(
        ops::get_wallet("treasury-agent", Some(dir.path()))
            .unwrap()
            .key,
        Some(key.clone())
    );
    assert_eq!(
        ops::list_wallets(Some(dir.path())).unwrap()[0].key,
        Some(key.clone())
    );

    let stored = vault::load_wallet_by_name_or_id("treasury-agent", Some(dir.path())).unwrap();
    assert_eq!(
        stored.key_type,
        KeyType::KeyOnly(KeyOnlyKey {
            curve: KeyCurve::Jubjub,
            public_key: key.public_key.clone(),
            bind: Some(BIND.into()),
            scheme: None,
        })
    );
    assert!(!stored.exportable);
    let envelope: CryptoEnvelope = serde_json::from_value(stored.crypto).unwrap();
    let secret = decrypt(&envelope, "").unwrap();
    let held = JubjubKey::from_secret(secret.expose()).unwrap();
    assert_eq!(hex::encode(held.public_key().unwrap()), key.public_key);

    assert_ne!(public_key(&create(dir.path(), "another")), key.public_key);
}

pub(crate) const BIND: &str =
    "midnight:stagenet:1111111111111111111111111111111111111111111111111111111111111111";

pub(crate) fn create_bound(vault: &Path, name: &str, bind: &str) -> WalletInfo {
    ops::create_key_only_wallet(name, KeyCurve::Jubjub, bind, None, None, Some(vault)).unwrap()
}

/// A wallet whose key is made for a contract that gates its circuits by MIP-0013.
pub(crate) fn create_contract_key(vault: &Path, name: &str) -> WalletInfo {
    let scheme = Some("midnight:account:auth:v1");
    ops::create_key_only_wallet(name, KeyCurve::Jubjub, BIND, scheme, None, Some(vault)).unwrap()
}

#[test]
fn a_bound_key_keeps_its_binding_as_given_and_lists_it() {
    let dir = tempfile::tempdir().unwrap();
    let bind = BIND.replace("11", "AB");
    let wallet = create_bound(dir.path(), "treasury-agent", &bind);
    assert_eq!(
        wallet.key.as_ref().unwrap().bind.as_deref(),
        Some(bind.as_str())
    );
    assert_eq!(
        ops::list_wallets(Some(dir.path())).unwrap()[0]
            .key
            .as_ref()
            .unwrap()
            .bind
            .as_deref(),
        Some(bind.as_str())
    );
    let stored = vault::load_wallet_by_name_or_id("treasury-agent", Some(dir.path())).unwrap();
    let KeyType::KeyOnly(key) = stored.key_type else {
        panic!("a key-only wallet");
    };
    assert_eq!(key.bind.as_deref(), Some(bind.as_str()));
    assert!(!stored.exportable);
}

/// A bound key's listing names the domains it signs, as its chain's signer reports them, so a
/// consumer reads what the wallet signs before asking; nothing about them is stored.
#[test]
fn a_bound_key_lists_the_domains_it_signs_and_an_unbound_one_none() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "treasury-agent", BIND);
    create_contract_key(dir.path(), "contract");
    store_unbound(dir.path(), "unbound");
    let signs = |name: &str| {
        ops::get_wallet(name, Some(dir.path()))
            .unwrap()
            .key
            .unwrap()
            .signs
    };
    assert_eq!(
        signs("treasury-agent"),
        [
            "midnight:account:grant:request:v1",
            "midnight:account:grant:auth:v1",
        ]
    );
    assert_eq!(signs("contract"), ["midnight:account:auth:v1"]);
    assert!(signs("unbound").is_empty());
    let listed = ops::list_wallets(Some(dir.path())).unwrap();
    assert!(listed
        .iter()
        .any(|w| w.key.as_ref().unwrap().signs.len() == 2));
    let stored = std::fs::read_dir(vault::wallets_dir(Some(dir.path())).unwrap())
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<String>();
    assert!(!stored.contains("signs"), "the domains are not stored");
}

#[test]
fn a_binding_that_is_not_chain_network_address_is_refused_before_anything_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    for bad in [
        "midnight:stagenet",
        "stagenet:abc:def",
        "midnight:stagenet:a b",
        "",
    ] {
        let err =
            ops::create_key_only_wallet("k", KeyCurve::Jubjub, bad, None, None, Some(dir.path()))
                .unwrap_err();
        assert!(err.to_string().contains("is not a binding"), "{bad}: {err}");
    }
    assert!(ops::list_wallets(Some(dir.path())).unwrap().is_empty());
}

/// The signer that holds the key to its binding reads the binding when the key is made, by the rule
/// it signs by: a key it would refuse every time is not created.
#[test]
fn a_binding_no_signer_signs_for_is_refused_before_anything_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let prefixed = BIND.replacen(":1111", ":0x1111", 1);
    for (bad, why) in [
        ("midnight:stagenet:abcd", "no Midnight account contract"),
        (&prefixed, "no Midnight account contract"),
        (
            "eip155:1:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb",
            "signs nothing with a key-only wallet",
        ),
        ("cip34:0-9:addr1abc", "unknown Cardano network"),
    ] {
        let err =
            ops::create_key_only_wallet("k", KeyCurve::Jubjub, bad, None, None, Some(dir.path()))
                .map(|wallet| wallet.key)
                .expect_err(bad);
        assert!(err.to_string().contains(why), "{bad}: {err}");
    }
    assert!(ops::list_wallets(Some(dir.path())).unwrap().is_empty());
}

/// The scheme is fixed when the key is made: kept with it as given, and one its signer does not sign
/// makes no key.
#[test]
fn a_keys_scheme_is_stored_when_it_is_made_and_an_unknown_one_makes_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    for bad in ["midnight:account:auth:k1:v1", "grant", ""] {
        let err = ops::create_key_only_wallet("k", KeyCurve::Jubjub, BIND, Some(bad), None, vault)
            .map(|wallet| wallet.key)
            .expect_err(bad);
        assert!(
            err.to_string().contains("a scheme Midnight does not sign"),
            "{bad}: {err}"
        );
    }
    assert!(ops::list_wallets(vault).unwrap().is_empty());

    create_contract_key(dir.path(), "contract");
    let stored = vault::load_wallet_by_name_or_id("contract", vault).unwrap();
    let KeyType::KeyOnly(key) = stored.key_type else {
        panic!("a key-only wallet");
    };
    assert_eq!(key.scheme.as_deref(), Some("midnight:account:auth:v1"));
}

#[test]
fn a_key_only_wallet_needs_a_free_name() {
    let dir = tempfile::tempdir().unwrap();
    create(dir.path(), "k");
    assert!(matches!(
        ops::create_key_only_wallet("k", KeyCurve::Jubjub, BIND, None, None, Some(dir.path())),
        Err(OwsLibError::WalletNameExists(_))
    ));
    assert_eq!(ops::list_wallets(Some(dir.path())).unwrap().len(), 1);
}

#[test]
fn its_key_is_never_exported_or_replaced_but_the_wallet_can_be_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    create(dir.path(), "treasury-agent");
    let err = ops::export_wallet("treasury-agent", None, vault).unwrap_err();
    assert!(err.to_string().contains("is not exportable"), "{err}");
    let phrase = ops::generate_mnemonic(12).unwrap();
    let err =
        ops::import_wallet_mnemonic("treasury-agent", &phrase, None, None, vault).unwrap_err();
    assert!(err.to_string().contains("is not exportable"), "{err}");

    ops::delete_wallet("treasury-agent", vault).unwrap();
    assert!(ops::list_wallets(vault).unwrap().is_empty());
}

/// Deleting a wallet, of any kind, touches no API key file: its copy of the secret stays, and whoever
/// has the file and its token reads it, though OWS signs nothing with it any more.
#[test]
fn deleting_a_wallet_leaves_its_api_keys_with_their_copy_until_they_are_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    let wallet = create_bound(dir.path(), "treasury-agent", BIND);
    let (policy_id, marker) = save_marker_policy(dir.path());
    let (token, key_file) = key_ops::create_api_key(
        "agent",
        &["treasury-agent".into()],
        &[policy_id],
        "",
        None,
        vault,
    )
    .unwrap();

    ops::delete_wallet("treasury-agent", vault).unwrap();
    let draft = format!(
        r#"{{"chain":"midnight:stagenet","account":"{}","grants":[{{}}]}}"#,
        "11".repeat(32)
    );
    for wallet in ["treasury-agent", &wallet.id] {
        let chain = "midnight:stagenet";
        assert!(matches!(
            ops::sign_typed_data(wallet, chain, &draft, Some(&token), None, None, vault),
            Err(OwsLibError::WalletNotFound(_))
        ));
    }
    assert!(!marker.exists());

    let kept = key_store::load_api_key(&key_file.id, vault).unwrap();
    let copy: CryptoEnvelope =
        serde_json::from_value(kept.wallet_secrets[&wallet.id].clone()).unwrap();
    let secret = decrypt(&copy, &token).unwrap();
    let held = JubjubKey::from_secret(secret.expose()).unwrap();
    assert_eq!(hex::encode(held.public_key().unwrap()), public_key(&wallet));

    key_store::delete_api_key(&key_file.id, vault).unwrap();
    assert!(key_store::list_api_keys(vault).unwrap().is_empty());
}

#[test]
fn the_owner_signs_nothing_derived_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    create(dir.path(), "k");

    assert_refused(
        ops::sign_message(
            "k",
            "midnight:stagenet",
            "hi",
            None,
            None,
            None,
            None,
            vault,
        ),
        "midnight message",
    );
    assert_refused(
        ops::sign_message("k", "ethereum", "hi", None, None, None, None, vault),
        "evm message",
    );
    assert_refused(
        ops::sign_hash("k", "ethereum", &"ab".repeat(32), None, None, vault),
        "hash",
    );
    assert_refused(
        ops::sign_transaction("k", "ethereum", "02c0", None, None, vault),
        "transaction",
    );
    assert_refused(
        ops::sign_and_send("k", "ethereum", "02c0", None, None, None, vault),
        "send transaction",
    );
    assert_refused(
        ops::sign_typed_data("k", "ethereum", evm_typed_data(), None, None, None, vault),
        "evm typed data",
    );
    assert_refused(
        ops::decrypt_signing_key("k", ows_core::ChainType::Midnight, "", None, vault),
        "key release",
    );
}

#[test]
fn a_token_for_it_signs_nothing_derived_and_no_policy_runs_for_that() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    create(dir.path(), "k");
    let (policy_id, marker) = save_marker_policy(dir.path());
    let (token, key_file) =
        key_ops::create_api_key("agent", &["k".into()], &[policy_id], "", None, vault).unwrap();
    assert_eq!(key_file.wallet_secrets.len(), 1);
    let token = Some(token.as_str());

    assert_refused(
        ops::sign_message(
            "k",
            "midnight:stagenet",
            "hi",
            token,
            None,
            None,
            None,
            vault,
        ),
        "message",
    );
    assert_refused(
        ops::sign_hash("k", "ethereum", &"ab".repeat(32), token, None, vault),
        "hash",
    );
    assert_refused(
        ops::sign_transaction("k", "ethereum", "02c0", token, None, vault),
        "transaction",
    );
    assert_refused(
        ops::sign_and_send("k", "ethereum", "02c0", token, None, None, vault),
        "send transaction",
    );
    assert_refused(
        ops::sign_typed_data("k", "ethereum", evm_typed_data(), token, None, None, vault),
        "evm typed data",
    );
    assert!(
        !marker.exists(),
        "a refused request must not reach a policy"
    );
}
