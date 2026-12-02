//! MIP-0013 authorisations through the library, owner and token alike: a bound key-only JubJub
//! wallet signs the authorisation challenge of a call on the contract its key is bound to, whatever
//! that contract is, and nothing for any other account, network or wallet.

use std::path::Path;

use ows_signer::chains::midnight_auth::{
    verify_authorisation_signature, AuthorisationRequest, AUTHORISATION_SIGNATURE_LEN,
};
use serde_json::{json, Value};

use crate::error::OwsLibError;
use crate::key_only_tests::{create_bound, public_key, save_marker_policy, store_unbound, BIND};
use crate::midnight_grant_tests::{save_script_policy, token_for, ACCOUNT, CHAIN};
use crate::{key_ops, ops, SignResult};

/// A call on `account`'s circuit `swap_exact_in`, with a struct argument and a witness value.
fn authorisation(account: &str, amount: &str) -> String {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": account,
        "circuit": "swap_exact_in",
        "args": [
            {"type": "Order", "fields": [
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": amount},
                {"type": "ContractAddress", "value": "aa".repeat(32)}
            ]},
            {"type": "Uint<64>", "value": "1798200000"}
        ],
        "witnesses": [{"type": "Bytes<32>", "value": "66".repeat(32)}],
        "authNonce": "7"
    })
    .to_string()
}

fn sign(
    dir: &Path,
    wallet: &str,
    chain: &str,
    typed_data: &str,
    credential: Option<&str>,
) -> Result<SignResult, OwsLibError> {
    ops::sign_typed_data(wallet, chain, typed_data, credential, None, None, Some(dir))
}

fn assert_verifies(public_key: &str, typed_data: &str, result: &SignResult) {
    let signature = hex::decode(&result.signature).unwrap();
    assert_eq!(signature.len(), AUTHORISATION_SIGNATURE_LEN);
    assert!(result.signed_data.is_none());
    verify_authorisation_signature(
        &hex::decode(public_key).unwrap(),
        &AuthorisationRequest::parse(typed_data).unwrap(),
        &signature,
    )
    .unwrap();
}

#[test]
fn the_owner_signs_an_authorisation_for_the_bound_account_afresh_each_time() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "agent-key", BIND);
    let typed_data = authorisation(ACCOUNT, "300000");

    let first = sign(dir.path(), "agent-key", CHAIN, &typed_data, None).unwrap();
    assert_verifies(&public_key(&wallet), &typed_data, &first);
    // Nothing is kept between signatures: the same request is signed again with a fresh nonce.
    let second = sign(dir.path(), "agent-key", CHAIN, &typed_data, None).unwrap();
    assert_verifies(&public_key(&wallet), &typed_data, &second);
    assert_ne!(first.signature[..128], second.signature[..128]);
}

#[test]
fn a_token_signs_an_authorisation_once_its_policy_allows_it_and_the_policy_sees_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "agent-key", BIND);
    let (policy_id, seen) =
        save_script_policy(dir.path(), "dex-only", r#"echo '{"allow": true}'"#, None);
    let token = token_for(dir.path(), "agent-key", &policy_id);
    let typed_data = authorisation(ACCOUNT, "300000");

    let result = sign(dir.path(), "agent-key", CHAIN, &typed_data, Some(&token)).unwrap();
    assert_verifies(&public_key(&wallet), &typed_data, &result);

    let input: Value = serde_json::from_str(&std::fs::read_to_string(seen).unwrap()).unwrap();
    assert_eq!(input["chain_id"], CHAIN);
    assert_eq!(input["wallet_id"], wallet.id.as_str());
    assert_eq!(input["request_type"], "sign_typed_data");
    assert!(input.get("transaction").is_none());
    let td = &input["typed_data"];
    assert_eq!(td["primary_type"], "swap_exact_in");
    assert_eq!(td["domain_name"], "midnight:account:auth:v1:swap_exact_in");
    assert_eq!(td["verifying_contract"], ACCOUNT);
    assert_eq!(td["raw_json"], typed_data.as_str());
    let request: Value = serde_json::from_str(&typed_data).unwrap();
    // OWS has no layout for this circuit: the typing is the caller's, the bytes are what is signed.
    let signed_bytes = [
        "44".repeat(32),
        "e0930400000000000000000000000000".into(),
        "aa".repeat(32),
        "c05a2e6b00000000".into(),
        "66".repeat(32),
    ]
    .concat();
    assert_eq!(
        td["chain_extra"],
        json!({
            "public_key": public_key(&wallet),
            "circuit": "swap_exact_in",
            "args": request["args"],
            "witnesses": request["witnesses"],
            "types_checked": false,
            "signed_bytes": signed_bytes,
            "auth_nonce": "7"
        })
    );
    assert_eq!(input["policy_config"]["max_per_call"], "300000");
}

#[test]
fn a_denying_policy_gets_no_authorisation_and_the_owner_still_signs() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "agent-key", BIND);
    let (policy_id, seen) = save_script_policy(
        dir.path(),
        "dex-only",
        r#"echo '{"allow": false, "reason": "amount 400000 > 300000"}'"#,
        None,
    );
    let token = token_for(dir.path(), "agent-key", &policy_id);
    let typed_data = authorisation(ACCOUNT, "400000");
    match sign(dir.path(), "agent-key", CHAIN, &typed_data, Some(&token)).unwrap_err() {
        OwsLibError::Core(ows_core::OwsError::PolicyDenied { policy_id, reason }) => {
            assert_eq!(policy_id, "dex-only");
            assert_eq!(reason, "amount 400000 > 300000");
        }
        other => panic!("expected a policy denial, got {other:?}"),
    }
    std::fs::remove_file(&seen).unwrap();

    let result = sign(dir.path(), "agent-key", CHAIN, &typed_data, None).unwrap();
    assert_verifies(&public_key(&wallet), &typed_data, &result);
    assert!(!seen.exists(), "the owner's signature runs no policy");
}

#[test]
fn an_authorisation_for_another_account_or_network_never_reaches_a_policy() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "agent-key", BIND);
    let (policy_id, marker) = save_marker_policy(dir.path());
    let token = token_for(dir.path(), "agent-key", &policy_id);

    for credential in [None, Some(token.as_str())] {
        let err = sign(
            dir.path(),
            "agent-key",
            CHAIN,
            &authorisation(&"22".repeat(32), "1"),
            credential,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!(
                "`account`: expected {ACCOUNT}, the account the wallet's key is bound to"
            )),
            "{err}"
        );
        let err = sign(
            dir.path(),
            "agent-key",
            "midnight:preview",
            &authorisation(ACCOUNT, "1"),
            credential,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!(
                "bound to {BIND}, not to an account on midnight:preview"
            )),
            "{err}"
        );
        let malformed = authorisation(ACCOUNT, "1").replace("Uint<128>", "Uint<256>");
        assert!(sign(dir.path(), "agent-key", CHAIN, &malformed, credential).is_err());
    }
    assert!(
        !marker.exists(),
        "a refused request must not reach a policy"
    );
}

#[test]
fn an_unbound_key_or_a_mnemonic_wallet_signs_no_authorisation() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    store_unbound(dir.path(), "unbound");
    ops::create_wallet("mnemonic", None, None, vault).unwrap();
    let (policy_id, marker) = save_marker_policy(dir.path());
    let token = key_ops::create_api_key(
        "agent",
        &["unbound".into(), "mnemonic".into()],
        &[policy_id],
        "",
        None,
        vault,
    )
    .unwrap()
    .0;

    let typed_data = authorisation(ACCOUNT, "1");
    for credential in [None, Some(token.as_str())] {
        let err = sign(dir.path(), "unbound", CHAIN, &typed_data, credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bound to nothing"), "{err}");
        let err = sign(dir.path(), "mnemonic", CHAIN, &typed_data, credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("key-only JubJub wallet"), "{err}");
    }
    assert!(!marker.exists());
}
