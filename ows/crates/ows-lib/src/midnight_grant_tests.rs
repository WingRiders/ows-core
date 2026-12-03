//! Midnight's typed data through the library, owner and token alike: a bound key-only JubJub
//! wallet signs MIP-0033 grant requests, and grant withdrawals as authorisations under MIP-0033's
//! grant scheme, for the account its key is bound to, and nothing for any other account, network or
//! wallet.

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ows_core::{PolicyAction, PolicyRule};
use ows_signer::chains::midnight_jubjub::{request_digest, verify_digest_signature};
use serde_json::Value;

use crate::error::OwsLibError;
use crate::key_only_tests::{create_bound, public_key, save_marker_policy, store_unbound, BIND};
use crate::{key_ops, ops, policy_store, SignResult};

pub(crate) const CHAIN: &str = "midnight:stagenet";
pub(crate) const ACCOUNT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn draft() -> String {
    format!(
        r#"{{
  "chain": "{CHAIN}",
  "aud": "https://authoriser.example",
  "client_id": "self:treasury-agent",
  "account": "{ACCOUNT}",
  "grants": [{{
    "slot": 0,
    "scope": ["midnight:account:read", "midnight:account:withdraw_shielded"],
    "bounds": {{ "color": "{}", "per_call_cap": "500000", "cap": "2000000",
                 "max_coin_value": "2000000", "expires_at": 1798200000,
                 "recipient": {{ "kind": "zswap", "value": "{}" }} }}
  }}],
  "read_pk": "{}"
}}"#,
        "44".repeat(32),
        "33".repeat(32),
        "55".repeat(32)
    )
}

/// A policy whose script saves its stdin next to it, then runs `body`.
pub(crate) fn save_script_policy(
    dir: &Path,
    id: &str,
    body: &str,
    timeout_ms: Option<u64>,
) -> (String, PathBuf) {
    let seen = dir.join(format!("{id}.stdin.json"));
    let script = dir.join(format!("{id}.sh"));
    std::fs::write(
        &script,
        format!("#!/bin/sh\ncat > {}\n{body}\n", seen.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let policy = ows_core::Policy {
        id: id.into(),
        name: id.into(),
        version: 1,
        created_at: "2026-11-30T10:00:00Z".into(),
        rules: vec![PolicyRule::AllowedChains {
            chain_ids: vec![CHAIN.into()],
        }],
        executable: Some(script.to_str().unwrap().into()),
        config: Some(serde_json::json!({"max_per_call": "300000"})),
        timeout_ms,
        action: PolicyAction::Deny,
    };
    policy_store::save_policy(&policy, Some(dir)).unwrap();
    (policy.id, seen)
}

pub(crate) fn token_for(dir: &Path, wallet: &str, policy_id: &str) -> String {
    key_ops::create_api_key(
        "treasury-agent",
        &[wallet.into()],
        &[policy_id.into()],
        "",
        None,
        Some(dir),
    )
    .unwrap()
    .0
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

/// The request text a signed grant request carries, decoded, checked against its key signature.
fn verified_request(result: &SignResult, public_key: &str) -> String {
    let request = result
        .signed_data
        .clone()
        .expect("a grant request comes back");
    verify_digest_signature(
        &hex::decode(public_key).unwrap(),
        &request_digest(&request),
        &hex::decode(&result.signature).unwrap(),
    )
    .unwrap();
    String::from_utf8(URL_SAFE_NO_PAD.decode(&request).unwrap()).unwrap()
}

#[test]
fn the_owner_signs_a_grant_request_for_the_bound_account() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "treasury-agent", BIND);
    let pk = public_key(&wallet);

    let result = sign(dir.path(), "treasury-agent", CHAIN, &draft(), None).unwrap();
    assert_eq!(result.signature.len(), 192);
    let json = verified_request(&result, &pk);
    assert!(
        json.starts_with(&format!(
            r#"{{"v":1,"chain":"{CHAIN}","aud":"https://authoriser.example","client_id":"self:treasury-agent","account":"{ACCOUNT}","grants":[{{"slot":0,"#
        )),
        "{json}"
    );
    let request: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        request["grantee"],
        serde_json::json!({"scheme": "schnorr_jubjub", "pk": pk})
    );
    let iat = request["iat"].as_u64().unwrap();
    assert_eq!(request["exp"].as_u64().unwrap() - iat, 600);
    let now = chrono::Utc::now().timestamp() as u64;
    assert!(iat <= now && now - iat < 60);
    assert_eq!(request["nonce"].as_str().unwrap().len(), 64);

    // Signed again, the same draft gets a fresh nonce and so a fresh request.
    let again = sign(dir.path(), "treasury-agent", CHAIN, &draft(), None).unwrap();
    assert_ne!(again.signed_data, result.signed_data);
}

#[test]
fn a_token_signs_a_grant_request_once_its_policy_allows_it() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "g", BIND);
    let (policy_id, seen) = save_script_policy(
        dir.path(),
        "passport-grant",
        r#"echo '{"allow": true}'"#,
        None,
    );
    let token = token_for(dir.path(), "g", &policy_id);

    let result = sign(dir.path(), "g", CHAIN, &draft(), Some(&token)).unwrap();
    verified_request(&result, &public_key(&wallet));

    let input: Value = serde_json::from_str(&std::fs::read_to_string(seen).unwrap()).unwrap();
    assert_eq!(input["chain_id"], CHAIN);
    assert_eq!(input["wallet_id"], wallet.id.as_str());
    assert_eq!(input["request_type"], "sign_typed_data");
    assert!(input.get("transaction").is_none());
    let td = &input["typed_data"];
    assert_eq!(td["primary_type"], "GrantRequest");
    assert_eq!(td["domain_name"], "midnight:account:grant:request:v1");
    assert_eq!(td["verifying_contract"], ACCOUNT);
    assert_eq!(td["raw_json"], draft().as_str());
    assert_eq!(
        td["chain_extra"],
        serde_json::json!({
            "public_key": public_key(&wallet),
            "fields": serde_json::from_str::<Value>(&draft()).unwrap()
        })
    );
    assert_eq!(input["policy_config"]["max_per_call"], "300000");
}

#[test]
fn a_token_whose_policy_denies_grant_requests_gets_none() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let (policy_id, _) = save_script_policy(
        dir.path(),
        "passport-grant",
        r#"echo '{"allow": false, "reason": "grant requests are the owner'"'"'s"}'"#,
        None,
    );
    let token = token_for(dir.path(), "g", &policy_id);
    match sign(dir.path(), "g", CHAIN, &draft(), Some(&token)).unwrap_err() {
        OwsLibError::Core(ows_core::OwsError::PolicyDenied { policy_id, reason }) => {
            assert_eq!(policy_id, "passport-grant");
            assert_eq!(reason, "grant requests are the owner's");
        }
        other => panic!("expected a policy denial, got {other:?}"),
    }
    // The owner's passphrase skips the token's policy, as on any wallet.
    assert!(sign(dir.path(), "g", CHAIN, &draft(), None).is_ok());
}

#[test]
fn a_grant_request_for_another_account_or_network_or_without_grants_never_reaches_a_policy() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let (policy_id, marker) = save_marker_policy(dir.path());
    let token = token_for(dir.path(), "g", &policy_id);

    for credential in [None, Some(token.as_str())] {
        let other_account = draft().replace(ACCOUNT, &"22".repeat(32));
        let err = sign(dir.path(), "g", CHAIN, &other_account, credential)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!(
                "`account`: expected {ACCOUNT}, the account the wallet's key is bound to"
            )),
            "{err}"
        );
        let err = sign(dir.path(), "g", "midnight:preview", &draft(), credential)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!(
                "bound to {BIND}, not to an account on midnight:preview"
            )),
            "{err}"
        );
        let other_chain = draft().replace(CHAIN, "midnight:preview");
        let err = sign(dir.path(), "g", CHAIN, &other_chain, credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not midnight:stagenet"), "{err}");
        let completed = draft().replacen('{', r#"{"nonce":"00","#, 1);
        let err = sign(dir.path(), "g", CHAIN, &completed, credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("`nonce`"), "{err}");
        let no_grants = draft().replace(r#""grants""#, r#""grant""#);
        let err = sign(dir.path(), "g", CHAIN, &no_grants, credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has no `grants`"), "{err}");
    }
    assert!(
        !marker.exists(),
        "a refused request must not reach a policy"
    );
}

#[test]
fn only_a_bound_key_only_jubjub_wallet_signs_midnight_typed_data() {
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

    for credential in [None, Some(token.as_str())] {
        let err = sign(dir.path(), "unbound", CHAIN, &draft(), credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bound to nothing"), "{err}");
        let err = sign(dir.path(), "mnemonic", CHAIN, &draft(), credential)
            .unwrap_err()
            .to_string();
        assert!(err.contains("key-only JubJub wallet"), "{err}");
    }
    assert!(!marker.exists());
}

#[test]
fn a_key_only_wallet_takes_no_index_or_address() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let token = token_for(dir.path(), "g", &save_marker_policy(dir.path()).0);
    for credential in [None, Some(token.as_str())] {
        for (index, address) in [(Some(1), None), (None, Some(ACCOUNT))] {
            let err = ops::sign_typed_data(
                "g",
                CHAIN,
                &draft(),
                credential,
                index,
                address,
                Some(dir.path()),
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("has no accounts"), "{err}");
        }
    }
}

/// A `withdraw_shielded` grant withdrawal of `amount`, as an authorisation under MIP-0033's grant
/// scheme: the operation's arguments in the circuit's order, the coin it consumes as its witness.
fn withdrawal_json(amount: &str) -> String {
    serde_json::json!({
        "scheme": "midnight:account:grant:auth:v1",
        "account": ACCOUNT,
        "circuit": "withdraw_shielded",
        "grantId": "9c".repeat(32),
        "issuedAt": "41",
        "args": [
            {"type": "ZswapCoinPublicKey", "value": "33".repeat(32)},
            {"type": "Bytes<32>", "value": "44".repeat(32)},
            {"type": "Uint<128>", "value": amount},
            {"type": "Bytes<192>", "value": "ab".repeat(192)},
            {"type": "Bytes<32>", "value": "55".repeat(32)}
        ],
        "witnesses": [{"type": "QualifiedShieldedCoinInfo", "fields": [
            {"type": "Bytes<32>", "value": "66".repeat(32)},
            {"type": "Bytes<32>", "value": "44".repeat(32)},
            {"type": "Uint<128>", "value": "450000"},
            {"type": "Uint<64>", "value": "1093"}
        ]}],
        "nonce": "0"
    })
    .to_string()
}

fn assert_withdrawal_verifies(public_key: &str, typed_data: &str, result: &SignResult) {
    let signature = hex::decode(&result.signature).unwrap();
    assert_eq!(signature.len(), 104);
    assert!(result.signed_data.is_none());
    ows_signer::chains::midnight_auth::verify_authorisation_signature(
        &hex::decode(public_key).unwrap(),
        &ows_signer::chains::midnight_auth::AuthorisationRequest::parse(typed_data).unwrap(),
        &signature,
    )
    .unwrap();
}

const DENY_400K: &str = r#"echo '{"allow": false, "reason": "[R1] your rule: 400 000 > 300 000"}'"#;

#[test]
fn a_token_signs_a_withdrawal_through_its_policy_which_reads_the_chain_extra() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "g", BIND);
    let (policy_id, seen) = save_script_policy(
        dir.path(),
        "passport-grant",
        r#"echo '{"allow": true}'"#,
        None,
    );
    let token = token_for(dir.path(), "g", &policy_id);
    let typed_data = withdrawal_json("300000");

    let result = sign(dir.path(), "g", CHAIN, &typed_data, Some(&token)).unwrap();
    assert_withdrawal_verifies(&public_key(&wallet), &typed_data, &result);

    let input: Value = serde_json::from_str(&std::fs::read_to_string(seen).unwrap()).unwrap();
    assert_eq!(input["chain_id"], CHAIN);
    assert_eq!(input["wallet_id"], wallet.id.as_str());
    assert_eq!(input["request_type"], "sign_typed_data");
    assert!(input.get("transaction").is_none());
    let td = &input["typed_data"];
    assert_eq!(td["primary_type"], "withdraw_shielded");
    assert_eq!(td["verifying_contract"], ACCOUNT);
    assert_eq!(
        td["domain_name"],
        "midnight:account:grant:auth:v1:withdraw_shielded"
    );
    assert_eq!(td["raw_json"], typed_data.as_str());
    let request: Value = serde_json::from_str(&typed_data).unwrap();
    let signed_bytes = [
        "33".repeat(32),
        "44".repeat(32),
        "e0930400000000000000000000000000".into(),
        "ab".repeat(192),
        "55".repeat(32),
        "66".repeat(32),
        "44".repeat(32),
        "d0dd0600000000000000000000000000".into(),
        "4504000000000000".into(),
    ]
    .concat();
    assert_eq!(
        td["chain_extra"],
        serde_json::json!({
            "public_key": public_key(&wallet),
            "circuit": "withdraw_shielded",
            "args": request["args"],
            "witnesses": request["witnesses"],
            "types_checked": true,
            "signed_bytes": signed_bytes,
            "grant_id": "9c".repeat(32),
            "issued_at": "41",
            "nonce": "0"
        })
    );
    assert!(input.get("midnight").is_none());
    assert_eq!(input["policy_config"]["max_per_call"], "300000");
}

#[test]
fn a_denying_policy_gets_no_signature_and_its_reason_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let (policy_id, seen) = save_script_policy(dir.path(), "passport-grant", DENY_400K, None);
    let token = token_for(dir.path(), "g", &policy_id);
    match sign(
        dir.path(),
        "g",
        CHAIN,
        &withdrawal_json("400000"),
        Some(&token),
    )
    .unwrap_err()
    {
        OwsLibError::Core(ows_core::OwsError::PolicyDenied { policy_id, reason }) => {
            assert_eq!(policy_id, "passport-grant");
            assert_eq!(reason, "[R1] your rule: 400 000 > 300 000");
        }
        other => panic!("expected a policy denial, got {other:?}"),
    }
    assert!(seen.exists());
}

/// The owner's passphrase skips policies on a key-only wallet as on any wallet: the token's policy
/// would deny this withdrawal, and the owner still signs it.
#[test]
fn the_owner_signs_a_withdrawal_without_the_tokens_policy() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = create_bound(dir.path(), "g", BIND);
    let (policy_id, seen) = save_script_policy(dir.path(), "passport-grant", DENY_400K, None);
    token_for(dir.path(), "g", &policy_id);
    let typed_data = withdrawal_json("400000");

    let result = sign(dir.path(), "g", CHAIN, &typed_data, None).unwrap();
    assert_withdrawal_verifies(&public_key(&wallet), &typed_data, &result);
    assert!(!seen.exists(), "the owner's signature runs no policy");
}

#[test]
fn a_policy_that_runs_out_of_time_denies_the_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let (policy_id, _) = save_script_policy(
        dir.path(),
        "slow-node",
        "sleep 2\necho '{\"allow\": true}'",
        Some(200),
    );
    let token = token_for(dir.path(), "g", &policy_id);
    let err = sign(
        dir.path(),
        "g",
        CHAIN,
        &withdrawal_json("300000"),
        Some(&token),
    )
    .unwrap_err();
    assert!(
        matches!(&err, OwsLibError::Core(ows_core::OwsError::PolicyDenied { reason, .. }) if reason.contains("timed out")),
        "{err:?}"
    );
}

#[test]
fn a_malformed_withdrawal_or_one_for_another_account_never_reaches_a_policy() {
    let dir = tempfile::tempdir().unwrap();
    create_bound(dir.path(), "g", BIND);
    let (policy_id, marker) = save_marker_policy(dir.path());
    let token = token_for(dir.path(), "g", &policy_id);

    let mut overflowing: Value = serde_json::from_str(&withdrawal_json("1")).unwrap();
    overflowing["args"][2]["type"] = "Uint<8>".into();
    overflowing["args"][2]["value"] = "300".into();
    // The bytes of a 400 000 withdrawal, cut so that a policy reading `args[2]` would see 51.
    let mut retyped: Value = serde_json::from_str(&withdrawal_json("400000")).unwrap();
    let honest = retyped["args"].as_array().unwrap().clone();
    let mut args = vec![
        serde_json::json!({"type": "Bytes<1>", "value": "33"}),
        serde_json::json!({"type": "Bytes<1>", "value": "33"}),
        serde_json::json!({"type": "Uint<8>", "value": "51"}),
        serde_json::json!({"type": "Bytes<29>", "value": "33".repeat(29)}),
    ];
    args.extend_from_slice(&honest[1..]);
    retyped["args"] = args.into();
    let mut other_scheme: Value = serde_json::from_str(&withdrawal_json("1")).unwrap();
    other_scheme["scheme"] = "midnight:account:auth:v1".into();
    let mut other_account: Value = serde_json::from_str(&withdrawal_json("1")).unwrap();
    other_account["account"] = "22".repeat(32).into();
    for credential in [None, Some(token.as_str())] {
        for typed_data in [&overflowing, &retyped, &other_scheme] {
            assert!(sign(dir.path(), "g", CHAIN, &typed_data.to_string(), credential).is_err());
        }
        let err = sign(
            dir.path(),
            "g",
            CHAIN,
            &other_account.to_string(),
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
            "g",
            "midnight:preview",
            &withdrawal_json("1"),
            credential,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("not to an account on midnight:preview"),
            "{err}"
        );
    }
    assert!(!marker.exists());
}

#[test]
fn a_token_for_a_key_only_wallet_signs_withdrawals_and_still_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Some(dir.path());
    let wallet = create_bound(dir.path(), "g", BIND);
    let (policy_id, _) = save_script_policy(dir.path(), "allow", r#"echo '{"allow": true}'"#, None);
    let token = token_for(dir.path(), "g", &policy_id);
    let typed_data = withdrawal_json("300000");
    let signed = sign(dir.path(), "g", CHAIN, &typed_data, Some(&token)).unwrap();
    assert_withdrawal_verifies(&public_key(&wallet), &typed_data, &signed);
    let err = ops::sign_message("g", CHAIN, "hi", Some(&token), None, None, None, vault)
        .unwrap_err()
        .to_string();
    assert!(err.contains("holds a single jubjub key"), "{err}");
}
