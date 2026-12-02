use super::*;
use crate::chains::midnight_jubjub::{
    grant_request_validity, request_digest, verify_digest_signature, DIGEST_SIGNATURE_LEN,
};

const CHAIN: &str = "midnight:stagenet";
const ACCOUNT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn key_pair() -> (JubjubKey, String) {
    let key = JubjubKey::generate().unwrap();
    let pk = hex::encode(key.public_key().unwrap());
    (key, pk)
}

fn key_only(public_key: &str, bind: Option<&str>) -> KeyType {
    KeyType::KeyOnly(KeyOnlyKey {
        curve: KeyCurve::Jubjub,
        public_key: public_key.to_string(),
        bind: bind.map(String::from),
    })
}

fn bound(public_key: &str) -> KeyType {
    key_only(public_key, Some(&format!("{CHAIN}:{ACCOUNT}")))
}

fn draft() -> String {
    format!(
        r#"{{"chain":"{CHAIN}","aud":"https://authoriser.example","client_id":"self:treasury-agent","account":"{ACCOUNT}","grants":[{{"slot":0,"scope":["midnight:account:withdraw_shielded"],"bounds":{{"cap":"500000"}}}}]}}"#
    )
}

fn refusal(key: &KeyType, json: &str) -> String {
    typed_data_context(CHAIN, key, json)
        .unwrap_err()
        .to_string()
}

#[test]
fn only_a_bound_key_only_jubjub_wallet_signs_midnight_typed_data() {
    let (_, pk) = key_pair();
    assert!(refusal(&KeyType::Mnemonic, &draft()).contains("key-only JubJub wallet"));
    assert!(refusal(&KeyType::PrivateKey, &draft()).contains("key-only JubJub wallet"));
    assert!(refusal(&key_only(&pk, None), &draft()).contains("bound to nothing"));
    let elsewhere = key_only(&pk, Some(&format!("midnight:preview:{ACCOUNT}")));
    assert!(refusal(&elsewhere, &draft()).contains(&format!(
        "bound to midnight:preview:{ACCOUNT}, not to an account on {CHAIN}"
    )));
    let evm = key_only(
        &pk,
        Some("eip155:1:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb"),
    );
    assert!(refusal(&evm, &draft()).contains("not to an account on midnight:stagenet"));
    let short = key_only(&pk, Some(&format!("{CHAIN}:abcd")));
    assert!(refusal(&short, &draft()).contains("names no Midnight account contract"));

    let (secret, _) = key_pair();
    for key in [KeyType::Mnemonic, key_only(&pk, None)] {
        assert!(sign_typed_data(CHAIN, &key, secret.to_secret().expose(), &draft()).is_err());
    }
}

#[test]
fn a_grant_request_draft_is_described_for_the_policies() {
    let (_, pk) = key_pair();
    let context = typed_data_context(CHAIN, &bound(&pk), &draft()).unwrap();
    assert_eq!(context.primary_type, "GrantRequest");
    assert_eq!(
        context.domain_name.as_deref(),
        Some("midnight:account:grant:request:v1")
    );
    assert_eq!(context.verifying_contract.as_deref(), Some(ACCOUNT));
    assert_eq!(context.domain_chain_id, None);
    assert_eq!(context.raw_json, draft());
    assert_eq!(
        context.chain_extra,
        Some(json!({
            "public_key": pk,
            "fields": serde_json::from_str::<Value>(&draft()).unwrap()
        }))
    );
}

/// serde_json reads an object whose first key is its own private token as the number (or raw JSON)
/// inside, where every other parser sees an object. Such a key is refused wherever it stands
/// and however it is escaped, so a policy reading `raw_json` sees the value OWS signs.
#[test]
fn a_key_serde_json_reads_as_its_own_is_refused() {
    let (_, pk) = key_pair();
    let mut cases = Vec::new();
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
        "$serde_json::private::RawValue",
        "$serde_json::private::Other",
    ] {
        cases.extend([
            draft().replace(r#""slot":0"#, &format!(r#""slot":{{"{key}":"0"}}"#)),
            draft().replace(r#""slot":0"#, &format!(r#""slot":0,"{key}":"0""#)),
            draft().replace(r#"{"chain""#, &format!(r#"{{"{key}":"0","chain""#)),
        ]);
    }
    cases.push(r#"{"$serde_json::private::RawValue":"{}"}"#.to_string());
    for json in cases {
        let refusal = refusal(&bound(&pk), &json);
        assert!(
            refusal.contains("$serde_json::private::"),
            "{json}: {refusal}"
        );
    }
}

/// The parser hands a number past 64 bits or with a fraction over under the same token, so refusing
/// the key must not refuse the number; nor is the token refused as a value.
#[test]
fn a_number_of_any_size_stays_allowed_in_a_grant_request() {
    let (_, pk) = key_pair();
    for number in ["0", "-1", "1.5", "340282366920938463463374607431768211455"] {
        let json = draft().replace(
            r#""slot":0"#,
            &format!(r#""slot":{number},"note":"$serde_json::private::Number""#),
        );
        let context = typed_data_context(CHAIN, &bound(&pk), &json).unwrap();
        let fields = &context.chain_extra.unwrap()["fields"];
        assert_eq!(fields["grants"][0]["slot"].to_string(), number);
    }
}

#[test]
fn a_draft_for_another_account_or_network_or_already_completed_is_refused() {
    let (_, pk) = key_pair();
    let key = bound(&pk);
    let other_account = draft().replace(ACCOUNT, &"22".repeat(32));
    assert!(refusal(&key, &other_account).contains("`account`: expected"));
    let other_network = draft().replace(CHAIN, "midnight:preview");
    assert!(refusal(&key, &other_network).contains("is not midnight:stagenet"));
    for member in ["v", "grantee", "iat", "exp", "nonce"] {
        let completed = draft().replacen('{', &format!(r#"{{"{member}":1,"#), 1);
        assert!(refusal(&key, &completed).contains(member), "{member}");
    }
    assert!(typed_data_context("midnight:preview", &key, &draft()).is_err());
}

#[test]
fn a_signed_grant_request_comes_back_with_its_request_text() {
    let (key, pk) = key_pair();
    let signed = sign_typed_data(CHAIN, &bound(&pk), key.to_secret().expose(), &draft()).unwrap();
    let request = signed.signed_data.unwrap();
    assert_eq!(signed.output.signature.len(), DIGEST_SIGNATURE_LEN);
    assert_eq!(
        signed.output.public_key.as_deref(),
        Some(&hex::decode(&pk).unwrap()[..])
    );
    verify_digest_signature(
        &hex::decode(&pk).unwrap(),
        &request_digest(&request),
        &signed.output.signature,
    )
    .unwrap();
    let (iat, exp) = grant_request_validity(&request).unwrap();
    assert_eq!(exp - iat, 600);
}

#[test]
fn a_secret_that_is_not_the_listed_key_signs_nothing() {
    let (_, pk) = key_pair();
    let (other, _) = key_pair();
    let err = sign_typed_data(CHAIN, &bound(&pk), other.to_secret().expose(), &draft())
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not match the public key"), "{err}");
}
