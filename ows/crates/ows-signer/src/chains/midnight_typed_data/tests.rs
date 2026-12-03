use super::*;
use crate::chains::midnight_auth::{verify_authorisation_signature, AUTHORISATION_SIGNATURE_LEN};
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
        scheme: None,
    })
}

/// A key bound to the account, made without a scheme: a grant key.
fn bound(public_key: &str) -> KeyType {
    key_only(public_key, Some(&format!("{CHAIN}:{ACCOUNT}")))
}

/// A key bound to the account and made for `scheme`.
fn made_for(scheme: &str, public_key: &str) -> KeyType {
    let KeyType::KeyOnly(mut key) = bound(public_key) else {
        unreachable!("a key-only key");
    };
    key.scheme = Some(scheme.into());
    KeyType::KeyOnly(key)
}

/// A key for a contract that gates its circuits by MIP-0013.
fn contract_key(public_key: &str) -> KeyType {
    made_for(AUTH_SCHEME, public_key)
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

/// A key lists the domains it signs exactly when it signs anything at all: a key-only JubJub key
/// bound to an account on the chain, and then the domains of the scheme it was made for, as the MIPs
/// name them.
#[test]
fn a_bound_jubjub_key_lists_the_domains_it_signs_and_any_other_key_none() {
    let (_, pk) = key_pair();
    for grant_key in [bound(&pk), made_for(GRANT_AUTH_SCHEME, &pk)] {
        assert_eq!(
            typed_data_domains(CHAIN, &grant_key),
            [
                "midnight:account:grant:request:v1",
                "midnight:account:grant:auth:v1",
            ]
        );
    }
    assert_eq!(
        typed_data_domains(CHAIN, &contract_key(&pk)),
        ["midnight:account:auth:v1"]
    );
    let elsewhere = key_only(&pk, Some(&format!("midnight:preview:{ACCOUNT}")));
    let short = key_only(&pk, Some(&format!("{CHAIN}:abcd")));
    for key in [
        KeyType::Mnemonic,
        KeyType::PrivateKey,
        key_only(&pk, None),
        elsewhere,
        short,
        made_for("midnight:account:auth:k1:v1", &pk),
    ] {
        assert!(typed_data_domains(CHAIN, &key).is_empty(), "{key:?}");
    }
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
/// inside, where every other parser sees an object. Both forms refuse such a key wherever it stands
/// and however it is escaped, so a policy reading `raw_json` sees the value OWS signs.
#[test]
fn a_key_serde_json_reads_as_its_own_is_refused_in_both_forms() {
    let (_, pk) = key_pair();
    let authorisation = json!({
        "scheme": "midnight:account:auth:v1", "account": ACCOUNT, "circuit": "set_note",
        "args": [{"type": "Note", "fields": [{"type": "Uint<64>", "value": 5}]}],
        "witnesses": [], "authNonce": 7
    })
    .to_string();
    typed_data_context(CHAIN, &contract_key(&pk), &authorisation).unwrap();
    let mut cases = Vec::new();
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
        "$serde_json::private::RawValue",
        "$serde_json::private::Other",
    ] {
        cases.extend([
            authorisation.replace("7", &format!(r#"{{"{key}":"7"}}"#)),
            authorisation.replace(r#""value":5"#, &format!(r#""value":{{"{key}" : "5"}}"#)),
            draft().replace(r#""slot":0"#, &format!(r#""slot":{{"{key}":"0"}}"#)),
            draft().replace(r#""slot":0"#, &format!(r#""slot":0,"{key}":"0""#)),
            draft().replace(r#"{"chain""#, &format!(r#"{{"{key}":"0","chain""#)),
        ]);
    }
    cases.push(r#"{"$serde_json::private::RawValue":"{}"}"#.to_string());
    for json in cases {
        let key = if json.starts_with(r#"{"account""#) || json.contains(r#""circuit""#) {
            contract_key(&pk)
        } else {
            bound(&pk)
        };
        let refusal = refusal(&key, &json);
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

/// A grant withdrawal of `operation` for `account`, as an authorisation under MIP-0033's grant
/// scheme: the operation's arguments in the circuit's order and, on the shielded twins, the coin the
/// call consumes as its witness value.
fn withdrawal(operation: &str, account: &str) -> String {
    let (args, witnesses) = if operation == "withdraw_unshielded" {
        (
            json!([
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "300000"},
                {"type": "UserAddress", "value": "77".repeat(32)}
            ]),
            json!([]),
        )
    } else {
        let recipient = if operation == "withdraw_shielded" {
            "ZswapCoinPublicKey"
        } else {
            "ContractAddress"
        };
        (
            json!([
                {"type": recipient, "value": "33".repeat(32)},
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "300000"},
                {"type": "Bytes<192>", "value": "ab".repeat(192)},
                {"type": "Bytes<32>", "value": "55".repeat(32)}
            ]),
            json!([{"type": "QualifiedShieldedCoinInfo", "fields": [
                {"type": "Bytes<32>", "value": "66".repeat(32)},
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "450000"},
                {"type": "Uint<64>", "value": "1093"}
            ]}]),
        )
    };
    json!({
        "scheme": "midnight:account:grant:auth:v1",
        "account": account,
        "circuit": operation,
        "grantId": "9c".repeat(32),
        "issuedAt": "41",
        "args": args,
        "witnesses": witnesses,
        "nonce": "0"
    })
    .to_string()
}

const OPERATIONS: [&str; 3] = [
    "withdraw_shielded",
    "withdraw_shielded_to_contract",
    "withdraw_unshielded",
];

/// A grant withdrawal's policy context is an authorisation's: the operation as the primary type,
/// its tag as the domain, and the grant's own members under MIP-0033's names, with no call record.
#[test]
fn a_withdrawal_is_described_with_its_grant_members_args_and_witnesses() {
    let (_, pk) = key_pair();
    let json = withdrawal("withdraw_shielded", ACCOUNT);
    let context = typed_data_context(CHAIN, &bound(&pk), &json).unwrap();
    assert_eq!(context.primary_type, "withdraw_shielded");
    assert_eq!(
        context.domain_name.as_deref(),
        Some("midnight:account:grant:auth:v1:withdraw_shielded")
    );
    assert_eq!(context.verifying_contract.as_deref(), Some(ACCOUNT));
    assert_eq!(context.raw_json, json);
    let request: Value = serde_json::from_str(&json).unwrap();
    // The arguments then the coin, each value at its width, integers little-endian.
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
        context.chain_extra,
        Some(json!({
            "public_key": pk,
            "circuit": "withdraw_shielded",
            "args": request["args"],
            "witnesses": request["witnesses"],
            "types_checked": true,
            "signed_bytes": signed_bytes,
            "grant_id": "9c".repeat(32),
            "issued_at": "41",
            "nonce": "0"
        }))
    );
}

/// A policy compares text, so one call has to read the same however its caller writes it; only
/// `raw_json` stays as sent. Each spelling is the same challenge, so one signature fits them all.
#[test]
fn one_call_written_differently_gives_the_policy_the_same_values() {
    let (key, pk) = key_pair();
    let plain = withdrawal("withdraw_shielded", ACCOUNT);
    let upper = |byte: &str, len: usize| format!("0x{}", byte.repeat(len).to_uppercase());
    let mut padded: Value = serde_json::from_str(&plain).unwrap();
    padded["args"][2]["value"] = json!("0300000");
    padded["witnesses"][0]["fields"][3]["value"] = json!("01093");
    let mut numbers: Value = serde_json::from_str(&plain).unwrap();
    numbers["args"][2]["value"] = json!(300000);
    numbers["witnesses"][0]["fields"][2]["value"] = json!(450000);
    let mut hex_case: Value = serde_json::from_str(&plain).unwrap();
    hex_case["args"][3]["value"] = json!(upper("ab", 192));
    hex_case["witnesses"][0]["fields"][0]["value"] = json!(upper("66", 32));

    let expected = typed_data_context(CHAIN, &bound(&pk), &plain).unwrap();
    let signed = sign_typed_data(CHAIN, &bound(&pk), key.to_secret().expose(), &plain).unwrap();
    for json in [padded, numbers, hex_case].map(|request| request.to_string()) {
        let context = typed_data_context(CHAIN, &bound(&pk), &json).unwrap();
        assert_eq!(context.raw_json, json);
        assert_eq!(context.chain_extra, expected.chain_extra);
        verify_authorisation_signature(
            &hex::decode(&pk).unwrap(),
            &AuthorisationRequest::parse(&json).unwrap(),
            &signed.output.signature,
        )
        .unwrap();
    }
}

#[test]
fn every_withdrawal_signs_in_the_ground_form_and_verifies() {
    let (key, pk) = key_pair();
    for operation in OPERATIONS {
        let json = withdrawal(operation, ACCOUNT);
        let signed = sign_typed_data(CHAIN, &bound(&pk), key.to_secret().expose(), &json).unwrap();
        assert!(signed.signed_data.is_none());
        assert_eq!(signed.output.signature.len(), AUTHORISATION_SIGNATURE_LEN);
        verify_authorisation_signature(
            &hex::decode(&pk).unwrap(),
            &AuthorisationRequest::parse(&json).unwrap(),
            &signed.output.signature,
        )
        .unwrap_or_else(|e| panic!("{operation}: {e}"));
    }
}

#[test]
fn a_withdrawal_for_another_account_or_network_is_refused() {
    let (key, pk) = key_pair();
    let other = withdrawal("withdraw_shielded", &"22".repeat(32));
    let err = refusal(&bound(&pk), &other);
    assert!(
        err.contains(&format!(
            "`account`: expected {ACCOUNT}, the account the wallet's key is bound to"
        )),
        "{err}"
    );
    assert!(sign_typed_data(CHAIN, &bound(&pk), key.to_secret().expose(), &other).is_err());

    let json = withdrawal("withdraw_shielded", ACCOUNT);
    assert!(typed_data_context("midnight:preview", &bound(&pk), &json)
        .unwrap_err()
        .to_string()
        .contains("not to an account on midnight:preview"));
    assert!(refusal(&KeyType::Mnemonic, &json).contains("key-only JubJub wallet"));
}

/// An authorisation request in MIP-0013's terms, for `account`: a circuit with a struct argument and
/// a witness value.
fn authorisation(account: &str) -> String {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": account,
        "circuit": "swap_exact_in",
        "args": [
            {"type": "Order", "fields": [
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "300000"},
                {"type": "ContractAddress", "value": "aa".repeat(32)}
            ]},
            {"type": "Uint<64>", "value": "1798200000"}
        ],
        "witnesses": [{"type": "Bytes<32>", "value": "66".repeat(32)}],
        "authNonce": "7"
    })
    .to_string()
}

#[test]
fn typed_data_forms_are_told_apart_by_their_top_level_members() {
    assert_eq!(
        MidnightTypedDataForm::of(&authorisation(ACCOUNT)),
        Some(MidnightTypedDataForm::Authorisation)
    );
    assert_eq!(
        MidnightTypedDataForm::of(&withdrawal("withdraw_shielded", ACCOUNT)),
        Some(MidnightTypedDataForm::Authorisation)
    );
    assert_eq!(
        MidnightTypedDataForm::of(&draft()),
        Some(MidnightTypedDataForm::GrantRequest)
    );
    assert_eq!(MidnightTypedDataForm::of("[]"), None);
    assert_eq!(MidnightTypedDataForm::of("not json"), None);
}

#[test]
fn an_authorisation_is_described_with_its_circuit_args_and_witnesses() {
    let (_, pk) = key_pair();
    let json = authorisation(ACCOUNT);
    let context = typed_data_context(CHAIN, &contract_key(&pk), &json).unwrap();
    assert_eq!(context.primary_type, "swap_exact_in");
    assert_eq!(
        context.domain_name.as_deref(),
        Some("midnight:account:auth:v1:swap_exact_in")
    );
    assert_eq!(context.verifying_contract.as_deref(), Some(ACCOUNT));
    assert_eq!(context.domain_chain_id, None);
    assert_eq!(context.domain_version, None);
    assert_eq!(context.raw_json, json);
    let request: Value = serde_json::from_str(&json).unwrap();
    let signed_bytes = [
        "44".repeat(32),
        "e0930400000000000000000000000000".into(),
        "aa".repeat(32),
        "c05a2e6b00000000".into(),
        "66".repeat(32),
    ]
    .concat();
    assert_eq!(
        context.chain_extra,
        Some(json!({
            "public_key": pk,
            "circuit": "swap_exact_in",
            "args": request["args"],
            "witnesses": request["witnesses"],
            "types_checked": false,
            "signed_bytes": signed_bytes,
            "auth_nonce": "7"
        }))
    );
}

/// `contracts` is what OWS reads from a transaction it funds. An authorisation's typing is the
/// caller's, so under neither scheme does it come in that shape, which policies trust.
#[test]
fn an_authorisation_carries_no_call_record() {
    let (_, pk) = key_pair();
    for (key, json) in [
        (contract_key(&pk), authorisation(ACCOUNT)),
        (bound(&pk), withdrawal("withdraw_shielded", ACCOUNT)),
    ] {
        let context = typed_data_context(CHAIN, &key, &json).unwrap();
        let extra = context.chain_extra.unwrap();
        assert!(extra.get("contracts").is_none(), "{extra}");
        for given in ["args", "types_checked", "signed_bytes"] {
            assert!(extra.get(given).is_some(), "{given}: {extra}");
        }
    }
}

#[test]
fn an_authorisation_signs_in_the_ground_form_and_verifies() {
    let (key, pk) = key_pair();
    let json = authorisation(ACCOUNT);
    let signed =
        sign_typed_data(CHAIN, &contract_key(&pk), key.to_secret().expose(), &json).unwrap();
    assert!(signed.signed_data.is_none());
    assert_eq!(signed.output.signature.len(), AUTHORISATION_SIGNATURE_LEN);
    assert_eq!(
        signed.output.public_key.as_deref(),
        Some(&hex::decode(&pk).unwrap()[..])
    );
    verify_authorisation_signature(
        &hex::decode(&pk).unwrap(),
        &AuthorisationRequest::parse(&json).unwrap(),
        &signed.output.signature,
    )
    .unwrap();
}

#[test]
fn an_authorisation_for_another_account_network_or_scheme_is_refused() {
    let (key, pk) = key_pair();
    let other = authorisation(&"22".repeat(32));
    let err = refusal(&contract_key(&pk), &other);
    assert!(
        err.contains(&format!(
            "`account`: expected {ACCOUNT}, the account the wallet's key is bound to"
        )),
        "{err}"
    );
    assert!(sign_typed_data(CHAIN, &contract_key(&pk), key.to_secret().expose(), &other).is_err());

    let json = authorisation(ACCOUNT);
    let err = typed_data_context("midnight:preview", &contract_key(&pk), &json)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!(
            "bound to {CHAIN}:{ACCOUNT}, not to an account on midnight:preview"
        )),
        "{err}"
    );
    assert!(sign_typed_data(
        "midnight:preview",
        &contract_key(&pk),
        key.to_secret().expose(),
        &json
    )
    .is_err());

    let other_scheme = json.replace("midnight:account:auth:v1", "midnight:account:auth:v2");
    assert!(refusal(&contract_key(&pk), &other_scheme).contains("`scheme`: expected MIP-0013's"));
}

#[test]
fn only_a_bound_key_only_jubjub_wallet_signs_an_authorisation() {
    let (key, pk) = key_pair();
    let json = authorisation(ACCOUNT);
    assert!(refusal(&key_only(&pk, None), &json).contains("bound to nothing"));
    assert!(refusal(&KeyType::Mnemonic, &json).contains("key-only JubJub wallet"));
    assert!(refusal(&KeyType::PrivateKey, &json).contains("key-only JubJub wallet"));
    for unfit in [key_only(&pk, None), KeyType::Mnemonic] {
        assert!(sign_typed_data(CHAIN, &unfit, key.to_secret().expose(), &json).is_err());
    }
    let (other, _) = key_pair();
    let err = sign_typed_data(CHAIN, &contract_key(&pk), other.to_secret().expose(), &json)
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not match the public key"), "{err}");
}

/// A key signs under the one scheme it was made for, whoever asks: a grant key none of MIP-0013's
/// tags, which on a Passport account are its device circuits, and a contract's key nothing of a grant.
#[test]
fn a_key_signs_only_under_the_scheme_it_was_made_for() {
    let (key, pk) = key_pair();
    let secret = key.to_secret();
    let device = json!({
        "scheme": AUTH_SCHEME, "account": ACCOUNT, "circuit": "add_device",
        "args": [{"type": "Bytes<32>", "value": "99".repeat(32)}], "witnesses": [], "authNonce": "0"
    })
    .to_string();
    for (made, request, expected) in [
        (
            bound(&pk),
            device.clone(),
            "expected midnight:account:grant:auth:v1",
        ),
        (
            made_for(GRANT_AUTH_SCHEME, &pk),
            device,
            "expected midnight:account:grant:auth:v1",
        ),
        (
            contract_key(&pk),
            withdrawal("withdraw_unshielded", ACCOUNT),
            "expected midnight:account:auth:v1",
        ),
        (contract_key(&pk), draft(), "signs no grant request"),
    ] {
        let refused = refusal(&made, &request);
        assert!(refused.contains(expected), "{request}: {refused}");
        let signed = sign_typed_data(CHAIN, &made, secret.expose(), &request);
        assert_eq!(signed.unwrap_err().to_string(), refused);
    }
}

#[test]
fn a_key_made_for_a_scheme_midnight_does_not_sign_is_refused() {
    let (_, pk) = key_pair();
    for scheme in [
        "midnight:account:auth:k1:v1",
        "midnight:account:auth:v2",
        "midnight:account:grant:request:v1",
        "",
    ] {
        let key = made_for(scheme, &pk);
        let refused = check_binding(CHAIN, &key).unwrap_err().to_string();
        assert!(
            refused.contains("a scheme Midnight does not sign"),
            "{scheme}: {refused}"
        );
        assert_eq!(refusal(&key, &draft()), refused);
    }
}

#[test]
fn only_an_authorisation_ows_holds_no_layout_for_needs_listing() {
    let (_, pk) = key_pair();
    let unchecked =
        |key: &KeyType, json: &str| types_unchecked(&typed_data_context(CHAIN, key, json).unwrap());
    assert!(unchecked(&contract_key(&pk), &authorisation(ACCOUNT)));
    assert!(!unchecked(&bound(&pk), &draft()));
    for operation in OPERATIONS {
        assert!(!unchecked(&bound(&pk), &withdrawal(operation, ACCOUNT)));
    }
}
