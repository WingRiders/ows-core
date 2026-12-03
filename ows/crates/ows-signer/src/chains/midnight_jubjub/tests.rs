use super::*;
use serde_json::json;

const SK_LE: &str = "efcdab8967452301efcdab8967452301efcdab8967452301efcdab8967452301";

fn key() -> JubjubKey {
    JubjubKey::from_secret(SK_LE.as_bytes()).unwrap()
}

fn r_j() -> num_bigint::BigUint {
    num_bigint::BigUint::parse_bytes(
        b"0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7",
        16,
    )
    .unwrap()
}

fn point(bytes: &[u8]) -> EmbeddedGroupAffine {
    point_from_wire(bytes).unwrap()
}

#[test]
fn a_generated_key_is_a_scalar_in_range_with_a_subgroup_public_key() {
    for _ in 0..16 {
        let key = JubjubKey::generate().unwrap();
        let secret = key.to_secret();
        let mut le = hex::decode(secret.expose()).unwrap();
        assert_eq!(le.len(), 32);
        le.reverse();
        let sk = num_bigint::BigUint::from_bytes_be(&le);
        assert!(sk > 0_u32.into() && sk < r_j());
        let pk = key.public_key().unwrap();
        assert!(point_from_wire(&pk).is_some());
        assert_eq!(
            JubjubKey::from_secret(secret.expose())
                .unwrap()
                .public_key()
                .unwrap(),
            pk
        );
    }
}

#[test]
fn a_stored_key_outside_one_to_r_j_or_malformed_is_refused() {
    let r_j_le = "b72cf7d65e0e97d08210c8cc932068a6003b3401013b6706a9af3365eab47d0e";
    for bad in [
        "00".repeat(32),
        r_j_le.to_string(),
        "ff".repeat(32),
        "ab".repeat(31),
        "zz".repeat(32),
        String::new(),
    ] {
        assert!(JubjubKey::from_secret(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn the_off_chain_signature_satisfies_the_key_prefixed_schnorr_equation() {
    let key = key();
    let pk = key.public_key().unwrap();
    let digest = request_digest("eyJ2IjoxfQ");
    let signature = key.sign_digest(&digest).unwrap();
    assert_eq!(signature.len(), DIGEST_SIGNATURE_LEN);

    let big_r = point(&signature[..64]);
    let s = EmbeddedFr::from_le_bytes(&signature[64..]).unwrap();
    let h: [u8; 32] = Sha256::new()
        .chain_update(&signature[..64])
        .chain_update(pk)
        .chain_update(digest)
        .finalize()
        .into();
    let c = EmbeddedFr::from_le_bytes_wide(&h).unwrap();
    assert!(EmbeddedGroupAffine::generator() * s == big_r + point(&pk) * c);
    verify_digest_signature(&pk, &digest, &signature).unwrap();

    assert!(verify_digest_signature(&pk, &request_digest("eyJ2IjoyfQ"), &signature).is_err());
    let other = JubjubKey::generate().unwrap().public_key().unwrap();
    assert!(verify_digest_signature(&other, &digest, &signature).is_err());
}

#[test]
fn signing_twice_draws_two_nonces() {
    let digest = request_digest("eyJ2IjoxfQ");
    assert_ne!(
        key().sign_digest(&digest).unwrap()[..64],
        key().sign_digest(&digest).unwrap()[..64]
    );
}

/// The identity `(0, 1)` on the wire.
const IDENTITY: [u8; 64] = {
    let mut identity = [0u8; 64];
    identity[32] = 1;
    identity
};

/// With the identity as the key, `s·G == R + c·pk` holds for any `R = s·G`, whatever `c` is, so
/// anyone could sign as it. The digest verifier must refuse it as a key, and refuse it as `R` (the
/// ground verifier's case is `midnight_auth`'s `a_small_order_key_never_verifies`).
#[test]
fn signatures_forged_for_the_identity_key_are_refused() {
    let s = EmbeddedFr::from(5_u64);
    let big_r = encode_point(&(EmbeddedGroupAffine::generator() * s)).unwrap();
    let digest = request_digest("eyJ2IjoxfQ");
    let mut forged = [0u8; DIGEST_SIGNATURE_LEN];
    forged[..64].copy_from_slice(&big_r);
    forged[64..].copy_from_slice(&s.as_le_bytes());
    assert!(verify_digest_signature(&IDENTITY, &digest, &forged).is_err());

    assert!(point_from_wire(&IDENTITY).is_none());
}

const ACCOUNT: [u8; 32] = [0x11; 32];

fn draft() -> &'static str {
    r#"{
  "chain": "midnight:stagenet",
  "aud": "http://localhost:5190",
  "client_id": "self:treasury-agent",
  "account": "1111111111111111111111111111111111111111111111111111111111111111",
  "grants": [{ "slot": 0, "scope": ["midnight:account:read"], "bounds": { "cap": "500000", "recipient": null } }],
  "read_pk": "a b"
}"#
}

fn complete(draft: &str) -> Result<String, SignerError> {
    complete_grant_request(draft, "midnight:stagenet", &ACCOUNT, "pk", 1, &[0; 32])
}

#[test]
fn a_completed_request_puts_v_first_keeps_the_draft_in_order_and_appends_the_rest() {
    let json = complete_grant_request(
        draft(),
        "midnight:stagenet",
        &ACCOUNT,
        "pk",
        1_000,
        &[0xcd; 32],
    )
    .unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"v":1,"chain":"midnight:stagenet","aud":"http://localhost:5190","client_id":"self:treasury-agent","account":"{}","grants":[{{"slot":0,"scope":["midnight:account:read"],"bounds":{{"cap":"500000","recipient":null}}}}],"read_pk":"a b","grantee":{{"scheme":"schnorr_jubjub","pk":"pk"}},"iat":1000,"exp":1600,"nonce":"{}"}}"#,
            "11".repeat(32),
            "cd".repeat(32)
        )
    );
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["exp"], json!(1600));
}

#[test]
fn a_draft_with_a_member_the_key_adds_another_chain_or_no_object_is_refused() {
    let account = "11".repeat(32);
    for member in COMPLETED_MEMBERS {
        let draft = format!(
            r#"{{"chain":"midnight:stagenet","account":"{account}","grants":[{{}}],"{member}":1}}"#
        );
        assert!(
            complete(&draft).unwrap_err().to_string().contains(member),
            "{member}"
        );
    }
    let other_chain =
        format!(r#"{{"chain":"midnight:preview","account":"{account}","grants":[{{}}]}}"#);
    // The refusal names the chain asked for, never the draft's text: the CLI reads a draft from any
    // file it is given.
    assert_eq!(
        complete(&other_chain).unwrap_err().to_string(),
        "invalid message: the grant request draft's `chain` is not midnight:stagenet"
    );
    assert!(complete(&format!(
        r#"{{"aud":"x","account":"{account}","grants":[{{}}]}}"#
    ))
    .is_err());
    assert!(complete(&format!(
        r#"{{"chain":1,"account":"{account}","grants":[{{}}]}}"#
    ))
    .is_err());
    assert!(complete(r#"["chain"]"#).is_err());
    let repeated = format!(
        r#"{{"chain":"midnight:stagenet","chain":"midnight:stagenet","account":"{account}","grants":[{{}}]}}"#
    );
    assert!(complete(&repeated).is_err());
    let trailing =
        format!(r#"{{"chain":"midnight:stagenet","account":"{account}","grants":[{{}}]}} x"#);
    assert!(complete(&trailing).is_err());
}

#[test]
fn a_draft_for_another_account_or_none_is_refused() {
    let other = draft().replace(&"11".repeat(32), &"22".repeat(32));
    let err = complete(&other).unwrap_err().to_string();
    assert!(
        err.contains(&format!(
            "`account`: expected {}, the account the wallet's key is bound to",
            "11".repeat(32)
        )),
        "{err}"
    );
    let none = draft().replace(r#""account""#, r#""acct""#);
    assert!(complete(&none)
        .unwrap_err()
        .to_string()
        .contains("no `account`"));
    let written = format!(r#""account": "{}""#, "11".repeat(32));
    for bad in [
        r#""account": 7"#,
        r#""account": "11""#,
        r#""account": "zz""#,
    ] {
        assert!(complete(&draft().replace(&written, bad)).is_err(), "{bad}");
    }
    // The account is compared as bytes; the draft's own spelling stays in the request.
    let prefixed = draft().replace(&"11".repeat(32), &format!("0x{}", "11".repeat(32)));
    assert!(complete(&prefixed)
        .unwrap()
        .contains(&format!("0x{}", "11".repeat(32))));
    check_grant_request_draft(draft(), "midnight:stagenet", &ACCOUNT).unwrap();
    assert!(check_grant_request_draft(&other, "midnight:stagenet", &ACCOUNT).is_err());
}

/// MIP-0033 §9.1 requires `grants`, a non-empty array of objects. What each grant says is not read
/// here.
#[test]
fn a_draft_without_grants_is_refused() {
    let with_grants = |grants: &str| {
        let account = "11".repeat(32);
        format!(r#"{{"chain":"midnight:stagenet","account":"{account}","grants":{grants}}}"#)
    };
    let none = draft().replace(r#""grants""#, r#""grant""#);
    let err = complete(&none).unwrap_err().to_string();
    assert!(err.contains("has no `grants`"), "{err}");
    for bad in [
        "null", "{}", r#""all""#, "1", "[]", "[null]", "[{}, 1]", "[[]]",
    ] {
        let err = complete(&with_grants(bad)).unwrap_err().to_string();
        assert!(err.contains("non-empty array of objects"), "{bad}: {err}");
        assert!(
            check_grant_request_draft(&with_grants(bad), "midnight:stagenet", &ACCOUNT).is_err()
        );
    }
    for grants in ["[{}]", r#"[{"slot":7,"scope":["unknown"],"more":1},{}]"#] {
        assert!(complete(&with_grants(grants)).unwrap().contains(grants));
    }
}

#[test]
fn a_fingerprint_is_the_first_and_last_eight_hex_digits_in_fours() {
    let mut pk = [0u8; PUBLIC_KEY_LEN];
    pk[..4].copy_from_slice(&[0x3f, 0x9a, 0x07, 0xc2]);
    pk[60..].copy_from_slice(&[0xe4, 0x1b, 0xc2, 0x1e]);
    assert_eq!(fingerprint(&pk), "3f9a 07c2 … e41b c21e");
}

#[test]
fn a_signed_grant_request_verifies_over_its_digest() {
    let key = key();
    let signed = key
        .sign_grant_request(draft(), "midnight:stagenet", &ACCOUNT, 1_797_700_000)
        .unwrap();
    assert!(!signed.request.contains('='));
    assert_eq!(signed.request_digest, request_digest(&signed.request));
    assert_eq!(signed.expires_at - signed.issued_at, 600);
    verify_digest_signature(
        &key.public_key().unwrap(),
        &signed.request_digest,
        &signed.key_signature,
    )
    .unwrap();

    let json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&signed.request).unwrap()).unwrap();
    assert_eq!(
        json["grantee"],
        json!({"scheme": "schnorr_jubjub", "pk": hex::encode(key.public_key().unwrap())})
    );
    assert_eq!(json["iat"], json!(1_797_700_000_u64));
    assert_eq!(json["nonce"].as_str().unwrap().len(), 64);
    assert_eq!(
        grant_request_validity(&signed.request),
        Some((1_797_700_000, 1_797_700_600))
    );
    assert_eq!(grant_request_validity("not base64url!"), None);
    assert_eq!(signed.proof(), grant_request_proof(&signed.key_signature));
    assert_eq!(
        signed.proof(),
        format!(
            r#"{{"type":"signature","key_signature":"{}"}}"#,
            hex::encode(signed.key_signature)
        )
    );
}

#[test]
fn compacting_keeps_whitespace_inside_strings() {
    assert_eq!(
        compact_json("{ \"a b\" : [ 1 ,\n\t\"x \\\" y\" ] }"),
        "{\"a b\":[1,\"x \\\" y\"]}"
    );
}
