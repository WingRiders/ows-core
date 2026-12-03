//! MIP-0033 grant recipes of a JubJub key checked against vectors another implementation produced,
//! not OWS: `fixtures/midnight-grant-vectors.json` holds a key, a request digest, the three withdrawal
//! preimages at a fixed nonce point and signatures made by the TypeScript reference recipes of
//! MIP-0033, which were verified against the compiled account contract. A withdrawal is signed as a
//! generic authorisation under the grant scheme; its challenge matching the reference's preimage,
//! and the reference's signatures verifying, is what shows the contract accepts what OWS signs.

use ows_signer::chains::midnight_auth::{
    verify_authorisation_signature, AuthorisationRequest, GRANT_AUTH_SCHEME,
};
use ows_signer::chains::midnight_jubjub::{request_digest, verify_digest_signature, JubjubKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use transient_crypto::curve::{EmbeddedGroupAffine, Fr};

fn vectors() -> Value {
    let path = format!(
        "{}/tests/fixtures/midnight-grant-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

/// A point in the wire form, `x ‖ y` little-endian.
fn point(value: &Value) -> EmbeddedGroupAffine {
    let wire = bytes(value);
    EmbeddedGroupAffine::new(
        Fr::from_le_bytes(&wire[..32]).unwrap(),
        Fr::from_le_bytes(&wire[32..]).unwrap(),
    )
    .unwrap()
}

const OPERATIONS: [&str; 3] = [
    "withdraw_unshielded",
    "withdraw_shielded",
    "withdraw_shielded_to_contract",
];

/// The grant authorisation of `operation` over the vectors' withdrawal: the operation's arguments in
/// the circuit's order and, on the shielded twins, the coin the call consumes as its witness value.
fn withdrawal(v: &Value, operation: &str) -> AuthorisationRequest {
    let w = &v["withdrawal"];
    let typed = |ty: &str, value: &Value| json!({"type": ty, "value": value});
    let (args, witnesses) = if operation == "withdraw_unshielded" {
        (
            vec![
                typed("Bytes<32>", &w["color"]),
                typed("Uint<128>", &w["amount"]),
                typed("UserAddress", &w["unshielded_recipient"]),
            ],
            vec![],
        )
    } else {
        let recipient = if operation == "withdraw_shielded" {
            "ZswapCoinPublicKey"
        } else {
            "ContractAddress"
        };
        let coin = &w["coin"];
        (
            vec![
                typed(recipient, &w["recipient"]),
                typed("Bytes<32>", &w["color"]),
                typed("Uint<128>", &w["amount"]),
                typed("Bytes<192>", &w["change_entry"]),
                typed("Bytes<32>", &w["enc_pk"]),
            ],
            vec![json!({"type": "QualifiedShieldedCoinInfo", "fields": [
                typed("Bytes<32>", &coin["nonce"]),
                typed("Bytes<32>", &coin["color"]),
                typed("Uint<128>", &coin["value"]),
                typed("Uint<64>", &coin["mt_index"]),
            ]})],
        )
    };
    let request = json!({
        "scheme": GRANT_AUTH_SCHEME,
        "account": w["account"],
        "circuit": operation,
        "grantId": w["grant_id"],
        "issuedAt": w["issued_at"],
        "args": args,
        "witnesses": witnesses,
        "nonce": w["nonce"]
    });
    AuthorisationRequest::parse(&request.to_string()).unwrap()
}

#[test]
fn the_public_key_matches_the_contract_runtime() {
    let v = vectors();
    let key = JubjubKey::from_secret(v["sk_le"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(key.public_key().unwrap().to_vec(), bytes(&v["pk"]));
}

#[test]
fn the_request_digest_matches() {
    let v = vectors();
    assert_eq!(
        request_digest(v["request"].as_str().unwrap()).to_vec(),
        bytes(&v["request_digest"])
    );
}

/// The reference's §6.3 preimages are plain little-endian concatenations, which the account
/// contract hashes with persistentHash; the generic request must give the same challenge, SHA-256
/// of the reference's preimage.
#[test]
fn the_challenges_match_the_reference_preimages() {
    let v = vectors();
    let big_r = point(&v["fixed_sig_r"]);
    let pk = point(&v["pk"]);
    for operation in OPERATIONS {
        let expected: [u8; 32] = Sha256::digest(bytes(&v["preimage_grind_0"][operation])).into();
        assert_eq!(
            withdrawal(&v, operation).challenge(&big_r, &pk, 0).unwrap(),
            expected,
            "{operation}"
        );
    }
}

#[test]
fn off_chain_signatures_of_the_reference_and_of_ows_verify() {
    let v = vectors();
    let pk = bytes(&v["pk"]);
    let digest: [u8; 32] = bytes(&v["request_digest"]).try_into().unwrap();
    for signed in ["reference_signed", "ows_signed"] {
        verify_digest_signature(&pk, &digest, &bytes(&v[signed]["offchain"])).unwrap();
    }
}

#[test]
fn withdrawal_signatures_of_the_reference_and_of_ows_verify() {
    let v = vectors();
    let pk = bytes(&v["pk"]);
    for signed in ["reference_signed", "ows_signed"] {
        for operation in OPERATIONS {
            verify_authorisation_signature(
                &pk,
                &withdrawal(&v, operation),
                &bytes(&v[signed][operation]),
            )
            .unwrap_or_else(|e| panic!("{signed} {operation}: {e}"));
        }
    }
}

#[test]
fn a_signature_verifies_only_for_its_own_operation() {
    let v = vectors();
    let pk = bytes(&v["pk"]);
    let signature = bytes(&v["reference_signed"]["withdraw_shielded"]);
    assert!(verify_authorisation_signature(
        &pk,
        &withdrawal(&v, "withdraw_shielded_to_contract"),
        &signature
    )
    .is_err());
}
