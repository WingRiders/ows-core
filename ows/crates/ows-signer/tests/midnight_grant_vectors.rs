//! MIP-0033 grant recipes of a JubJub key checked against vectors another implementation produced,
//! not OWS: `fixtures/midnight-grant-vectors.json` holds a key, a request digest and off-chain
//! signatures made by the TypeScript reference recipes of MIP-0033, which were verified against the
//! compiled account contract.

use ows_signer::chains::midnight_jubjub::{request_digest, verify_digest_signature, JubjubKey};
use serde_json::Value;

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

#[test]
fn off_chain_signatures_of_the_reference_and_of_ows_verify() {
    let v = vectors();
    let pk = bytes(&v["pk"]);
    let digest: [u8; 32] = bytes(&v["request_digest"]).try_into().unwrap();
    for signed in ["reference_signed", "ows_signed"] {
        verify_digest_signature(&pk, &digest, &bytes(&v[signed]["offchain"])).unwrap();
    }
}
