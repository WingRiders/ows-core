use super::*;
use serde_json::{json, Value};
use transient_crypto::curve::{EmbeddedFr, Fr};

// Vectors from the compiled Passport account contract: its pure circuits
// challenge_withdraw_unshielded_with_jubjub and challenge_withdraw_shielded_with_jubjub evaluated
// for pk = 0x0123456789abcdef·G and R = 0x77·G, and both points as the contract runtime encodes
// them (x ‖ y, big-endian).
const ACCOUNT: &str = "a19612afc371b1a4d2fc2410377da895ff7ca406e74449b75dcc32a2b6df7964";
const COLOR: &str = "5cd36fe5ed159246257b476bb67bc8266290581ef3844fcabd7c134b3f8b03ea";
const RECIPIENT: &str = "b0c1d2e3f405162738495a6b7c8d9eafb0c1d2e3f405162738495a6b7c8d9e00";
const COIN_NONCE: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const PK_X: &str = "6d8d5ee89b2ace73f44ee9709edb409e7577141965aa793f5c7a076f1e229c38";
const PK_Y: &str = "64a8306fd5adc424dc1d677c9cbf195d630cefe1060fc9b74f2e63394e03672f";
const SIG_R_X: &str = "630b5506a892f4224e8433bce971e593a326a39a38d184eb687746141616e682";
const SIG_R_Y: &str = "3559d886870d94fddb96e1e306b2704936356efd0f9b0e467467df53592736c8";

// Signatures by sk = 0x0123456789abcdef over unshielded(), shielded() and with_point(), as the
// device-credential branch wrote them: R.x ‖ R.y ‖ s ‖ grind_nonce, each big-endian.
const SIGNATURES: [&str; 3] = [
    "059473cd2da8aa240515ee200cabfb9c23493df53614f92cbd665b43ca6de116303a5d32d7f716dad0d8919ea739ac81c65ee71c286907d294ad58f66062642008a806e8cb01e1d82ef21ea8e4c33d0a01f1ee0f11b52548d7dc63a37ab8a9570000000000000001",
    "2ec9ef3f0b4041d71a98946a699e656d3a291e2236eddf7ea93517bb151469ef5302a3e42447d19905eb4b90b296f9ebedeb77af0f930d12657e1dea8a0c1e90031f5a397b6f1c28ac570e8b8e4def51abc2e82ae74e461d2be5d80eb9bd40b60000000000000004",
    "022db9e6c624deb1809f03ce951adc3b38b909117d64545831daff173a44862b38b00be908082a216fc9d9f18f81cbdcec3daa3ce67f4682d80348bb3987c38908f78273c349c370443109b06b578679876f9cc301c8cace783cef9ac36b2abc0000000000000016",
];

const SK: u64 = 0x0123_4567_89ab_cdef;

fn unshielded() -> Value {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": ACCOUNT,
        "circuit": "withdraw_unshielded",
        "args": [
            {"type": "Bytes<32>", "value": COLOR},
            {"type": "Uint<128>", "value": "3000000"},
            {"type": "UserAddress", "value": format!("0x{RECIPIENT}")}
        ],
        "witnesses": [],
        "authNonce": "3"
    })
}

fn shielded() -> Value {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": ACCOUNT,
        "circuit": "withdraw_shielded",
        "args": [
            {"type": "ZswapCoinPublicKey", "value": RECIPIENT},
            {"type": "Bytes<32>", "value": COLOR},
            {"type": "Uint<128>", "value": "150000"}
        ],
        "witnesses": [
            {"type": "QualifiedShieldedCoinInfo", "fields": [
                {"type": "Bytes<32>", "value": COIN_NONCE},
                {"type": "Bytes<32>", "value": COLOR},
                {"type": "Uint<128>", "value": "400000"},
                {"type": "Uint<64>", "value": "66636"}
            ]}
        ],
        "authNonce": 3
    })
}

// No account circuit takes a JubjubPoint argument yet; this one exercises the encoding.
fn with_point() -> Value {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": ACCOUNT,
        "circuit": "approve_key",
        "args": [
            {"type": "JubjubPoint", "value": format!("{PK_X}{PK_Y}")},
            {"type": "Uint<32>", "value": 7}
        ],
        "witnesses": [],
        "authNonce": 0
    })
}

/// A request whose only argument is `depth` structs, one inside the next.
fn nested(depth: usize) -> Value {
    let mut value = json!({"type": "Uint<8>", "value": 1});
    for level in (1..=depth).rev() {
        value = json!({"type": format!("L{level}"), "fields": [value]});
    }
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": ACCOUNT,
        "circuit": "nest",
        "args": [value],
        "witnesses": [],
        "authNonce": 0
    })
}

/// A grant withdrawal of each operation OWS knows, in the types its contract circuit declares.
fn known_withdrawals() -> [Value; 3] {
    [
        with(grant_withdrawal(), |r| {
            r["circuit"] = json!("withdraw_unshielded");
            r["args"] = json!([
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "300000"},
                {"type": "UserAddress", "value": "77".repeat(32)}
            ]);
            r["witnesses"] = json!([]);
        }),
        grant_withdrawal(),
        with(grant_withdrawal(), |r| {
            r["circuit"] = json!("withdraw_shielded_to_contract");
            r["args"][0]["type"] = json!("ContractAddress");
        }),
    ]
}

/// The re-typing that hides an amount from a policy reading `args[2]`: the bytes of an honest
/// 400 000 withdrawal, cut so that the third value is a `Uint<8>` out of the recipient.
fn hidden_amount() -> Value {
    with(grant_withdrawal(), |r| {
        let rest = r["args"].as_array().unwrap()[3..].to_vec();
        let mut args = vec![
            json!({"type": "Bytes<1>", "value": "33"}),
            json!({"type": "Bytes<1>", "value": "33"}),
            json!({"type": "Uint<8>", "value": "51"}),
            json!({"type": "Bytes<29>", "value": "33".repeat(29)}),
            json!({"type": "Bytes<32>", "value": "44".repeat(32)}),
            json!({"type": "Uint<128>", "value": "400000"}),
        ];
        args.extend(rest);
        r["args"] = json!(args);
    })
}

#[test]
fn a_known_withdrawal_is_signed_only_in_its_operations_types() {
    for request in known_withdrawals() {
        assert!(parse(&request).types_checked(), "{request}");
    }

    let [unshielded, shielded, to_contract] = known_withdrawals();
    for (case, request) in [
        ("an amount hidden behind other boundaries", hidden_amount()),
        (
            "one Bytes<32> split into two Bytes<16>",
            with(unshielded.clone(), |r| {
                let half = json!({"type": "Bytes<16>", "value": "44".repeat(16)});
                let args = r["args"].as_array_mut().unwrap();
                args[0] = half.clone();
                args.insert(1, half);
            }),
        ),
        (
            "a Uint<128> written as a Bytes<16>",
            with(
                unshielded.clone(),
                |r| {
                    r["args"][1] =
                        json!({"type": "Bytes<16>", "value": "e0930400000000000000000000000000"})
                },
            ),
        ),
        (
            "an argument moved to the witnesses",
            with(unshielded.clone(), |r| {
                let last = r["args"].as_array_mut().unwrap().pop().unwrap();
                r["witnesses"] = json!([last]);
            }),
        ),
        (
            "a witness struct flattened into the args",
            with(shielded.clone(), |r| {
                let coin = r["witnesses"].as_array_mut().unwrap().remove(0);
                r["args"]
                    .as_array_mut()
                    .unwrap()
                    .extend(coin["fields"].as_array().unwrap().iter().cloned());
            }),
        ),
        (
            "a struct renamed",
            with(shielded.clone(), |r| {
                r["witnesses"][0]["type"] = json!("Coin")
            }),
        ),
        (
            "a struct field retyped",
            with(shielded.clone(), |r| {
                r["witnesses"][0]["fields"][3] =
                    json!({"type": "Bytes<8>", "value": "4504000000000000"})
            }),
        ),
        (
            "a struct with a field more",
            with(shielded.clone(), |r| {
                r["witnesses"][0]["fields"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type": "Uint<8>", "value": "0"}))
            }),
        ),
        (
            "the other twin's recipient",
            with(to_contract, |r| {
                r["args"][0]["type"] = json!("ZswapCoinPublicKey")
            }),
        ),
        (
            "an argument missing",
            with(shielded.clone(), |r| {
                r["args"].as_array_mut().unwrap().pop().unwrap();
            }),
        ),
        (
            "no arguments",
            with(shielded, |r| {
                r["args"] = json!([]);
                r["witnesses"] = json!([]);
            }),
        ),
    ] {
        let refusal = refusal(&request.to_string());
        assert!(refusal.contains("expected args ["), "{case}: {refusal}");
    }
}

/// A layout belongs to a whole tag. The account scheme's `withdraw_shielded` is another challenge
/// with other arguments, and a name OWS has no layout for is the contract's own.
#[test]
fn any_other_tag_is_signed_with_its_typing_unchecked() {
    for request in [
        shielded(),
        unshielded(),
        with(hidden_amount(), |r| r["circuit"] = json!("pay_invoice")),
        with(hidden_amount(), |r| {
            r["circuit"] = json!("Withdraw_shielded")
        }),
        with(hidden_amount(), |r| {
            r["circuit"] = json!("withdraw_shielded_")
        }),
    ] {
        assert!(!parse(&request).types_checked(), "{request}");
    }
}

/// Passport's fourth grant withdrawal, `withdraw_unshielded_ct`, has no layout here: it is signed
/// like any other circuit, in its own types or re-typed, and a policy is told they are unchecked.
#[test]
fn passports_fourth_grant_withdrawal_is_signed_with_its_typing_unchecked() {
    let key = key(SK);
    let pk = key.public_key().unwrap();
    let honest = with(grant_withdrawal(), |r| {
        r["circuit"] = json!("withdraw_unshielded_ct");
        r["args"] = json!([
            {"type": "Bytes<32>", "value": "44".repeat(32)},
            {"type": "Uint<128>", "value": "400000"},
            {"type": "ContractAddress", "value": "77".repeat(32)}
        ]);
        r["witnesses"] = json!([]);
    });
    let retyped = with(honest.clone(), |r| {
        let args = r["args"].as_array_mut().unwrap();
        args.splice(
            0..1,
            [
                json!({"type": "Bytes<1>", "value": "44"}),
                json!({"type": "Uint<8>", "value": "68"}),
                json!({"type": "Bytes<30>", "value": "44".repeat(30)}),
            ],
        );
    });
    for request in [&honest, &retyped] {
        let parsed = parse(request);
        assert_eq!(
            parsed.tag(),
            "midnight:account:grant:auth:v1:withdraw_unshielded_ct"
        );
        assert!(!parsed.types_checked(), "{request}");
        let signature = sign_authorisation(&key, &parsed).unwrap();
        assert!(verifies(&pk, &honest.to_string(), &signature));
    }
    assert_eq!(
        parse(&honest).signed_bytes(),
        parse(&retyped).signed_bytes()
    );
}

/// What OWS cannot type it names: a withdrawal called something else is another challenge, so its
/// signature is no withdrawal's.
#[test]
fn a_withdrawal_under_another_name_is_not_a_withdrawals_signature() {
    let key = key(SK);
    let pk = key.public_key().unwrap();
    let renamed = with(hidden_amount(), |r| r["circuit"] = json!("pay_invoice"));
    let signature = sign_authorisation(&key, &parse(&renamed)).unwrap();
    assert!(verifies(&pk, &renamed.to_string(), &signature));
    let honest = with(grant_withdrawal(), |r| {
        r["args"][2]["value"] = json!("400000")
    });
    assert!(!verifies(&pk, &honest.to_string(), &signature));
}

#[test]
fn the_signed_bytes_are_the_values_end_to_end_whatever_their_typing() {
    let unknown = |request: Value| with(request, |r| r["circuit"] = json!("pay_invoice"));
    let honest = unknown(with(grant_withdrawal(), |r| {
        r["args"][2]["value"] = json!("400000")
    }));
    let expected = [
        "33".repeat(32),
        "44".repeat(32),
        "801a0600000000000000000000000000".into(),
        "ab".repeat(192),
        "55".repeat(32),
        "66".repeat(32),
        "44".repeat(32),
        "d0dd0600000000000000000000000000".into(),
        "4504000000000000".into(),
    ]
    .concat();
    assert_eq!(hex::encode(parse(&honest).signed_bytes()), expected);
    assert_eq!(
        hex::encode(parse(&unknown(hidden_amount())).signed_bytes()),
        expected
    );
    // The same values as another operation's, and nothing at all.
    let empty = unknown(with(grant_withdrawal(), |r| {
        r["args"] = json!([]);
        r["witnesses"] = json!([]);
    }));
    assert!(parse(&empty).signed_bytes().is_empty());
    let coordinates = [PK_X, PK_Y].map(|c| hex::encode(le(&hex::decode(c).unwrap())));
    let point = hex::encode(parse(&with_point()).signed_bytes());
    assert_eq!(point, format!("{}07000000", coordinates.concat()));
}

fn with(mut request: Value, edit: impl FnOnce(&mut Value)) -> Value {
    edit(&mut request);
    request
}

fn without(request: Value, key: &str) -> Value {
    with(request, |r| {
        r.as_object_mut().unwrap().remove(key).unwrap();
    })
}

fn parse(request: &Value) -> AuthorisationRequest {
    AuthorisationRequest::parse(&request.to_string()).unwrap()
}

fn refusal(request: &str) -> String {
    match AuthorisationRequest::parse(request) {
        Ok(_) => panic!("accepted {request}"),
        Err(e) => e.to_string(),
    }
}

/// The challenge the compiled contract computes for `request` at grind nonce 0.
fn contract_challenge(request: &Value) -> [u8; 32] {
    let pk = EmbeddedGroupAffine::generator() * EmbeddedFr::from(SK);
    let big_r = EmbeddedGroupAffine::generator() * EmbeddedFr::from(0x77_u64);
    parse(request).challenge(&big_r, &pk, 0).unwrap()
}

/// The key with scalar `scalar`, as the vault stores it: hex of the 32-byte little-endian scalar.
fn key(scalar: u64) -> JubjubKey {
    let mut le = [0u8; 32];
    le[..8].copy_from_slice(&scalar.to_le_bytes());
    JubjubKey::from_secret(hex::encode(le).as_bytes()).unwrap()
}

fn le(be: &[u8]) -> Vec<u8> {
    be.iter().rev().copied().collect()
}

/// A signature in the device-credential branch's big-endian layout, in the wire form:
/// `R.x ‖ R.y ‖ s ‖ grind_nonce`, each part's bytes reversed.
fn wire(be_signature: &str) -> Vec<u8> {
    let be = hex::decode(be_signature).unwrap();
    [&be[..32], &be[32..64], &be[64..96], &be[96..]]
        .iter()
        .flat_map(|part| le(part))
        .collect()
}

/// `x ‖ y` as big-endian hex, the contract runtime's form.
fn point_hex(point: &EmbeddedGroupAffine) -> String {
    let x = le(&point.x().unwrap().as_le_bytes());
    let y = le(&point.y().unwrap().as_le_bytes());
    format!("{}{}", hex::encode(x), hex::encode(y))
}

fn verifies(public_key: &[u8], request: &str, signature: &[u8]) -> bool {
    AuthorisationRequest::parse(request)
        .and_then(|request| verify_authorisation_signature(public_key, &request, signature))
        .is_ok()
}

#[test]
fn a_point_in_the_runtime_form_is_big_endian_x_and_y() {
    for (scalar, x, y) in [(SK, PK_X, PK_Y), (0x77, SIG_R_X, SIG_R_Y)] {
        let point = EmbeddedGroupAffine::generator() * EmbeddedFr::from(scalar);
        assert_eq!(point_hex(&point), format!("{x}{y}"));
        assert!(point_from_be(&hex::decode(format!("{x}{y}")).unwrap()) == Some(point));
    }
}

#[test]
fn challenges_match_the_compiled_contract() {
    let pk = EmbeddedGroupAffine::generator() * EmbeddedFr::from(SK);
    let big_r = EmbeddedGroupAffine::generator() * EmbeddedFr::from(0x77_u64);
    for (request, grind, expected) in [
        (
            unshielded(),
            0,
            "9ae1dab88cd51bb0a3d21490d34d0b3fba43b56327c8c05d407051fcb1218305",
        ),
        (
            shielded(),
            0,
            "ee354a899d38b2501b2db0f211e521451a3c4e103cc4575714373ad4a64746e0",
        ),
        (
            unshielded(),
            5,
            "347c021ffbb473bd3b96fe50cb4192e3db680e86895af33c3a1c28572ebabf0e",
        ),
        (
            shielded(),
            5,
            "e61fdd29185232e757fe5d929ee73dc4e999ce8c889e2729d8d21b0dce93a92f",
        ),
    ] {
        let request = parse(&request);
        assert_eq!(
            hex::encode(request.challenge(&big_r, &pk, grind).unwrap()),
            expected,
            "{} grind {grind}",
            request.circuit()
        );
    }
}

#[test]
fn the_device_credential_branchs_signatures_still_verify() {
    let pk = key(SK).public_key().unwrap();
    for (request, signature) in [unshielded(), shielded(), with_point()]
        .into_iter()
        .zip(SIGNATURES)
    {
        verify_authorisation_signature(&pk, &parse(&request), &wire(signature)).unwrap();
    }
}

#[test]
fn the_challenge_covers_bytes_not_value_boundaries_or_types() {
    let split = with(unshielded(), |r| {
        let args = r["args"].as_array_mut().unwrap();
        args[0] = json!({"type": "Bytes<16>", "value": &COLOR[..32]});
        args.insert(1, json!({"type": "Bytes<16>", "value": &COLOR[32..]}));
    });
    // A Uint is hashed little-endian at its width: 3000000 is 0x2dc6c0.
    let retyped =
        with(
            unshielded(),
            |r| {
                r["args"][1] =
                    json!({"type": "Bytes<16>", "value": "c0c62d00000000000000000000000000"})
            },
        );
    let moved = with(unshielded(), |r| {
        let last = r["args"].as_array_mut().unwrap().pop().unwrap();
        r["witnesses"] = json!([last]);
    });
    let flattened = with(shielded(), |r| {
        let coin = r["witnesses"].as_array_mut().unwrap().remove(0);
        r["args"]
            .as_array_mut()
            .unwrap()
            .extend(coin["fields"].as_array().unwrap().iter().cloned());
    });
    let struct_renamed = with(shielded(), |r| r["witnesses"][0]["type"] = json!("Coin"));
    for (case, request, same_as) in [
        (
            "one Bytes<32> split into two Bytes<16>",
            split,
            unshielded(),
        ),
        ("a Uint<128> written as a Bytes<16>", retyped, unshielded()),
        ("an argument moved to the witnesses", moved, unshielded()),
        (
            "a witness struct flattened into the args",
            flattened,
            shielded(),
        ),
        ("a struct renamed", struct_renamed, shielded()),
    ] {
        assert_eq!(
            contract_challenge(&request),
            contract_challenge(&same_as),
            "{case}"
        );
    }
}

#[test]
fn a_signature_verifies_as_the_circuit_checks_it() {
    let key = JubjubKey::generate().unwrap();
    let pk = key.public_point();
    let pk_wire = key.public_key().unwrap();
    for request in [unshielded(), shielded(), with_point(), nested(8)] {
        let request = parse(&request);
        let signature = sign_authorisation(&key, &request).unwrap();
        assert_eq!(signature.len(), AUTHORISATION_SIGNATURE_LEN);
        let big_r = EmbeddedGroupAffine::new(
            Fr::from_le_bytes(&signature[..32]).unwrap(),
            Fr::from_le_bytes(&signature[32..64]).unwrap(),
        )
        .unwrap();
        let s = EmbeddedFr::from_le_bytes(&signature[64..96]).unwrap();
        let grind = u64::from_le_bytes(signature[96..].try_into().unwrap());
        let challenge = request.challenge(&big_r, &pk, grind).unwrap();
        // The circuit casts the challenge bytes, read little-endian, to a scalar.
        let c = EmbeddedFr::from_le_bytes(&challenge).expect("challenge ground below r_J");
        assert!(EmbeddedGroupAffine::generator() * s == big_r + pk * c);
        verify_authorisation_signature(&pk_wire, &request, &signature).unwrap();
    }
}

#[test]
fn a_tampered_signature_or_request_fails_verify() {
    let key = JubjubKey::generate().unwrap();
    let pk = key.public_key().unwrap();
    let request = unshielded().to_string();
    let signature = sign_authorisation(&key, &parse(&unshielded())).unwrap();
    assert!(verifies(&pk, &request, &signature));

    for (part, index) in [("R", 10), ("s", 70), ("grind nonce", 96)] {
        let mut tampered = signature;
        tampered[index] ^= 1;
        assert!(!verifies(&pk, &request, &tampered), "tampered {part}");
    }
    assert!(!verifies(&pk, &request, &signature[..103]));

    let edits: [fn(&mut Value); 6] = [
        |r| r["args"][1]["value"] = json!("3000001"),
        |r| r["authNonce"] = json!(4),
        |r| r["account"] = json!(COLOR),
        |r| r["circuit"] = json!("withdraw_shielded"),
        |r| r["scheme"] = json!("midnight:account:auth:v2"),
        |r| r["witnesses"] = json!([{"type": "Uint<8>", "value": 0}]),
    ];
    for edit in edits {
        let other = with(unshielded(), edit);
        assert!(!verifies(&pk, &other.to_string(), &signature), "{other}");
    }

    let other_key = JubjubKey::generate().unwrap().public_key().unwrap();
    assert!(!verifies(&other_key, &request, &signature));
}

#[test]
fn a_small_order_key_never_verifies() {
    // Under the identity, R = s·G satisfies s·G == R + c·pk for every c, so the forged signature
    // below passes the equation and only the small-order check stops it, as the contract's own
    // check does.
    let identity = EmbeddedGroupAffine::identity();
    let request = parse(&unshielded());
    let s = EmbeddedFr::from(1_u64);
    let big_r = EmbeddedGroupAffine::generator() * s;
    let grind = (0..)
        .find(|g| {
            EmbeddedFr::from_le_bytes(&request.challenge(&big_r, &identity, *g).unwrap()).is_some()
        })
        .unwrap();
    let mut forged = big_r.x().unwrap().as_le_bytes();
    forged.extend_from_slice(&big_r.y().unwrap().as_le_bytes());
    forged.extend_from_slice(&s.as_le_bytes());
    forged.extend_from_slice(&u64::to_le_bytes(grind));
    let mut identity_wire = identity.x().unwrap().as_le_bytes();
    identity_wire.extend_from_slice(&identity.y().unwrap().as_le_bytes());
    let refused = verify_authorisation_signature(&identity_wire, &request, &forged)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("identity"), "{refused}");
}

#[test]
fn requests_are_parsed_strictly() {
    let cases = [
        (
            "unknown top-level field",
            with(unshielded(), |r| r["version"] = json!(1)),
        ),
        ("missing scheme", without(unshielded(), "scheme")),
        ("missing account", without(unshielded(), "account")),
        ("missing circuit", without(unshielded(), "circuit")),
        ("missing authNonce", without(unshielded(), "authNonce")),
        (
            "args not an array",
            with(unshielded(), |r| r["args"] = json!({})),
        ),
        (
            "a value that is not an object",
            with(unshielded(), |r| r["args"][0] = json!(COLOR)),
        ),
        (
            "a value without a type",
            with(unshielded(), |r| {
                r["args"][0].as_object_mut().unwrap().remove("type");
            }),
        ),
        (
            "a type that is not a string",
            with(unshielded(), |r| r["args"][0]["type"] = json!(32)),
        ),
        (
            "struct fields that are not an array",
            with(shielded(), |r| r["witnesses"][0]["fields"] = json!({})),
        ),
        ("depth > 8", nested(9)),
        (
            "unknown type",
            with(unshielded(), |r| r["args"][1]["type"] = json!("Boolean")),
        ),
        (
            "Uint wider than 128 bits",
            with(unshielded(), |r| r["args"][1]["type"] = json!("Uint<256>")),
        ),
        (
            "Bytes<0>",
            with(unshielded(), |r| {
                r["args"][0] = json!({"type": "Bytes<0>", "value": ""})
            }),
        ),
        (
            "short hex",
            with(unshielded(), |r| r["args"][0]["value"] = json!(&COLOR[2..])),
        ),
        (
            "long hex",
            with(unshielded(), |r| {
                r["args"][2]["value"] = json!(format!("{RECIPIENT}00"))
            }),
        ),
        (
            "null value",
            with(unshielded(), |r| r["args"][0]["value"] = Value::Null),
        ),
        (
            "short account",
            with(unshielded(), |r| r["account"] = json!(&ACCOUNT[2..])),
        ),
        (
            "Uint out of range",
            with(unshielded(), |r| {
                r["args"][1]["value"] = json!("340282366920938463463374607431768211456")
            }),
        ),
        (
            "negative Uint",
            with(unshielded(), |r| r["args"][1]["value"] = json!(-1)),
        ),
        (
            "authNonce out of range",
            with(unshielded(), |r| {
                r["authNonce"] = json!("18446744073709551616")
            }),
        ),
        (
            "not a curve point",
            with(with_point(), |r| {
                r["args"][0]["value"] = json!(format!("{PK_X}{SIG_R_Y}"))
            }),
        ),
    ];
    for (case, request) in cases {
        assert!(
            AuthorisationRequest::parse(&request.to_string()).is_err(),
            "{case} was accepted"
        );
    }
    for request in [nested(8), unshielded(), shielded(), with_point()] {
        parse(&request);
    }
    parse(&with(unshielded(), |r| r["args"] = json!([])));
}

#[test]
fn a_value_is_a_primitive_or_a_struct() {
    for (case, request, reason) in [
        (
            "missing args",
            without(unshielded(), "args"),
            "missing member `args`",
        ),
        (
            "missing witnesses",
            without(unshielded(), "witnesses"),
            "missing member `witnesses`",
        ),
        (
            "a primitive with fields too",
            with(unshielded(), |r| r["args"][0]["fields"] = json!([])),
            "args[0] has both `value` and `fields`",
        ),
        (
            "a struct with a value too",
            with(shielded(), |r| r["witnesses"][0]["value"] = json!(COLOR)),
            "witnesses[0] has both `value` and `fields`",
        ),
        (
            "neither value nor fields",
            with(unshielded(), |r| {
                r["args"][1].as_object_mut().unwrap().remove("value");
            }),
            "args[1] has neither `value` nor `fields`",
        ),
        (
            "a struct named like a primitive",
            with(shielded(), |r| {
                r["witnesses"][0]["type"] = json!("ZswapCoinPublicKey")
            }),
            "witnesses[0].type: a primitive type takes `value`",
        ),
        (
            "a struct named like a sized primitive",
            with(shielded(), |r| {
                r["witnesses"][0]["type"] = json!("Bytes<32>")
            }),
            "witnesses[0].type: a primitive type takes `value`",
        ),
        (
            "a struct named after no identifier",
            with(shielded(), |r| {
                r["witnesses"][0]["type"] = json!("coin:QualifiedShieldedCoinInfo")
            }),
            "witnesses[0].type: expected a Compact identifier",
        ),
        (
            "a NUL-padded struct name",
            with(shielded(), |r| {
                r["witnesses"][0]["type"] = json!("QualifiedShieldedCoinInfo\0")
            }),
            "witnesses[0].type: expected a Compact identifier",
        ),
        (
            "an unknown key in a value",
            with(unshielded(), |r| r["args"][0]["name"] = json!("color")),
            "args[0]: a member other than",
        ),
        (
            "an unknown key in a struct field",
            with(shielded(), |r| {
                r["witnesses"][0]["fields"][3]["name"] = json!("mt_index")
            }),
            "witnesses[0].fields[3]: a member other than",
        ),
        (
            "a primitive written as a struct type",
            with(shielded(), |r| r["args"][1]["type"] = json!("Color")),
            "args[1].type: expected one of",
        ),
    ] {
        let refusal = refusal(&request.to_string());
        assert!(refusal.contains(reason), "{case}: {refusal}");
    }
}

#[test]
fn a_repeated_key_is_refused_anywhere() {
    let unshielded = unshielded().to_string();
    let shielded = shielded().to_string();
    let repeat = |request: &str, pair: &str, before: &str| {
        assert_eq!(request.matches(pair).count(), 1, "{pair}");
        request.replacen(pair, &format!("{before},{pair}"), 1)
    };
    for (case, request) in [
        (
            "request field",
            repeat(&unshielded, r#""authNonce":"3""#, r#""authNonce":"4""#),
        ),
        (
            "value",
            repeat(&unshielded, r#""value":"3000000""#, r#""value":"1""#),
        ),
        (
            "type",
            repeat(&unshielded, r#""type":"Uint<128>""#, r#""type":"Uint<8>""#),
        ),
        (
            "nested struct field",
            repeat(&shielded, r#""value":"66636""#, r#""value":"1""#),
        ),
    ] {
        let refusal = refusal(&request);
        assert!(refusal.contains("appears twice"), "{case}: {refusal}");
    }
}

#[test]
fn a_circuit_tag_names_one_circuit() {
    // The tag is zero-padded and joined with `:`, so these spellings of withdraw_unshielded would
    // share its DST and challenge while the policy saw another circuit.
    assert_eq!(
        dst("midnight:account:auth:v1:withdraw_unshielded").unwrap(),
        dst("midnight:account:auth:v1:withdraw_unshielded\0").unwrap()
    );
    let circuit = |name: &str| {
        let name = name.to_string();
        with(unshielded(), move |r| r["circuit"] = json!(name))
    };
    for (case, request, reason) in [
        (
            "scheme and circuit split at another colon",
            with(circuit("v1:withdraw_unshielded"), |r| {
                r["scheme"] = json!("midnight:account:auth")
            }),
            "`scheme`: expected",
        ),
        (
            "NUL-padded circuit",
            circuit("withdraw_unshielded\0"),
            "identifier",
        ),
        (
            "colon in circuit",
            circuit("auth:withdraw_unshielded"),
            "identifier",
        ),
        (
            "circuit starting with a digit",
            circuit("1withdraw_unshielded"),
            "identifier",
        ),
        ("empty circuit", circuit(""), "identifier"),
        (
            "tag longer than 64 bytes",
            circuit(&"a".repeat(40)),
            "whose tag fits 64 bytes",
        ),
    ] {
        let refusal = refusal(&request.to_string());
        assert!(refusal.contains(reason), "{case}: {refusal}");
    }
    parse(&circuit(&"a".repeat(39)));
    // The grant stem is longer, so a grant's operation name has less room.
    let grant = |name: &str| {
        let name = name.to_string();
        with(grant_withdrawal(), move |r| r["circuit"] = json!(name))
    };
    parse(&grant(&"a".repeat(33)));
    assert!(refusal(&grant(&"a".repeat(34)).to_string()).contains("whose tag fits 64 bytes"));
}

#[test]
fn only_the_two_schemes_are_parsed() {
    for name in [
        "midnight:account:grant:v1",
        "midnight:account:auth:v2",
        "midnight:account:grant:request:v1",
        "midnight:account:boot:v1",
        "midnight:account:grant:auth:v1:withdraw_shielded",
        "",
    ] {
        let request = with(unshielded(), |r| r["scheme"] = json!(name)).to_string();
        let refusal = refusal(&request);
        assert!(
            refusal.contains(
                "`scheme`: expected MIP-0013's midnight:account:auth:v1 or MIP-0033's \
                 midnight:account:grant:auth:v1"
            ),
            "{name:?}: {refusal}"
        );
    }
}

#[test]
fn one_request_signed_twice_uses_two_nonces() {
    let key = key(SK);
    let request = parse(&unshielded());
    let first = sign_authorisation(&key, &request).unwrap();
    let second = sign_authorisation(&key, &request).unwrap();
    assert_ne!(first[..64], second[..64], "R repeated");
    for signature in [first, second] {
        verify_authorisation_signature(&key.public_key().unwrap(), &request, &signature).unwrap();
    }
}

#[test]
fn a_request_reports_its_account_circuit_tag_nonce_and_values() {
    let request = parse(&with(shielded(), |r| {
        r["account"] = json!(format!("0x{}", ACCOUNT.to_uppercase()))
    }));
    assert_eq!(hex::encode(request.account()), ACCOUNT);
    assert_eq!(request.circuit(), "withdraw_shielded");
    assert_eq!(request.tag(), "midnight:account:auth:v1:withdraw_shielded");
    let AuthScheme::Account { auth_nonce } = request.scheme() else {
        panic!("not the account scheme: {:?}", request.scheme());
    };
    assert_eq!(*auth_nonce, 3);
    assert_eq!(request.scheme().nonce(), 3);
    assert_eq!(Value::from(request.args()), shielded()["args"]);
    assert_eq!(Value::from(request.witnesses()), shielded()["witnesses"]);
}

#[test]
fn hex_is_lowercase_without_0x_and_integers_are_plain_decimal_strings() {
    let upper = |byte: &str, len: usize| format!("0x{}", byte.repeat(len).to_uppercase());
    let request = parse(&with(grant_withdrawal(), |r| {
        r["args"][0]["value"] = json!(upper("cd", 32));
        r["args"][1]["value"] = json!(format!("0X{}", "eF".repeat(32)));
        r["args"][2]["value"] = json!("0400000");
        r["args"][3]["value"] = json!("AB".repeat(192));
        let coin = &mut r["witnesses"][0]["fields"];
        coin[0]["value"] = json!(upper("fa", 32));
        coin[2]["value"] = json!(450000);
        coin[3]["value"] = json!("0000");
    }));
    let expected = with(grant_withdrawal(), |r| {
        r["args"][0]["value"] = json!("cd".repeat(32));
        r["args"][1]["value"] = json!("ef".repeat(32));
        r["args"][2]["value"] = json!("400000");
        let coin = &mut r["witnesses"][0]["fields"];
        coin[0]["value"] = json!("fa".repeat(32));
        coin[3]["value"] = json!("0");
    });
    assert_eq!(Value::from(request.args()), expected["args"]);
    assert_eq!(Value::from(request.witnesses()), expected["witnesses"]);

    let request = parse(&with(with_point(), |r| {
        r["args"][0]["value"] = json!(format!("0x{PK_X}{PK_Y}").to_uppercase());
        r["args"][1]["value"] = json!(7);
    }));
    assert_eq!(
        Value::from(request.args()),
        json!([
            {"type": "JubjubPoint", "value": format!("{PK_X}{PK_Y}")},
            {"type": "Uint<32>", "value": "7"}
        ])
    );
    let widest = parse(&with(grant_withdrawal(), |r| {
        r["args"][2]["value"] = json!(format!("00{}", u128::MAX))
    }));
    assert_eq!(widest.args()[2]["value"], json!(u128::MAX.to_string()));
}

#[test]
fn signature_fields_are_the_circuits_authorising_material() {
    let pk = key(SK).public_key().unwrap();
    let signature = wire(SIGNATURES[0]);
    let fields = signature_fields(AUTH_SCHEME, &pk, &signature).unwrap();
    // As the device-credential branch rendered them, in the contract runtime's form.
    assert_eq!(
        Value::Object(fields),
        json!({
            "scheme": "midnight:account:auth:v1",
            "pk": format!("{PK_X}{PK_Y}"),
            "sigR": &SIGNATURES[0][..128],
            "sigS": &SIGNATURES[0][128..192],
            "grindNonce": 1
        })
    );
    assert!(signature_fields(AUTH_SCHEME, &pk, &signature[..103]).is_err());
    assert!(signature_fields(AUTH_SCHEME, &pk[..32], &signature).is_err());
    let grant = signature_fields(GRANT_AUTH_SCHEME, &pk, &signature).unwrap();
    assert_eq!(grant["scheme"], json!(GRANT_AUTH_SCHEME));
}

// ── MIP-0033 grant authorisations ───────────────────────────────────────────
// The challenge and signatures against another implementation's vectors are in
// tests/midnight_grant_vectors.rs.

/// A grant withdrawal of `withdraw_shielded`: the operation's arguments in the circuit's order and
/// the coin the call consumes as its witness value.
fn grant_withdrawal() -> Value {
    json!({
        "scheme": "midnight:account:grant:auth:v1",
        "account": "11".repeat(32),
        "circuit": "withdraw_shielded",
        "grantId": "22".repeat(32),
        "issuedAt": "41",
        "args": [
            {"type": "ZswapCoinPublicKey", "value": "33".repeat(32)},
            {"type": "Bytes<32>", "value": "44".repeat(32)},
            {"type": "Uint<128>", "value": "300000"},
            {"type": "Bytes<192>", "value": "ab".repeat(192)},
            {"type": "Bytes<32>", "value": "55".repeat(32)}
        ],
        "witnesses": [
            {"type": "QualifiedShieldedCoinInfo", "fields": [
                {"type": "Bytes<32>", "value": "66".repeat(32)},
                {"type": "Bytes<32>", "value": "44".repeat(32)},
                {"type": "Uint<128>", "value": "450000"},
                {"type": "Uint<64>", "value": "1093"}
            ]}
        ],
        "nonce": "7"
    })
}

#[test]
fn a_grant_signature_binds_its_grant_members_and_its_scheme() {
    let key = JubjubKey::generate().unwrap();
    let pk = key.public_key().unwrap();
    let request = grant_withdrawal();
    let signature = sign_authorisation(&key, &parse(&request)).unwrap();
    assert!(verifies(&pk, &request.to_string(), &signature));

    let edits: [fn(&mut Value); 6] = [
        |r| r["grantId"] = json!("23".repeat(32)),
        |r| r["issuedAt"] = json!("42"),
        |r| r["nonce"] = json!("8"),
        |r| {
            r["circuit"] = json!("withdraw_shielded_to_contract");
            r["args"][0]["type"] = json!("ContractAddress");
        },
        |r| r["witnesses"][0]["fields"][3]["value"] = json!("1094"),
        |r| r["args"][2]["value"] = json!("300001"),
    ];
    for edit in edits {
        let other = with(request.clone(), edit);
        parse(&other);
        assert!(!verifies(&pk, &other.to_string(), &signature), "{other}");
    }

    // The same values under MIP-0013's scheme, the grant's id and issue time as leading
    // arguments and its nonce as the auth_nonce, are another challenge: the tag differs.
    let as_account = with(request.clone(), |r| {
        let object = r.as_object_mut().unwrap();
        let grant_id = object.remove("grantId").unwrap();
        let issued_at = object.remove("issuedAt").unwrap();
        let nonce = object.remove("nonce").unwrap();
        object.insert("scheme".into(), json!(AUTH_SCHEME));
        object.insert("authNonce".into(), nonce);
        let args = object["args"].as_array_mut().unwrap();
        args.insert(0, json!({"type": "Uint<64>", "value": issued_at}));
        args.insert(0, json!({"type": "Bytes<32>", "value": grant_id}));
    });
    assert!(!verifies(&pk, &as_account.to_string(), &signature));
}

#[test]
fn each_scheme_takes_its_own_members() {
    let grant = grant_withdrawal();
    let cases = [
        (
            without(grant.clone(), "grantId"),
            "missing member `grantId`",
        ),
        (
            without(grant.clone(), "issuedAt"),
            "missing member `issuedAt`",
        ),
        (without(grant.clone(), "nonce"), "missing member `nonce`"),
        (
            with(grant.clone(), |r| r["authNonce"] = json!("7")),
            "`authNonce` is not a member of this scheme's request",
        ),
        (
            with(grant.clone(), |r| r["grantId"] = json!("22".repeat(31))),
            "`grantId`: expected 32 bytes",
        ),
        (
            with(grant.clone(), |r| {
                r["issuedAt"] = json!("18446744073709551616")
            }),
            "`issuedAt`: expected a Uint<64>",
        ),
        (
            without(unshielded(), "authNonce"),
            "missing member `authNonce`",
        ),
        (
            with(unshielded(), |r| r["grantId"] = json!("22".repeat(32))),
            "`grantId` is not a member of this scheme's request",
        ),
        (
            with(unshielded(), |r| r["nonce"] = json!("7")),
            "`nonce` is not a member of this scheme's request",
        ),
    ];
    for (request, reason) in cases {
        let refusal = refusal(&request.to_string());
        assert!(refusal.contains(reason), "{request}: {refusal}");
    }
}

#[test]
fn a_grant_request_reports_its_scheme_members() {
    let request = parse(&grant_withdrawal());
    assert_eq!(
        request.scheme(),
        &AuthScheme::Grant {
            grant_id: [0x22; 32],
            issued_at: 41,
            nonce: 7
        }
    );
    assert_eq!(request.scheme().name(), GRANT_AUTH_SCHEME);
    assert_eq!(request.scheme().nonce(), 7);
    assert_eq!(request.circuit(), "withdraw_shielded");
    assert_eq!(
        request.tag(),
        "midnight:account:grant:auth:v1:withdraw_shielded"
    );
}
