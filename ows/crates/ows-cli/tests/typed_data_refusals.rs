//! `ows sign message --typed-data <path>` reads any file the process can, so a refusal of Midnight's
//! two forms must not print what the file holds: it says what was expected, and where. Every case
//! here is a file with a marker in it, signed for as the owner and under a token, and the marker must
//! not come back.

use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{json, Value};

mod common;
use common::{printed, Vault};

const CHAIN: &str = "midnight:stagenet";
const ACCOUNT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
/// The markers, as text, as a number and as 32 bytes of hex: what no refusal may print.
const TEXT: &str = "Zqmarker";
const NUMBER: u64 = 867_530_900_123;
const HEX: &str = "c0ffee5ec7e7c0ffee5ec7e7c0ffee5ec7e7c0ffee5ec7e7c0ffee5ec7e7c0ff";

/// A vault with two key-only wallets bound to [`ACCOUNT`]: `grant`, and `contract`, made for MIP-0013.
fn vault() -> Vault {
    let vault = Vault::new();
    let bind = format!("{CHAIN}:{ACCOUNT}");
    vault.ok(&[
        "wallet", "create", "--name", "grant", "--key", "jubjub", "--bind", &bind,
    ]);
    vault.ok(&[
        "wallet",
        "create",
        "--name",
        "contract",
        "--key",
        "jubjub",
        "--bind",
        &bind,
        "--scheme",
        "midnight:account:auth:v1",
    ]);
    vault
}

fn file(vault: &Vault, text: &str) -> PathBuf {
    let path = vault.home.path().join("request.json");
    std::fs::write(&path, text).unwrap();
    path
}

fn sign(vault: &Vault, credential: &str, path: &Path) -> Output {
    sign_with(vault, "grant", credential, path)
}

fn sign_with(vault: &Vault, wallet: &str, credential: &str, path: &Path) -> Output {
    let path = path.to_str().unwrap();
    vault.run(
        credential,
        &[
            "sign",
            "message",
            "--wallet",
            wallet,
            "--chain",
            CHAIN,
            "--typed-data",
            path,
        ],
    )
}

/// What is wrong with a refusal, if anything: it is none, prints a marker, or does not say `expected`.
fn fault(case: &str, output: &Output, expected: &str) -> Option<String> {
    let text = printed(output);
    if output.status.success() {
        return Some(format!("{case}: signed: {text}"));
    }
    for marker in [TEXT, &NUMBER.to_string(), &HEX[..12]] {
        if text.to_lowercase().contains(&marker.to_lowercase()) {
            return Some(format!("{case}: prints {marker}: {text}"));
        }
    }
    (!text.contains(expected)).then(|| format!("{case}: no `{expected}` in: {text}"))
}

fn with(mut value: Value, change: impl FnOnce(&mut Value)) -> Value {
    change(&mut value);
    value
}

fn authorisation() -> Value {
    json!({
        "scheme": "midnight:account:auth:v1",
        "account": ACCOUNT,
        "circuit": "swap_exact_in",
        "args": [{"type": "Uint<64>", "value": "1"}],
        "witnesses": [],
        "authNonce": "0"
    })
}

fn withdrawal() -> Value {
    json!({
        "scheme": "midnight:account:grant:auth:v1",
        "account": ACCOUNT,
        "circuit": "withdraw_unshielded",
        "grantId": "22".repeat(32),
        "issuedAt": "41",
        "args": [
            {"type": "Bytes<32>", "value": "33".repeat(32)},
            {"type": "Uint<128>", "value": "1"},
            {"type": "UserAddress", "value": "44".repeat(32)}
        ],
        "witnesses": [],
        "nonce": "0"
    })
}

fn draft() -> Value {
    json!({
        "chain": CHAIN, "aud": "https://a.example", "client_id": "self:x", "account": ACCOUNT,
        "grants": [{"slot": 0}]
    })
}

/// Text that is no typed data at all, and drafts and authorisations one member away from being
/// signed, each with a fragment of what the refusal says instead.
fn midnight_refusals() -> Vec<(&'static str, String, &'static str)> {
    let auth = |case, expected, change: &dyn Fn(&mut Value)| {
        (case, with(authorisation(), change).to_string(), expected)
    };
    let grant = |case, expected, change: &dyn Fn(&mut Value)| {
        (case, with(draft(), change).to_string(), expected)
    };
    let marked = format!("{TEXT} {NUMBER}");
    let not_json = "grant request draft: expected value at line 1 column 1";
    let no_object = "grant request draft: expected a JSON object";
    vec![
        ("plain text", marked.clone(), not_json),
        ("a JSON string", format!("\"{TEXT}\""), no_object),
        ("a JSON number", NUMBER.to_string(), no_object),
        ("a JSON array", format!("[\"{TEXT}\"]"), no_object),
        (
            "JSON broken off",
            format!("{{\"{TEXT}\": \"{TEXT}"),
            "grant request draft: EOF while parsing a string",
        ),
        (
            "a repeated key in a draft",
            format!(r#"{{"a": {{"{TEXT}": 1, "{TEXT}": 2}}}}"#),
            "grant request draft: a key appears twice in one object",
        ),
        (
            "a repeated key in an authorisation",
            format!(r#"{{"scheme": "x", "{TEXT}": 1, "{TEXT}": 2}}"#),
            "authorisation request: a key appears twice in one object",
        ),
        (
            "a key serde_json reads its own way",
            format!(r#"{{"scheme": "x", "a": {{"$serde_json::private::{TEXT}": {NUMBER}}}}}"#),
            "authorisation request: a key beginning with",
        ),
        auth(
            "an unknown scheme",
            "`scheme`: expected MIP-0013's midnight:account:auth:v1",
            &|r| r["scheme"] = json!(TEXT),
        ),
        auth(
            "a scheme that is a number",
            "`scheme`: expected a string",
            &|r| r["scheme"] = json!(NUMBER),
        ),
        auth("an unknown member", "a member other than `scheme`", &|r| {
            r[TEXT] = json!(1)
        }),
        auth("another account", "`account`: expected 1111", &|r| {
            r["account"] = json!(HEX)
        }),
        auth(
            "an account that is not hex",
            "`account`: expected 32 bytes of hex",
            &|r| r["account"] = json!(TEXT),
        ),
        auth(
            "an account that is a number",
            "`account`: expected a string",
            &|r| r["account"] = json!(NUMBER),
        ),
        auth(
            "a circuit that is no identifier",
            "`circuit`: expected a Compact identifier",
            &|r| r["circuit"] = json!(marked),
        ),
        auth(
            "a circuit too long",
            "`circuit`: expected a name whose tag fits 64 bytes",
            &|r| r["circuit"] = json!(TEXT.repeat(9)),
        ),
        auth(
            "args that are a string",
            "`args`: expected an array",
            &|r| r["args"] = json!(TEXT),
        ),
        auth(
            "witnesses that are a number",
            "`witnesses`: expected an array",
            &|r| r["witnesses"] = json!(NUMBER),
        ),
        auth(
            "a nonce that is text",
            "`authNonce`: expected a Uint<64>",
            &|r| r["authNonce"] = json!(TEXT),
        ),
        auth(
            "another scheme's member",
            "`grantId` is not a member of this scheme's request",
            &|r| r["grantId"] = json!(HEX),
        ),
        auth(
            "an argument that is a string",
            "args[0]: expected an object",
            &|r| r["args"][0] = json!(TEXT),
        ),
        auth(
            "an argument's unknown member",
            "args[0]: a member other than",
            &|r| r["args"][0][TEXT] = json!(1),
        ),
        auth("an unknown type", "args[0].type: expected one of", &|r| {
            r["args"][0]["type"] = json!(TEXT)
        }),
        auth(
            "a type that is a number",
            "args[0].type: expected a string",
            &|r| r["args"][0]["type"] = json!(NUMBER),
        ),
        auth(
            "a value that is no integer",
            "args[0].value: expected an integer",
            &|r| r["args"][0]["value"] = json!(TEXT),
        ),
        auth(
            "a value its type does not hold",
            "args[0].value: expected an integer",
            &|r| r["args"][0] = json!({"type": "Uint<8>", "value": NUMBER}),
        ),
        auth(
            "a value that is not hex",
            "args[0].value: expected hex",
            &|r| r["args"][0] = json!({"type": "Bytes<32>", "value": TEXT}),
        ),
        auth(
            "a value of another length",
            "args[0].value: expected hex",
            &|r| r["args"][0] = json!({"type": "Bytes<8675309>", "value": HEX}),
        ),
        auth(
            "a struct's name",
            "args[0].type: expected a Compact identifier",
            &|r| r["args"][0] = json!({"type": marked, "fields": []}),
        ),
        auth(
            "a struct's fields",
            "args[0].fields: expected an array",
            &|r| r["args"][0] = json!({"type": TEXT, "fields": NUMBER}),
        ),
        auth(
            "a value inside a struct",
            "args[0].fields[0].value: expected an integer",
            &|r| {
                r["args"][0] = json!({"type": "S", "fields": [{"type": "Uint<8>", "value": TEXT}]})
            },
        ),
        (
            "a circuit under a scheme the key was not made for",
            with(authorisation(), |r| r["circuit"] = json!(TEXT)).to_string(),
            "`scheme`: expected midnight:account:grant:auth:v1",
        ),
        (
            "a grant operation without a layout",
            with(withdrawal(), |r| r["circuit"] = json!(TEXT)).to_string(),
            "`circuit`: expected a grant operation OWS holds the types of",
        ),
        (
            "a withdrawal re-typed",
            with(
                withdrawal(),
                |r| {
                    r["args"][0] =
                        json!({"type": TEXT, "fields": [{"type": "Bytes<32>", "value": HEX}]})
                },
            )
            .to_string(),
            "expected args [Bytes<32>, Uint<128>, UserAddress] and witnesses []",
        ),
        (
            "a grant's id",
            with(withdrawal(), |r| r["grantId"] = json!(TEXT)).to_string(),
            "`grantId`: expected 32 bytes of hex",
        ),
        grant(
            "a draft's chain",
            "`chain` is not midnight:stagenet",
            &|r| r["chain"] = json!(TEXT),
        ),
        grant(
            "a draft for another account",
            "`account`: expected 1111",
            &|r| r["account"] = json!(HEX),
        ),
        grant(
            "a draft's account that is not hex",
            "`account`: expected 32 bytes of hex",
            &|r| r["account"] = json!(TEXT),
        ),
        grant(
            "a draft's account that is an object",
            "`account`: expected 32 bytes of hex",
            &|r| r["account"] = json!({ TEXT: NUMBER }),
        ),
        grant(
            "a draft's grants",
            "`grants` is not a non-empty array of objects",
            &|r| r["grants"] = json!(TEXT),
        ),
        grant("a draft that is completed", "already has `iat`", &|r| {
            r["iat"] = json!(NUMBER)
        }),
    ]
}

#[test]
fn a_refusal_prints_nothing_of_the_file() {
    let vault = vault();
    let mut faults = Vec::new();
    let token = vault.token("grant");
    for (case, text, expected) in midnight_refusals() {
        let path = file(&vault, &text);
        for credential in ["", &token] {
            let output = sign(&vault, credential, &path);
            faults.extend(fault(case, &output, expected));
        }
    }
    assert!(faults.is_empty(), "{}", faults.join(""));
    // What is one member away from each case is signed.
    for (wallet, request) in [
        ("contract", authorisation()),
        ("grant", withdrawal()),
        ("grant", draft()),
    ] {
        let path = file(&vault, &request.to_string());
        let output = sign_with(&vault, wallet, "", &path);
        assert!(output.status.success(), "{}", printed(&output));
    }
    // Under a token without a policy that lists its tag, the same authorisation is denied unnamed.
    let request = with(authorisation(), |r| r["circuit"] = json!(TEXT));
    let path = file(&vault, &request.to_string());
    let output = sign_with(&vault, "contract", &vault.token("contract"), &path);
    let expected = "lists its tag in allowed_typed_data_domains";
    assert_eq!(fault("an unlisted tag", &output, expected), None);
}

/// Whether a path names a file, a regular one and a small one may show. The path is the caller's.
#[test]
fn what_is_no_readable_file_is_told_apart() {
    let vault = vault();
    let home = vault.home.path();
    let large = home.join("large");
    std::fs::write(&large, TEXT.repeat(200_000)).unwrap();
    for (path, expected) in [
        (home.join("missing"), "No such file"),
        (home.to_path_buf(), "not a regular file"),
        (large, "larger than 1 MiB"),
    ] {
        let output = sign(&vault, "", &path);
        assert_eq!(fault(expected, &output, expected), None);
    }
}
