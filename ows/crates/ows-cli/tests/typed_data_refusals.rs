//! `ows sign message --typed-data <path>` reads any file the process can, so a refusal of Midnight's
//! typed data must not print what the file holds: it says what was expected, and where. Every case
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

/// A vault with a key-only wallet, `grant`, bound to [`ACCOUNT`].
fn vault() -> Vault {
    let vault = Vault::new();
    let bind = format!("{CHAIN}:{ACCOUNT}");
    vault.ok(&[
        "wallet", "create", "--name", "grant", "--key", "jubjub", "--bind", &bind,
    ]);
    vault
}

fn file(vault: &Vault, text: &str) -> PathBuf {
    let path = vault.home.path().join("request.json");
    std::fs::write(&path, text).unwrap();
    path
}

fn sign(vault: &Vault, credential: &str, path: &Path) -> Output {
    let path = path.to_str().unwrap();
    vault.run(
        credential,
        &[
            "sign",
            "message",
            "--wallet",
            "grant",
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

fn draft() -> Value {
    json!({
        "chain": CHAIN, "aud": "https://a.example", "client_id": "self:x", "account": ACCOUNT,
        "grants": [{"slot": 0}]
    })
}

/// Text that is no typed data at all, and drafts one member away from being signed, each with a
/// fragment of what the refusal says instead.
fn midnight_refusals() -> Vec<(&'static str, String, &'static str)> {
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
    for request in [draft()] {
        let path = file(&vault, &request.to_string());
        let output = sign(&vault, "", &path);
        assert!(output.status.success(), "{}", printed(&output));
    }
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
