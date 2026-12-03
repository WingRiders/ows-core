//! `--typed-data` reads a file for Midnight's typed data only. On every other chain the value is the
//! typed data itself, and a path is refused as any text that is not JSON.

mod common;
use common::{printed, Vault};

const MAIL: &str = r#"{
    "types": {
        "EIP712Domain": [{"name": "name", "type": "string"}],
        "Mail": [{"name": "contents", "type": "string"}]
    },
    "primaryType": "Mail",
    "domain": {"name": "Ether Mail"},
    "message": {"contents": "Hello, Bob!"}
}"#;

#[test]
fn evm_typed_data_is_inline_and_never_a_file() {
    let vault = Vault::new();
    vault.ok(&["wallet", "create", "--name", "w"]);
    let token = vault.token("w");
    let path = vault.home.path().join("mail.json");
    std::fs::write(&path, MAIL).unwrap();
    for credential in ["", &token] {
        let sign = |typed_data: &str| {
            let args = ["sign", "message", "--wallet", "w", "--chain", "base"];
            vault.run(
                credential,
                &[&args[..], &["--typed-data", typed_data]].concat(),
            )
        };
        let inline = sign(MAIL);
        assert!(inline.status.success(), "{}", printed(&inline));
        for no_json in [path.to_str().unwrap(), "/no/such/file", "Mail"] {
            let refused = sign(no_json);
            assert!(!refused.status.success(), "{no_json} was signed");
            assert_eq!(
                printed(&refused).trim(),
                "error: invalid message: expected value at line 1 column 1",
                "{no_json}"
            );
        }
    }
}
