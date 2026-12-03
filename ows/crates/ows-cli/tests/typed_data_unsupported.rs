//! Typed data for a chain that has no typed-data form: the refusals, word for word.

mod common;
use common::{printed, Vault};

#[test]
fn a_chain_without_a_typed_data_form_refuses_it() {
    let vault = Vault::new();
    vault.ok(&["wallet", "create", "--name", "w"]);
    let token = vault.token("w");
    for chain in ["solana", "bitcoin", "cardano", "near"] {
        for typed_data in ["{}", "Mail"] {
            let sign = |credential: &str, wallet: &str| {
                let args = ["sign", "message", "--chain", chain, "--message", ""];
                let typed = ["--wallet", wallet, "--typed-data", typed_data];
                let refused = vault.run(credential, &[&args[..], &typed].concat());
                assert!(!refused.status.success(), "{chain} signed {typed_data}");
                printed(&refused).trim().to_string()
            };
            let owner = "error: --typed-data is only supported for EVM chains";
            let agent =
                "error: invalid input: EIP-712 typed data signing is only supported for EVM chains";
            assert_eq!(sign("", "w"), owner, "{chain}");
            assert_eq!(sign(&token, "w"), agent, "{chain}");
            // The owner's wallet is resolved first, a token's is not.
            assert_eq!(sign("", "none"), "error: wallet not found: 'none'");
            assert_eq!(sign(&token, "none"), agent, "{chain}");
        }
    }
}
