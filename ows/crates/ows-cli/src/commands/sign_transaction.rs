use ows_signer::signer_for_chain;

use crate::{audit, parse_chain, CliError};

pub fn run(
    chain_str: &str,
    wallet_name: &str,
    tx_hex: &str,
    index: Option<u32>,
    json_output: bool,
) -> Result<(), CliError> {
    // An API token routes through the library for policy enforcement. It leaves the environment
    // here, before any policy runs, so no process this command starts inherits it.
    let token = super::take_api_token();
    let passphrase = token.as_deref().map(String::as_str);
    let actor = audit::Actor::from_passphrase(passphrase);
    if matches!(actor, audit::Actor::ApiKey) {
        let result =
            ows_lib::sign_transaction(wallet_name, chain_str, tx_hex, passphrase, index, None);
        let result = match result {
            Ok(result) => result,
            // A policy refusal is a verdict worth recording — an agent repeatedly hitting its cap is
            // exactly what the trail should show — so it is logged before the error propagates.
            Err(e) => {
                if let Some(outcome) = audit::denial(&e) {
                    log_signed(wallet_name, chain_str, &actor, &outcome);
                }
                return Err(e.into());
            }
        };
        log_signed(wallet_name, chain_str, &actor, &audit::Outcome::Allowed);
        return print_result(&result, json_output);
    }

    // Owner mode: resolve key directly (existing behavior)
    let chain = parse_chain(chain_str)?;
    let key = super::resolve_signing_key(wallet_name, chain.chain_type, index)?;

    let tx_bytes = ows_lib::decode_tx_input(&chain, tx_hex)?;
    // Owner mode: full authority, no policy gate.
    let signable_tx = ows_lib::prepare_signable_tx(&chain, tx_bytes, &key, |_| Ok(()), None)?;

    let signer = signer_for_chain(&chain)?;
    let signable = signer.extract_signable_bytes(&signable_tx.bytes)?;
    let output = signer.sign_transaction(key.expose(), signable)?;
    let transaction =
        ows_lib::signed_transaction_hex(&chain, signer.as_ref(), &signable_tx.bytes, &output)?;

    log_signed(wallet_name, chain_str, &actor, &audit::Outcome::Allowed);

    print_result(
        &ows_lib::SignResult {
            signature: hex::encode(&output.signature),
            recovery_id: output.recovery_id,
            transaction,
            signed_data: None,
            passed_through: signable_tx.passed_through,
        },
        json_output,
    )
}

/// Trace the signature this command just handed out. `sign tx` broadcasts nothing, so without this
/// the artifact — on Midnight a fully sealed, submittable transaction — would leave the wallet with
/// no record that it ever existed. Resolving the wallet's id keeps the record joinable with the rest
/// of the log, which keys on ids rather than renameable names; a wallet that no longer resolves is
/// left untraced rather than failing the command it already completed.
fn log_signed(wallet_name: &str, chain_str: &str, actor: &audit::Actor, outcome: &audit::Outcome) {
    if let Ok(info) = ows_lib::get_wallet(wallet_name, None) {
        audit::log_transaction_signed(&info.id, chain_str, actor, outcome);
    }
}

/// What `sign tx` says, in its human output, of a transaction the wallet passed through.
const PASSED_THROUGH_NOTE: &str = "note: passed through — the wallet added nothing to this \
     transaction and did not sign it (nothing to fund or claim, and someone else pays the fee)";

fn print_result(result: &ows_lib::SignResult, json_output: bool) -> Result<(), CliError> {
    if json_output {
        println!("{}", serde_json::to_string_pretty(&result_json(result))?);
    } else {
        if result.passed_through {
            eprintln!("{PASSED_THROUGH_NOTE}");
        }
        println!("{}", result.signature);
    }
    Ok(())
}

/// The `--json` output of a signed transaction.
fn result_json(result: &ows_lib::SignResult) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "signature": result.signature,
        "recovery_id": result.recovery_id,
    });
    // Only chains that seal a complete transaction at sign time (Midnight) carry this.
    if let Some(transaction) = &result.transaction {
        obj["transaction"] = serde_json::Value::String(transaction.clone());
    }
    // Said outright, so a consumer need not compare the bytes it sent with the ones it got back.
    if result.passed_through {
        obj["passed_through"] = serde_json::Value::Bool(true);
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sponsored Midnight transaction, as the wallet hands it back: sealed, with no signature.
    fn sponsored() -> ows_lib::SignResult {
        ows_lib::SignResult {
            signature: String::new(),
            recovery_id: None,
            transaction: Some("6d69646e69676874".into()),
            passed_through: true,
            signed_data: None,
        }
    }

    #[test]
    fn a_passed_through_transaction_says_it_added_nothing_and_did_not_sign() {
        let out = result_json(&sponsored());
        assert_eq!(out["passed_through"], true, "{out}");
        assert_eq!(out["signature"], "", "{out}");
        assert_eq!(out["transaction"], "6d69646e69676874", "{out}");
        assert!(PASSED_THROUGH_NOTE.contains("added nothing"));
        assert!(PASSED_THROUGH_NOTE.contains("did not sign"));
    }

    #[test]
    fn a_signed_transaction_carries_no_pass_through_field() {
        let out = result_json(&ows_lib::SignResult {
            signature: "ab".into(),
            recovery_id: None,
            passed_through: false,
            ..sponsored()
        });
        assert!(out.get("passed_through").is_none(), "{out}");
        assert_eq!(out["signature"], "ab", "{out}");
    }
}
