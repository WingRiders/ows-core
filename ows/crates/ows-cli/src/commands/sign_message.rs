use ows_signer::chains::midnight_auth::signature_fields;
use ows_signer::chains::midnight_jubjub::{
    grant_request_proof, grant_request_validity, request_digest, GRANT_REQUEST_LIFETIME_SECS,
};
use ows_signer::chains::MidnightTypedDataForm;
use ows_signer::signer_for_chain;

use crate::{audit, parse_chain, CliError};

#[allow(clippy::too_many_arguments)]
pub fn run(
    chain_str: &str,
    wallet_name: &str,
    message: &str,
    encoding: &str,
    typed_data: Option<&str>,
    index: Option<u32>,
    json_output: bool,
    address: Option<&str>,
) -> Result<(), CliError> {
    // Midnight's two forms may come from a file. Any other chain's typed data is the value itself.
    let from_file = typed_data
        .filter(|_| is_midnight(chain_str))
        .map(|value| super::json_arg("typed-data", value))
        .transpose()?;
    let typed_data = from_file.as_deref().or(typed_data);

    // An API token routes through the library for policy enforcement. It leaves the environment
    // here, before any policy runs, so no process this command starts inherits it.
    let token = super::take_api_token();
    let passphrase = token.as_deref().map(String::as_str);
    let actor = audit::Actor::from_passphrase(passphrase);
    let under_token = matches!(actor, audit::Actor::ApiKey);
    let trace = Trace {
        wallet_name,
        chain_str,
        kind: if typed_data.is_some() {
            "typed_data"
        } else {
            "message"
        },
        key: passphrase
            .filter(|_| under_token)
            .and_then(audit::ApiKeyRef::of_token),
        midnight: typed_data.and_then(|td| midnight_form(chain_str, td)),
        typed_data: typed_data.and_then(audit::TypedDataSummary::of),
        actor,
    };
    if under_token {
        let result = if let Some(td_json) = typed_data {
            ows_lib::sign_typed_data(
                wallet_name,
                chain_str,
                td_json,
                passphrase,
                index,
                address,
                None,
            )
        } else {
            ows_lib::sign_message(
                wallet_name,
                chain_str,
                message,
                passphrase,
                Some(encoding),
                index,
                address,
                None,
            )
        };
        let result = match result {
            Ok(result) => result,
            // A policy refusal is a verdict worth recording, so it is logged before propagating.
            Err(e) => {
                if let Some(outcome) = audit::denial(&e) {
                    trace.record(None, &outcome);
                }
                return Err(e.into());
            }
        };
        trace.record(Some(&result), &audit::Outcome::Allowed);
        return trace.print(&result, json_output);
    }

    let chain = parse_chain(chain_str)?;

    // Owner mode, typed data: the library hands it to the chain's signer.
    if let Some(td_json) = typed_data.filter(|_| ows_lib::signs_typed_data(&chain)) {
        let result = owner_typed_data(wallet_name, chain_str, td_json, index, address)?;
        trace.record(Some(&result), &audit::Outcome::Allowed);
        return trace.print(&result, json_output);
    }

    // Owner mode: resolve key directly (existing behavior)
    let key = super::resolve_signing_key(wallet_name, chain.chain_type, index)?;

    let signer = signer_for_chain(&chain)?;

    if typed_data.is_some() {
        return Err(CliError::InvalidArgs(
            "--typed-data is only supported for EVM chains".into(),
        ));
    }
    let msg_bytes = match encoding {
        "utf8" => message.as_bytes().to_vec(),
        "hex" => hex::decode(message)
            .map_err(|e| CliError::InvalidArgs(format!("invalid hex message: {e}")))?,
        _ => {
            return Err(CliError::InvalidArgs(format!(
                "unsupported encoding: {encoding} (use 'utf8' or 'hex')"
            )))
        }
    };
    let output = signer.sign_message(key.expose(), &msg_bytes, address)?;

    // Encode per chain — Midnight prefixes the x-only pubkey to the BIP-340 signature; every other
    // chain returns the hex signature as-is.
    let result = ows_lib::sign_result_from_message_output(chain.chain_type, &output)?;
    trace.record(Some(&result), &audit::Outcome::Allowed);
    print_result(&result, json_output)
}

/// Sign typed data as the owner: the empty passphrase first, then the one the user gives, as
/// [`super::resolve_signing_key`] resolves a key.
fn owner_typed_data(
    wallet_name: &str,
    chain_str: &str,
    typed_data: &str,
    index: Option<u32>,
    address: Option<&str>,
) -> Result<ows_lib::SignResult, CliError> {
    let sign = |passphrase: &str| {
        ows_lib::sign_typed_data(
            wallet_name,
            chain_str,
            typed_data,
            Some(passphrase),
            index,
            address,
            None,
        )
    };
    match sign("") {
        Err(ows_lib::OwsLibError::Crypto(_)) => {}
        result => return Ok(result?),
    }
    let passphrase = super::read_passphrase();
    Ok(sign(&passphrase)?)
}

fn is_midnight(chain_str: &str) -> bool {
    ows_core::parse_chain(chain_str)
        .is_ok_and(|chain| chain.chain_type == ows_core::ChainType::Midnight)
}

/// Which of Midnight's typed-data forms typed data for a Midnight chain is in; `None` for any other
/// chain or for typed data that is not a JSON object.
fn midnight_form(chain_str: &str, typed_data: &str) -> Option<MidnightTypedDataForm> {
    is_midnight(chain_str)
        .then(|| MidnightTypedDataForm::of(typed_data))
        .flatten()
}

/// What this command records about the signature it hands out, and how it prints it.
struct Trace<'a> {
    wallet_name: &'a str,
    chain_str: &'a str,
    kind: &'a str,
    actor: audit::Actor,
    /// The API key a token-gated call ran under.
    key: Option<audit::ApiKeyRef>,
    /// The Midnight typed-data form signed, if any.
    midnight: Option<MidnightTypedDataForm>,
    /// What typed data with a primary type (EIP-712, an authorisation's circuit) covers.
    typed_data: Option<audit::TypedDataSummary>,
}

impl Trace<'_> {
    /// Trace the signature this command just handed out, or a policy's refusal of it — a message
    /// signature is a bearer artifact too, and a typed-data one can authorize value movement. Same
    /// wallet-id resolution as `sign tx`: keyed on the id so the record joins the rest of the log,
    /// and skipped rather than fatal when the wallet no longer resolves.
    fn record(&self, result: Option<&ows_lib::SignResult>, outcome: &audit::Outcome) {
        let Ok(info) = ows_lib::get_wallet(self.wallet_name, None) else {
            return;
        };
        if self.midnight == Some(MidnightTypedDataForm::GrantRequest) {
            audit::log_grant_request(
                &info.id,
                self.chain_str,
                &self.actor,
                self.key.as_ref(),
                &grant_request_summary(&info, result),
                outcome,
            );
        } else {
            audit::log_message_signed(
                &info.id,
                self.chain_str,
                self.kind,
                &self.actor,
                self.key.as_ref(),
                self.typed_data.as_ref(),
                outcome,
            );
        }
    }

    fn print(&self, result: &ows_lib::SignResult, json_output: bool) -> Result<(), CliError> {
        match (&result.signed_data, self.midnight) {
            (Some(request), Some(MidnightTypedDataForm::GrantRequest)) => {
                print_grant_request(self.wallet_name, request, result, json_output)
            }
            (_, Some(MidnightTypedDataForm::Authorisation)) => print_authorisation(
                self.wallet_name,
                self.typed_data
                    .as_ref()
                    .and_then(audit::TypedDataSummary::scheme),
                result,
                json_output,
            ),
            _ => print_result(result, json_output),
        }
    }
}

/// A grant request's record: the wallet's key, the account its binding names, and once signed the
/// digest its proof signs and when it expires.
fn grant_request_summary(
    info: &ows_lib::WalletInfo,
    result: Option<&ows_lib::SignResult>,
) -> audit::GrantRequestSummary {
    let key = info.key.as_ref();
    audit::GrantRequestSummary {
        name: info.name.clone(),
        public_key: key.map(|k| k.public_key.clone()).unwrap_or_default(),
        account: key
            .and_then(|k| k.bind.as_deref())
            .and_then(|bind| bind.rsplit_once(':'))
            .map(|(_, account)| account.to_string())
            .unwrap_or_default(),
        signed: result
            .and_then(|r| r.signed_data.as_deref())
            .map(|request| {
                (
                    hex::encode(request_digest(request)),
                    grant_request_validity(request)
                        .map(|(_, exp)| exp)
                        .unwrap_or_default(),
                )
            }),
    }
}

/// A signed grant request as it is carried to the authoriser: the request and its proof in full,
/// the key's fingerprint and the request's lifetime, labels padded to 13 columns.
fn print_grant_request(
    wallet_name: &str,
    request: &str,
    result: &ows_lib::SignResult,
    json_output: bool,
) -> Result<(), CliError> {
    let fingerprint = ows_lib::get_wallet(wallet_name, None)?
        .key
        .map(|key| key.fingerprint)
        .unwrap_or_default();
    let key_signature = hex::decode(&result.signature)
        .map_err(|e| CliError::InvalidArgs(format!("signature is not hex: {e}")))?;
    let proof = grant_request_proof(&key_signature);
    let expires_in = grant_request_validity(request)
        .map(|(iat, exp)| exp - iat)
        .unwrap_or(GRANT_REQUEST_LIFETIME_SECS);
    if json_output {
        let obj = serde_json::json!({
            "request": request,
            "proof": serde_json::from_str::<serde_json::Value>(&proof)?,
            "fingerprint": fingerprint,
            "expires_in": expires_in,
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("{:<13}{}", "request", request);
        println!("{:<13}{}", "proof", proof);
        println!("{:<13}{}", "fingerprint", fingerprint);
        println!("{:<13}in {} s", "expires", expires_in);
    }
    Ok(())
}

/// An in-circuit authorisation, under either scheme: the 208-hex signature; with `--json` also its
/// scheme, the key's public key (wire form) and the signature as the named fields the gated circuit
/// takes.
fn print_authorisation(
    wallet_name: &str,
    scheme: Option<&str>,
    result: &ows_lib::SignResult,
    json_output: bool,
) -> Result<(), CliError> {
    if !json_output {
        println!("{}", result.signature);
        return Ok(());
    }
    let scheme = scheme.ok_or_else(|| {
        CliError::InvalidArgs("the signed authorisation names no known scheme".into())
    })?;
    let public_key = ows_lib::get_wallet(wallet_name, None)?
        .key
        .map(|key| key.public_key)
        .unwrap_or_default();
    let decode = |what: &str, text: &str| {
        hex::decode(text).map_err(|e| CliError::InvalidArgs(format!("{what} is not hex: {e}")))
    };
    let fields = signature_fields(
        scheme,
        &decode("public key", &public_key)?,
        &decode("signature", &result.signature)?,
    )?;
    let obj = serde_json::json!({
        "signature": result.signature,
        "scheme": scheme,
        "public_key": public_key,
        "fields": fields,
    });
    println!("{}", serde_json::to_string_pretty(&obj)?);
    Ok(())
}

fn print_result(result: &ows_lib::SignResult, json_output: bool) -> Result<(), CliError> {
    if json_output {
        let obj = serde_json::json!({
            "signature": result.signature,
            "recovery_id": result.recovery_id,
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("{}", result.signature);
    }
    Ok(())
}
