//! Midnight's typed data: the forms a key-only JubJub wallet signs, and only for the account its
//! key is bound to (`midnight:<network>:<account>`). One is MIP-0033's grant request; the other is
//! an in-circuit authorisation, under MIP-0013's scheme for whatever contract registers the key or
//! under MIP-0033's grant scheme for a grant withdrawal.
//!
//! A grant request draft, a §9.1 `GrantRequest` without the members the key adds, is completed
//! with the key, serialised once and signed in the off-chain form of §3.4; the completed `request`
//! text comes back with the signature.
//!
//! An authorisation request names its `scheme` (`midnight:account:auth:v1` or
//! `midnight:account:grant:auth:v1`), the account, the circuit (for a grant, its operation), the
//! circuit's typed arguments and witness values, and the scheme's own members: MIP-0013's
//! `authNonce`, or a grant's `grantId`, `issuedAt` and `nonce`. OWS composes the tag from scheme and
//! circuit, grinds the challenge and signs it in the 104-byte ground form.
//!
//! Every wallet but a key-only JubJub one is refused, as is an unbound key, and a request for
//! another network or account than the key's binding names.

use ows_core::policy::TypedDataContext;
use ows_core::{KeyCurve, KeyOnlyKey, KeyType};
use serde_json::{json, Value};

use super::midnight_auth::{
    sign_authorisation, AuthScheme, AuthorisationRequest, AUTH_SCHEME, GRANT_AUTH_SCHEME,
};
use super::midnight_jubjub::{
    check_grant_request_draft, json_error, JubjubKey, GRANT_REQUEST_DOMAIN, GRANT_REQUEST_TYPE,
};
use crate::traits::{SignOutput, SignerError, TypedDataSignature};

/// A key-only JubJub wallet's key, bound to an account contract on the network a request is for.
struct BoundKey<'a> {
    /// The key's wire form as the wallet record lists it, lowercase hex.
    public_key: &'a str,
    account: [u8; 32],
}

fn invalid(message: impl Into<String>) -> SignerError {
    SignerError::InvalidMessage(message.into())
}

/// The key `key` describes, if it is a key-only JubJub key bound to an account on `chain_id`.
fn bound_key<'a>(chain_id: &str, key: &'a KeyType) -> Result<BoundKey<'a>, SignerError> {
    let KeyType::KeyOnly(
        key @ KeyOnlyKey {
            curve: KeyCurve::Jubjub,
            ..
        },
    ) = key
    else {
        return Err(invalid(
            "Midnight typed data is signed only by a key-only JubJub wallet bound to its account \
             (`ows wallet create --key jubjub --bind midnight:<network>:<account>`), not by a \
             wallet derived from a mnemonic or imported keys",
        ));
    };
    let (Some(bind), Some((bound_chain, address))) = (key.bind.as_deref(), key.bound_to()) else {
        return Err(invalid(format!(
            "the wallet's JubJub key is bound to nothing: Midnight typed data is signed only for \
             the account a key was made for (`--bind {chain_id}:<account>`)"
        )));
    };
    if bound_chain != chain_id {
        return Err(invalid(format!(
            "the wallet's key is bound to {bind}, not to an account on {chain_id}"
        )));
    }
    let account = hex::decode(address)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            invalid(format!(
                "the wallet's binding {bind} names no Midnight account contract (64 hex digits)"
            ))
        })?;
    Ok(BoundKey {
        public_key: &key.public_key,
        account,
    })
}

/// Check that the key `key` describes is one Midnight typed data on `chain_id` is signed with.
pub(crate) fn check_binding(chain_id: &str, key: &KeyType) -> Result<(), SignerError> {
    bound_key(chain_id, key).map(drop)
}

/// Which of Midnight's typed-data forms a request is in, told by its top-level members: an
/// authorisation request names its `scheme`, a grant request draft does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MidnightTypedDataForm {
    Authorisation,
    GrantRequest,
}

impl MidnightTypedDataForm {
    /// The form `typed_data_json` is in, or `None` when it is not a JSON object.
    pub fn of(typed_data_json: &str) -> Option<Self> {
        let value = serde_json::from_str::<Value>(typed_data_json).ok()?;
        let members = value.as_object()?;
        Some(if members.contains_key("scheme") {
            Self::Authorisation
        } else {
            Self::GrantRequest
        })
    }
}

/// An authorisation request for the account the key is bound to.
fn bound_authorisation(
    bound: &BoundKey<'_>,
    typed_data_json: &str,
) -> Result<AuthorisationRequest, SignerError> {
    let request = AuthorisationRequest::parse(typed_data_json)?;
    if request.account() != &bound.account {
        return Err(invalid(format!(
            "`account`: expected {}, the account the wallet's key is bound to",
            hex::encode(bound.account)
        )));
    }
    Ok(request)
}

/// The domains the key `key` describes signs Midnight typed data under, as the MIPs name them: the
/// grant request's (`midnight:account:grant:request:v1`, MIP-0033 §9.2), then the two authorisation
/// schemes, to which each call appends its circuit: MIP-0033's grant withdrawals
/// (`midnight:account:grant:auth:v1`) and MIP-0013's authorisations (`midnight:account:auth:v1`).
/// None for a key that signs no Midnight typed data on `chain_id`: one that is not key-only JubJub,
/// or not bound to an account there.
pub(crate) fn typed_data_domains(chain_id: &str, key: &KeyType) -> Vec<String> {
    if bound_key(chain_id, key).is_err() {
        return Vec::new();
    }
    [GRANT_REQUEST_DOMAIN, GRANT_AUTH_SCHEME, AUTH_SCHEME]
        .map(str::to_string)
        .to_vec()
}

/// Check Midnight typed data for the key `key` describes and build its policy context. An
/// authorisation request names its circuit as the primary type, its account as
/// `verifying_contract` and its tag (`<scheme>:<circuit>`) as its domain; `chain_extra` carries the
/// key's public key, the circuit, the arguments and witness values, whether OWS checked their types
/// (`types_checked`), the bytes they are signed as (`signed_bytes`), and the scheme's own members
/// under their MIP names: MIP-0013's `auth_nonce`, or a grant's `grant_id`, `issued_at` and `nonce`.
/// However the request writes them, its values are plain decimal strings and lowercase hex without
/// `0x` there; only `raw_json` is as written. It carries no call record (`contracts`): that shape is
/// for a call read from a transaction, and here the typing is the caller's. A grant request names its
/// account likewise, `GrantRequest` as its primary type and the request digest's tag as its domain;
/// `chain_extra` carries the key's public key under the same name (`public_key`) and the draft's
/// members (`fields`).
pub(crate) fn typed_data_context(
    chain_id: &str,
    key: &KeyType,
    typed_data_json: &str,
) -> Result<TypedDataContext, SignerError> {
    let bound = bound_key(chain_id, key)?;
    if MidnightTypedDataForm::of(typed_data_json) == Some(MidnightTypedDataForm::Authorisation) {
        let request = bound_authorisation(&bound, typed_data_json)?;
        let mut extra = json!({
            "public_key": bound.public_key,
            "circuit": request.circuit(),
            "args": request.args(),
            "witnesses": request.witnesses(),
            "types_checked": request.types_checked(),
            "signed_bytes": hex::encode(request.signed_bytes()),
        });
        match request.scheme() {
            AuthScheme::Account { auth_nonce } => {
                extra["auth_nonce"] = json!(auth_nonce.to_string());
            }
            AuthScheme::Grant {
                grant_id,
                issued_at,
                nonce,
            } => {
                extra["grant_id"] = json!(hex::encode(grant_id));
                extra["issued_at"] = json!(issued_at.to_string());
                extra["nonce"] = json!(nonce.to_string());
            }
        }
        return Ok(TypedDataContext {
            verifying_contract: Some(hex::encode(request.account())),
            domain_chain_id: None,
            primary_type: request.circuit().to_string(),
            domain_name: Some(request.tag()),
            domain_version: None,
            raw_json: typed_data_json.to_string(),
            chain_extra: Some(extra),
        });
    }
    check_grant_request_draft(typed_data_json, chain_id, &bound.account)?;
    let draft: Value = serde_json::from_str(typed_data_json)
        .map_err(|e| invalid(format!("grant request draft: {}", json_error(&e))))?;
    Ok(TypedDataContext {
        verifying_contract: Some(hex::encode(bound.account)),
        domain_chain_id: None,
        primary_type: GRANT_REQUEST_TYPE.to_string(),
        domain_name: Some(GRANT_REQUEST_DOMAIN.to_string()),
        domain_version: None,
        raw_json: typed_data_json.to_string(),
        chain_extra: Some(json!({ "public_key": bound.public_key, "fields": draft })),
    })
}

/// Sign Midnight typed data with the secret of the key `key` describes. An authorisation request,
/// under either scheme, comes back as the 104-byte `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)`. A grant
/// request draft is completed now (its `iat` is the current time) and comes back as `signed_data`,
/// the `request` text, beside the 96-byte key signature over its digest.
pub(crate) fn sign_typed_data(
    chain_id: &str,
    key: &KeyType,
    secret: &[u8],
    typed_data_json: &str,
) -> Result<TypedDataSignature, SignerError> {
    let bound = bound_key(chain_id, key)?;
    let jubjub = JubjubKey::from_secret(secret)?;
    let public_key = jubjub.public_key()?;
    if hex::encode(public_key) != bound.public_key {
        return Err(SignerError::InvalidPrivateKey(
            "the wallet's key does not match the public key its record lists".into(),
        ));
    }
    if MidnightTypedDataForm::of(typed_data_json) == Some(MidnightTypedDataForm::Authorisation) {
        let request = bound_authorisation(&bound, typed_data_json)?;
        return Ok(TypedDataSignature::of(SignOutput {
            signature: sign_authorisation(&jubjub, &request)?.to_vec(),
            recovery_id: None,
            public_key: Some(public_key.to_vec()),
        }));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| SignerError::SigningFailed("the system clock is before 1970".into()))?
        .as_secs();
    let signed = jubjub.sign_grant_request(typed_data_json, chain_id, &bound.account, now)?;
    Ok(TypedDataSignature {
        output: SignOutput {
            signature: signed.key_signature.to_vec(),
            recovery_id: None,
            public_key: Some(public_key.to_vec()),
        },
        signed_data: Some(signed.request),
    })
}

#[cfg(test)]
mod tests;
