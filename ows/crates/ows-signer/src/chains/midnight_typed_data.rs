//! The account contract a key-only JubJub wallet's key is bound to, `midnight:<network>:<account>`:
//! the one account the key is made to sign for.

use ows_core::{KeyCurve, KeyOnlyKey, KeyType};

use crate::traits::SignerError;

fn invalid(message: impl Into<String>) -> SignerError {
    SignerError::InvalidMessage(message.into())
}

/// The account the key `key` is bound to, if it is a key-only JubJub key bound to one on `chain_id`.
fn bound_key(chain_id: &str, key: &KeyType) -> Result<[u8; 32], SignerError> {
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
    Ok(account)
}

/// Check that the key `key` describes is one Midnight typed data on `chain_id` is signed with.
pub(crate) fn check_binding(chain_id: &str, key: &KeyType) -> Result<(), SignerError> {
    bound_key(chain_id, key).map(drop)
}
