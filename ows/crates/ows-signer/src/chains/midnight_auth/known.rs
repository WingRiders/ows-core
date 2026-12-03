//! The authorisations OWS knows the argument types of: MIP-0033's three grant withdrawals (§6.3).
//! A challenge covers its values' bytes end to end, not their types or boundaries, so the same
//! signature fits any cut of those bytes into typed values, and a policy reads the cut the caller
//! made. The contract's circuit knows only one. For these three tags OWS holds that cut and refuses
//! every other; the tag itself is signed, so a call cannot escape its layout under another name:
//!
//! - `midnight:account:grant:auth:v1:withdraw_unshielded`
//! - `midnight:account:grant:auth:v1:withdraw_shielded`
//! - `midnight:account:grant:auth:v1:withdraw_shielded_to_contract`
//!
//! The grant scheme is closed: an operation that is not one of the three is refused, Passport's
//! fourth grant withdrawal, `withdraw_unshielded_ct`, included, until OWS holds its layout. MIP-0013's
//! scheme is open, since any contract may use it: its circuits are signed with their typing unchecked
//! (`types_checked` false), under a token only when a policy of the token lists the tag. That policy
//! cuts `signed_bytes` by the circuit's layout, or denies.

use serde_json::Value;

use super::{invalid, GRANT_AUTH_SCHEME};
use crate::traits::SignerError;

/// The type of one value, as the circuit declares it.
enum Type {
    Primitive(&'static str),
    Struct(&'static str, &'static [Type]),
}
use Type::{Primitive, Struct};

/// The types of an operation's signed arguments and of the values its witnesses return, in order.
pub(super) struct Layout {
    args: &'static [Type],
    witnesses: &'static [Type],
}

const COIN: Type = Struct(
    "QualifiedShieldedCoinInfo",
    &[
        // nonce, color, value, mt_index
        Primitive("Bytes<32>"),
        Primitive("Bytes<32>"),
        Primitive("Uint<128>"),
        Primitive("Uint<64>"),
    ],
);

/// color, amount, recipient
static WITHDRAW_UNSHIELDED: Layout = Layout {
    args: &[
        Primitive("Bytes<32>"),
        Primitive("Uint<128>"),
        Primitive("UserAddress"),
    ],
    witnesses: &[],
};

/// recipient, color, amount, change_entry, enc_pk; the coin the call consumes
static WITHDRAW_SHIELDED: Layout = Layout {
    args: &[
        Primitive("ZswapCoinPublicKey"),
        Primitive("Bytes<32>"),
        Primitive("Uint<128>"),
        Primitive("Bytes<192>"),
        Primitive("Bytes<32>"),
    ],
    witnesses: &[COIN],
};

/// `WITHDRAW_SHIELDED` to a contract
static WITHDRAW_SHIELDED_TO_CONTRACT: Layout = Layout {
    args: &[
        Primitive("ContractAddress"),
        Primitive("Bytes<32>"),
        Primitive("Uint<128>"),
        Primitive("Bytes<192>"),
        Primitive("Bytes<32>"),
    ],
    witnesses: &[COIN],
};

impl Layout {
    /// The layout of `circuit` under `scheme`, if OWS knows it. The account scheme's withdrawals
    /// share these names and lay out other arguments, so a name alone decides nothing.
    pub(super) fn of(scheme: &str, circuit: &str) -> Option<&'static Layout> {
        match (scheme, circuit) {
            (GRANT_AUTH_SCHEME, "withdraw_unshielded") => Some(&WITHDRAW_UNSHIELDED),
            (GRANT_AUTH_SCHEME, "withdraw_shielded") => Some(&WITHDRAW_SHIELDED),
            (GRANT_AUTH_SCHEME, "withdraw_shielded_to_contract") => {
                Some(&WITHDRAW_SHIELDED_TO_CONTRACT)
            }
            _ => None,
        }
    }

    /// Refuse `args` and `witnesses`, each already a well-formed value, unless their types are this
    /// layout's, name for name. The refusal gives the layout's types, not the request's.
    pub(super) fn check(&self, args: &[Value], witnesses: &[Value]) -> Result<(), SignerError> {
        if matches(self.args, args) && matches(self.witnesses, witnesses) {
            return Ok(());
        }
        Err(invalid(format!(
            "authorisation request: expected args [{}] and witnesses [{}], the types of the \
             circuit it names",
            names(self.args),
            names(self.witnesses)
        )))
    }
}

/// The refusal of a grant operation without a layout. It names the ones OWS signs, not the request's.
pub(super) fn unknown_operation() -> SignerError {
    invalid(
        "`circuit`: expected a grant operation OWS holds the types of: withdraw_unshielded, \
         withdraw_shielded or withdraw_shielded_to_contract",
    )
}

fn matches(types: &[Type], values: &[Value]) -> bool {
    types.len() == values.len()
        && types.iter().zip(values).all(|(ty, value)| match ty {
            Primitive(name) => value["type"] == *name,
            Struct(name, fields) => {
                value["type"] == *name
                    && value["fields"]
                        .as_array()
                        .is_some_and(|values| matches(fields, values))
            }
        })
}

fn names(types: &[Type]) -> String {
    types
        .iter()
        .map(|ty| match ty {
            Primitive(name) => name.to_string(),
            Struct(name, fields) => format!("{name} {{{}}}", names(fields)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
