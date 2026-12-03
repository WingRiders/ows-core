//! In-circuit authorisation requests: the challenge a contract that gates its circuits on a
//! signature verified in-circuit against a registered key recomputes for one call. Two schemes lay
//! the challenge out, and OWS knows only these two:
//!
//! - MIP-0013's account authorisation, `midnight:account:auth:v1`: §5.1's `persistentHash` over
//!   `[DST, self, R, pk, ...args, ...witness_values, auth_nonce, grind_nonce]`;
//! - MIP-0033's grant authorisation, `midnight:account:grant:auth:v1`, the same template with the
//!   grant's id and issue time after the key and the grant record's nonce in the nonce slot:
//!   `[DST, self, R, pk, grant_id, issued_at, ...args, ...witness_values, nonce, grind_nonce]`.
//!
//! The caller names the scheme and the circuit (for a grant, its operation); OWS composes the tag
//! `<scheme>:<circuit>` and hashes it into the DST itself, so it never takes DST bytes or a hashed
//! tag. Everything after the scheme's fixed members, the arguments and the witness values, is the
//! caller's, each value typed for its width. Those types are not signed, only the bytes they lay
//! out: for MIP-0033's three grant withdrawals OWS holds the circuit's types and refuses others, and
//! any other grant operation with them ([`known`]). A MIP-0013 circuit's typing is the caller's word.
//! The challenge is encoded through the ledger's own field-aligned encoder and ground below r_J
//! (MIP-0013 §5.2) so the in-circuit scalar cast is canonical. A JubJub key signs it in the ground
//! form.

use midnight_base_crypto::fab::{
    AlignedValue, Alignment, AlignmentAtom, AlignmentSegment, Value as FabValue, ValueAtom,
};
use midnight_base_crypto::hash::PersistentHashWriter;
use midnight_base_crypto::BinaryHashRepr;
use midnight_serialize::Deserializable;
use serde_json::{json, Map, Value};
use transient_crypto::curve::{EmbeddedGroupAffine, Fr};
use transient_crypto::fab::ValueReprAlignedValue;

use super::midnight_jubjub::{
    hex_bytes, json_error, verify_ground, JubjubKey, UniqueKeys, GROUND_SIGNATURE_LEN,
    PUBLIC_KEY_LEN,
};
use crate::traits::SignerError;

mod known;
use known::Layout;

/// MIP-0013's account authorisation: the `scheme` of its requests, and the stem of its tags.
pub const AUTH_SCHEME: &str = "midnight:account:auth:v1";
/// MIP-0033's grant authorisation (a grant withdrawal): the `scheme` of its requests, and the stem
/// of its tags (`midnight:account:grant:auth:v1:<operation>`).
pub const GRANT_AUTH_SCHEME: &str = "midnight:account:grant:auth:v1";
/// The schemes an authorisation request may name.
pub const AUTH_SCHEMES: [&str; 2] = [AUTH_SCHEME, GRANT_AUTH_SCHEME];
/// An authorisation signature: `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)`, the ground form.
pub const AUTHORISATION_SIGNATURE_LEN: usize = GROUND_SIGNATURE_LEN;

const MAX_STRUCT_DEPTH: usize = 8;

/// The authorisation request as it arrives: the values the challenge covers, in the challenge's
/// order, each typed for its width. `authNonce` belongs to MIP-0013 requests; `grantId`, `issuedAt`
/// and `nonce` to grant requests.
struct RequestJson {
    scheme: String,
    account: String,
    circuit: String,
    /// The circuit's signed arguments in declaration order, without the authorising material (`pk`,
    /// the signature and anything the circuit reads from its own state).
    args: Vec<Value>,
    /// The values the circuit's witnesses return, in invocation order.
    witnesses: Vec<Value>,
    auth_nonce: Option<Value>,
    grant_id: Option<Value>,
    issued_at: Option<Value>,
    nonce: Option<Value>,
}

impl RequestJson {
    /// Read by hand: serde's own refusals quote the value or the key they stop at, and the text may be
    /// any file's. These name the request's own members and no more. A `null` is a member left out.
    fn parse(json: &str) -> Result<Self, SignerError> {
        let refuse = |why: &str| invalid(format!("authorisation request: {why}"));
        UniqueKeys::check(json).map_err(|why| refuse(&why))?;
        let value: Value = serde_json::from_str(json).map_err(|e| refuse(&json_error(&e)))?;
        let Value::Object(mut members) = value else {
            return Err(refuse("expected a JSON object"));
        };
        let mut member = |name: &str| members.remove(name).filter(|value| !value.is_null());
        let string = |name: &str, value: Option<Value>| match value {
            Some(Value::String(text)) => Ok(text),
            Some(_) => Err(refuse(&format!("`{name}`: expected a string"))),
            None => Err(refuse(&format!("missing member `{name}`"))),
        };
        let array = |name: &str, value: Option<Value>| match value {
            Some(Value::Array(values)) => Ok(values),
            Some(_) => Err(refuse(&format!("`{name}`: expected an array of values"))),
            None => Err(refuse(&format!("missing member `{name}`"))),
        };
        let request = Self {
            scheme: string("scheme", member("scheme"))?,
            account: string("account", member("account"))?,
            circuit: string("circuit", member("circuit"))?,
            args: array("args", member("args"))?,
            witnesses: array("witnesses", member("witnesses"))?,
            auth_nonce: member("authNonce"),
            grant_id: member("grantId"),
            issued_at: member("issuedAt"),
            nonce: member("nonce"),
        };
        if !members.is_empty() {
            return Err(refuse(
                "a member other than `scheme`, `account`, `circuit`, `args`, `witnesses`, \
                 `authNonce`, `grantId`, `issuedAt` and `nonce` is not allowed",
            ));
        }
        Ok(request)
    }
}

/// A request's scheme, with what is the scheme's own: the members it fixes ahead of and behind the
/// caller's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthScheme {
    /// MIP-0013: the account's `auth_nonce` closes the challenge.
    Account { auth_nonce: u64 },
    /// MIP-0033: the grant's id and issue time follow the key; the grant record's `nonce` closes
    /// the challenge.
    Grant {
        grant_id: [u8; 32],
        issued_at: u64,
        nonce: u64,
    },
}

impl AuthScheme {
    /// The scheme's name, as a request names it.
    pub fn name(&self) -> &'static str {
        match self {
            AuthScheme::Account { .. } => AUTH_SCHEME,
            AuthScheme::Grant { .. } => GRANT_AUTH_SCHEME,
        }
    }

    /// The replay nonce that closes the challenge: the account's `auth_nonce` or the grant's
    /// `nonce`.
    pub fn nonce(&self) -> u64 {
        match self {
            AuthScheme::Account { auth_nonce } => *auth_nonce,
            AuthScheme::Grant { nonce, .. } => *nonce,
        }
    }
}

/// An authorisation request, checked, with the parts of the challenge preimage that do not depend
/// on the signature already encoded.
#[derive(Clone)]
pub struct AuthorisationRequest {
    scheme: AuthScheme,
    circuit: String,
    account: [u8; 32],
    args: Vec<Value>,
    witnesses: Vec<Value>,
    /// Whether the values' types are the circuit's own, checked against a layout OWS holds.
    types_checked: bool,
    /// `[...args, ...witness_values]` as the challenge hashes them, end to end.
    signed_bytes: Vec<u8>,
    /// `[DST, self]`, ahead of R and pk.
    head: Fab,
    /// The scheme's members after pk, then `[...args, ...witness_values, nonce]`.
    tail: Fab,
}

impl AuthorisationRequest {
    /// Parse a request. A MIP-0013 request is `{"scheme":"midnight:account:auth:v1","account":
    /// "<64 hex>","circuit":"<name>","args":[…],"witnesses":[…],"authNonce":"<u64>"}`; a grant
    /// request names `"scheme":"midnight:account:grant:auth:v1"`, its operation as `circuit`, and
    /// `grantId` (64 hex), `issuedAt` and `nonce` (u64) in place of `authNonce`. A value is
    /// `{"type":"<Compact type>","value":…}` for a primitive (`Bytes<n>`, `Uint<n>` up to 128 bits,
    /// `ContractAddress`, `UserAddress`, `ZswapCoinPublicKey`, `JubjubPoint`) or
    /// `{"type":"<struct name>","fields":[…]}` for a struct. Unknown, missing or repeated members are
    /// refused, as are another scheme's members, any scheme but the two, a circuit or struct name
    /// that is not an identifier, a grant operation OWS holds no types of, and a grant withdrawal whose
    /// values are not in its operation's types. A refusal says what was expected and at which member,
    /// and quotes nothing of the request.
    pub fn parse(json: &str) -> Result<Self, SignerError> {
        let request = RequestJson::parse(json)?;
        // A grant's id and issue time, and the nonce that closes either scheme's challenge.
        let (grant, nonce) = match request.scheme.as_str() {
            AUTH_SCHEME => {
                refuse_member("grantId", &request.grant_id)?;
                refuse_member("issuedAt", &request.issued_at)?;
                refuse_member("nonce", &request.nonce)?;
                (None, uint64("authNonce", &request.auth_nonce)?)
            }
            GRANT_AUTH_SCHEME => {
                refuse_member("authNonce", &request.auth_nonce)?;
                let grant_id = required("grantId", &request.grant_id)?.as_str();
                let grant_id = bytes32("grantId", grant_id.unwrap_or_default())?;
                let issued_at = uint64("issuedAt", &request.issued_at)?;
                (
                    Some((grant_id, issued_at)),
                    uint64("nonce", &request.nonce)?,
                )
            }
            _ => {
                return Err(invalid(format!(
                    "`scheme`: expected MIP-0013's {AUTH_SCHEME} or MIP-0033's {GRANT_AUTH_SCHEME}"
                )))
            }
        };
        if !is_identifier(&request.circuit) {
            return Err(invalid("`circuit`: expected a Compact identifier"));
        }
        let account = bytes32("account", &request.account)?;

        let mut head = Fab::default();
        head.bytes(&dst(&format!("{}:{}", request.scheme, request.circuit))?);
        head.bytes(&account);
        let mut tail = Fab::default();
        if let Some((grant_id, issued_at)) = grant {
            tail.bytes(&grant_id);
            tail.uint(64, issued_at.into());
        }
        let mut values = Fab::default();
        let args = encode_values(&request.args, "args", 0, &mut values)?;
        let scheme = match grant {
            None => AuthScheme::Account { auth_nonce: nonce },
            Some((grant_id, issued_at)) => AuthScheme::Grant {
                grant_id,
                issued_at,
                nonce,
            },
        };
        let witnesses = encode_values(&request.witnesses, "witnesses", 0, &mut values)?;
        let layout = Layout::of(scheme.name(), &request.circuit);
        match layout {
            Some(layout) => layout.check(&args, &witnesses)?,
            // MIP-0033 fixes the operations: one OWS holds no layout for is refused, not signed on
            // the caller's word.
            None if grant.is_some() => return Err(known::unknown_operation()),
            None => {}
        }
        tail.extend(&values);
        tail.uint(64, nonce.into());
        Ok(Self {
            scheme,
            circuit: request.circuit,
            account,
            args,
            witnesses,
            types_checked: layout.is_some(),
            signed_bytes: values.into_repr()?.binary_vec(),
            head,
            tail,
        })
    }

    /// The scheme, with what is its own.
    pub fn scheme(&self) -> &AuthScheme {
        &self.scheme
    }

    /// The account contract the request is for (`self` in the challenge).
    pub fn account(&self) -> &[u8; 32] {
        &self.account
    }

    pub fn circuit(&self) -> &str {
        &self.circuit
    }

    /// The circuit's domain-separation tag, `<scheme>:<circuit>`.
    pub fn tag(&self) -> String {
        format!("{}:{}", self.scheme.name(), self.circuit)
    }

    /// The arguments, typed as the request types them and their values in one form, however it
    /// writes them: hex lowercase without `0x`, integers as decimal strings without leading zeros.
    pub fn args(&self) -> &[Value] {
        &self.args
    }

    /// The witness values, in the form of [`Self::args`].
    pub fn witnesses(&self) -> &[Value] {
        &self.witnesses
    }

    /// Whether the arguments and witness values are typed as the circuit types them: true under
    /// MIP-0033's grant scheme, whose operations OWS holds the layouts of and has checked. False under
    /// MIP-0013's, where the request's typing is one way to cut [`Self::signed_bytes`] and nothing says
    /// it is the contract's.
    pub fn types_checked(&self) -> bool {
        self.types_checked
    }

    /// The bytes the challenge hashes for the arguments and then the witness values, end to end: each
    /// value at its width, integers little-endian, a point as `x ‖ y` little-endian. The same for
    /// every typing of one signature.
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }

    /// The challenge: persistentHash of `[DST, self, R, pk, ...scheme members, ...args,
    /// ...witness_values, nonce, grind_nonce]` (MIP-0013 §5.1; MIP-0033 §6.3 for a grant).
    pub fn challenge(
        &self,
        big_r: &EmbeddedGroupAffine,
        pk: &EmbeddedGroupAffine,
        grind: u64,
    ) -> Result<[u8; 32], SignerError> {
        let mut preimage = self.head.clone();
        preimage.point(big_r)?;
        preimage.point(pk)?;
        preimage.extend(&self.tail);
        preimage.uint(64, grind.into());
        persistent_hash(preimage)
    }

    /// The nonce's canonical request bytes: the challenge preimage without R and the grind nonce,
    /// which both depend on the nonce.
    fn nonce_input(&self, pk: &EmbeddedGroupAffine) -> Result<Vec<u8>, SignerError> {
        let mut bytes = self.head.clone();
        bytes.point(pk)?;
        bytes.extend(&self.tail);
        Ok(bytes.into_repr()?.binary_vec())
    }
}

/// Sign `request` with `key`: §5.3, a hedged nonce `r`, `R = r·G`, the challenge ground below r_J,
/// `s = r + c·sk`. Returns `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)`, each coordinate and `s` 32
/// little-endian bytes.
pub fn sign_authorisation(
    key: &JubjubKey,
    request: &AuthorisationRequest,
) -> Result<[u8; AUTHORISATION_SIGNATURE_LEN], SignerError> {
    let pk = key.public_point();
    let nonce_input = request.nonce_input(&pk)?;
    key.sign_ground(&[b"authorisation", &nonce_input], |big_r, grind| {
        request.challenge(big_r, &pk, grind)
    })
}

/// Verify a signature of [`sign_authorisation`] as the gated circuit checks it: the challenge
/// rebuilt from `R` and the grind nonce must be below r_J, and `s·G == R + c·pk`. `public_key` is
/// the key's wire form, `x ‖ y` little-endian.
pub fn verify_authorisation_signature(
    public_key: &[u8],
    request: &AuthorisationRequest,
    signature: &[u8],
) -> Result<(), SignerError> {
    verify_ground(public_key, signature, |big_r, pk, grind| {
        request.challenge(big_r, pk, grind)
    })
}

/// A signature's parts as MIP-0013 §4 names the authorising material a gated circuit takes, in
/// camelCase: `pk` and `sigR` as `x ‖ y`, `sigS` and `grindNonce`, beside the request's `scheme`
/// (one of [`AUTH_SCHEMES`]).
/// Points and `s` are big-endian hex numbers, the form the contract runtime prints and
/// `BigInt('0x' + …)` reads, where `public_key` and `signature` are the little-endian wire form.
pub fn signature_fields(
    scheme: &str,
    public_key: &[u8],
    signature: &[u8],
) -> Result<Map<String, Value>, SignerError> {
    check_len("public key", public_key, PUBLIC_KEY_LEN)?;
    check_len("signature", signature, AUTHORISATION_SIGNATURE_LEN)?;
    let be = |le: &[u8]| hex::encode(to_be(le.to_vec()));
    let grind = u64::from_le_bytes(signature[96..].try_into().expect("8 bytes"));
    Ok(Map::from_iter([
        ("scheme".to_string(), Value::from(scheme)),
        (
            "pk".to_string(),
            Value::from(be(&public_key[..32]) + &be(&public_key[32..])),
        ),
        (
            "sigR".to_string(),
            Value::from(be(&signature[..32]) + &be(&signature[32..64])),
        ),
        ("sigS".to_string(), Value::from(be(&signature[64..96]))),
        ("grindNonce".to_string(), Value::from(grind)),
    ]))
}

fn invalid(message: impl Into<String>) -> SignerError {
    SignerError::InvalidMessage(message.into())
}

fn required<'a>(member: &str, value: &'a Option<Value>) -> Result<&'a Value, SignerError> {
    value
        .as_ref()
        .ok_or_else(|| invalid(format!("authorisation request: missing member `{member}`")))
}

fn refuse_member(member: &str, value: &Option<Value>) -> Result<(), SignerError> {
    match value {
        Some(_) => Err(invalid(format!(
            "authorisation request: `{member}` is not a member of this scheme's request"
        ))),
        None => Ok(()),
    }
}

fn uint64(member: &str, value: &Option<Value>) -> Result<u64, SignerError> {
    uint(required(member, value)?, 64)
        .map(|integer| integer as u64)
        .ok_or_else(|| invalid(format!("`{member}`: expected a Uint<64>")))
}

fn bytes32(member: &str, text: &str) -> Result<[u8; 32], SignerError> {
    hex_bytes(text, 32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| invalid(format!("`{member}`: expected 32 bytes of hex")))
}

fn check_len(what: &str, bytes: &[u8], len: usize) -> Result<(), SignerError> {
    if bytes.len() == len {
        Ok(())
    } else {
        Err(invalid(format!(
            "a {what} is {len} bytes, got {}",
            bytes.len()
        )))
    }
}

enum Primitive {
    Bytes(usize),
    Uint(u32),
    Point,
}

fn primitive(ty: &str) -> Option<Primitive> {
    match ty {
        // Compact's standard library wraps each of these around a single Bytes<32>.
        "ContractAddress" | "UserAddress" | "ZswapCoinPublicKey" => Some(Primitive::Bytes(32)),
        "JubjubPoint" => Some(Primitive::Point),
        _ => {
            if let Some(n) = size_parameter(ty, "Bytes<") {
                Some(Primitive::Bytes(n as usize))
            } else {
                size_parameter(ty, "Uint<")
                    .filter(|bits| *bits <= 128)
                    .map(Primitive::Uint)
            }
        }
    }
}

fn size_parameter(ty: &str, prefix: &str) -> Option<u32> {
    let n = ty.strip_prefix(prefix)?.strip_suffix('>')?;
    if n.starts_with('0') || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

// The circuit tag is `scheme:circuit`, zero-padded, so a `:` or NUL in a circuit name would let two
// requests, described as different circuits, share one DST.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Appends `values` in order, each as [`encode_value`] does, and returns them as it returns each.
fn encode_values(
    values: &[Value],
    path: &str,
    depth: usize,
    out: &mut Fab,
) -> Result<Vec<Value>, SignerError> {
    values
        .iter()
        .enumerate()
        .map(|(i, value)| encode_value(value, &format!("{path}[{i}]"), depth, out))
        .collect()
}

/// Appends one value: a primitive at its type's width, or a struct's fields in order, struct fields
/// recursively, as a Compact tuple of the same fields would lay them out. `depth` counts the structs
/// around the value. Returns the value in the form of [`AuthorisationRequest::args`].
fn encode_value(
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Fab,
) -> Result<Value, SignerError> {
    let object = value.as_object().ok_or_else(|| {
        invalid(format!(
            "{path}: expected an object with `type` and either `value` or `fields`"
        ))
    })?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "type" | "value" | "fields"))
    {
        return Err(invalid(format!(
            "{path}: a member other than `type` and either `value` or `fields` is not allowed"
        )));
    }
    let ty = object
        .get("type")
        .ok_or_else(|| invalid(format!("{path}.type is missing")))?
        .as_str()
        .ok_or_else(|| invalid(format!("{path}.type: expected a string")))?;
    match (object.get("value"), object.get("fields")) {
        (Some(_), Some(_)) => Err(invalid(format!("{path} has both `value` and `fields`"))),
        (None, None) => Err(invalid(format!("{path} has neither `value` nor `fields`"))),
        (Some(value), None) => {
            let value = encode_primitive(ty, value, path, out)?;
            Ok(json!({ "type": ty, "value": value }))
        }
        (None, Some(fields)) => {
            let fields = encode_struct(ty, fields, path, depth + 1, out)?;
            Ok(json!({ "type": ty, "fields": fields }))
        }
    }
}

fn encode_primitive(
    ty: &str,
    value: &Value,
    path: &str,
    out: &mut Fab,
) -> Result<String, SignerError> {
    // The type is the caller's text, so it is not named where its value is refused.
    let hex_value = |len| {
        value
            .as_str()
            .and_then(|text| hex_bytes(text, len))
            .ok_or_else(|| {
                invalid(format!(
                    "{path}.value: expected hex of the length its type has"
                ))
            })
    };
    let ty = primitive(ty).ok_or_else(|| {
        invalid(format!(
            "{path}.type: expected one of Bytes<n>, Uint<n> up to 128 bits, ContractAddress, \
             UserAddress, ZswapCoinPublicKey and JubjubPoint (a struct has `fields`)"
        ))
    })?;
    match ty {
        Primitive::Bytes(len) => {
            let bytes = hex_value(len)?;
            out.bytes(&bytes);
            Ok(hex::encode(bytes))
        }
        Primitive::Uint(bits) => {
            let integer = uint(value, bits).ok_or_else(|| {
                invalid(format!(
                    "{path}.value: expected an integer its type holds, as a decimal string (a JSON \
                     number only up to 2^64 - 1)"
                ))
            })?;
            out.uint(bits, integer);
            Ok(integer.to_string())
        }
        Primitive::Point => {
            let bytes = hex_value(64)?;
            let point = point_from_be(&bytes)
                .ok_or_else(|| invalid(format!("{path}.value: not a JubJub subgroup point")))?;
            out.point(&point)?;
            Ok(hex::encode(bytes))
        }
    }
}

fn encode_struct(
    name: &str,
    fields: &Value,
    path: &str,
    depth: usize,
    out: &mut Fab,
) -> Result<Vec<Value>, SignerError> {
    if primitive(name).is_some() {
        return Err(invalid(format!(
            "{path}.type: a primitive type takes `value`, not `fields`"
        )));
    }
    if !is_identifier(name) {
        return Err(invalid(format!(
            "{path}.type: expected a Compact identifier, the struct's name"
        )));
    }
    if depth > MAX_STRUCT_DEPTH {
        return Err(invalid(format!(
            "{path}: structs nest deeper than {MAX_STRUCT_DEPTH}"
        )));
    }
    let fields = fields
        .as_array()
        .ok_or_else(|| invalid(format!("{path}.fields: expected an array of values")))?;
    encode_values(fields, &format!("{path}.fields"), depth, out)
}

/// `value` as an integer of at most `bits` bits.
fn uint(value: &Value, bits: u32) -> Option<u128> {
    let parsed: Option<u128> = match value {
        Value::Number(n) => n.as_u64().map(u128::from),
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()
        }
        _ => None,
    };
    parsed.filter(|v| bits >= 128 || v >> bits == 0)
}

fn to_be(mut le: Vec<u8>) -> Vec<u8> {
    le.reverse();
    le
}

fn coordinates(point: &EmbeddedGroupAffine) -> Result<(Fr, Fr), SignerError> {
    point
        .x()
        .zip(point.y())
        .ok_or_else(|| SignerError::SigningFailed("point has no affine coordinates".into()))
}

/// Reads a `JubjubPoint` value, `x ‖ y` as big-endian field elements (the form the contract runtime
/// prints), accepting only points of the prime-order subgroup.
fn point_from_be(bytes: &[u8]) -> Option<EmbeddedGroupAffine> {
    let x = Fr::from_le_bytes(&to_be(bytes[..32].to_vec()))?;
    let y = Fr::from_le_bytes(&to_be(bytes[32..].to_vec()))?;
    // `EmbeddedGroupAffine::new` panics outside the subgroup, so untrusted coordinates go through
    // the ledger's checked decoder, which takes JubJub's compressed form (y, with the parity of x in
    // the top bit) and rejects points off the curve or outside the subgroup. Comparing x after
    // decompression rejects an x that does not belong to y.
    let mut compressed = y.as_le_bytes();
    compressed[31] |= (x.as_le_bytes()[0] & 1) << 7;
    let point = EmbeddedGroupAffine::deserialize(&mut compressed.as_slice(), 0).ok()?;
    (point.x() == Some(x) && point.y() == Some(y)).then_some(point)
}

/// MIP-0013 §5.1 as amended by midnight-improvement-proposals#249: the DST is
/// persistentHash<[Bytes<64>]> of the tag zero-padded to 64 bytes.
fn dst(tag: &str) -> Result<[u8; 32], SignerError> {
    if tag.len() > 64 {
        return Err(invalid(
            "`circuit`: expected a name whose tag fits 64 bytes",
        ));
    }
    let mut padded = [0u8; 64];
    padded[..tag.len()].copy_from_slice(tag.as_bytes());
    let mut value = Fab::default();
    value.bytes(&padded);
    persistent_hash(value)
}

/// Compact's persistentHash: SHA-256 over the ledger's binary representation of a field-aligned
/// value.
fn persistent_hash(value: Fab) -> Result<[u8; 32], SignerError> {
    let mut writer = PersistentHashWriter::new();
    value.into_repr()?.binary_repr(&mut writer);
    Ok(writer.finalize().0)
}

/// A Compact value in the ledger's field-aligned binary encoding: one atom per Bytes or Uint value,
/// two field atoms per point.
#[derive(Clone, Default)]
struct Fab {
    atoms: Vec<ValueAtom>,
    alignment: Vec<AlignmentSegment>,
}

impl Fab {
    fn push(&mut self, atom: AlignmentAtom, le_bytes: Vec<u8>) {
        self.atoms.push(ValueAtom(le_bytes).normalize());
        self.alignment.push(AlignmentSegment::Atom(atom));
    }

    fn bytes(&mut self, bytes: &[u8]) {
        let length = u32::try_from(bytes.len()).expect("hex-decoded length fits u32");
        self.push(AlignmentAtom::Bytes { length }, bytes.to_vec());
    }

    fn uint(&mut self, bits: u32, value: u128) {
        let length = bits.div_ceil(8);
        self.push(
            AlignmentAtom::Bytes { length },
            value.to_le_bytes()[..length as usize].to_vec(),
        );
    }

    fn point(&mut self, point: &EmbeddedGroupAffine) -> Result<(), SignerError> {
        let (x, y) = coordinates(point)?;
        self.push(AlignmentAtom::Field, x.as_le_bytes());
        self.push(AlignmentAtom::Field, y.as_le_bytes());
        Ok(())
    }

    fn extend(&mut self, other: &Fab) {
        self.atoms.extend_from_slice(&other.atoms);
        self.alignment.extend_from_slice(&other.alignment);
    }

    fn into_aligned(self) -> Result<AlignedValue, SignerError> {
        AlignedValue::new(FabValue(self.atoms), Alignment(self.alignment))
            .ok_or_else(|| SignerError::SigningFailed("value does not fit its alignment".into()))
    }

    fn into_repr(self) -> Result<ValueReprAlignedValue, SignerError> {
        self.into_aligned().map(ValueReprAlignedValue)
    }
}

#[cfg(test)]
mod tests;
