//! Midnight JubJub keys as grantees of scoped grants (MIP-0033): a key an account contract issues a
//! grant to, never derived from a seed. Here such a key signs the grant request that names it, in
//! the off-chain form of §3.4 over the request digest of §9.2 (plain SHA-256 over a little-endian
//! concatenation), and holds the ground Schnorr signing every in-circuit authorisation uses.
//!
//! What the key authorises in-circuit, a grant withdrawal (MIP-0033 §6.3) or the MIP-0013
//! authorisation of any contract that registers it, is laid out by [`super::midnight_auth`]: both
//! are one challenge template, and the caller's values are typed there.
//!
//! Nothing here reads a wallet or a vault: callers hand in the key, the request and the account it
//! must name.

use std::collections::HashSet;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use midnight_serialize::Deserializable;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use sha2::digest::generic_array::GenericArray;
use sha2::{Digest, Sha256, Sha512};
use transient_crypto::curve::{embedded, EmbeddedFr, EmbeddedGroupAffine, Fr};
use zeroize::Zeroizing;

use crate::traits::SignerError;
use crate::zeroizing::SecretBytes;

/// The domain-separation tag of a grant request's digest (§9.2).
pub const GRANT_REQUEST_DOMAIN: &str = "midnight:account:grant:request:v1";
/// MIP-0033 §9.1's name for a grant request, the type a request is known by where a primary type
/// is named for it.
pub const GRANT_REQUEST_TYPE: &str = "GrantRequest";
/// The wire `scheme` of a JubJub grantee key.
pub const GRANTEE_SCHEME: &str = "schnorr_jubjub";
/// How long a completed grant request stays valid: MIP-0033 allows at most 600 s between `iat` and
/// `exp`.
pub const GRANT_REQUEST_LIFETIME_SECS: u64 = 600;
/// A public key on the wire: `x ‖ y`, each a 32-byte little-endian field element.
pub const PUBLIC_KEY_LEN: usize = 64;
/// An off-chain signature: `R.x ‖ R.y ‖ s`.
pub const DIGEST_SIGNATURE_LEN: usize = 96;
/// A signature over a ground challenge: `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)`.
pub(crate) const GROUND_SIGNATURE_LEN: usize = 104;

// A ground challenge lands below r_J about once in 17 grind nonces.
const MAX_GRIND_NONCE: u64 = 10_000;
const NONCE_TAG: &[u8] = b"ows:midnight:grant-key:nonce:v1";
/// Members the key's owner adds to a draft; a draft that already carries one is refused.
const COMPLETED_MEMBERS: [&str; 5] = ["v", "grantee", "iat", "exp", "nonce"];

/// A JubJub key. Its secret is a scalar in `[1, r_J)`, drawn from OS randomness only, never derived
/// from a seed.
pub struct JubjubKey {
    sk: Zeroizing<EmbeddedFr>,
}

impl JubjubKey {
    /// A fresh key, uniform in `[1, r_J)`.
    pub fn generate() -> Result<Self, SignerError> {
        let mut candidate = Zeroizing::new([0u8; 32]);
        loop {
            os_random(&mut candidate[..])?;
            // r_J < 2^252: clearing the top four bits keeps nine draws in ten, and rejecting the
            // rest keeps the scalar exactly uniform.
            candidate[31] &= 0x0f;
            if let Some(sk) = EmbeddedFr::from_le_bytes(&candidate[..]) {
                if sk != EmbeddedFr::from(0_u64) {
                    return Ok(Self {
                        sk: Zeroizing::new(sk),
                    });
                }
            }
        }
    }

    /// The key from the form [`Self::to_secret`] stores.
    pub fn from_secret(secret: &[u8]) -> Result<Self, SignerError> {
        let malformed = || {
            SignerError::InvalidPrivateKey(
                "a JubJub key is stored as 64 hex digits of a little-endian scalar in [1, r_J)"
                    .into(),
            )
        };
        let text = std::str::from_utf8(secret).map_err(|_| malformed())?;
        let mut le = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text, &mut le[..]).map_err(|_| malformed())?;
        let sk = EmbeddedFr::from_le_bytes(&le[..]).ok_or_else(malformed)?;
        if sk == EmbeddedFr::from(0_u64) {
            return Err(malformed());
        }
        Ok(Self {
            sk: Zeroizing::new(sk),
        })
    }

    /// The secret as the vault encrypts it: hex of the 32-byte little-endian scalar.
    pub fn to_secret(&self) -> SecretBytes {
        let le = Zeroizing::new(self.sk.as_le_bytes());
        let text = Zeroizing::new(hex::encode(&*le));
        SecretBytes::from_slice(text.as_bytes())
    }

    /// The public key in its wire form, `x ‖ y`.
    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_LEN], SignerError> {
        encode_point(&self.public_point())
    }

    /// The public key as a curve point, `sk·G`.
    pub(crate) fn public_point(&self) -> EmbeddedGroupAffine {
        EmbeddedGroupAffine::generator() * *self.sk
    }

    /// MIP-0033 §3.4's off-chain form over a 32-byte digest: key-prefixed Schnorr,
    /// `c = int_le(SHA256(R ‖ pk ‖ d)) mod r_J`, `s = r + c·sk`.
    pub fn sign_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<[u8; DIGEST_SIGNATURE_LEN], SignerError> {
        let pk = self.public_key()?;
        let r = self.nonce(&[b"digest", &pk, digest])?;
        let big_r = encode_point(&(EmbeddedGroupAffine::generator() * *r))?;
        let s = *r + digest_challenge(&big_r, &pk, digest) * *self.sk;
        let mut signature = [0u8; DIGEST_SIGNATURE_LEN];
        signature[..64].copy_from_slice(&big_r);
        signature[64..].copy_from_slice(&s.as_le_bytes());
        Ok(signature)
    }

    /// Schnorr over a ground challenge: a nonce hedged over `nonce_message`, `R = r·G`, then
    /// `challenge(R, grind_nonce)` for `grind_nonce = 0, 1, …` until its little-endian value is below
    /// r_J, and `s = r + c·sk`. Returns `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)`.
    pub(crate) fn sign_ground(
        &self,
        nonce_message: &[&[u8]],
        challenge: impl Fn(&EmbeddedGroupAffine, u64) -> Result<[u8; 32], SignerError>,
    ) -> Result<[u8; GROUND_SIGNATURE_LEN], SignerError> {
        let r = self.nonce(nonce_message)?;
        let big_r = EmbeddedGroupAffine::generator() * *r;
        for grind in 0..MAX_GRIND_NONCE {
            let Some(c) = EmbeddedFr::from_le_bytes(&challenge(&big_r, grind)?) else {
                continue;
            };
            let s = *r + c * *self.sk;
            let mut signature = [0u8; GROUND_SIGNATURE_LEN];
            signature[..64].copy_from_slice(&encode_point(&big_r)?);
            signature[64..96].copy_from_slice(&s.as_le_bytes());
            signature[96..].copy_from_slice(&grind.to_le_bytes());
            return Ok(signature);
        }
        Err(SignerError::SigningFailed(format!(
            "no challenge below r_J within {MAX_GRIND_NONCE} grind nonces"
        )))
    }

    /// Complete `draft` with this key, a fresh nonce and `now` as its `iat` (UNIX seconds), then
    /// sign it: see [`complete_grant_request`] for the checks and the completed form.
    pub fn sign_grant_request(
        &self,
        draft: &str,
        chain_id: &str,
        account: &[u8; 32],
        now: u64,
    ) -> Result<SignedGrantRequest, SignerError> {
        let mut nonce = [0u8; 32];
        os_random(&mut nonce)?;
        let pk = hex::encode(self.public_key()?);
        let json = complete_grant_request(draft, chain_id, account, &pk, now, &nonce)?;
        let request = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let request_digest = request_digest(&request);
        let key_signature = self.sign_digest(&request_digest)?;
        Ok(SignedGrantRequest {
            request,
            key_signature,
            request_digest,
            issued_at: now,
            expires_at: now + GRANT_REQUEST_LIFETIME_SECS,
        })
    }

    /// A hedged nonce: SHA-512 over the key, the message and fresh OS randomness, so it stays
    /// secret if the RNG is weak and never repeats when one message is signed twice.
    fn nonce(&self, message: &[&[u8]]) -> Result<Zeroizing<EmbeddedFr>, SignerError> {
        let mut fresh = Zeroizing::new([0u8; 32]);
        os_random(&mut fresh[..])?;
        let sk = Zeroizing::new(self.sk.as_le_bytes());
        let mut hasher = Sha512::new().chain_update(NONCE_TAG).chain_update(&*sk);
        for part in message {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        let mut wide = Zeroizing::new([0u8; 64]);
        hasher
            .chain_update(&fresh[..])
            .finalize_into(GenericArray::from_mut_slice(&mut wide[..]));
        let r = Zeroizing::new(EmbeddedFr(embedded::Scalar::from_bytes_wide(&wide)));
        if *r == EmbeddedFr::from(0_u64) {
            return Err(SignerError::SigningFailed(
                "signing nonce reduced to zero".into(),
            ));
        }
        Ok(r)
    }
}

/// A grant request completed and signed by its grantee key.
pub struct SignedGrantRequest {
    /// `base64url(utf8(json))` without padding: the `request` parameter, signed as it stands.
    pub request: String,
    /// The off-chain signature over [`Self::request_digest`].
    pub key_signature: [u8; DIGEST_SIGNATURE_LEN],
    pub request_digest: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

impl SignedGrantRequest {
    /// The request's §9.1 `Proof` object: see [`grant_request_proof`].
    pub fn proof(&self) -> String {
        grant_request_proof(&self.key_signature)
    }
}

/// The §9.1 `Proof` object of a non-browser binding over a request's key signature, as compact JSON
/// with `type` first: `{"type":"signature","key_signature":"<hex>"}`.
pub fn grant_request_proof(key_signature: &[u8]) -> String {
    format!(
        r#"{{"type":"signature","key_signature":"{}"}}"#,
        hex::encode(key_signature)
    )
}

/// A completed request's `iat` and `exp`, read back from its `request` text.
pub fn grant_request_validity(request: &str) -> Option<(u64, u64)> {
    let json: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(request).ok()?).ok()?;
    Some((json.get("iat")?.as_u64()?, json.get("exp")?.as_u64()?))
}

/// A public key's short fingerprint: the first and last 8 hex digits of its wire form, in groups of
/// four (`3f9a 07c2 … e41b c21e`), for a person to compare where the key is shown and where it is
/// approved. MIP-0033 asks for a short fingerprint without defining one; this form is OWS's proposal.
pub fn fingerprint(public_key: &[u8; PUBLIC_KEY_LEN]) -> String {
    let hex = hex::encode(public_key);
    let n = hex.len();
    format!(
        "{} {} … {} {}",
        &hex[..4],
        &hex[4..8],
        &hex[n - 8..n - 4],
        &hex[n - 4..]
    )
}

/// MIP-0033 §9.2: `SHA256(pad(64, "midnight:account:grant:request:v1") ‖ ascii(request))`, over the
/// `request` parameter exactly as transmitted.
pub fn request_digest(request: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(pad::<64>(GRANT_REQUEST_DOMAIN))
        .chain_update(request.as_bytes())
        .finalize()
        .into()
}

/// A grant request draft, checked: a §9.1 `GrantRequest` without the members the key adds (`v`,
/// `grantee`, `iat`, `exp`, `nonce`), for chain `chain_id` and the account contract `account`. A
/// draft that already has one of those members, names another chain or another account, repeats a
/// key or is not a JSON object is refused, as is one whose `grants` is missing or not a non-empty
/// array of objects, which §9.1 requires. What each grant says is not read. A refusal quotes nothing
/// of the draft: it may be any file's text. Returns the draft's members in their written order, each
/// value as its source text.
fn checked_draft(
    draft: &str,
    chain_id: &str,
    account: &[u8; 32],
) -> Result<Vec<(String, Box<RawValue>)>, SignerError> {
    let invalid_draft = |why: String| invalid(format!("grant request draft: {why}"));
    UniqueKeys::check(draft).map_err(invalid_draft)?;
    let OrderedMembers(members) =
        serde_json::from_str(draft).map_err(|_| invalid_draft("expected a JSON object".into()))?;
    if let Some((name, _)) = members
        .iter()
        .find(|(name, _)| COMPLETED_MEMBERS.contains(&name.as_str()))
    {
        return Err(invalid(format!(
            "the grant request draft already has `{name}`, which the key adds"
        )));
    }
    let member = |name: &str| {
        members
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, value)| value.get())
            .ok_or_else(|| invalid(format!("the grant request draft has no `{name}`")))
    };
    let chain: String = serde_json::from_str(member("chain")?)
        .map_err(|_| invalid("the grant request draft's `chain` is not a string"))?;
    if chain != chain_id {
        return Err(invalid(format!(
            "the grant request draft's `chain` is not {chain_id}"
        )));
    }
    let named = serde_json::from_str::<String>(member("account")?)
        .ok()
        .and_then(|text| hex_bytes(&text, 32))
        .ok_or_else(|| invalid("the grant request draft's `account`: expected 32 bytes of hex"))?;
    if named != account {
        return Err(invalid(format!(
            "the grant request draft's `account`: expected {}, the account the wallet's key is \
             bound to",
            hex::encode(account)
        )));
    }
    let grants = serde_json::from_str::<Vec<Map<String, Value>>>(member("grants")?);
    if !grants.is_ok_and(|grants| !grants.is_empty()) {
        return Err(invalid(
            "the grant request draft's `grants` is not a non-empty array of objects",
        ));
    }
    Ok(members)
}

/// Check a grant request draft as [`complete_grant_request`] does, without completing it: what a
/// policy is shown before the key is used.
pub fn check_grant_request_draft(
    draft: &str,
    chain_id: &str,
    account: &[u8; 32],
) -> Result<(), SignerError> {
    checked_draft(draft, chain_id, account).map(drop)
}

/// Complete a grant request draft into the JSON that is serialised once and signed: `"v":1` first,
/// then the draft's members in their order, then `grantee` (this key), `iat`, `exp` (`iat` + 600)
/// and `nonce`. The output is compact; the draft's own values are kept as written, whitespace aside.
/// The draft is refused as [`check_grant_request_draft`] refuses it.
pub fn complete_grant_request(
    draft: &str,
    chain_id: &str,
    account: &[u8; 32],
    grantee_pk: &str,
    issued_at: u64,
    nonce: &[u8; 32],
) -> Result<String, SignerError> {
    let members = checked_draft(draft, chain_id, account)?;
    let mut json = String::from(r#"{"v":1"#);
    for (name, value) in &members {
        json.push(',');
        json.push_str(&serde_json::to_string(name).expect("a string serialises"));
        json.push(':');
        json.push_str(&compact_json(value.get()));
    }
    json.push_str(&format!(
        r#","grantee":{{"scheme":"{GRANTEE_SCHEME}","pk":"{grantee_pk}"}},"iat":{issued_at},"exp":{},"nonce":"{}"}}"#,
        issued_at + GRANT_REQUEST_LIFETIME_SECS,
        hex::encode(nonce)
    ));
    Ok(json)
}

/// Verify an off-chain signature of [`JubjubKey::sign_digest`]: `s·G == R + c·pk`.
pub fn verify_digest_signature(
    public_key: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), SignerError> {
    check_len("signature", signature, DIGEST_SIGNATURE_LEN)?;
    let pk = public_key_point(public_key)?;
    let big_r = point_from_wire(&signature[..64])
        .ok_or_else(|| invalid("signature R is the identity or not a JubJub subgroup point"))?;
    let s = EmbeddedFr::from_le_bytes(&signature[64..])
        .ok_or_else(|| invalid("signature s is not below r_J"))?;
    let c = digest_challenge(&signature[..64], public_key, digest);
    check_equation(&big_r, &pk, c, s)
}

/// Verify a signature of [`JubjubKey::sign_ground`] under the key `public_key` (wire form):
/// `challenge(R, pk, grind_nonce)` must be below r_J, and `s·G == R + c·pk`.
pub(crate) fn verify_ground(
    public_key: &[u8],
    signature: &[u8],
    challenge: impl Fn(&EmbeddedGroupAffine, &EmbeddedGroupAffine, u64) -> Result<[u8; 32], SignerError>,
) -> Result<(), SignerError> {
    check_len("signature", signature, GROUND_SIGNATURE_LEN)?;
    let pk = public_key_point(public_key)?;
    let big_r = point_from_wire(&signature[..64])
        .ok_or_else(|| invalid("signature R is the identity or not a JubJub subgroup point"))?;
    let s = EmbeddedFr::from_le_bytes(&signature[64..96])
        .ok_or_else(|| invalid("signature s is not below r_J"))?;
    let grind = u64::from_le_bytes(signature[96..].try_into().expect("8 bytes"));
    let c = EmbeddedFr::from_le_bytes(&challenge(&big_r, &pk, grind)?)
        .ok_or_else(|| invalid("challenge is not below r_J"))?;
    check_equation(&big_r, &pk, c, s)
}

/// `len` bytes written as hex, with or without `0x`.
pub(crate) fn hex_bytes(text: &str, len: usize) -> Option<Vec<u8>> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    hex::decode(digits).ok().filter(|bytes| bytes.len() == len)
}

fn invalid(message: impl Into<String>) -> SignerError {
    SignerError::InvalidMessage(message.into())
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

fn os_random(bytes: &mut [u8]) -> Result<(), SignerError> {
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|e| SignerError::SigningFailed(format!("OS randomness is unavailable: {e}")))
}

fn pad<const N: usize>(tag: &str) -> [u8; N] {
    let mut padded = [0u8; N];
    padded[..tag.len()].copy_from_slice(tag.as_bytes());
    padded
}

fn digest_challenge(big_r: &[u8], pk: &[u8], digest: &[u8; 32]) -> EmbeddedFr {
    let h = Sha256::new()
        .chain_update(big_r)
        .chain_update(pk)
        .chain_update(digest)
        .finalize();
    EmbeddedFr::from_le_bytes_wide(&h).expect("a 32-byte hash reduces mod r_J")
}

fn check_equation(
    big_r: &EmbeddedGroupAffine,
    pk: &EmbeddedGroupAffine,
    c: EmbeddedFr,
    s: EmbeddedFr,
) -> Result<(), SignerError> {
    if EmbeddedGroupAffine::generator() * s == *big_r + *pk * c {
        Ok(())
    } else {
        Err(invalid("signature does not verify"))
    }
}

fn public_key_point(public_key: &[u8]) -> Result<EmbeddedGroupAffine, SignerError> {
    check_len("public key", public_key, PUBLIC_KEY_LEN)?;
    point_from_wire(public_key)
        .ok_or_else(|| invalid("public key is the identity or not a JubJub subgroup point"))
}

/// `x ‖ y`, each coordinate a 32-byte little-endian field element.
fn encode_point(point: &EmbeddedGroupAffine) -> Result<[u8; 64], SignerError> {
    let (x, y) = point
        .x()
        .zip(point.y())
        .ok_or_else(|| SignerError::SigningFailed("point has no affine coordinates".into()))?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&x.as_le_bytes());
    out[32..].copy_from_slice(&y.as_le_bytes());
    Ok(out)
}

/// Read `x ‖ y` back, accepting only canonical coordinates of a point of the prime-order subgroup
/// other than the identity.
fn point_from_wire(bytes: &[u8]) -> Option<EmbeddedGroupAffine> {
    let x = Fr::from_le_bytes(bytes.get(..32)?)?;
    let y = Fr::from_le_bytes(bytes.get(32..64)?)?;
    // `EmbeddedGroupAffine::new` panics outside the subgroup, so untrusted coordinates go through
    // the ledger's checked decoder, which takes JubJub's compressed form (y, with the parity of x in
    // the top bit) and rejects points off the curve or outside the subgroup. Comparing x after
    // decompression rejects an x that does not belong to y. The identity (0, 1) decodes like any
    // other point and has to be refused on its own: as a key it satisfies `s·G == R + c·pk` for any
    // `R = s·G`, so anyone could sign as it.
    let mut compressed = y.as_le_bytes();
    compressed[31] |= (x.as_le_bytes()[0] & 1) << 7;
    let point = EmbeddedGroupAffine::deserialize(&mut compressed.as_slice(), 0).ok()?;
    (!point.is_identity() && point.x() == Some(x) && point.y() == Some(y)).then_some(point)
}

/// Strip the whitespace outside strings from valid JSON text.
fn compact_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in json.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !matches!(ch, ' ' | '\t' | '\n' | '\r') {
            out.push(ch);
        }
    }
    out
}

/// A JSON object's members in their written order, each value kept as its source text.
struct OrderedMembers(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for OrderedMembers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = OrderedMembers;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OrderedMembers, A::Error> {
                let mut members = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    members.push((name, map.next_value::<Box<RawValue>>()?));
                }
                Ok(OrderedMembers(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

/// What serde_json says of text it cannot read, without what it quotes: typed data may come from any
/// file the process can read. A syntax error is one of serde_json's own phrases with a line and
/// column; a data error names the value or key it stopped at, so only its position is kept.
pub(crate) fn json_error(error: &serde_json::Error) -> String {
    if error.is_data() {
        data_error("not the form expected", error)
    } else {
        error.to_string()
    }
}

/// `why` at the position of `error`, for a caller that knows what its data errors mean.
fn data_error(why: &str, error: &serde_json::Error) -> String {
    format!("{why} at line {} column {}", error.line(), error.column())
}

/// Any JSON value, refused if an object in it repeats a key. A policy reads the request from its
/// raw JSON with a parser of its own, and parsers disagree on which of two equal keys wins.
pub(crate) struct UniqueKeys;

/// How the keys begin that serde_json gives a meaning of its own: an object whose first key is
/// `$serde_json::private::Number` parses as the number its value spells.
const SERDE_JSON_PRIVATE: &str = "$serde_json::private::";
const REPEATED_KEY: &str = "a key appears twice in one object";

impl UniqueKeys {
    /// Check that `json` reads as the same value in every parser: no object in it repeats a key, and
    /// none has a key beginning with [`SERDE_JSON_PRIVATE`]. The refusal gives a position and quotes
    /// no key.
    ///
    /// The second is looked for in the text, not while visiting the value: the parser hands a number
    /// it keeps as text to a visitor as an object with that very key, so a visitor cannot tell the
    /// two apart. In valid JSON a string followed by `:` is a key, and no other string is.
    pub(crate) fn check(json: &str) -> Result<(), String> {
        // The visitor takes every value, so a repeated key is its only data error.
        serde_json::from_str::<UniqueKeys>(json).map_err(|e| {
            if e.is_data() {
                data_error(REPEATED_KEY, &e)
            } else {
                json_error(&e)
            }
        })?;
        let mut rest = json;
        while let Some(quote) = rest.find('"') {
            rest = &rest[quote..];
            let mut strings = serde_json::Deserializer::from_str(rest).into_iter::<String>();
            let Some(text) = strings.next().transpose().map_err(|e| json_error(&e))? else {
                break;
            };
            rest = &rest[strings.byte_offset()..];
            if text.starts_with(SERDE_JSON_PRIVATE) && rest.trim_start().starts_with(':') {
                return Err(format!(
                    "a key beginning with `{SERDE_JSON_PRIVATE}` is not allowed"
                ));
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeys)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = UniqueKeys;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(UniqueKeys)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<UniqueKeys>()?.is_some() {}
        Ok(UniqueKeys)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(de::Error::custom(REPEATED_KEY));
            }
            map.next_value::<UniqueKeys>()?;
        }
        Ok(UniqueKeys)
    }
}

#[cfg(test)]
mod tests;
