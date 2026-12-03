//! Keys a wallet holds on their own ([`ows_core::KeyType::KeyOnly`]): one key on a named curve,
//! drawn in the vault from OS randomness, never derived from a mnemonic. Each curve's key and its
//! wire forms live with its chain's signer; this module picks the one a curve names.

use ows_core::KeyCurve;

use crate::chains::midnight_jubjub::{self, JubjubKey, PUBLIC_KEY_LEN};
use crate::traits::SignerError;
use crate::zeroizing::SecretBytes;

/// A freshly drawn key: its secret as the vault encrypts it, and its public key in its curve's wire
/// form, as lowercase hex.
pub struct GeneratedKey {
    pub secret: SecretBytes,
    pub public_key: String,
}

/// Draw a new key on `curve`.
pub fn generate(curve: KeyCurve) -> Result<GeneratedKey, SignerError> {
    match curve {
        KeyCurve::Jubjub => {
            let key = JubjubKey::generate()?;
            Ok(GeneratedKey {
                secret: key.to_secret(),
                public_key: hex::encode(key.public_key()?),
            })
        }
    }
}

/// The short fingerprint of a public key on `curve`, given in its wire form as hex, for a person to
/// compare where the key is shown and where it is approved.
pub fn fingerprint(curve: KeyCurve, public_key: &str) -> Result<String, SignerError> {
    match curve {
        KeyCurve::Jubjub => {
            let wire: [u8; PUBLIC_KEY_LEN] = hex::decode(public_key)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    SignerError::InvalidMessage(format!(
                        "a JubJub public key is {} hex digits, got '{public_key}'",
                        2 * PUBLIC_KEY_LEN
                    ))
                })?;
            Ok(midnight_jubjub::fingerprint(&wire))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_jubjub_key_reads_back_to_its_public_key() {
        let generated = generate(KeyCurve::Jubjub).unwrap();
        assert_eq!(generated.public_key.len(), 2 * PUBLIC_KEY_LEN);
        let key = JubjubKey::from_secret(generated.secret.expose()).unwrap();
        assert_eq!(hex::encode(key.public_key().unwrap()), generated.public_key);
        assert_ne!(
            generate(KeyCurve::Jubjub).unwrap().public_key,
            generated.public_key
        );
    }

    #[test]
    fn a_jubjub_fingerprint_is_read_from_the_wire_hex() {
        let pk = format!("3f9a07c2{}e41bc21e", "0".repeat(112));
        assert_eq!(
            fingerprint(KeyCurve::Jubjub, &pk).unwrap(),
            "3f9a 07c2 … e41b c21e"
        );
        assert!(fingerprint(KeyCurve::Jubjub, "3f9a07c2").is_err());
        assert!(fingerprint(KeyCurve::Jubjub, &"zz".repeat(64)).is_err());
    }
}
