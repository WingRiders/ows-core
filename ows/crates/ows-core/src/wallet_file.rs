use crate::chain::ChainType;
use serde::{Deserialize, Serialize};

/// The full on-disk wallet file format (extended Ethereum Keystore v3).
/// Written to `~/.ows/wallets/<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedWallet {
    #[serde(alias = "lws_version")]
    pub ows_version: u32,
    pub id: String,
    pub name: String,
    pub created_at: String,
    /// Deprecated in v2. Kept for backward compat when deserializing v1 wallets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_type: Option<ChainType>,
    pub accounts: Vec<WalletAccount>,
    pub crypto: serde_json::Value,
    pub key_type: KeyType,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub metadata: serde_json::Value,
    /// `false` for a wallet whose secret stays in this vault: export refuses it, and import never
    /// writes a secret into it. This file is not its only place: each API key made for the wallet
    /// keeps a copy in its own file, encrypted under that key's token, until the key is revoked. Set
    /// when the wallet is created; nothing clears it. Absent from the file, and `true`, for every
    /// other wallet.
    #[serde(default = "exportable", skip_serializing_if = "is_exportable")]
    pub exportable: bool,
}

fn exportable() -> bool {
    true
}

fn is_exportable(exportable: &bool) -> bool {
    *exportable
}

/// An account entry within an encrypted wallet file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAccount {
    pub account_id: String,
    pub address: String,
    pub chain_id: String,
    pub derivation_path: String,
}

/// Type of key material stored in the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyType {
    Mnemonic,
    /// Multi-curve key pair: encrypted JSON `{"secp256k1":"hex","ed25519":"hex","ed25519_bip32":"hex"}`.
    /// Derives one account per [`crate::chain::universal_wallet_chains`] row whose signer supports
    /// private-key import; mnemonic-only chains (Midnight) get no account.
    PrivateKey,
    /// One key on a named curve, drawn in the vault: no mnemonic, nothing derived, no accounts.
    /// The ciphertext holds the key's secret in the form its curve's signer reads.
    KeyOnly(KeyOnlyKey),
}

/// The one key of a [`KeyType::KeyOnly`] wallet, as its record describes it: everything about the
/// key that is readable without its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyOnlyKey {
    pub curve: KeyCurve,
    /// The public key in its curve's wire form, as lowercase hex.
    pub public_key: String,
    /// What the key was made for, as `<chain>:<network>:<address>` (CAIP-10 style), kept as
    /// given: OWS stores it as opaque text, and the chain's signer reads it and refuses to sign for
    /// anything else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// The one signing scheme the key was made for, fixed when it was made and kept as opaque text
    /// like the binding: the signer of the chain it is bound to reads it, and says what a key made
    /// without one signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
}

impl KeyOnlyKey {
    /// Check that `bind` has the form a binding takes, `<chain>:<network>:<address>` (CAIP-10):
    /// a CAIP-2 chain in a namespace OWS knows, then an account address of 1 to 128 characters
    /// from `[-.%a-zA-Z0-9]`. What the address means is left to the chain's signer.
    pub fn check_bind(bind: &str) -> Result<(), String> {
        let malformed = |why: String| {
            format!("'{bind}' is not a binding <chain>:<network>:<address> (CAIP-10): {why}")
        };
        let (chain, address) = bind
            .rsplit_once(':')
            .ok_or_else(|| malformed("no address".into()))?;
        let chain: crate::ChainId = chain.parse().map_err(|e| malformed(format!("{e}")))?;
        if ChainType::from_namespace(&chain.namespace).is_none() {
            return Err(malformed(format!(
                "OWS knows no chain namespace '{}'",
                chain.namespace
            )));
        }
        let address_ok = (1..=128).contains(&address.len())
            && address
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '%'));
        if !address_ok {
            return Err(malformed(format!("'{address}' is not a CAIP-10 address")));
        }
        Ok(())
    }

    /// The CAIP-2 chain of [`KeyOnlyKey::bind`], `<chain>:<network>`, and its address.
    pub fn bound_to(&self) -> Option<(&str, &str)> {
        self.bind.as_deref()?.rsplit_once(':')
    }
}

/// A curve a key-only wallet can hold a key on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCurve {
    /// The JubJub curve embedded in BLS12-381's scalar field, Midnight's in-circuit curve: a
    /// scalar below r_J, stored as 64 hex digits, little-endian; public key `x ‖ y`, each a
    /// 32-byte little-endian field element.
    Jubjub,
}

impl KeyCurve {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyCurve::Jubjub => "jubjub",
        }
    }
}

impl std::fmt::Display for KeyCurve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for KeyCurve {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "jubjub" => Ok(KeyCurve::Jubjub),
            other => Err(format!(
                "unknown key curve '{other}': a key-only wallet holds a jubjub key"
            )),
        }
    }
}

impl EncryptedWallet {
    pub fn new(
        id: String,
        name: String,
        accounts: Vec<WalletAccount>,
        crypto: serde_json::Value,
        key_type: KeyType,
    ) -> Self {
        EncryptedWallet {
            ows_version: 2,
            id,
            name,
            created_at: chrono::Utc::now().to_rfc3339(),
            chain_type: None,
            accounts,
            crypto,
            key_type,
            metadata: serde_json::Value::Null,
            exportable: true,
        }
    }

    /// This wallet, marked so that its secret never leaves the vault (see
    /// [`EncryptedWallet::exportable`]).
    pub fn not_exportable(self) -> Self {
        Self {
            exportable: false,
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_wallet() -> EncryptedWallet {
        EncryptedWallet::new(
            "test-id".to_string(),
            "test-wallet".to_string(),
            vec![WalletAccount {
                account_id: "eip155:1:0xabc".to_string(),
                address: "0xabc".to_string(),
                chain_id: "eip155:1".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
            }],
            serde_json::json!({"cipher": "aes-256-gcm"}),
            KeyType::Mnemonic,
        )
    }

    #[test]
    fn test_serde_roundtrip() {
        let wallet = dummy_wallet();
        let json = serde_json::to_string_pretty(&wallet).unwrap();
        let deserialized: EncryptedWallet = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.id, "test-id");
        assert_eq!(deserialized.name, "test-wallet");
        assert_eq!(deserialized.ows_version, 2);
        assert!(deserialized.chain_type.is_none());
    }

    #[test]
    fn test_key_type_serde() {
        let json = serde_json::to_string(&KeyType::Mnemonic).unwrap();
        assert_eq!(json, "\"mnemonic\"");
        let json = serde_json::to_string(&KeyType::PrivateKey).unwrap();
        assert_eq!(json, "\"private_key\"");
        let key_only = KeyType::KeyOnly(KeyOnlyKey {
            curve: KeyCurve::Jubjub,
            public_key: "ab".repeat(64),
            bind: None,
            scheme: None,
        });
        let json = serde_json::to_value(&key_only).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"key_only": {"curve": "jubjub", "public_key": "ab".repeat(64)}})
        );
        assert_eq!(serde_json::from_value::<KeyType>(json).unwrap(), key_only);
    }

    #[test]
    fn a_bound_key_keeps_its_binding_and_scheme_as_given() {
        let bind = format!("midnight:stagenet:{}", "AB".repeat(32));
        let key = KeyOnlyKey {
            curve: KeyCurve::Jubjub,
            public_key: "ab".repeat(64),
            bind: Some(bind.clone()),
            scheme: Some("midnight:account:auth:v1".into()),
        };
        let json = serde_json::to_value(KeyType::KeyOnly(key.clone())).unwrap();
        assert_eq!(json["key_only"]["bind"], bind.as_str());
        assert_eq!(json["key_only"]["scheme"], "midnight:account:auth:v1");
        assert_eq!(
            key.bound_to(),
            Some(("midnight:stagenet", "AB".repeat(32).as_str()))
        );
    }

    #[test]
    fn a_binding_is_a_known_chain_and_a_caip10_address() {
        for good in [
            format!("midnight:stagenet:{}", "11".repeat(32)),
            "eip155:1:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb".to_string(),
            "midnight:my-feature_2:abc.def%20".to_string(),
        ] {
            KeyOnlyKey::check_bind(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "",
            "midnight",
            "midnight:stagenet",
            "midnight:stagenet:",
            "midnight::abc",
            "Midnight:stagenet:abc",
            "nochain:stagenet:abc",
            "midnight:stagenet:a b",
            "midnight:stagenet:a/b",
        ] {
            assert!(KeyOnlyKey::check_bind(bad).is_err(), "{bad}");
        }
        assert!(KeyOnlyKey::check_bind(&format!("midnight:stagenet:{}", "a".repeat(129))).is_err());
    }

    #[test]
    fn a_key_curve_reads_and_prints_by_name() {
        assert_eq!("jubjub".parse::<KeyCurve>().unwrap(), KeyCurve::Jubjub);
        assert_eq!(KeyCurve::Jubjub.to_string(), "jubjub");
        assert!("JubJub".parse::<KeyCurve>().is_err());
        assert!("secp256k1".parse::<KeyCurve>().is_err());
    }

    #[test]
    fn test_v2_no_chain_type_field() {
        let wallet = dummy_wallet();
        let json = serde_json::to_value(&wallet).unwrap();
        assert!(
            json.get("chain_type").is_none(),
            "v2 wallets should not serialize chain_type"
        );
    }

    #[test]
    fn test_matches_spec_format() {
        let wallet = dummy_wallet();
        let json = serde_json::to_value(&wallet).unwrap();
        for key in [
            "ows_version",
            "id",
            "name",
            "created_at",
            "accounts",
            "crypto",
            "key_type",
        ] {
            assert!(json.get(key).is_some(), "missing key: {key}");
        }
    }

    #[test]
    fn a_wallet_is_exportable_unless_its_record_says_otherwise() {
        let wallet = dummy_wallet();
        assert!(wallet.exportable);
        let json = serde_json::to_value(&wallet).unwrap();
        assert!(json.get("exportable").is_none(), "{json}");

        let kept = dummy_wallet().not_exportable();
        let json = serde_json::to_value(&kept).unwrap();
        assert_eq!(json["exportable"], false);
        let read: EncryptedWallet = serde_json::from_value(json).unwrap();
        assert!(!read.exportable);
    }

    #[test]
    fn test_metadata_omitted_when_null() {
        let wallet = dummy_wallet();
        let json = serde_json::to_value(&wallet).unwrap();
        assert!(json.get("metadata").is_none());
    }

    #[test]
    fn test_v1_backward_compat() {
        // Simulate a v1 wallet JSON with chain_type field
        let v1_json = serde_json::json!({
            "lws_version": 1,
            "id": "old-id",
            "name": "old-wallet",
            "created_at": "2024-01-01T00:00:00Z",
            "chain_type": "evm",
            "accounts": [{
                "account_id": "eip155:1:0xabc",
                "address": "0xabc",
                "chain_id": "eip155:1",
                "derivation_path": "m/44'/60'/0'/0/0"
            }],
            "crypto": {"cipher": "aes-256-gcm"},
            "key_type": "mnemonic"
        });
        let wallet: EncryptedWallet = serde_json::from_value(v1_json).unwrap();
        assert_eq!(wallet.ows_version, 1);
        assert_eq!(wallet.chain_type, Some(ChainType::Evm));
    }
}
