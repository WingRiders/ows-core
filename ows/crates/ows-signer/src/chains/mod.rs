pub mod bitcoin;
pub mod cardano;
pub mod cosmos;
pub mod evm;
pub mod filecoin;
pub mod midnight;
pub mod midnight_auth;
pub mod midnight_jubjub;
mod midnight_typed_data;
pub mod nano;
pub mod near;
pub mod solana;
pub mod spark;
pub mod sui;
pub mod ton;
pub mod tron;
pub mod xrpl;

pub use self::bitcoin::BitcoinSigner;
pub use self::cardano::CardanoSigner;
pub use self::cosmos::CosmosSigner;
pub use self::evm::EvmSigner;
pub use self::filecoin::FilecoinSigner;
pub use self::midnight::{
    wrap_merge_envelope, DustSpendPlan, MidnightCryptoProvider, MidnightNetwork, MidnightSigner,
    ShieldedAuthorized, ShieldedSpendPlan,
};
pub use self::midnight_typed_data::MidnightTypedDataForm;
pub use self::nano::NanoSigner;
pub use self::near::NearSigner;
pub use self::solana::SolanaSigner;
pub use self::spark::SparkSigner;
pub use self::sui::SuiSigner;
pub use self::ton::TonSigner;
pub use self::tron::TronSigner;
pub use self::xrpl::XrplSigner;

use crate::traits::{ChainSigner, SignerError};
use ows_core::{default_chain_for_type, Chain, ChainType};

/// Resolve a signer from a parsed CAIP-2 chain. `parse_chain` accepts any reference
/// within a known namespace, so an unsupported network reaches this point as a
/// `Chain`: `CardanoSigner` reads `chain.chain_id` and rejects a reference it does not
/// know rather than guessing a network — see [`CardanoSigner::from_chain_id`], and
/// [`MidnightSigner::from_chain_id`] reads it the same way. The other families whose
/// address format depends on the network still resolve to one fixed network for every
/// reference in their namespace.
pub fn signer_for_chain(chain: &Chain) -> Result<Box<dyn ChainSigner>, SignerError> {
    Ok(match chain.chain_type {
        ChainType::Evm => Box::new(EvmSigner),
        ChainType::Solana => Box::new(SolanaSigner),
        ChainType::Bitcoin => Box::new(BitcoinSigner::mainnet()),
        ChainType::Cosmos => Box::new(CosmosSigner::cosmos_hub()),
        ChainType::Tron => Box::new(TronSigner),
        ChainType::Ton => Box::new(TonSigner),
        ChainType::Spark => Box::new(SparkSigner),
        ChainType::Filecoin => Box::new(FilecoinSigner),
        ChainType::Sui => Box::new(SuiSigner),
        ChainType::Xrpl => Box::new(XrplSigner),
        ChainType::Nano => Box::new(NanoSigner),
        ChainType::Near => Box::new(NearSigner),
        ChainType::Cardano => Box::new(CardanoSigner::from_chain_id(chain.chain_id)?),
        ChainType::Midnight => Box::new(MidnightSigner::from_chain_id(chain.chain_id)),
    })
}

/// Get a default signer for a given chain family (first registry entry per family).
pub fn signer_for_chain_type(chain_type: ChainType) -> Result<Box<dyn ChainSigner>, SignerError> {
    signer_for_chain(&default_chain_for_type(chain_type))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ows_core::{KeyCurve, KeyOnlyKey, KeyType, ALL_CHAIN_TYPES};

    /// Midnight alone signs with a key-only wallet, so every other chain takes no binding.
    #[test]
    fn every_chain_that_signs_nothing_with_a_key_only_wallet_takes_no_binding() {
        for chain_type in ALL_CHAIN_TYPES {
            let chain = default_chain_for_type(chain_type);
            let key = KeyType::KeyOnly(KeyOnlyKey {
                curve: KeyCurve::Jubjub,
                public_key: "ab".repeat(64),
                bind: Some(format!("{}:{}", chain.chain_id, "11".repeat(32))),
                scheme: None,
            });
            let checked = signer_for_chain(&chain)
                .unwrap()
                .check_binding(&chain, &key);
            assert_eq!(
                checked.is_ok(),
                chain_type == ChainType::Midnight,
                "{chain_type}"
            );
        }
    }

    /// Only a signer that implements a typed-data form signs typed data; every other one keeps the
    /// trait's refusal, before and after a key is released.
    #[test]
    fn every_chain_without_a_typed_data_form_refuses_it() {
        for chain_type in ALL_CHAIN_TYPES {
            if matches!(chain_type, ChainType::Evm | ChainType::Midnight) {
                continue;
            }
            let chain = default_chain_for_type(chain_type);
            let signer = signer_for_chain(&chain).unwrap();
            let refusals = [
                signer
                    .typed_data_context(&chain, &KeyType::Mnemonic, "{}")
                    .unwrap_err(),
                signer
                    .sign_typed_data(&KeyType::Mnemonic, &[1; 32], "{}")
                    .unwrap_err(),
            ];
            for refusal in refusals {
                assert!(
                    refusal
                        .to_string()
                        .contains("typed data signing is only supported for EVM chains"),
                    "{chain_type}: {refusal}"
                );
            }
        }
    }
}
