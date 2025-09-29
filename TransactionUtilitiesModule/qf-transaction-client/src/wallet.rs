use crate::{ClientError, ClientResult};
use qf_hybrid::{HybridConfig, HybridKeyPair};
use qf_transaction::{
    builder::TransactionBuilder,
    multisig::MultiSigBuilder,
    types::*,
};
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};
use std::collections::HashMap;
use zeroize::Zeroize;

pub struct QuantumWallet {
    keypairs: HashMap<Pubkey, HybridKeyPair>,
    config: HybridConfig,
    default_keypair: Option<Pubkey>,
}

#[derive(Debug, Clone)]
pub struct WalletTransaction {
    pub transaction: QuantumTransaction,
    pub signers: Vec<Pubkey>,
    pub estimated_fee: u64,
    pub created_at: u64,
}

pub struct MultiSigWallet {
    multisig_configs: HashMap<Pubkey, MultiSigConfig>,
    partial_signatures: HashMap<String, Vec<QuantumSignature>>,
    config: HybridConfig,
}

impl QuantumWallet {
    pub fn new(config: HybridConfig) -> Self {
        Self {
            keypairs: HashMap::new(),
            config,
            default_keypair: None,
        }
    }

    pub fn add_keypair(&mut self, keypair: HybridKeyPair) -> ClientResult<Pubkey> {
        let pubkey = keypair.public_key()
            .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;
        
        let solana_pubkey = Pubkey::try_from(pubkey.as_slice())
            .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;

        self.keypairs.insert(solana_pubkey, keypair);
        
        if self.default_keypair.is_none() {
            self.default_keypair = Some(solana_pubkey);
        }

        Ok(solana_pubkey)
    }

    pub fn remove_keypair(&mut self, pubkey: &Pubkey) -> bool {
        if self.default_keypair == Some(*pubkey) {
            self.default_keypair = self.keypairs.keys().find(|&k| k != pubkey).copied();
        }
        self.keypairs.remove(pubkey).is_some()
    }

    pub fn set_default_keypair(&mut self, pubkey: Pubkey) -> ClientResult<()> {
        if self.keypairs.contains_key(&pubkey) {
            self.default_keypair = Some(pubkey);
            Ok(())
        } else {
            Err(ClientError::InvalidResponse("Keypair not found in wallet".to_string()))
        }
    }

    pub fn get_default_keypair(&self) -> Option<&HybridKeyPair> {
        self.default_keypair.and_then(|pubkey| self.keypairs.get(&pubkey))
    }

    pub fn get_keypair(&self, pubkey: &Pubkey) -> Option<&HybridKeyPair> {
        self.keypairs.get(pubkey)
    }

    pub fn list_pubkeys(&self) -> Vec<Pubkey> {
        self.keypairs.keys().copied().collect()
    }

    pub async fn create_transfer_transaction(
        &self,
        from: Option<Pubkey>,
        to: Pubkey,
        lamports: u64,
        recent_blockhash: solana_sdk::hash::Hash,
    ) -> ClientResult<WalletTransaction> {
        let from_pubkey = from.or(self.default_keypair)
            .ok_or_else(|| ClientError::InvalidResponse("No keypair available".to_string()))?;

        let from_keypair = self.keypairs.get(&from_pubkey)
            .ok_or_else(|| ClientError::InvalidResponse("Keypair not found".to_string()))?;

        let instruction = solana_sdk::system_instruction::transfer(&from_pubkey, &to, lamports);
        
        let mut builder = TransactionBuilder::new(&self.config)
            .recent_blockhash(recent_blockhash)
            .fee_payer(from_pubkey)
            .add_instruction(instruction);

        builder = builder.add_hybrid_signer(from_keypair)
            .map_err(|e| ClientError::Transaction(e))?;

        let quantum_transaction = builder.build_and_sign(&[])
            .await
            .map_err(|e| ClientError::Transaction(e))?;

        Ok(WalletTransaction {
            transaction: quantum_transaction,
            signers: vec![from_pubkey],
            estimated_fee: 5000,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        })
    }

    pub async fn sign_transaction(
        &self,
        transaction: &mut QuantumTransaction,
        signers: &[Pubkey],
    ) -> ClientResult<()> {
        for signer_pubkey in signers {
            let keypair = self.keypairs.get(signer_pubkey)
                .ok_or_else(|| ClientError::InvalidResponse("Signer not found in wallet".to_string()))?;

            let message_hash = qf_transaction::utils::hash_transaction_message(&transaction.transaction.message)
                .map_err(|e| ClientError::Transaction(e))?;

            let hybrid_signature = keypair.sign(&message_hash, &self.config)
                .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;

            let quantum_signature = qf_transaction::utils::hybrid_to_quantum_signature(&hybrid_signature)
                .map_err(|e| ClientError::Transaction(e))?;

            transaction.add_signature(quantum_signature);
        }

        Ok(())
    }

    pub fn export_keypair(&self, pubkey: &Pubkey, password: &str) -> ClientResult<Vec<u8>> {
        let keypair = self.keypairs.get(pubkey)
            .ok_or_else(|| ClientError::InvalidResponse("Keypair not found".to_string()))?;

        let encrypted_data = keypair.encrypt_with_password(password)
            .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;

        Ok(encrypted_data)
    }

    pub fn import_keypair(&mut self, encrypted_data: &[u8], password: &str) -> ClientResult<Pubkey> {
        let keypair = HybridKeyPair::decrypt_with_password(encrypted_data, password)
            .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;

        self.add_keypair(keypair)
    }

    pub fn clear(&mut self) {
        for (_, mut keypair) in self.keypairs.drain() {
            keypair.zeroize();
        }
        self.default_keypair = None;
    }
}

impl MultiSigWallet {
    pub fn new(config: HybridConfig) -> Self {
        Self {
            multisig_configs: HashMap::new(),
            partial_signatures: HashMap::new(),
            config,
        }
    }

    pub fn add_multisig_config(
        &mut self,
        address: Pubkey,
        config: MultiSigConfig,
    ) {
        self.multisig_configs.insert(address, config);
    }

    pub fn get_multisig_config(&self, address: &Pubkey) -> Option<&MultiSigConfig> {
        self.multisig_configs.get(address)
    }

    pub async fn create_multisig_transaction(
        &self,
        multisig_address: &Pubkey,
        instructions: Vec<solana_sdk::instruction::Instruction>,
        recent_blockhash: solana_sdk::hash::Hash,
    ) -> ClientResult<String> {
        let config = self.multisig_configs.get(multisig_address)
            .ok_or_else(|| ClientError::InvalidResponse("Multisig config not found".to_string()))?;

        let mut builder = MultiSigBuilder::new(&self.config, config.threshold, config.total_signers);
        
        for pubkey in &config.signer_pubkeys {
            builder = builder.add_signer_pubkey(pubkey.clone())
                .map_err(|e| ClientError::Transaction(e))?;
        }

        for instruction in instructions {
            builder = builder.add_instruction(instruction);
        }

        let transaction_id = format!("multisig_{}_{}", 
            multisig_address, 
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );

        self.partial_signatures.insert(transaction_id.clone(), Vec::new());
        Ok(transaction_id)
    }

    pub fn add_signature(
        &mut self,
        transaction_id: &str,
        signature: QuantumSignature,
    ) -> ClientResult<usize> {
        let signatures = self.partial_signatures.get_mut(transaction_id)
            .ok_or_else(|| ClientError::InvalidResponse("Transaction not found".to_string()))?;

        signatures.push(signature);
        Ok(signatures.len())
    }

    pub fn get_signature_count(&self, transaction_id: &str) -> Option<usize> {
        self.partial_signatures.get(transaction_id).map(|sigs| sigs.len())
    }

    pub fn is_ready_to_execute(&self, transaction_id: &str, multisig_address: &Pubkey) -> bool {
        if let (Some(signatures), Some(config)) = (
            self.partial_signatures.get(transaction_id),
            self.multisig_configs.get(multisig_address)
        ) {
            signatures.len() >= config.threshold as usize
        } else {
            false
        }
    }

    pub async fn finalize_transaction(
        &mut self,
        transaction_id: &str,
        multisig_address: &Pubkey,
        instructions: Vec<solana_sdk::instruction::Instruction>,
        recent_blockhash: solana_sdk::hash::Hash,
    ) -> ClientResult<QuantumTransaction> {
        let config = self.multisig_configs.get(multisig_address)
            .ok_or_else(|| ClientError::InvalidResponse("Multisig config not found".to_string()))?;

        let signatures = self.partial_signatures.remove(transaction_id)
            .ok_or_else(|| ClientError::InvalidResponse("Transaction not found".to_string()))?;

        if signatures.len() < config.threshold as usize {
            return Err(ClientError::InvalidResponse("Insufficient signatures".to_string()));
        }

        let mut builder = MultiSigBuilder::new(&self.config, config.threshold, config.total_signers);
        
        for pubkey in &config.signer_pubkeys {
            builder = builder.add_signer_pubkey(pubkey.clone())
                .map_err(|e| ClientError::Transaction(e))?;
        }

        for instruction in instructions {
            builder = builder.add_instruction(instruction);
        }

        for (i, signature) in signatures.into_iter().enumerate() {
            if i < config.threshold as usize {
                let signer_pubkey = config.signer_pubkeys[i].clone();
                builder = builder.add_signature(signature, signer_pubkey)
                    .map_err(|e| ClientError::Transaction(e))?;
            }
        }

        let transaction = builder.build_transaction(multisig_address, recent_blockhash)
            .await
            .map_err(|e| ClientError::Transaction(e))?;

        Ok(transaction)
    }

    pub fn list_pending_transactions(&self) -> Vec<String> {
        self.partial_signatures.keys().cloned().collect()
    }

    pub fn cancel_transaction(&mut self, transaction_id: &str) -> bool {
        self.partial_signatures.remove(transaction_id).is_some()
    }
}

impl Drop for QuantumWallet {
    fn drop(&mut self) {
        self.clear();
    }
}

pub fn create_quantum_keypair(config: &HybridConfig) -> ClientResult<HybridKeyPair> {
    HybridKeyPair::generate(config)
        .map_err(|e| ClientError::InvalidResponse(e.to_string()))
}

pub fn derive_quantum_keypair_from_seed(
    seed: &[u8],
    config: &HybridConfig,
) -> ClientResult<HybridKeyPair> {
    HybridKeyPair::from_seed(seed, config)
        .map_err(|e| ClientError::InvalidResponse(e.to_string()))
}

pub fn quantum_keypair_from_solana_keypair(
    solana_keypair: &Keypair,
    config: &HybridConfig,
) -> ClientResult<HybridKeyPair> {
    let seed = solana_keypair.to_bytes();
    derive_quantum_keypair_from_seed(&seed[..32], config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;

    #[test]
    fn test_quantum_wallet_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let wallet = QuantumWallet::new(config);
        assert!(wallet.list_pubkeys().is_empty());
        assert!(wallet.get_default_keypair().is_none());
    }

    #[test]
    fn test_multisig_wallet_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let wallet = MultiSigWallet::new(config);
        assert!(wallet.list_pending_transactions().is_empty());
    }

    #[tokio::test]
    async fn test_keypair_generation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let keypair = create_quantum_keypair(&config);
        assert!(keypair.is_ok());
    }

    #[test]
    fn test_wallet_keypair_management() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let mut wallet = QuantumWallet::new(config.clone());
        
        let keypair = create_quantum_keypair(&config).unwrap();
        let pubkey = wallet.add_keypair(keypair).unwrap();
        
        assert_eq!(wallet.list_pubkeys().len(), 1);
        assert!(wallet.get_keypair(&pubkey).is_some());
        assert_eq!(wallet.get_default_keypair().is_some(), true);
        
        assert!(wallet.remove_keypair(&pubkey));
        assert_eq!(wallet.list_pubkeys().len(), 0);
    }

    #[test]
    fn test_multisig_transaction_lifecycle() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let mut wallet = MultiSigWallet::new(config);
        
        let multisig_address = Pubkey::new_unique();
        let multisig_config = MultiSigConfig {
            threshold: 2,
            total_signers: 3,
            signer_pubkeys: vec![
                QuantumPublicKey {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_data: vec![0u8; 32],
                    key_id: None,
                },
                QuantumPublicKey {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_data: vec![1u8; 32],
                    key_id: None,
                },
                QuantumPublicKey {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_data: vec![2u8; 32],
                    key_id: None,
                },
            ],
            timeout: 3600,
            created_at: 0,
        };
        
        wallet.add_multisig_config(multisig_address, multisig_config);
        assert!(wallet.get_multisig_config(&multisig_address).is_some());
        
        assert_eq!(wallet.list_pending_transactions().len(), 0);
    }
}
