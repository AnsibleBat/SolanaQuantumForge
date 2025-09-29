use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
    utils,
};
use qf_hybrid::{CryptoMode, HybridConfig, HybridSignature};
use sha2::{Digest, Sha256};
use solana_sdk::{
    hash::Hash,
    message::Message,
    pubkey::Pubkey,
    signature::Signature,
    transaction::Transaction,
};
use std::collections::HashSet;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub struct TransactionVerifier {
    config: HybridConfig,
    replay_protection: bool,
    seen_nonces: HashSet<[u8; 32]>,
    max_transaction_age: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchVerificationResult {
    pub total_transactions: usize,
    pub valid_transactions: usize,
    pub invalid_transactions: usize,
    pub verification_results: Vec<VerificationResult>,
    pub batch_valid: bool,
    pub verified_at: u64,
}

impl TransactionVerifier {
    pub fn new(config: &HybridConfig) -> Self {
        Self {
            config: config.clone(),
            replay_protection: true,
            seen_nonces: HashSet::new(),
            max_transaction_age: security_constants::MAX_TRANSACTION_AGE,
        }
    }

    pub fn with_replay_protection(mut self, enabled: bool) -> Self {
        self.replay_protection = enabled;
        self
    }

    pub fn with_max_age(mut self, max_age_seconds: u64) -> Self {
        self.max_transaction_age = max_age_seconds;
        self
    }

    pub async fn verify_transaction(
        &mut self,
        transaction: &QuantumTransaction,
    ) -> TransactionResult<VerificationResult> {
        let start_time = utils::generate_timestamp();
        let mut details = VerificationDetails {
            signatures_verified: 0,
            signatures_failed: 0,
            compute_units_used: 0,
            errors: Vec::new(),
            metadata: std::collections::HashMap::new(),
        };

        if self.replay_protection {
            self.check_replay_protection(transaction, &mut details)?;
        }

        self.verify_transaction_age(transaction, &mut details)?;
        self.verify_transaction_structure(transaction, &mut details)?;
        
        let signature_results = self.verify_all_signatures(transaction, &mut details).await?;
        
        let is_valid = details.errors.is_empty() && 
                      details.signatures_failed == 0 && 
                      details.signatures_verified > 0;

        if is_valid && self.replay_protection {
            if let Some(nonce) = transaction.metadata.nonce {
                self.seen_nonces.insert(nonce);
            }
        }

        Ok(VerificationResult {
            is_valid,
            details,
            verified_at: start_time,
        })
    }

    pub async fn verify_batch(
        &mut self,
        transactions: &[QuantumTransaction],
    ) -> TransactionResult<BatchVerificationResult> {
        let mut verification_results = Vec::new();
        let mut valid_count = 0;
        let mut invalid_count = 0;

        for transaction in transactions {
            match self.verify_transaction(transaction).await {
                Ok(result) => {
                    if result.is_valid {
                        valid_count += 1;
                    } else {
                        invalid_count += 1;
                    }
                    verification_results.push(result);
                }
                Err(e) => {
                    invalid_count += 1;
                    verification_results.push(VerificationResult {
                        is_valid: false,
                        details: VerificationDetails {
                            signatures_verified: 0,
                            signatures_failed: 0,
                            compute_units_used: 0,
                            errors: vec![e.to_string()],
                            metadata: std::collections::HashMap::new(),
                        },
                        verified_at: utils::generate_timestamp(),
                    });
                }
            }
        }

        let batch_valid = invalid_count == 0 && valid_count > 0;

        Ok(BatchVerificationResult {
            total_transactions: transactions.len(),
            valid_transactions: valid_count,
            invalid_transactions: invalid_count,
            verification_results,
            batch_valid,
            verified_at: utils::generate_timestamp(),
        })
    }

    pub async fn verify_signature(
        &self,
        signature: &QuantumSignature,
        message: &[u8],
    ) -> TransactionResult<bool> {
        utils::validate_signature(&signature.signature, signature.algorithm)?;
        utils::validate_public_key(&signature.public_key, signature.algorithm)?;

        if signature.is_expired(self.max_transaction_age) {
            return Err(TransactionError::verification_failed(
                "Signature has expired".to_string(),
            ));
        }

        let hybrid_signature = self.quantum_to_hybrid_signature(signature)?;
        let message_hash = self.hash_message(message);

        hybrid_signature
            .verify(&message_hash, &self.config)
            .map_err(|e| TransactionError::verification_failed(e.to_string()))
    }

    pub async fn verify_multisig(
        &self,
        signatures: &[QuantumSignature],
        message: &[u8],
        config: &MultiSigConfig,
    ) -> TransactionResult<MultiSigVerificationResult> {
        if signatures.len() < config.threshold as usize {
            return Err(TransactionError::InsufficientSignatures {
                got: signatures.len(),
                need: config.threshold as usize,
            });
        }

        let mut signature_results = Vec::new();
        let mut valid_count = 0;
        let mut invalid_count = 0;

        for signature in signatures {
            let signer_pubkey = QuantumPublicKey {
                algorithm: signature.algorithm,
                key_data: signature.public_key.clone(),
                key_id: None,
            };

            if !self.is_authorized_signer(&signer_pubkey, config) {
                invalid_count += 1;
                signature_results.push(SignatureVerificationResult {
                    signer_pubkey,
                    is_valid: false,
                    error: Some("Unauthorized signer".to_string()),
                    verified_at: utils::generate_timestamp(),
                });
                continue;
            }

            match self.verify_signature(signature, message).await {
                Ok(is_valid) => {
                    if is_valid {
                        valid_count += 1;
                    } else {
                        invalid_count += 1;
                    }
                    signature_results.push(SignatureVerificationResult {
                        signer_pubkey,
                        is_valid,
                        error: None,
                        verified_at: utils::generate_timestamp(),
                    });
                }
                Err(e) => {
                    invalid_count += 1;
                    signature_results.push(SignatureVerificationResult {
                        signer_pubkey,
                        is_valid: false,
                        error: Some(e.to_string()),
                        verified_at: utils::generate_timestamp(),
                    });
                }
            }
        }

        let threshold_met = valid_count >= config.threshold as usize;
        let is_valid = threshold_met && invalid_count == 0;

        Ok(MultiSigVerificationResult {
            is_valid,
            valid_signatures: valid_count,
            invalid_signatures: invalid_count,
            threshold_met,
            signature_results,
            verified_at: utils::generate_timestamp(),
        })
    }

    pub fn verify_transaction_hash(
        &self,
        transaction: &QuantumTransaction,
        expected_hash: &[u8; 32],
    ) -> TransactionResult<bool> {
        let calculated_hash = utils::calculate_transaction_hash(transaction)?;
        Ok(utils::secure_compare(&calculated_hash, expected_hash))
    }

    pub fn verify_compute_unit_limit(
        &self,
        transaction: &QuantumTransaction,
        limit: u32,
    ) -> TransactionResult<bool> {
        let estimated = transaction.estimate_compute_units();
        Ok(estimated <= limit)
    }

    pub fn verify_transaction_size(
        &self,
        transaction: &QuantumTransaction,
    ) -> TransactionResult<bool> {
        Ok(!transaction.exceeds_size_limit())
    }

    fn check_replay_protection(
        &self,
        transaction: &QuantumTransaction,
        details: &mut VerificationDetails,
    ) -> TransactionResult<()> {
        if let Some(nonce) = transaction.metadata.nonce {
            if self.seen_nonces.contains(&nonce) {
                details.errors.push("Replay attack detected".to_string());
                return Err(TransactionError::replay_attack(
                    "Transaction nonce already seen".to_string(),
                ));
            }
        } else if self.replay_protection {
            details.errors.push("Missing nonce for replay protection".to_string());
            return Err(TransactionError::nonce_error(
                "Nonce required for replay protection".to_string(),
            ));
        }
        Ok(())
    }

    fn verify_transaction_age(
        &self,
        transaction: &QuantumTransaction,
        details: &mut VerificationDetails,
    ) -> TransactionResult<()> {
        let now = utils::generate_timestamp();
        let age = now - transaction.metadata.created_at;

        if age > self.max_transaction_age {
            details.errors.push(format!("Transaction too old: {} seconds", age));
            return Err(TransactionError::verification_failed(
                "Transaction has expired".to_string(),
            ));
        }
        Ok(())
    }

    fn verify_transaction_structure(
        &self,
        transaction: &QuantumTransaction,
        details: &mut VerificationDetails,
    ) -> TransactionResult<()> {
        if transaction.transaction.message.instructions.is_empty() {
            details.errors.push("No instructions in transaction".to_string());
            return Err(TransactionError::verification_failed(
                "Empty transaction".to_string(),
            ));
        }

        if transaction.quantum_signatures.is_empty() && self.config.mode().is_post_quantum() {
            details.errors.push("No quantum signatures for post-quantum transaction".to_string());
            return Err(TransactionError::verification_failed(
                "Missing quantum signatures".to_string(),
            ));
        }

        if transaction.exceeds_size_limit() {
            details.errors.push("Transaction exceeds size limit".to_string());
            return Err(TransactionError::TransactionTooLarge {
                size: transaction.size(),
                limit: MAX_TRANSACTION_SIZE,
            });
        }

        Ok(())
    }

    async fn verify_all_signatures(
        &self,
        transaction: &QuantumTransaction,
        details: &mut VerificationDetails,
    ) -> TransactionResult<Vec<bool>> {
        let message_hash = utils::hash_transaction_message(&transaction.transaction.message)?;
        let mut results = Vec::new();

        for signature in &transaction.quantum_signatures {
            match self.verify_signature(signature, &message_hash).await {
                Ok(is_valid) => {
                    if is_valid {
                        details.signatures_verified += 1;
                    } else {
                        details.signatures_failed += 1;
                        details.errors.push("Invalid quantum signature".to_string());
                    }
                    results.push(is_valid);
                }
                Err(e) => {
                    details.signatures_failed += 1;
                    details.errors.push(format!("Signature verification error: {}", e));
                    results.push(false);
                }
            }
        }

        details.compute_units_used += compute_costs::SIGNATURE_VERIFICATION * results.len() as u32;
        Ok(results)
    }

    fn quantum_to_hybrid_signature(
        &self,
        quantum_sig: &QuantumSignature,
    ) -> TransactionResult<HybridSignature> {
        match quantum_sig.algorithm {
            SignatureAlgorithm::Ed25519 => {
                HybridSignature::from_classical(
                    &quantum_sig.signature,
                    &quantum_sig.public_key,
                )
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))
            }
            SignatureAlgorithm::Dilithium2
            | SignatureAlgorithm::Dilithium3
            | SignatureAlgorithm::Dilithium5 => {
                HybridSignature::from_post_quantum(
                    &quantum_sig.signature,
                    &quantum_sig.public_key,
                    quantum_sig.algorithm.into(),
                )
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))
            }
        }
    }

    fn hash_message(&self, message: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(message);
        hasher.finalize().into()
    }

    fn is_authorized_signer(
        &self,
        signer_pubkey: &QuantumPublicKey,
        config: &MultiSigConfig,
    ) -> bool {
        config
            .signer_pubkeys
            .iter()
            .any(|pubkey| pubkey == signer_pubkey)
    }
}

pub fn verify_transaction_offline(
    transaction: &QuantumTransaction,
    config: &HybridConfig,
) -> TransactionResult<bool> {
    let mut verifier = TransactionVerifier::new(config).with_replay_protection(false);
    
    futures::executor::block_on(async {
        match verifier.verify_transaction(transaction).await {
            Ok(result) => Ok(result.is_valid),
            Err(e) => Err(e),
        }
    })
}

pub fn verify_signature_offline(
    signature: &QuantumSignature,
    message: &[u8],
    config: &HybridConfig,
) -> TransactionResult<bool> {
    let verifier = TransactionVerifier::new(config);
    
    futures::executor::block_on(async {
        verifier.verify_signature(signature, message).await
    })
}

pub fn create_verification_proof(
    transaction: &QuantumTransaction,
    verification_result: &VerificationResult,
) -> TransactionResult<Vec<u8>> {
    let proof_data = VerificationProof {
        transaction_hash: utils::calculate_transaction_hash(transaction)?,
        is_valid: verification_result.is_valid,
        signatures_verified: verification_result.details.signatures_verified,
        verified_at: verification_result.verified_at,
        verifier_id: "qf-transaction-verifier".to_string(),
    };

    borsh::to_vec(&proof_data)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))
}

pub fn verify_proof(
    proof_data: &[u8],
    expected_transaction_hash: &[u8; 32],
) -> TransactionResult<bool> {
    let proof: VerificationProof = borsh::from_slice(proof_data)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;

    Ok(utils::secure_compare(&proof.transaction_hash, expected_transaction_hash) && 
       proof.is_valid)
}

#[derive(Debug, Clone, borsh::BorshSerialize, borsh::BorshDeserialize)]
struct VerificationProof {
    transaction_hash: [u8; 32],
    is_valid: bool,
    signatures_verified: usize,
    verified_at: u64,
    verifier_id: String,
}

pub mod batch_verification {
    use super::*;

    pub async fn verify_parallel(
        transactions: &[QuantumTransaction],
        config: &HybridConfig,
        max_concurrent: usize,
    ) -> TransactionResult<BatchVerificationResult> {
        use futures::stream::{self, StreamExt};

        let verification_futures = transactions
            .iter()
            .map(|tx| {
                let mut verifier = TransactionVerifier::new(config).with_replay_protection(false);
                async move { verifier.verify_transaction(tx).await }
            });

        let results: Vec<TransactionResult<VerificationResult>> = stream::iter(verification_futures)
            .buffer_unordered(max_concurrent)
            .collect()
            .await;

        let mut verification_results = Vec::new();
        let mut valid_count = 0;
        let mut invalid_count = 0;

        for result in results {
            match result {
                Ok(verification_result) => {
                    if verification_result.is_valid {
                        valid_count += 1;
                    } else {
                        invalid_count += 1;
                    }
                    verification_results.push(verification_result);
                }
                Err(e) => {
                    invalid_count += 1;
                    verification_results.push(VerificationResult {
                        is_valid: false,
                        details: VerificationDetails {
                            signatures_verified: 0,
                            signatures_failed: 0,
                            compute_units_used: 0,
                            errors: vec![e.to_string()],
                            metadata: std::collections::HashMap::new(),
                        },
                        verified_at: utils::generate_timestamp(),
                    });
                }
            }
        }

        Ok(BatchVerificationResult {
            total_transactions: transactions.len(),
            valid_transactions: valid_count,
            invalid_transactions: invalid_count,
            verification_results,
            batch_valid: invalid_count == 0 && valid_count > 0,
            verified_at: utils::generate_timestamp(),
        })
    }

    pub fn estimate_batch_verification_time(
        transaction_count: usize,
        avg_signatures_per_tx: usize,
        crypto_mode: CryptoMode,
    ) -> std::time::Duration {
        let base_time_per_sig_ms = match crypto_mode {
            CryptoMode::Classical => 1,
            CryptoMode::PostQuantum => 3,
            CryptoMode::Hybrid => 4,
        };

        let total_signatures = transaction_count * avg_signatures_per_tx;
        let total_time_ms = total_signatures * base_time_per_sig_ms;

        std::time::Duration::from_millis(total_time_ms as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;

    #[test]
    fn test_verifier_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let verifier = TransactionVerifier::new(&config);
        assert!(verifier.replay_protection);
        assert_eq!(verifier.max_transaction_age, security_constants::MAX_TRANSACTION_AGE);
    }

    #[test]
    fn test_verifier_configuration() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let verifier = TransactionVerifier::new(&config)
            .with_replay_protection(false)
            .with_max_age(1800);
        
        assert!(!verifier.replay_protection);
        assert_eq!(verifier.max_transaction_age, 1800);
    }

    #[tokio::test]
    async fn test_signature_verification() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let verifier = TransactionVerifier::new(&config);
        
        let signature = QuantumSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            signature: vec![0u8; 64],
            public_key: vec![0u8; 32],
            message_hash: None,
            timestamp: utils::generate_timestamp(),
        };
        
        let message = b"test message";
        let result = verifier.verify_signature(&signature, message).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_transaction_hash_verification() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let verifier = TransactionVerifier::new(&config);
        
        let transaction = QuantumTransaction::new(
            Transaction::default(),
            CryptoMode::Classical,
        );
        
        let hash = utils::calculate_transaction_hash(&transaction).unwrap();
        let result = verifier.verify_transaction_hash(&transaction, &hash).unwrap();
        assert!(result);
        
        let wrong_hash = [0u8; 32];
        let result = verifier.verify_transaction_hash(&transaction, &wrong_hash).unwrap();
        assert!(!result);
    }

    #[test]
    fn test_compute_unit_verification() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let verifier = TransactionVerifier::new(&config);
        
        let transaction = QuantumTransaction::new(
            Transaction::default(),
            CryptoMode::Classical,
        );
        
        let result = verifier.verify_compute_unit_limit(&transaction, 10000).unwrap();
        assert!(result);
        
        let result = verifier.verify_compute_unit_limit(&transaction, 1).unwrap();
        assert!(!result);
    }

    #[test]
    fn test_verification_proof() {
        let transaction = QuantumTransaction::new(
            Transaction::default(),
            CryptoMode::Classical,
        );
        
        let verification_result = VerificationResult {
            is_valid: true,
            details: VerificationDetails {
                signatures_verified: 1,
                signatures_failed: 0,
                compute_units_used: 1000,
                errors: Vec::new(),
                metadata: std::collections::HashMap::new(),
            },
            verified_at: utils::generate_timestamp(),
        };
        
        let proof = create_verification_proof(&transaction, &verification_result).unwrap();
        assert!(!proof.is_empty());
        
        let tx_hash = utils::calculate_transaction_hash(&transaction).unwrap();
        let is_valid = verify_proof(&proof, &tx_hash).unwrap();
        assert!(is_valid);
    }

    #[test]
    fn test_batch_verification_time_estimation() {
        let classical_time = batch_verification::estimate_batch_verification_time(
            100, 2, CryptoMode::Classical
        );
        let pq_time = batch_verification::estimate_batch_verification_time(
            100, 2, CryptoMode::PostQuantum
        );
        
        assert!(pq_time > classical_time);
    }
}
