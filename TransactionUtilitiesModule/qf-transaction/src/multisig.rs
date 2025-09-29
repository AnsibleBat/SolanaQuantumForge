//! Multi-signature support for quantum-safe transactions

use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
    utils,
};
use qf_hybrid::{CryptoMode, HybridConfig, HybridKeyPair, HybridSignature};
use solana_sdk::{
    hash::Hash,
    instruction::Instruction,
    pubkey::Pubkey,
    signature::Signer,
    transaction::Transaction,
};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

/// Builder for multi-signature transactions
#[derive(Debug, Clone)]
pub struct MultiSigBuilder {
    /// Hybrid cryptography configuration
    config: HybridConfig,
    /// Multi-signature configuration
    multisig_config: MultiSigConfig,
    /// Collected signatures
    signatures: Vec<MultiSigSignature>,
    /// Instructions for the transaction
    instructions: Vec<Instruction>,
    /// Transaction metadata
    metadata: HashMap<String, String>,
    /// Creation timestamp
    created_at: u64,
}

/// Individual signature in a multi-signature transaction
#[derive(Debug, Clone, PartialEq)]
pub struct MultiSigSignature {
    /// Signer's public key
    pub signer_pubkey: QuantumPublicKey,
    /// The quantum signature
    pub signature: QuantumSignature,
    /// Signature creation timestamp
    pub signed_at: u64,
    /// Optional signer identifier
    pub signer_id: Option<String>,
}

/// Multi-signature verification result
#[derive(Debug, Clone, PartialEq)]
pub struct MultiSigVerificationResult {
    /// Whether the multi-signature is valid
    pub is_valid: bool,
    /// Number of valid signatures
    pub valid_signatures: usize,
    /// Number of invalid signatures
    pub invalid_signatures: usize,
    /// Whether threshold is met
    pub threshold_met: bool,
    /// Verification details for each signature
    pub signature_results: Vec<SignatureVerificationResult>,
    /// Verification timestamp
    pub verified_at: u64,
}

/// Individual signature verification result
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureVerificationResult {
    /// Signer's public key
    pub signer_pubkey: QuantumPublicKey,
    /// Whether this signature is valid
    pub is_valid: bool,
    /// Error message if invalid
    pub error: Option<String>,
    /// Verification timestamp
    pub verified_at: u64,
}

/// Multi-signature transaction state
#[derive(Debug, Clone, PartialEq)]
pub enum MultiSigState {
    /// Waiting for signatures
    Pending {
        /// Number of signatures collected
        collected: usize,
        /// Number of signatures needed
        needed: usize,
    },
    /// Threshold met, ready to execute
    Ready,
    /// Executed successfully
    Executed {
        /// Transaction signature
        transaction_signature: String,
        /// Execution timestamp
        executed_at: u64,
    },
    /// Expired (timeout reached)
    Expired {
        /// Expiration timestamp
        expired_at: u64,
    },
    /// Failed due to invalid signatures
    Failed {
        /// Failure reason
        reason: String,
        /// Failure timestamp
        failed_at: u64,
    },
}

impl MultiSigBuilder {
    /// Create a new multi-signature builder
    pub fn new(config: &HybridConfig, threshold: u8, total_signers: u8) -> Self {
        let multisig_config = MultiSigConfig {
            threshold,
            total_signers,
            signer_pubkeys: Vec::new(),
            timeout: multisig_constants::DEFAULT_MULTISIG_TIMEOUT,
            created_at: utils::generate_timestamp(),
        };

        Self {
            config: config.clone(),
            multisig_config,
            signatures: Vec::new(),
            instructions: Vec::new(),
            metadata: HashMap::new(),
            created_at: utils::generate_timestamp(),
        }
    }

    /// Create a new multi-signature builder with custom timeout
    pub fn with_timeout(
        config: &HybridConfig,
        threshold: u8,
        total_signers: u8,
        timeout_seconds: u64,
    ) -> Self {
        let mut builder = Self::new(config, threshold, total_signers);
        builder.multisig_config.timeout = timeout_seconds;
        builder
    }

    /// Get the threshold
    pub fn threshold(&self) -> u8 {
        self.multisig_config.threshold
    }

    /// Get the total number of signers
    pub fn total_signers(&self) -> u8 {
        self.multisig_config.total_signers
    }

    /// Add a signer public key
    pub fn add_signer_pubkey(mut self, pubkey: QuantumPublicKey) -> TransactionResult<Self> {
        if self.multisig_config.signer_pubkeys.len() >= self.multisig_config.total_signers as usize {
            return Err(TransactionError::multisig_failed(
                "Too many signer public keys".to_string(),
            ));
        }

        // Validate public key
        utils::validate_public_key(&pubkey.key_data, pubkey.algorithm)?;

        self.multisig_config.signer_pubkeys.push(pubkey);
        Ok(self)
    }

    /// Add multiple signer public keys
    pub fn add_signer_pubkeys(mut self, pubkeys: Vec<QuantumPublicKey>) -> TransactionResult<Self> {
        for pubkey in pubkeys {
            self = self.add_signer_pubkey(pubkey)?;
        }
        Ok(self)
    }

    /// Add an instruction to the transaction
    pub fn add_instruction(mut self, instruction: Instruction) -> Self {
        self.instructions.push(instruction);
        self
    }

    /// Add multiple instructions
    pub fn add_instructions(mut self, instructions: Vec<Instruction>) -> Self {
        self.instructions.extend(instructions);
        self
    }

    /// Add a signature from a signer
    pub fn add_signature(
        mut self,
        signature: QuantumSignature,
        signer_pubkey: QuantumPublicKey,
    ) -> TransactionResult<Self> {
        // Validate that the signer is authorized
        if !self.is_authorized_signer(&signer_pubkey) {
            return Err(TransactionError::multisig_failed(
                "Unauthorized signer".to_string(),
            ));
        }

        // Check if this signer has already signed
        if self.has_signer_signed(&signer_pubkey) {
            return Err(TransactionError::multisig_failed(
                "Signer has already signed".to_string(),
            ));
        }

        // Validate signature format
        utils::validate_signature(&signature.signature, signature.algorithm)?;

        let multisig_signature = MultiSigSignature {
            signer_pubkey,
            signature,
            signed_at: utils::generate_timestamp(),
            signer_id: None,
        };

        self.signatures.push(multisig_signature);
        Ok(self)
    }

    /// Add a signature with signer ID
    pub fn add_signature_with_id(
        mut self,
        signature: QuantumSignature,
        signer_pubkey: QuantumPublicKey,
        signer_id: String,
    ) -> TransactionResult<Self> {
        let mut multisig_signature = MultiSigSignature {
            signer_pubkey: signer_pubkey.clone(),
            signature,
            signed_at: utils::generate_timestamp(),
            signer_id: Some(signer_id),
        };

        self = self.add_signature(multisig_signature.signature.clone(), signer_pubkey)?;
        
        // Update the last signature with the ID
        if let Some(last_sig) = self.signatures.last_mut() {
            last_sig.signer_id = multisig_signature.signer_id;
        }

        Ok(self)
    }

    /// Check if threshold is met
    pub fn is_threshold_met(&self) -> bool {
        self.signatures.len() >= self.multisig_config.threshold as usize
    }

    /// Check if the multisig has expired
    pub fn is_expired(&self) -> bool {
        let now = utils::generate_timestamp();
        now - self.created_at > self.multisig_config.timeout
    }

    /// Get current state
    pub fn get_state(&self) -> MultiSigState {
        if self.is_expired() {
            return MultiSigState::Expired {
                expired_at: self.created_at + self.multisig_config.timeout,
            };
        }

        let collected = self.signatures.len();
        let needed = self.multisig_config.threshold as usize;

        if collected >= needed {
            MultiSigState::Ready
        } else {
            MultiSigState::Pending { collected, needed }
        }
    }

    /// Verify all signatures
    pub async fn verify_signatures(
        &self,
        message_hash: &[u8; 32],
    ) -> TransactionResult<MultiSigVerificationResult> {
        let mut signature_results = Vec::new();
        let mut valid_count = 0;
        let mut invalid_count = 0;

        for multisig_sig in &self.signatures {
            let verification_result = self
                .verify_single_signature(&multisig_sig, message_hash)
                .await;

            match verification_result {
                Ok(is_valid) => {
                    if is_valid {
                        valid_count += 1;
                    } else {
                        invalid_count += 1;
                    }

                    signature_results.push(SignatureVerificationResult {
                        signer_pubkey: multisig_sig.signer_pubkey.clone(),
                        is_valid,
                        error: None,
                        verified_at: utils::generate_timestamp(),
                    });
                }
                Err(e) => {
                    invalid_count += 1;
                    signature_results.push(SignatureVerificationResult {
                        signer_pubkey: multisig_sig.signer_pubkey.clone(),
                        is_valid: false,
                        error: Some(e.to_string()),
                        verified_at: utils::generate_timestamp(),
                    });
                }
            }
        }

        let threshold_met = valid_count >= self.multisig_config.threshold as usize;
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

    /// Build a quantum transaction with multi-signature
    pub async fn build_transaction(
        &self,
        fee_payer: &Pubkey,
        recent_blockhash: Hash,
    ) -> TransactionResult<QuantumTransaction> {
        if !self.is_threshold_met() {
            return Err(TransactionError::InsufficientSignatures {
                got: self.signatures.len(),
                need: self.multisig_config.threshold as usize,
            });
        }

        if self.is_expired() {
            return Err(TransactionError::multisig_failed(
                "Multi-signature has expired".to_string(),
            ));
        }

        if self.instructions.is_empty() {
            return Err(TransactionError::build_failed(
                "No instructions provided".to_string(),
            ));
        }

        // Create the base transaction
        let message = solana_sdk::message::Message::new(&self.instructions, Some(fee_payer));
        let mut transaction = Transaction::new_unsigned(message);
        transaction.message.recent_blockhash = recent_blockhash;

        // Convert multisig signatures to quantum signatures
        let quantum_signatures: Vec<QuantumSignature> = self
            .signatures
            .iter()
            .map(|ms| ms.signature.clone())
            .collect();

        // Create metadata
        let metadata = TransactionMetadata {
            crypto_mode: self.config.mode(),
            estimated_compute_units: self.estimate_compute_units(),
            estimated_fee: self.estimate_fee(),
            created_at: self.created_at,
            nonce: Some(utils::generate_nonce()),
            custom_fields: self.metadata.clone(),
        };

        Ok(QuantumTransaction {
            transaction,
            quantum_signatures,
            metadata,
            version: version_constants::CURRENT_VERSION,
        })
    }

    /// Check if a signer is authorized
    fn is_authorized_signer(&self, signer_pubkey: &QuantumPublicKey) -> bool {
        self.multisig_config
            .signer_pubkeys
            .iter()
            .any(|pubkey| pubkey == signer_pubkey)
    }

    /// Check if a signer has already signed
    fn has_signer_signed(&self, signer_pubkey: &QuantumPublicKey) -> bool {
        self.signatures
            .iter()
            .any(|sig| &sig.signer_pubkey == signer_pubkey)
    }

    /// Verify a single signature
    async fn verify_single_signature(
        &self,
        multisig_sig: &MultiSigSignature,
        message_hash: &[u8; 32],
    ) -> TransactionResult<bool> {
        // Create hybrid signature for verification
        let hybrid_signature = self.quantum_to_hybrid_signature(&multisig_sig.signature)?;

        // Verify using hybrid cryptography
        hybrid_signature
            .verify(message_hash, &self.config)
            .map_err(|e| TransactionError::verification_failed(e.to_string()))
    }

    /// Convert quantum signature to hybrid signature for verification
    fn quantum_to_hybrid_signature(
        &self,
        quantum_sig: &QuantumSignature,
    ) -> TransactionResult<HybridSignature> {
        // This is a placeholder implementation
        // In practice, you'd convert based on the signature algorithm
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

    /// Estimate compute units for the multisig transaction
    fn estimate_compute_units(&self) -> u32 {
        let base_cost = compute_costs::BASE_TRANSACTION;
        let instruction_cost = self.instructions.len() as u32 * compute_costs::INSTRUCTION_BASE;
        let multisig_cost = self.signatures.len() as u32 * compute_costs::MULTISIG_VERIFICATION;
        let quantum_overhead = if self.config.mode().is_post_quantum() {
            compute_costs::QUANTUM_OVERHEAD
        } else {
            0
        };

        base_cost + instruction_cost + multisig_cost + quantum_overhead
    }

    /// Estimate transaction fee
    fn estimate_fee(&self) -> u64 {
        let base_fee = fee_constants::BASE_FEE;
        let signature_fee = self.signatures.len() as u64 * fee_constants::FEE_PER_SIGNATURE;
        let compute_unit_fee = self.estimate_compute_units() as u64 * fee_constants::FEE_PER_COMPUTE_UNIT;

        base_fee + signature_fee + compute_unit_fee
    }
}

/// Helper functions for multi-signature operations
pub mod multisig_utils {
    use super::*;

    /// Create a 2-of-3 multisig configuration
    pub fn create_2_of_3_config(
        config: &HybridConfig,
        pubkeys: [QuantumPublicKey; 3],
    ) -> TransactionResult<MultiSigBuilder> {
        let mut builder = MultiSigBuilder::new(config, 2, 3);
        for pubkey in pubkeys {
            builder = builder.add_signer_pubkey(pubkey)?;
        }
        Ok(builder)
    }

    /// Create a threshold multisig configuration
    pub fn create_threshold_config(
        config: &HybridConfig,
        threshold: u8,
        pubkeys: Vec<QuantumPublicKey>,
    ) -> TransactionResult<MultiSigBuilder> {
        if threshold == 0 || threshold > pubkeys.len() as u8 {
            return Err(TransactionError::multisig_failed(
                "Invalid threshold".to_string(),
            ));
        }

        let mut builder = MultiSigBuilder::new(config, threshold, pubkeys.len() as u8);
        builder = builder.add_signer_pubkeys(pubkeys)?;
        Ok(builder)
    }

    /// Validate multisig configuration
    pub fn validate_multisig_config(config: &MultiSigConfig) -> TransactionResult<()> {
        if config.threshold == 0 {
            return Err(TransactionError::multisig_failed(
                "Threshold cannot be zero".to_string(),
            ));
        }

        if config.threshold > config.total_signers {
            return Err(TransactionError::multisig_failed(
                "Threshold cannot exceed total signers".to_string(),
            ));
        }

        if config.total_signers > multisig_constants::MAX_SIGNERS as u8 {
            return Err(TransactionError::multisig_failed(format!(
                "Too many signers: {}, max is {}",
                config.total_signers,
                multisig_constants::MAX_SIGNERS
            )));
        }

        if config.signer_pubkeys.len() != config.total_signers as usize {
            return Err(TransactionError::multisig_failed(
                "Signer pubkey count mismatch".to_string(),
            ));
        }

        // Check for duplicate public keys
        let mut seen_pubkeys = HashSet::new();
        for pubkey in &config.signer_pubkeys {
            let key_hash = utils::format_bytes_hex(&pubkey.key_data);
            if !seen_pubkeys.insert(key_hash) {
                return Err(TransactionError::multisig_failed(
                    "Duplicate signer public key".to_string(),
                ));
            }
        }

        Ok(())
    }
}

// Convert SignatureAlgorithm to the appropriate type for HybridSignature
impl From<SignatureAlgorithm> for qf_hybrid::SignatureAlgorithm {
    fn from(alg: SignatureAlgorithm) -> Self {
        match alg {
            SignatureAlgorithm::Ed25519 => qf_hybrid::SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Dilithium2 => qf_hybrid::SignatureAlgorithm::Dilithium2,
            SignatureAlgorithm::Dilithium3 => qf_hybrid::SignatureAlgorithm::Dilithium3,
            SignatureAlgorithm::Dilithium5 => qf_hybrid::SignatureAlgorithm::Dilithium5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_hybrid::CryptoMode;

    #[test]
    fn test_multisig_builder_creation() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let builder = MultiSigBuilder::new(&config, 2, 3);
        
        assert_eq!(builder.threshold(), 2);
        assert_eq!(builder.total_signers(), 3);
        assert!(!builder.is_threshold_met());
    }

    #[test]
    fn test_multisig_state() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let builder = MultiSigBuilder::new(&config, 2, 3);
        
        match builder.get_state() {
            MultiSigState::Pending { collected, needed } => {
                assert_eq!(collected, 0);
                assert_eq!(needed, 2);
            }
            _ => panic!("Expected pending state"),
        }
    }

    #[test]
    fn test_authorized_signer() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let mut builder = MultiSigBuilder::new(&config, 2, 3);
        
        let pubkey = QuantumPublicKey {
            algorithm: SignatureAlgorithm::Ed25519,
            key_data: vec![0u8; 32],
            key_id: None,
        };
        
        builder = builder.add_signer_pubkey(pubkey.clone()).unwrap();
        assert!(builder.is_authorized_signer(&pubkey));
        
        let unauthorized_pubkey = QuantumPublicKey {
            algorithm: SignatureAlgorithm::Ed25519,
            key_data: vec![1u8; 32],
            key_id: None,
        };
        assert!(!builder.is_authorized_signer(&unauthorized_pubkey));
    }

    #[test]
    fn test_multisig_config_validation() {
        let config = MultiSigConfig {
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
            created_at: utils::generate_timestamp(),
        };
        
        assert!(multisig_utils::validate_multisig_config(&config).is_ok());
    }

    #[test]
    fn test_invalid_threshold() {
        let config = MultiSigConfig {
            threshold: 0,
            total_signers: 3,
            signer_pubkeys: vec![],
            timeout: 3600,
            created_at: utils::generate_timestamp(),
        };
        
        assert!(multisig_utils::validate_multisig_config(&config).is_err());
    }

    #[test]
    fn test_2_of_3_multisig() {
        let config = HybridConfig::new(CryptoMode::Classical);
        let pubkeys = [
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
        ];
        
        let builder = multisig_utils::create_2_of_3_config(&config, pubkeys).unwrap();
        assert_eq!(builder.threshold(), 2);
        assert_eq!(builder.total_signers(), 3);
    }
}
