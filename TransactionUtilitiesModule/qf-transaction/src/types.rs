//! Type definitions for quantum-safe transactions

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use solana_sdk::{
    hash::Hash,
    instruction::Instruction,
    message::Message,
    pubkey::Pubkey,
    signature::Signature,
    transaction::Transaction,
};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::*;
use crate::errors::TransactionResult;

/// Quantum-safe transaction wrapper
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct QuantumTransaction {
    /// The underlying Solana transaction
    pub transaction: Transaction,
    /// Quantum-safe signatures
    pub quantum_signatures: Vec<QuantumSignature>,
    /// Transaction metadata
    pub metadata: TransactionMetadata,
    /// Version for compatibility
    pub version: u8,
}

/// Quantum-safe signature data
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct QuantumSignature {
    /// The signature algorithm used
    pub algorithm: SignatureAlgorithm,
    /// The signature bytes
    pub signature: Vec<u8>,
    /// The public key that created this signature
    pub public_key: Vec<u8>,
    /// Optional message hash for verification
    pub message_hash: Option<[u8; 32]>,
    /// Signature creation timestamp
    pub timestamp: u64,
}

/// Supported signature algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Classical Ed25519
    Ed25519,
    /// Post-quantum Dilithium2
    Dilithium2,
    /// Post-quantum Dilithium3
    Dilithium3,
    /// Post-quantum Dilithium5
    Dilithium5,
}

/// Key exchange algorithm types
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum KeyExchangeAlgorithm {
    /// Classical ECDH
    ECDH,
    /// Post-quantum Kyber512
    Kyber512,
    /// Post-quantum Kyber768
    Kyber768,
    /// Post-quantum Kyber1024
    Kyber1024,
}

/// Transaction metadata
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct TransactionMetadata {
    /// Crypto mode used
    pub crypto_mode: qf_hybrid::CryptoMode,
    /// Estimated compute units
    pub estimated_compute_units: u32,
    /// Estimated fee in lamports
    pub estimated_fee: u64,
    /// Transaction creation timestamp
    pub created_at: u64,
    /// Optional nonce for replay protection
    pub nonce: Option<[u8; 32]>,
    /// Custom metadata fields
    pub custom_fields: HashMap<String, String>,
}

/// Multi-signature configuration
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct MultiSigConfig {
    /// Required number of signatures
    pub threshold: u8,
    /// Total number of possible signers
    pub total_signers: u8,
    /// Public keys of all signers
    pub signer_pubkeys: Vec<QuantumPublicKey>,
    /// Timeout for collecting signatures (seconds)
    pub timeout: u64,
    /// Creation timestamp
    pub created_at: u64,
}

/// Quantum-safe public key
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct QuantumPublicKey {
    /// The algorithm used
    pub algorithm: SignatureAlgorithm,
    /// The public key bytes
    pub key_data: Vec<u8>,
    /// Optional key identifier
    pub key_id: Option<String>,
}

/// Quantum-safe private key (zeroized on drop)
#[derive(Debug, Clone, ZeroizeOnDrop)]
pub struct QuantumPrivateKey {
    /// The algorithm used
    pub algorithm: SignatureAlgorithm,
    /// The private key bytes (zeroized on drop)
    pub key_data: Vec<u8>,
    /// Optional key identifier
    pub key_id: Option<String>,
}

/// Key exchange data
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct KeyExchangeData {
    /// The algorithm used
    pub algorithm: KeyExchangeAlgorithm,
    /// The ciphertext or shared secret
    pub data: Vec<u8>,
    /// Optional associated data
    pub associated_data: Option<Vec<u8>>,
}

/// Fee estimation data
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct FeeEstimate {
    /// Base fee in lamports
    pub base_fee: u64,
    /// Fee per signature in lamports
    pub signature_fee: u64,
    /// Compute unit fee in lamports
    pub compute_unit_fee: u64,
    /// Priority fee in lamports
    pub priority_fee: u64,
    /// Total estimated fee in lamports
    pub total_fee: u64,
    /// Confidence level (0-100)
    pub confidence: u8,
    /// Estimation timestamp
    pub estimated_at: u64,
}

/// Transaction building configuration
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionConfig {
    /// Crypto mode to use
    pub crypto_mode: qf_hybrid::CryptoMode,
    /// Maximum compute units to use
    pub max_compute_units: u32,
    /// Priority fee multiplier
    pub priority_fee_multiplier: f64,
    /// Enable replay protection
    pub enable_replay_protection: bool,
    /// Custom nonce (if not using replay protection)
    pub custom_nonce: Option<[u8; 32]>,
    /// Transaction timeout in seconds
    pub timeout: u64,
}

/// Batch transaction data
#[derive(Debug, Clone, PartialEq)]
pub struct BatchTransaction {
    /// Individual transactions in the batch
    pub transactions: Vec<QuantumTransaction>,
    /// Batch metadata
    pub batch_metadata: BatchMetadata,
}

/// Batch processing metadata
#[derive(Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct BatchMetadata {
    /// Batch identifier
    pub batch_id: String,
    /// Total number of transactions
    pub transaction_count: usize,
    /// Total estimated compute units
    pub total_compute_units: u32,
    /// Total estimated fee
    pub total_fee: u64,
    /// Batch creation timestamp
    pub created_at: u64,
    /// Processing priority
    pub priority: BatchPriority,
}

/// Batch processing priority
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum BatchPriority {
    /// Low priority (best effort)
    Low,
    /// Normal priority
    Normal,
    /// High priority (faster processing)
    High,
    /// Critical priority (immediate processing)
    Critical,
}

/// Verification result
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    /// Whether the verification passed
    pub is_valid: bool,
    /// Verification details
    pub details: VerificationDetails,
    /// Verification timestamp
    pub verified_at: u64,
}

/// Detailed verification information
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationDetails {
    /// Signatures verified
    pub signatures_verified: usize,
    /// Signatures failed
    pub signatures_failed: usize,
    /// Compute units used for verification
    pub compute_units_used: u32,
    /// Verification errors
    pub errors: Vec<String>,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

impl SignatureAlgorithm {
    /// Get the signature size for this algorithm
    pub fn signature_size(&self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => signature_sizes::ED25519,
            SignatureAlgorithm::Dilithium2 => signature_sizes::DILITHIUM2,
            SignatureAlgorithm::Dilithium3 => signature_sizes::DILITHIUM3,
            SignatureAlgorithm::Dilithium5 => signature_sizes::DILITHIUM5,
        }
    }

    /// Get the public key size for this algorithm
    pub fn pubkey_size(&self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => pubkey_sizes::ED25519,
            SignatureAlgorithm::Dilithium2 => pubkey_sizes::DILITHIUM2,
            SignatureAlgorithm::Dilithium3 => pubkey_sizes::DILITHIUM3,
            SignatureAlgorithm::Dilithium5 => pubkey_sizes::DILITHIUM5,
        }
    }

    /// Check if this is a post-quantum algorithm
    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            SignatureAlgorithm::Dilithium2
                | SignatureAlgorithm::Dilithium3
                | SignatureAlgorithm::Dilithium5
        )
    }

    /// Get security level in bits
    pub fn security_level(&self) -> u8 {
        match self {
            SignatureAlgorithm::Ed25519 => 128,
            SignatureAlgorithm::Dilithium2 => 128,
            SignatureAlgorithm::Dilithium3 => 192,
            SignatureAlgorithm::Dilithium5 => 256,
        }
    }
}

impl KeyExchangeAlgorithm {
    /// Get the ciphertext size for this algorithm
    pub fn ciphertext_size(&self) -> usize {
        match self {
            KeyExchangeAlgorithm::ECDH => ciphertext_sizes::ECDH,
            KeyExchangeAlgorithm::Kyber512 => ciphertext_sizes::KYBER512,
            KeyExchangeAlgorithm::Kyber768 => ciphertext_sizes::KYBER768,
            KeyExchangeAlgorithm::Kyber1024 => ciphertext_sizes::KYBER1024,
        }
    }

    /// Get the public key size for this algorithm
    pub fn pubkey_size(&self) -> usize {
        match self {
            KeyExchangeAlgorithm::ECDH => 32, // X25519 public key
            KeyExchangeAlgorithm::Kyber512 => pubkey_sizes::KYBER512,
            KeyExchangeAlgorithm::Kyber768 => pubkey_sizes::KYBER768,
            KeyExchangeAlgorithm::Kyber1024 => pubkey_sizes::KYBER1024,
        }
    }

    /// Check if this is a post-quantum algorithm
    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            KeyExchangeAlgorithm::Kyber512
                | KeyExchangeAlgorithm::Kyber768
                | KeyExchangeAlgorithm::Kyber1024
        )
    }

    /// Get security level in bits
    pub fn security_level(&self) -> u8 {
        match self {
            KeyExchangeAlgorithm::ECDH => 128,
            KeyExchangeAlgorithm::Kyber512 => 128,
            KeyExchangeAlgorithm::Kyber768 => 192,
            KeyExchangeAlgorithm::Kyber1024 => 256,
        }
    }
}

impl Default for TransactionConfig {
    fn default() -> Self {
        Self {
            crypto_mode: qf_hybrid::CryptoMode::Classical,
            max_compute_units: MAX_COMPUTE_UNITS,
            priority_fee_multiplier: 1.0,
            enable_replay_protection: true,
            custom_nonce: None,
            timeout: network_constants::DEFAULT_RPC_TIMEOUT,
        }
    }
}

impl Default for TransactionMetadata {
    fn default() -> Self {
        Self {
            crypto_mode: qf_hybrid::CryptoMode::Classical,
            estimated_compute_units: 0,
            estimated_fee: 0,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            nonce: None,
            custom_fields: HashMap::new(),
        }
    }
}

impl QuantumTransaction {
    /// Create a new quantum transaction
    pub fn new(transaction: Transaction, crypto_mode: qf_hybrid::CryptoMode) -> Self {
        Self {
            transaction,
            quantum_signatures: Vec::new(),
            metadata: TransactionMetadata {
                crypto_mode,
                ..Default::default()
            },
            version: version_constants::CURRENT_VERSION,
        }
    }

    /// Add a quantum signature
    pub fn add_signature(&mut self, signature: QuantumSignature) {
        self.quantum_signatures.push(signature);
    }

    /// Get total size in bytes
    pub fn size(&self) -> usize {
        bincode::serialize(self).map(|data| data.len()).unwrap_or(0)
    }

    /// Check if transaction exceeds size limits
    pub fn exceeds_size_limit(&self) -> bool {
        self.size() > MAX_TRANSACTION_SIZE
    }

    /// Estimate compute units needed
    pub fn estimate_compute_units(&self) -> u32 {
        let base_cost = compute_costs::BASE_TRANSACTION;
        let signature_cost = self.quantum_signatures.len() as u32 * compute_costs::SIGNATURE_VERIFICATION;
        let instruction_cost = self.transaction.message.instructions.len() as u32 * compute_costs::INSTRUCTION_BASE;
        
        base_cost + signature_cost + instruction_cost
    }
}

impl QuantumSignature {
    /// Create a new quantum signature
    pub fn new(
        algorithm: SignatureAlgorithm,
        signature: Vec<u8>,
        public_key: Vec<u8>,
    ) -> TransactionResult<Self> {
        // Validate signature size
        if signature.len() != algorithm.signature_size() {
            return Err(crate::errors::TransactionError::invalid_signature(
                format!(
                    "Invalid signature size: expected {}, got {}",
                    algorithm.signature_size(),
                    signature.len()
                ),
            ));
        }

        // Validate public key size
        if public_key.len() != algorithm.pubkey_size() {
            return Err(crate::errors::TransactionError::invalid_key(format!(
                "Invalid public key size: expected {}, got {}",
                algorithm.pubkey_size(),
                public_key.len()
            )));
        }

        Ok(Self {
            algorithm,
            signature,
            public_key,
            message_hash: None,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        })
    }

    /// Set message hash for verification
    pub fn with_message_hash(mut self, hash: [u8; 32]) -> Self {
        self.message_hash = Some(hash);
        self
    }

    /// Check if signature is expired
    pub fn is_expired(&self, max_age_seconds: u64) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        now - self.timestamp > max_age_seconds
    }
}

// Implement Zeroize for sensitive data
impl Zeroize for QuantumPrivateKey {
    fn zeroize(&mut self) {
        self.key_data.zeroize();
        if let Some(ref mut key_id) = self.key_id {
            key_id.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_algorithm_properties() {
        assert_eq!(SignatureAlgorithm::Ed25519.signature_size(), 64);
        assert_eq!(SignatureAlgorithm::Ed25519.pubkey_size(), 32);
        assert!(!SignatureAlgorithm::Ed25519.is_post_quantum());
        assert_eq!(SignatureAlgorithm::Ed25519.security_level(), 128);

        assert!(SignatureAlgorithm::Dilithium3.is_post_quantum());
        assert_eq!(SignatureAlgorithm::Dilithium3.security_level(), 192);
    }

    #[test]
    fn test_key_exchange_algorithm_properties() {
        assert_eq!(KeyExchangeAlgorithm::ECDH.ciphertext_size(), 32);
        assert!(!KeyExchangeAlgorithm::ECDH.is_post_quantum());
        
        assert!(KeyExchangeAlgorithm::Kyber768.is_post_quantum());
        assert_eq!(KeyExchangeAlgorithm::Kyber768.security_level(), 192);
    }

    #[test]
    fn test_quantum_signature_creation() {
        let signature = vec![0u8; 64];
        let public_key = vec![0u8; 32];
        
        let quantum_sig = QuantumSignature::new(
            SignatureAlgorithm::Ed25519,
            signature,
            public_key,
        ).unwrap();
        
        assert_eq!(quantum_sig.algorithm, SignatureAlgorithm::Ed25519);
        assert!(!quantum_sig.is_expired(3600));
    }

    #[test]
    fn test_quantum_signature_invalid_size() {
        let signature = vec![0u8; 32]; // Wrong size for Ed25519
        let public_key = vec![0u8; 32];
        
        let result = QuantumSignature::new(
            SignatureAlgorithm::Ed25519,
            signature,
            public_key,
        );
        
        assert!(result.is_err());
    }

    #[test]
    fn test_transaction_config_default() {
        let config = TransactionConfig::default();
        assert_eq!(config.crypto_mode, qf_hybrid::CryptoMode::Classical);
        assert_eq!(config.max_compute_units, MAX_COMPUTE_UNITS);
        assert!(config.enable_replay_protection);
    }
}
