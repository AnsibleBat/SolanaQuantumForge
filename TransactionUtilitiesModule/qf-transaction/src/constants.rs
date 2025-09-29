//! Constants for quantum-safe transaction operations

/// Maximum transaction size in bytes (Solana limit)
pub const MAX_TRANSACTION_SIZE: usize = 1232;

/// Maximum compute units per transaction
pub const MAX_COMPUTE_UNITS: u32 = 1_400_000;

/// Target compute units for quantum-safe operations
pub const TARGET_QUANTUM_COMPUTE_UNITS: u32 = 1050;

/// Default compute units for classical operations
pub const DEFAULT_CLASSICAL_COMPUTE_UNITS: u32 = 1000;

/// Maximum number of signatures per transaction
pub const MAX_SIGNATURES_PER_TRANSACTION: usize = 16;

/// Maximum number of accounts per transaction
pub const MAX_ACCOUNTS_PER_TRANSACTION: usize = 64;

/// Maximum instruction data size
pub const MAX_INSTRUCTION_DATA_SIZE: usize = 1024;

/// Signature sizes for different algorithms
pub mod signature_sizes {
    /// Ed25519 signature size in bytes
    pub const ED25519: usize = 64;
    
    /// Dilithium2 signature size in bytes
    pub const DILITHIUM2: usize = 2420;
    
    /// Dilithium3 signature size in bytes
    pub const DILITHIUM3: usize = 3293;
    
    /// Dilithium5 signature size in bytes
    pub const DILITHIUM5: usize = 4595;
}

/// Public key sizes for different algorithms
pub mod pubkey_sizes {
    /// Ed25519 public key size in bytes
    pub const ED25519: usize = 32;
    
    /// Dilithium2 public key size in bytes
    pub const DILITHIUM2: usize = 1312;
    
    /// Dilithium3 public key size in bytes
    pub const DILITHIUM3: usize = 1952;
    
    /// Dilithium5 public key size in bytes
    pub const DILITHIUM5: usize = 2592;
    
    /// Kyber512 public key size in bytes
    pub const KYBER512: usize = 800;
    
    /// Kyber768 public key size in bytes
    pub const KYBER768: usize = 1184;
    
    /// Kyber1024 public key size in bytes
    pub const KYBER1024: usize = 1568;
}

/// Ciphertext sizes for key exchange algorithms
pub mod ciphertext_sizes {
    /// ECDH shared secret size in bytes
    pub const ECDH: usize = 32;
    
    /// Kyber512 ciphertext size in bytes
    pub const KYBER512: usize = 768;
    
    /// Kyber768 ciphertext size in bytes
    pub const KYBER768: usize = 1088;
    
    /// Kyber1024 ciphertext size in bytes
    pub const KYBER1024: usize = 1568;
}

/// Compute unit costs for different operations
pub mod compute_costs {
    /// Base transaction processing cost
    pub const BASE_TRANSACTION: u32 = 5000;
    
    /// Cost per signature verification
    pub const SIGNATURE_VERIFICATION: u32 = 1000;
    
    /// Cost per account access
    pub const ACCOUNT_ACCESS: u32 = 100;
    
    /// Cost per instruction
    pub const INSTRUCTION_BASE: u32 = 200;
    
    /// Additional cost for quantum operations
    pub const QUANTUM_OVERHEAD: u32 = 50;
    
    /// Cost for multisig verification
    pub const MULTISIG_VERIFICATION: u32 = 500;
    
    /// Cost for fee estimation
    pub const FEE_ESTIMATION: u32 = 100;
}

/// Fee calculation constants
pub mod fee_constants {
    /// Base fee in lamports
    pub const BASE_FEE: u64 = 5000;
    
    /// Fee per signature in lamports
    pub const FEE_PER_SIGNATURE: u64 = 5000;
    
    /// Fee per compute unit in lamports (micro-lamports)
    pub const FEE_PER_COMPUTE_UNIT: u64 = 1;
    
    /// Priority fee multiplier for high-throughput
    pub const HIGH_THROUGHPUT_MULTIPLIER: f64 = 1.5;
    
    /// Maximum priority fee in lamports
    pub const MAX_PRIORITY_FEE: u64 = 1_000_000;
}

/// Network and timing constants
pub mod network_constants {
    /// Default RPC timeout in seconds
    pub const DEFAULT_RPC_TIMEOUT: u64 = 30;
    
    /// Transaction confirmation timeout in seconds
    pub const CONFIRMATION_TIMEOUT: u64 = 60;
    
    /// Maximum retries for network operations
    pub const MAX_RETRIES: usize = 3;
    
    /// Retry delay in milliseconds
    pub const RETRY_DELAY_MS: u64 = 1000;
    
    /// Target TPS for high-throughput scenarios
    pub const TARGET_TPS: u32 = 1000;
    
    /// Batch size for high-throughput processing
    pub const BATCH_SIZE: usize = 100;
}

/// Security constants
pub mod security_constants {
    /// Minimum security level in bits
    pub const MIN_SECURITY_LEVEL: u8 = 128;
    
    /// Nonce size in bytes
    pub const NONCE_SIZE: usize = 32;
    
    /// Timestamp tolerance in seconds
    pub const TIMESTAMP_TOLERANCE: u64 = 300; // 5 minutes
    
    /// Maximum age for replay protection in seconds
    pub const MAX_TRANSACTION_AGE: u64 = 3600; // 1 hour
}

/// Multisig constants
pub mod multisig_constants {
    /// Maximum number of signers in a multisig
    pub const MAX_SIGNERS: usize = 16;
    
    /// Minimum threshold for multisig
    pub const MIN_THRESHOLD: usize = 1;
    
    /// Maximum threshold for multisig
    pub const MAX_THRESHOLD: usize = 16;
    
    /// Default multisig timeout in seconds
    pub const DEFAULT_MULTISIG_TIMEOUT: u64 = 3600; // 1 hour
}

/// Serialization format identifiers
pub mod format_ids {
    /// Borsh serialization format
    pub const BORSH: u8 = 0x00;
    
    /// JSON serialization format
    pub const JSON: u8 = 0x01;
    
    /// Binary format
    pub const BINARY: u8 = 0x02;
    
    /// Compressed format
    pub const COMPRESSED: u8 = 0x03;
}

/// Transaction type identifiers
pub mod transaction_types {
    /// Classical transaction
    pub const CLASSICAL: u8 = 0x00;
    
    /// Post-quantum transaction
    pub const POST_QUANTUM: u8 = 0x01;
    
    /// Hybrid transaction
    pub const HYBRID: u8 = 0x02;
    
    /// Multisig transaction
    pub const MULTISIG: u8 = 0x03;
}

/// Version constants
pub mod version_constants {
    /// Current transaction format version
    pub const CURRENT_VERSION: u8 = 1;
    
    /// Minimum supported version
    pub const MIN_SUPPORTED_VERSION: u8 = 1;
    
    /// Maximum supported version
    pub const MAX_SUPPORTED_VERSION: u8 = 1;
}

/// Helper functions for constants
impl signature_sizes {
    /// Get signature size for a given algorithm
    pub fn get_size(algorithm: &str) -> Option<usize> {
        match algorithm.to_lowercase().as_str() {
            "ed25519" => Some(Self::ED25519),
            "dilithium2" => Some(Self::DILITHIUM2),
            "dilithium3" => Some(Self::DILITHIUM3),
            "dilithium5" => Some(Self::DILITHIUM5),
            _ => None,
        }
    }
}

impl pubkey_sizes {
    /// Get public key size for a given algorithm
    pub fn get_size(algorithm: &str) -> Option<usize> {
        match algorithm.to_lowercase().as_str() {
            "ed25519" => Some(Self::ED25519),
            "dilithium2" => Some(Self::DILITHIUM2),
            "dilithium3" => Some(Self::DILITHIUM3),
            "dilithium5" => Some(Self::DILITHIUM5),
            "kyber512" => Some(Self::KYBER512),
            "kyber768" => Some(Self::KYBER768),
            "kyber1024" => Some(Self::KYBER1024),
            _ => None,
        }
    }
}

impl ciphertext_sizes {
    /// Get ciphertext size for a given algorithm
    pub fn get_size(algorithm: &str) -> Option<usize> {
        match algorithm.to_lowercase().as_str() {
            "ecdh" => Some(Self::ECDH),
            "kyber512" => Some(Self::KYBER512),
            "kyber768" => Some(Self::KYBER768),
            "kyber1024" => Some(Self::KYBER1024),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_sizes() {
        assert_eq!(signature_sizes::get_size("ed25519"), Some(64));
        assert_eq!(signature_sizes::get_size("dilithium2"), Some(2420));
        assert_eq!(signature_sizes::get_size("dilithium3"), Some(3293));
        assert_eq!(signature_sizes::get_size("invalid"), None);
    }

    #[test]
    fn test_pubkey_sizes() {
        assert_eq!(pubkey_sizes::get_size("ed25519"), Some(32));
        assert_eq!(pubkey_sizes::get_size("kyber768"), Some(1184));
        assert_eq!(pubkey_sizes::get_size("invalid"), None);
    }

    #[test]
    fn test_ciphertext_sizes() {
        assert_eq!(ciphertext_sizes::get_size("ecdh"), Some(32));
        assert_eq!(ciphertext_sizes::get_size("kyber768"), Some(1088));
        assert_eq!(ciphertext_sizes::get_size("invalid"), None);
    }

    #[test]
    fn test_constants_consistency() {
        assert!(MAX_TRANSACTION_SIZE > signature_sizes::ED25519);
        assert!(MAX_COMPUTE_UNITS > TARGET_QUANTUM_COMPUTE_UNITS);
        assert!(TARGET_QUANTUM_COMPUTE_UNITS > DEFAULT_CLASSICAL_COMPUTE_UNITS);
        assert!(multisig_constants::MAX_SIGNERS <= MAX_SIGNATURES_PER_TRANSACTION);
    }
}
