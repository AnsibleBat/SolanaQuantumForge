//! Utility functions for quantum-safe transactions

use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
};
use qf_hybrid::{HybridKeyPair, HybridSignature};
use sha2::{Digest, Sha256};
use solana_sdk::{
    hash::Hash,
    message::Message,
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Generate a cryptographically secure nonce
pub fn generate_nonce() -> [u8; 32] {
    use rand::RngCore;
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Generate a timestamp in seconds since Unix epoch
pub fn generate_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Hash a transaction message for signing
pub fn hash_transaction_message(message: &Message) -> TransactionResult<[u8; 32]> {
    let serialized = bincode::serialize(message)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    Ok(hasher.finalize().into())
}

/// Convert hybrid keypair to Solana keypair (for classical operations)
pub fn hybrid_to_solana_keypair(hybrid_keypair: &HybridKeyPair) -> TransactionResult<Keypair> {
    // Extract Ed25519 keypair from hybrid keypair
    let ed25519_bytes = hybrid_keypair.get_classical_keypair()
        .map_err(|e| TransactionError::invalid_key(e.to_string()))?;
    
    Keypair::from_bytes(&ed25519_bytes)
        .map_err(|e| TransactionError::invalid_key(e.to_string()))
}

/// Convert Solana keypair to hybrid keypair
pub fn solana_to_hybrid_keypair(keypair: &dyn Signer) -> TransactionResult<HybridKeyPair> {
    // This is a simplified conversion - in practice, you'd need to handle
    // the conversion based on the actual hybrid keypair structure
    let pubkey_bytes = keypair.pubkey().to_bytes();
    
    // For now, create a classical hybrid keypair
    HybridKeyPair::from_classical_keypair(&pubkey_bytes)
        .map_err(|e| TransactionError::invalid_key(e.to_string()))
}

/// Convert hybrid signature to quantum signature
pub fn hybrid_to_quantum_signature(hybrid_sig: &HybridSignature) -> TransactionResult<QuantumSignature> {
    let (algorithm, signature_bytes, pubkey_bytes) = match hybrid_sig.mode() {
        qf_hybrid::CryptoMode::Classical => {
            let sig_data = hybrid_sig.get_classical_signature()
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))?;
            let pubkey_data = hybrid_sig.get_classical_pubkey()
                .map_err(|e| TransactionError::invalid_key(e.to_string()))?;
            (SignatureAlgorithm::Ed25519, sig_data, pubkey_data)
        }
        qf_hybrid::CryptoMode::PostQuantum => {
            let sig_data = hybrid_sig.get_post_quantum_signature()
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))?;
            let pubkey_data = hybrid_sig.get_post_quantum_pubkey()
                .map_err(|e| TransactionError::invalid_key(e.to_string()))?;
            // Default to Dilithium3 for post-quantum
            (SignatureAlgorithm::Dilithium3, sig_data, pubkey_data)
        }
        qf_hybrid::CryptoMode::Hybrid => {
            // For hybrid mode, prefer post-quantum signature
            let sig_data = hybrid_sig.get_post_quantum_signature()
                .map_err(|e| TransactionError::invalid_signature(e.to_string()))?;
            let pubkey_data = hybrid_sig.get_post_quantum_pubkey()
                .map_err(|e| TransactionError::invalid_key(e.to_string()))?;
            (SignatureAlgorithm::Dilithium3, sig_data, pubkey_data)
        }
    };

    QuantumSignature::new(algorithm, signature_bytes, pubkey_bytes)
}

/// Validate transaction size against Solana limits
pub fn validate_transaction_size(transaction: &QuantumTransaction) -> TransactionResult<()> {
    let size = transaction.size();
    if size > MAX_TRANSACTION_SIZE {
        return Err(TransactionError::TransactionTooLarge {
            size,
            limit: MAX_TRANSACTION_SIZE,
        });
    }
    Ok(())
}

/// Validate compute units against limits
pub fn validate_compute_units(compute_units: u32) -> TransactionResult<()> {
    if compute_units > MAX_COMPUTE_UNITS {
        return Err(TransactionError::ComputeUnitLimitExceeded {
            used: compute_units,
            limit: MAX_COMPUTE_UNITS,
        });
    }
    Ok(())
}

/// Check if a signature is expired
pub fn is_signature_expired(signature: &QuantumSignature, max_age_seconds: u64) -> bool {
    signature.is_expired(max_age_seconds)
}

/// Validate signature algorithm compatibility
pub fn validate_signature_algorithm(
    algorithm: SignatureAlgorithm,
    crypto_mode: qf_hybrid::CryptoMode,
) -> TransactionResult<()> {
    match (algorithm, crypto_mode) {
        (SignatureAlgorithm::Ed25519, qf_hybrid::CryptoMode::Classical) => Ok(()),
        (SignatureAlgorithm::Ed25519, qf_hybrid::CryptoMode::Hybrid) => Ok(()),
        (SignatureAlgorithm::Dilithium2 | SignatureAlgorithm::Dilithium3 | SignatureAlgorithm::Dilithium5, 
         qf_hybrid::CryptoMode::PostQuantum) => Ok(()),
        (SignatureAlgorithm::Dilithium2 | SignatureAlgorithm::Dilithium3 | SignatureAlgorithm::Dilithium5, 
         qf_hybrid::CryptoMode::Hybrid) => Ok(()),
        _ => Err(TransactionError::InvalidCryptoMode {
            mode: format!("{:?}", crypto_mode),
            operation: format!("signature with {:?}", algorithm),
        }),
    }
}

/// Create a system transfer instruction with quantum safety
pub fn create_quantum_transfer_instruction(
    from: &Pubkey,
    to: &Pubkey,
    lamports: u64,
    crypto_mode: qf_hybrid::CryptoMode,
) -> TransactionResult<solana_sdk::instruction::Instruction> {
    let base_instruction = solana_sdk::system_instruction::transfer(from, to, lamports);
    
    // Add quantum-safe metadata to instruction data if needed
    if crypto_mode.is_post_quantum() {
        let mut quantum_data = base_instruction.data;
        quantum_data.extend_from_slice(&[transaction_types::POST_QUANTUM]);
        quantum_data.extend_from_slice(&generate_nonce());
        
        Ok(solana_sdk::instruction::Instruction {
            program_id: base_instruction.program_id,
            accounts: base_instruction.accounts,
            data: quantum_data,
        })
    } else {
        Ok(base_instruction)
    }
}

/// Estimate transaction priority fee based on network conditions
pub fn estimate_priority_fee(
    base_fee: u64,
    network_congestion: f64, // 0.0 to 1.0
    urgency: BatchPriority,
) -> u64 {
    let congestion_multiplier = 1.0 + network_congestion;
    let urgency_multiplier = match urgency {
        BatchPriority::Low => 0.5,
        BatchPriority::Normal => 1.0,
        BatchPriority::High => 2.0,
        BatchPriority::Critical => 5.0,
    };
    
    let priority_fee = (base_fee as f64 * congestion_multiplier * urgency_multiplier) as u64;
    priority_fee.min(fee_constants::MAX_PRIORITY_FEE)
}

/// Compress transaction data for storage or transmission
pub fn compress_transaction_data(data: &[u8]) -> TransactionResult<Vec<u8>> {
    use std::io::Write;
    
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    encoder.finish()
        .map_err(|e| TransactionError::serialization_error(e.to_string()))
}

/// Decompress transaction data
pub fn decompress_transaction_data(compressed_data: &[u8]) -> TransactionResult<Vec<u8>> {
    use std::io::Read;
    
    let mut decoder = flate2::read::GzDecoder::new(compressed_data);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    Ok(decompressed)
}

/// Generate a unique transaction ID
pub fn generate_transaction_id() -> String {
    use rand::Rng;
    
    let mut rng = rand::thread_rng();
    let random_bytes: [u8; 16] = rng.gen();
    let timestamp = generate_timestamp();
    
    format!("qtx_{}_{}", timestamp, hex::encode(random_bytes))
}

/// Validate public key format and size
pub fn validate_public_key(pubkey: &[u8], algorithm: SignatureAlgorithm) -> TransactionResult<()> {
    let expected_size = algorithm.pubkey_size();
    if pubkey.len() != expected_size {
        return Err(TransactionError::invalid_key(format!(
            "Invalid public key size for {:?}: expected {}, got {}",
            algorithm,
            expected_size,
            pubkey.len()
        )));
    }
    Ok(())
}

/// Validate signature format and size
pub fn validate_signature(signature: &[u8], algorithm: SignatureAlgorithm) -> TransactionResult<()> {
    let expected_size = algorithm.signature_size();
    if signature.len() != expected_size {
        return Err(TransactionError::invalid_signature(format!(
            "Invalid signature size for {:?}: expected {}, got {}",
            algorithm,
            expected_size,
            signature.len()
        )));
    }
    Ok(())
}

/// Create a deterministic nonce from input data
pub fn create_deterministic_nonce(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.update(b"quantum_safe_nonce");
    hasher.finalize().into()
}

/// Check for potential replay attacks
pub fn check_replay_protection(
    transaction: &QuantumTransaction,
    seen_nonces: &std::collections::HashSet<[u8; 32]>,
) -> TransactionResult<()> {
    if let Some(nonce) = transaction.metadata.nonce {
        if seen_nonces.contains(&nonce) {
            return Err(TransactionError::replay_attack(
                "Transaction nonce already seen".to_string(),
            ));
        }
    }
    
    // Check timestamp for freshness
    let now = generate_timestamp();
    let max_age = security_constants::MAX_TRANSACTION_AGE;
    
    if now - transaction.metadata.created_at > max_age {
        return Err(TransactionError::replay_attack(
            "Transaction too old".to_string(),
        ));
    }
    
    Ok(())
}

/// Format bytes as hexadecimal string
pub fn format_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Parse hexadecimal string to bytes
pub fn parse_hex_bytes(hex_str: &str) -> TransactionResult<Vec<u8>> {
    hex::decode(hex_str.trim_start_matches("0x"))
        .map_err(|e| TransactionError::serialization_error(e.to_string()))
}

/// Securely compare two byte arrays in constant time
pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    
    if a.len() != b.len() {
        return false;
    }
    
    a.ct_eq(b).into()
}

/// Zero out sensitive data
pub fn secure_zero(data: &mut [u8]) {
    data.zeroize();
}

/// Calculate transaction hash for identification
pub fn calculate_transaction_hash(transaction: &QuantumTransaction) -> TransactionResult<[u8; 32]> {
    let serialized = borsh::to_vec(transaction)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    Ok(hasher.finalize().into())
}

/// Estimate network confirmation time based on fee
pub fn estimate_confirmation_time(fee: u64, network_congestion: f64) -> u64 {
    let base_time = 30; // seconds
    let congestion_factor = (1.0 + network_congestion * 2.0) as u64;
    let fee_factor = if fee > fee_constants::BASE_FEE * 2 { 1 } else { 2 };
    
    base_time * congestion_factor * fee_factor
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_nonce() {
        let nonce1 = generate_nonce();
        let nonce2 = generate_nonce();
        assert_ne!(nonce1, nonce2);
        assert_eq!(nonce1.len(), 32);
    }

    #[test]
    fn test_generate_timestamp() {
        let ts1 = generate_timestamp();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let ts2 = generate_timestamp();
        assert!(ts2 >= ts1);
    }

    #[test]
    fn test_validate_signature_algorithm() {
        assert!(validate_signature_algorithm(
            SignatureAlgorithm::Ed25519,
            qf_hybrid::CryptoMode::Classical
        ).is_ok());
        
        assert!(validate_signature_algorithm(
            SignatureAlgorithm::Dilithium3,
            qf_hybrid::CryptoMode::PostQuantum
        ).is_ok());
        
        assert!(validate_signature_algorithm(
            SignatureAlgorithm::Dilithium3,
            qf_hybrid::CryptoMode::Classical
        ).is_err());
    }

    #[test]
    fn test_validate_public_key() {
        let valid_ed25519_key = vec![0u8; 32];
        assert!(validate_public_key(&valid_ed25519_key, SignatureAlgorithm::Ed25519).is_ok());
        
        let invalid_key = vec![0u8; 16];
        assert!(validate_public_key(&invalid_key, SignatureAlgorithm::Ed25519).is_err());
    }

    #[test]
    fn test_validate_signature() {
        let valid_ed25519_sig = vec![0u8; 64];
        assert!(validate_signature(&valid_ed25519_sig, SignatureAlgorithm::Ed25519).is_ok());
        
        let invalid_sig = vec![0u8; 32];
        assert!(validate_signature(&invalid_sig, SignatureAlgorithm::Ed25519).is_err());
    }

    #[test]
    fn test_create_deterministic_nonce() {
        let input = b"test input";
        let nonce1 = create_deterministic_nonce(input);
        let nonce2 = create_deterministic_nonce(input);
        assert_eq!(nonce1, nonce2);
        
        let nonce3 = create_deterministic_nonce(b"different input");
        assert_ne!(nonce1, nonce3);
    }

    #[test]
    fn test_estimate_priority_fee() {
        let base_fee = 5000;
        let low_priority = estimate_priority_fee(base_fee, 0.5, BatchPriority::Low);
        let high_priority = estimate_priority_fee(base_fee, 0.5, BatchPriority::High);
        
        assert!(high_priority > low_priority);
        assert!(high_priority <= fee_constants::MAX_PRIORITY_FEE);
    }

    #[test]
    fn test_generate_transaction_id() {
        let id1 = generate_transaction_id();
        let id2 = generate_transaction_id();
        
        assert_ne!(id1, id2);
        assert!(id1.starts_with("qtx_"));
        assert!(id2.starts_with("qtx_"));
    }

    #[test]
    fn test_format_parse_hex() {
        let bytes = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex_str = format_bytes_hex(&bytes);
        let parsed_bytes = parse_hex_bytes(&hex_str).unwrap();
        
        assert_eq!(bytes, parsed_bytes);
        assert_eq!(hex_str, "0123456789abcdef");
    }

    #[test]
    fn test_secure_compare() {
        let a = b"hello world";
        let b = b"hello world";
        let c = b"hello there";
        
        assert!(secure_compare(a, b));
        assert!(!secure_compare(a, c));
        assert!(!secure_compare(a, &b[..5])); // Different lengths
    }

    #[test]
    fn test_estimate_confirmation_time() {
        let low_fee_time = estimate_confirmation_time(5000, 0.0);
        let high_fee_time = estimate_confirmation_time(15000, 0.0);
        let congested_time = estimate_confirmation_time(5000, 1.0);
        
        assert!(high_fee_time <= low_fee_time);
        assert!(congested_time > low_fee_time);
    }
}
