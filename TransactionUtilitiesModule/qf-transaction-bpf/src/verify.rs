use crate::{constants::*, errors::*};
use qf_hybrid_bpf::{verify_hybrid_signature, HybridSignatureType};
use solana_program::{msg, program_error::ProgramError};

pub fn verify_quantum_signature(
    signature_algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
) -> Result<bool, ProgramError> {
    if signature.is_empty() || public_key.is_empty() {
        return Err(TransactionBpfError::InvalidInstructionData.into());
    }

    validate_signature_size(signature_algorithm, signature.len())?;
    validate_public_key_size(signature_algorithm, public_key.len())?;

    let hybrid_sig_type = match signature_algorithm {
        SIGNATURE_ALGORITHM_ED25519 => HybridSignatureType::Ed25519,
        SIGNATURE_ALGORITHM_DILITHIUM2 => HybridSignatureType::Dilithium2,
        SIGNATURE_ALGORITHM_DILITHIUM3 => HybridSignatureType::Dilithium3,
        SIGNATURE_ALGORITHM_DILITHIUM5 => HybridSignatureType::Dilithium5,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    match verify_hybrid_signature(hybrid_sig_type, signature, public_key, message_hash) {
        Ok(is_valid) => Ok(is_valid),
        Err(error_code) => Err(map_hybrid_error(error_code).into()),
    }
}

pub fn verify_quantum_signature_with_context(
    signature_algorithm: u8,
    signature: &[u8],
    public_key: &[u8],
    message_hash: &[u8; 32],
    context: &[u8],
) -> Result<bool, ProgramError> {
    let mut extended_message = [0u8; 64];
    extended_message[..32].copy_from_slice(message_hash);
    
    let context_len = context.len().min(32);
    extended_message[32..32 + context_len].copy_from_slice(&context[..context_len]);

    let mut hasher = solana_program::keccak::hashv(&[&extended_message]);
    let final_hash: [u8; 32] = hasher.to_bytes()[..32].try_into().unwrap();

    verify_quantum_signature(signature_algorithm, signature, public_key, &final_hash)
}

pub fn batch_verify_quantum_signatures(
    signatures: &[[u8; MAX_SIGNATURE_SIZE]],
    signature_lens: &[u16],
    public_keys: &[[u8; MAX_PUBKEY_SIZE]],
    public_key_lens: &[u16],
    message_hashes: &[[u8; 32]],
    algorithms: &[u8],
    count: u8,
) -> Result<u8, ProgramError> {
    if count == 0 || count as usize > MAX_BATCH_SIZE {
        return Err(TransactionBpfError::InvalidInstructionData.into());
    }

    let mut valid_count = 0u8;

    for i in 0..count as usize {
        let signature = &signatures[i][..signature_lens[i] as usize];
        let public_key = &public_keys[i][..public_key_lens[i] as usize];
        let message_hash = &message_hashes[i];
        let algorithm = algorithms[i];

        match verify_quantum_signature(algorithm, signature, public_key, message_hash) {
            Ok(true) => valid_count += 1,
            Ok(false) => continue,
            Err(_) => continue,
        }
    }

    Ok(valid_count)
}

pub fn verify_multisig_threshold(
    signatures: &[[u8; MAX_SIGNATURE_SIZE]],
    signature_lens: &[u16],
    public_keys: &[[u8; MAX_PUBKEY_SIZE]],
    public_key_lens: &[u16],
    message_hash: &[u8; 32],
    algorithms: &[u8],
    signature_count: u8,
    threshold: u8,
) -> Result<bool, ProgramError> {
    if threshold == 0 || signature_count < threshold {
        return Err(TransactionBpfError::InsufficientSignatures.into());
    }

    let mut valid_signatures = 0u8;
    let mut seen_pubkeys = [false; MAX_MULTISIG_SIGNERS];

    for i in 0..signature_count as usize {
        if seen_pubkeys[i] {
            continue;
        }

        let signature = &signatures[i][..signature_lens[i] as usize];
        let public_key = &public_keys[i][..public_key_lens[i] as usize];
        let algorithm = algorithms[i];

        for j in (i + 1)..signature_count as usize {
            let other_public_key = &public_keys[j][..public_key_lens[j] as usize];
            if public_key == other_public_key {
                seen_pubkeys[j] = true;
            }
        }

        match verify_quantum_signature(algorithm, signature, public_key, message_hash) {
            Ok(true) => {
                valid_signatures += 1;
                if valid_signatures >= threshold {
                    return Ok(true);
                }
            }
            Ok(false) => continue,
            Err(_) => continue,
        }
    }

    Ok(valid_signatures >= threshold)
}

pub fn verify_hybrid_multisig(
    classical_signatures: &[[u8; 64]],
    classical_pubkeys: &[[u8; 32]],
    classical_count: u8,
    quantum_signatures: &[[u8; MAX_SIGNATURE_SIZE]],
    quantum_signature_lens: &[u16],
    quantum_pubkeys: &[[u8; MAX_PUBKEY_SIZE]],
    quantum_pubkey_lens: &[u16],
    quantum_algorithms: &[u8],
    quantum_count: u8,
    message_hash: &[u8; 32],
    threshold: u8,
) -> Result<bool, ProgramError> {
    let mut valid_signatures = 0u8;

    for i in 0..classical_count as usize {
        match verify_quantum_signature(
            SIGNATURE_ALGORITHM_ED25519,
            &classical_signatures[i],
            &classical_pubkeys[i],
            message_hash,
        ) {
            Ok(true) => valid_signatures += 1,
            _ => continue,
        }
    }

    for i in 0..quantum_count as usize {
        let signature = &quantum_signatures[i][..quantum_signature_lens[i] as usize];
        let public_key = &quantum_pubkeys[i][..quantum_pubkey_lens[i] as usize];
        let algorithm = quantum_algorithms[i];

        match verify_quantum_signature(algorithm, signature, public_key, message_hash) {
            Ok(true) => valid_signatures += 1,
            _ => continue,
        }
    }

    Ok(valid_signatures >= threshold)
}

pub fn estimate_verification_compute_units(
    signature_algorithm: u8,
    batch_size: u8,
    is_multisig: bool,
) -> u32 {
    let base_cu = match signature_algorithm {
        SIGNATURE_ALGORITHM_ED25519 => COMPUTE_UNITS_ED25519_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM2 => COMPUTE_UNITS_DILITHIUM2_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM3 => COMPUTE_UNITS_DILITHIUM3_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM5 => COMPUTE_UNITS_DILITHIUM5_VERIFY,
        _ => COMPUTE_UNITS_ED25519_VERIFY,
    };

    let batch_overhead = if batch_size > 1 {
        COMPUTE_UNITS_BATCH_OVERHEAD * (batch_size as u32)
    } else {
        0
    };

    let multisig_overhead = if is_multisig { 100 } else { 0 };

    (base_cu * batch_size as u32) + batch_overhead + multisig_overhead
}

fn validate_signature_size(algorithm: u8, size: usize) -> Result<(), ProgramError> {
    let expected_size = match algorithm {
        SIGNATURE_ALGORITHM_ED25519 => 64,
        SIGNATURE_ALGORITHM_DILITHIUM2 => 2420,
        SIGNATURE_ALGORITHM_DILITHIUM3 => 3293,
        SIGNATURE_ALGORITHM_DILITHIUM5 => 4595,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    if size != expected_size {
        msg!("Invalid signature size: expected {}, got {}", expected_size, size);
        return Err(TransactionBpfError::InvalidSignature.into());
    }

    Ok(())
}

fn validate_public_key_size(algorithm: u8, size: usize) -> Result<(), ProgramError> {
    let expected_size = match algorithm {
        SIGNATURE_ALGORITHM_ED25519 => 32,
        SIGNATURE_ALGORITHM_DILITHIUM2 => 1312,
        SIGNATURE_ALGORITHM_DILITHIUM3 => 1952,
        SIGNATURE_ALGORITHM_DILITHIUM5 => 2592,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    if size != expected_size {
        msg!("Invalid public key size: expected {}, got {}", expected_size, size);
        return Err(TransactionBpfError::InvalidKey.into());
    }

    Ok(())
}

pub fn verify_transaction_age(created_at: u64, max_age_seconds: u64) -> Result<(), ProgramError> {
    let current_time = solana_program::clock::Clock::get()?.unix_timestamp as u64;
    
    if current_time > created_at && (current_time - created_at) > max_age_seconds {
        return Err(TransactionBpfError::TransactionExpired.into());
    }

    Ok(())
}

pub fn verify_nonce_uniqueness(
    nonce: &[u8; 32],
    seen_nonces: &[[u8; 32]],
    nonce_count: u8,
) -> Result<(), ProgramError> {
    for i in 0..nonce_count as usize {
        if &seen_nonces[i] == nonce {
            return Err(TransactionBpfError::ReplayAttack.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_signature_size() {
        assert!(validate_signature_size(SIGNATURE_ALGORITHM_ED25519, 64).is_ok());
        assert!(validate_signature_size(SIGNATURE_ALGORITHM_ED25519, 63).is_err());
        assert!(validate_signature_size(SIGNATURE_ALGORITHM_DILITHIUM2, 2420).is_ok());
        assert!(validate_signature_size(SIGNATURE_ALGORITHM_DILITHIUM2, 2419).is_err());
    }

    #[test]
    fn test_validate_public_key_size() {
        assert!(validate_public_key_size(SIGNATURE_ALGORITHM_ED25519, 32).is_ok());
        assert!(validate_public_key_size(SIGNATURE_ALGORITHM_ED25519, 31).is_err());
        assert!(validate_public_key_size(SIGNATURE_ALGORITHM_DILITHIUM3, 1952).is_ok());
        assert!(validate_public_key_size(SIGNATURE_ALGORITHM_DILITHIUM3, 1951).is_err());
    }

    #[test]
    fn test_compute_unit_estimation() {
        let ed25519_cu = estimate_verification_compute_units(SIGNATURE_ALGORITHM_ED25519, 1, false);
        let dilithium3_cu = estimate_verification_compute_units(SIGNATURE_ALGORITHM_DILITHIUM3, 1, false);
        let multisig_cu = estimate_verification_compute_units(SIGNATURE_ALGORITHM_ED25519, 1, true);
        
        assert_eq!(ed25519_cu, COMPUTE_UNITS_ED25519_VERIFY);
        assert_eq!(dilithium3_cu, COMPUTE_UNITS_DILITHIUM3_VERIFY);
        assert_eq!(multisig_cu, COMPUTE_UNITS_ED25519_VERIFY + 100);
    }

    #[test]
    fn test_batch_compute_estimation() {
        let single_cu = estimate_verification_compute_units(SIGNATURE_ALGORITHM_ED25519, 1, false);
        let batch_cu = estimate_verification_compute_units(SIGNATURE_ALGORITHM_ED25519, 5, false);
        
        assert!(batch_cu > single_cu * 5);
        assert_eq!(batch_cu, (single_cu * 5) + (COMPUTE_UNITS_BATCH_OVERHEAD * 5));
    }
}
