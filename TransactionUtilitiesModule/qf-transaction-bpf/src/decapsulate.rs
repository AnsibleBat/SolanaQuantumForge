use crate::{constants::*, errors::*};
use qf_hybrid_bpf::{decapsulate_hybrid_secret, HybridKexType};
use solana_program::{msg, program_error::ProgramError};

pub fn decapsulate_shared_secret(
    algorithm: u8,
    ciphertext: &[u8],
    secret_key: &[u8],
) -> Result<[u8; MAX_SHARED_SECRET_SIZE], ProgramError> {
    if ciphertext.is_empty() || secret_key.is_empty() {
        return Err(TransactionBpfError::InvalidInstructionData.into());
    }

    validate_ciphertext_size(algorithm, ciphertext.len())?;
    validate_secret_key_size(algorithm, secret_key.len())?;

    let hybrid_kex_type = match algorithm {
        KEY_EXCHANGE_ALGORITHM_ECDH => HybridKexType::ECDH,
        KEY_EXCHANGE_ALGORITHM_KYBER512 => HybridKexType::Kyber512,
        KEY_EXCHANGE_ALGORITHM_KYBER768 => HybridKexType::Kyber768,
        KEY_EXCHANGE_ALGORITHM_KYBER1024 => HybridKexType::Kyber1024,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    match decapsulate_hybrid_secret(hybrid_kex_type, ciphertext, secret_key) {
        Ok(shared_secret) => {
            let mut result = [0u8; MAX_SHARED_SECRET_SIZE];
            let secret_len = shared_secret.len().min(MAX_SHARED_SECRET_SIZE);
            result[..secret_len].copy_from_slice(&shared_secret[..secret_len]);
            Ok(result)
        }
        Err(error_code) => Err(map_hybrid_error(error_code).into()),
    }
}

pub fn batch_decapsulate_secrets(
    algorithms: &[u8],
    ciphertexts: &[[u8; MAX_CIPHERTEXT_SIZE]],
    ciphertext_lens: &[u16],
    secret_keys: &[[u8; MAX_SECRET_KEY_SIZE]],
    secret_key_lens: &[u16],
    count: u8,
) -> Result<([[u8; MAX_SHARED_SECRET_SIZE]; MAX_BATCH_SIZE], u8), ProgramError> {
    if count == 0 || count as usize > MAX_BATCH_SIZE {
        return Err(TransactionBpfError::InvalidInstructionData.into());
    }

    let mut results = [[0u8; MAX_SHARED_SECRET_SIZE]; MAX_BATCH_SIZE];
    let mut success_count = 0u8;

    for i in 0..count as usize {
        let algorithm = algorithms[i];
        let ciphertext = &ciphertexts[i][..ciphertext_lens[i] as usize];
        let secret_key = &secret_keys[i][..secret_key_lens[i] as usize];

        match decapsulate_shared_secret(algorithm, ciphertext, secret_key) {
            Ok(shared_secret) => {
                results[i] = shared_secret;
                success_count += 1;
            }
            Err(_) => continue,
        }
    }

    Ok((results, success_count))
}

pub fn verify_shared_secret_consistency(
    shared_secrets: &[[u8; MAX_SHARED_SECRET_SIZE]],
    count: u8,
) -> Result<bool, ProgramError> {
    if count < 2 {
        return Ok(true);
    }

    let reference_secret = &shared_secrets[0];

    for i in 1..count as usize {
        if shared_secrets[i] != *reference_secret {
            return Ok(false);
        }
    }

    Ok(true)
}

pub fn derive_key_from_shared_secret(
    shared_secret: &[u8; MAX_SHARED_SECRET_SIZE],
    context: &[u8],
    output_length: u8,
) -> Result<[u8; 64], ProgramError> {
    if output_length == 0 || output_length > 64 {
        return Err(TransactionBpfError::InvalidInstructionData.into());
    }

    let mut input = [0u8; 96];
    input[..32].copy_from_slice(shared_secret);
    
    let context_len = context.len().min(32);
    input[32..32 + context_len].copy_from_slice(&context[..context_len]);
    
    input[64] = output_length;

    let hash = solana_program::keccak::hashv(&[&input]);
    let mut result = [0u8; 64];
    result[..32].copy_from_slice(&hash.to_bytes());
    
    if output_length > 32 {
        let second_input = [&input[..], &[1u8]].concat();
        let second_hash = solana_program::keccak::hashv(&[&second_input]);
        result[32..].copy_from_slice(&second_hash.to_bytes());
    }

    Ok(result)
}

pub fn estimate_decapsulation_compute_units(
    algorithm: u8,
    batch_size: u8,
) -> u32 {
    let base_cu = match algorithm {
        KEY_EXCHANGE_ALGORITHM_ECDH => 500,
        KEY_EXCHANGE_ALGORITHM_KYBER512 => COMPUTE_UNITS_KYBER512_DECAPS,
        KEY_EXCHANGE_ALGORITHM_KYBER768 => COMPUTE_UNITS_KYBER768_DECAPS,
        KEY_EXCHANGE_ALGORITHM_KYBER1024 => COMPUTE_UNITS_KYBER1024_DECAPS,
        _ => 500,
    };

    let batch_overhead = if batch_size > 1 {
        COMPUTE_UNITS_BATCH_OVERHEAD * (batch_size as u32)
    } else {
        0
    };

    (base_cu * batch_size as u32) + batch_overhead
}

fn validate_ciphertext_size(algorithm: u8, size: usize) -> Result<(), ProgramError> {
    let expected_size = match algorithm {
        KEY_EXCHANGE_ALGORITHM_ECDH => 32,
        KEY_EXCHANGE_ALGORITHM_KYBER512 => 768,
        KEY_EXCHANGE_ALGORITHM_KYBER768 => 1088,
        KEY_EXCHANGE_ALGORITHM_KYBER1024 => 1568,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    if size != expected_size {
        msg!("Invalid ciphertext size: expected {}, got {}", expected_size, size);
        return Err(TransactionBpfError::DecapsulationFailed.into());
    }

    Ok(())
}

fn validate_secret_key_size(algorithm: u8, size: usize) -> Result<(), ProgramError> {
    let expected_size = match algorithm {
        KEY_EXCHANGE_ALGORITHM_ECDH => 32,
        KEY_EXCHANGE_ALGORITHM_KYBER512 => 1632,
        KEY_EXCHANGE_ALGORITHM_KYBER768 => 2400,
        KEY_EXCHANGE_ALGORITHM_KYBER1024 => 3168,
        _ => return Err(TransactionBpfError::InvalidAlgorithm.into()),
    };

    if size != expected_size {
        msg!("Invalid secret key size: expected {}, got {}", expected_size, size);
        return Err(TransactionBpfError::InvalidKey.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_ciphertext_size() {
        assert!(validate_ciphertext_size(KEY_EXCHANGE_ALGORITHM_ECDH, 32).is_ok());
        assert!(validate_ciphertext_size(KEY_EXCHANGE_ALGORITHM_ECDH, 31).is_err());
        assert!(validate_ciphertext_size(KEY_EXCHANGE_ALGORITHM_KYBER768, 1088).is_ok());
        assert!(validate_ciphertext_size(KEY_EXCHANGE_ALGORITHM_KYBER768, 1087).is_err());
    }

    #[test]
    fn test_validate_secret_key_size() {
        assert!(validate_secret_key_size(KEY_EXCHANGE_ALGORITHM_ECDH, 32).is_ok());
        assert!(validate_secret_key_size(KEY_EXCHANGE_ALGORITHM_ECDH, 31).is_err());
        assert!(validate_secret_key_size(KEY_EXCHANGE_ALGORITHM_KYBER512, 1632).is_ok());
        assert!(validate_secret_key_size(KEY_EXCHANGE_ALGORITHM_KYBER512, 1631).is_err());
    }

    #[test]
    fn test_compute_unit_estimation() {
        let ecdh_cu = estimate_decapsulation_compute_units(KEY_EXCHANGE_ALGORITHM_ECDH, 1);
        let kyber768_cu = estimate_decapsulation_compute_units(KEY_EXCHANGE_ALGORITHM_KYBER768, 1);
        
        assert_eq!(ecdh_cu, 500);
        assert_eq!(kyber768_cu, COMPUTE_UNITS_KYBER768_DECAPS);
        assert!(kyber768_cu > ecdh_cu);
    }

    #[test]
    fn test_shared_secret_consistency() {
        let mut secrets = [[0u8; MAX_SHARED_SECRET_SIZE]; MAX_BATCH_SIZE];
        secrets[0] = [1u8; MAX_SHARED_SECRET_SIZE];
        secrets[1] = [1u8; MAX_SHARED_SECRET_SIZE];
        secrets[2] = [2u8; MAX_SHARED_SECRET_SIZE];

        assert!(verify_shared_secret_consistency(&secrets, 2).unwrap());
        assert!(!verify_shared_secret_consistency(&secrets, 3).unwrap());
    }

    #[test]
    fn test_key_derivation() {
        let shared_secret = [42u8; MAX_SHARED_SECRET_SIZE];
        let context = b"test_context";
        
        let derived_key = derive_key_from_shared_secret(&shared_secret, context, 32).unwrap();
        assert_ne!(derived_key[..32], [0u8; 32]);
        
        let derived_key_64 = derive_key_from_shared_secret(&shared_secret, context, 64).unwrap();
        assert_ne!(derived_key_64, [0u8; 64]);
    }
}
