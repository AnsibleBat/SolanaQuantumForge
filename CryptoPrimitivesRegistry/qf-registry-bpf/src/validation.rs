

use crate::{
    AlgoId, SecurityLevel, RegistryError, RegistryResult,
    state::{RegistryConfig, AlgorithmInfo},
    constants::limits,
};
use solana_program::{
    account_info::AccountInfo,
    pubkey::Pubkey,
    rent::Rent,
    sysvar::Sysvar,
};
use subtle::ConstantTimeEq;

pub fn validate_algorithm(
    registry_config: &RegistryConfig,
    algorithm_info: Option<&AlgorithmInfo>,
    algorithm_id: AlgoId,
    required_security_level: SecurityLevel,
) -> RegistryResult<()> {
    crate::check_compute_budget!(limits::TARGET_CU_VALIDATE);
    crate::check_stack_usage!();

    
    if !is_algorithm_enabled(registry_config, algorithm_id) {
        return Err(RegistryError::AlgorithmNotEnabled(algorithm_id.to_u8()));
    }

    
    if !validate_security_level(algorithm_id, required_security_level) {
        return Err(RegistryError::SecurityLevelTooLow(
            algorithm_id.security_level().to_u8(),
            required_security_level.to_u8(),
        ));
    }

    
    if !algorithm_id.security_level().meets_minimum(registry_config.min_security_level) {
        return Err(RegistryError::SecurityLevelTooLow(
            algorithm_id.security_level().to_u8(),
            registry_config.min_security_level.to_u8(),
        ));
    }

    
    if let Some(info) = algorithm_info {
        validate_algorithm_info_consistency(algorithm_id, info)?;
    }

    Ok(())
}


pub fn is_algorithm_enabled(registry_config: &RegistryConfig, algorithm_id: AlgoId) -> bool {
    registry_config.is_algorithm_enabled(algorithm_id)
}


pub fn validate_security_level(algorithm_id: AlgoId, required_level: SecurityLevel) -> bool {
    algorithm_id.security_level().meets_minimum(required_level)
}


fn validate_algorithm_info_consistency(
    algorithm_id: AlgoId,
    algorithm_info: &AlgorithmInfo,
) -> RegistryResult<()> {
    
    let algo_match = algorithm_info.algorithm_id.to_u8().ct_eq(&algorithm_id.to_u8());
    if !bool::from(algo_match) {
        return Err(RegistryError::AlgorithmTypeMismatch);
    }

    
    if algorithm_info.public_key_size != algorithm_id.public_key_size() {
        return Err(RegistryError::InvalidKeySize(
            algorithm_id.public_key_size(),
            algorithm_info.public_key_size,
        ));
    }

    if algorithm_info.private_key_size != algorithm_id.private_key_size() {
        return Err(RegistryError::InvalidKeySize(
            algorithm_id.private_key_size(),
            algorithm_info.private_key_size,
        ));
    }

    
    if algorithm_id.is_signature() {
        if algorithm_info.signature_size != algorithm_id.signature_size() {
            return Err(RegistryError::InvalidSignatureSize(
                algorithm_id.signature_size(),
                algorithm_info.signature_size,
            ));
        }
    }

    
    if algorithm_id.is_kem() {
        if algorithm_info.ciphertext_size != algorithm_id.ciphertext_size() {
            return Err(RegistryError::Custom(0x4001)); 
        }
    }

    Ok(())
}


pub fn validate_key_size(
    algorithm_id: AlgoId,
    key_data: &[u8],
    expected_size: u16,
    key_type: KeyType,
) -> RegistryResult<()> {
    let actual_size = key_data.len() as u16;
    
    
    let size_match = actual_size.ct_eq(&expected_size);
    if !bool::from(size_match) {
        return match key_type {
            KeyType::Public | KeyType::Private => {
                Err(RegistryError::InvalidKeySize(expected_size, actual_size))
            }
            KeyType::Signature => {
                Err(RegistryError::InvalidSignatureSize(expected_size, actual_size))
            }
        };
    }

    
    validate_key_format(algorithm_id, key_data, key_type)?;

    Ok(())
}


fn validate_key_format(
    algorithm_id: AlgoId,
    key_data: &[u8],
    key_type: KeyType,
) -> RegistryResult<()> {
    match algorithm_id {
        AlgoId::Ed25519 => validate_ed25519_key_format(key_data, key_type),
        AlgoId::Dilithium2 | AlgoId::Dilithium3 | AlgoId::Dilithium5 => {
            validate_dilithium_key_format(key_data, key_type)
        }
        AlgoId::Kyber512 | AlgoId::Kyber768 | AlgoId::Kyber1024 => {
            validate_kyber_key_format(key_data, key_type)
        }
        _ => Ok(()) 
    }
}


fn validate_ed25519_key_format(key_data: &[u8], key_type: KeyType) -> RegistryResult<()> {
    match key_type {
        KeyType::Public => {
            
            if key_data.len() != 32 {
                return Err(RegistryError::InvalidKeySize(32, key_data.len() as u16));
            }
        }
        KeyType::Private => {
            
            if key_data.len() != 32 {
                return Err(RegistryError::InvalidKeySize(32, key_data.len() as u16));
            }
        }
        KeyType::Signature => {
            
            if key_data.len() != 64 {
                return Err(RegistryError::InvalidSignatureSize(64, key_data.len() as u16));
            }
        }
    }
    Ok(())
}


fn validate_dilithium_key_format(_key_data: &[u8], _key_type: KeyType) -> RegistryResult<()> {
    
    
    Ok(())
}


fn validate_kyber_key_format(_key_data: &[u8], _key_type: KeyType) -> RegistryResult<()> {
    
    
    Ok(())
}


pub fn validate_account(
    account: &AccountInfo,
    expected_owner: &Pubkey,
    expected_size: Option<usize>,
) -> RegistryResult<()> {
    
    let owner_match = account.owner.as_ref().ct_eq(expected_owner.as_ref());
    if !bool::from(owner_match) {
        return Err(RegistryError::InvalidAccountOwner);
    }

    
    if let Some(size) = expected_size {
        if account.data_len() < size {
            return Err(RegistryError::AccountValidationFailed(1));
        }
    }

    
    let rent = Rent::get()?;
    if !rent.is_exempt(account.lamports(), account.data_len()) {
        return Err(RegistryError::AccountNotRentExempt);
    }

    Ok(())
}


pub fn validate_pda(
    account: &AccountInfo,
    seeds: &[&[u8]],
    program_id: &Pubkey,
) -> RegistryResult<u8> {
    let (expected_pubkey, bump) = Pubkey::find_program_address(seeds, program_id);
    
    
    let pda_match = account.key.as_ref().ct_eq(expected_pubkey.as_ref());
    if !bool::from(pda_match) {
        return Err(RegistryError::InvalidPDA);
    }
    
    Ok(bump)
}


pub fn validate_registry_config(config: &RegistryConfig) -> RegistryResult<()> {
    
    if config.version != crate::PROGRAM_VERSION {
        return Err(RegistryError::Custom(0x4002)); 
    }

    
    if config.algorithm_count > config.max_algorithms {
        return Err(RegistryError::RegistryFull(config.max_algorithms));
    }

    
    let actual_count = config.enabled_algorithms.count_ones() as u8;
    if actual_count != config.algorithm_count {
        return Err(RegistryError::Custom(0x4003)); 
    }

    
    if config.updated_at < config.created_at {
        return Err(RegistryError::Custom(0x4004)); 
    }

    Ok(())
}


pub fn validate_instruction_data(data: &[u8], min_size: usize, max_size: usize) -> RegistryResult<()> {
    if data.len() < min_size {
        return Err(RegistryError::InvalidInstructionData);
    }

    if data.len() > max_size {
        return Err(RegistryError::InvalidInstructionData);
    }

    Ok(())
}


pub fn validate_authority(
    authority_account: &AccountInfo,
    expected_authority: &Pubkey,
) -> RegistryResult<()> {
    
    if !authority_account.is_signer {
        return Err(RegistryError::Unauthorized);
    }

    
    let authority_match = authority_account.key.as_ref().ct_eq(expected_authority.as_ref());
    if !bool::from(authority_match) {
        return Err(RegistryError::Unauthorized);
    }

    Ok(())
}


pub fn validate_compute_budget(target_cu: u64) -> RegistryResult<()> {
    
    
    if target_cu > crate::TARGET_CU_USAGE * 2 {
        return Err(RegistryError::ComputeBudgetExceeded);
    }
    Ok(())
}


pub fn validate_stack_usage() -> RegistryResult<()> {
    
    
    #[cfg(debug_assertions)]
    {
        
        
    }
    Ok(())
}


#[derive(Debug, Clone, Copy, PartialEq)]
pub enum KeyType {
    
    Public,
    
    Private,
    
    Signature,
}


pub fn batch_validate_algorithms(
    registry_config: &RegistryConfig,
    validations: &[(AlgoId, SecurityLevel)],
) -> RegistryResult<()> {
    crate::check_compute_budget!(limits::TARGET_CU_VALIDATE * validations.len() as u64);

    for (algorithm_id, required_level) in validations {
        validate_algorithm(registry_config, None, *algorithm_id, *required_level)?;
    }

    Ok(())
}


pub fn log_validation_event(
    algorithm_id: AlgoId,
    operation: &str,
    success: bool,
    security_level: SecurityLevel,
) {
    solana_program::msg!(
        "AUDIT: {} {} for {} (Level {}): {}",
        operation,
        algorithm_id.name(),
        algorithm_id.to_u8(),
        security_level.to_u8(),
        if success { "SUCCESS" } else { "FAILED" }
    );
}


pub struct ValidationMetrics {
    
    pub validation_count: u32,
    
    pub avg_compute_units: u32,
    
    pub failure_count: u32,
}

impl ValidationMetrics {
    
    pub fn new() -> Self {
        Self {
            validation_count: 0,
            avg_compute_units: 0,
            failure_count: 0,
        }
    }

    
    pub fn update(&mut self, compute_units: u32, success: bool) {
        self.validation_count = self.validation_count.saturating_add(1);
        
        if !success {
            self.failure_count = self.failure_count.saturating_add(1);
        }

        
        if self.validation_count == 1 {
            self.avg_compute_units = compute_units;
        } else {
            self.avg_compute_units = (self.avg_compute_units + compute_units) / 2;
        }
    }

    
    pub fn success_rate(&self) -> f32 {
        if self.validation_count == 0 {
            0.0
        } else {
            (self.validation_count - self.failure_count) as f32 / self.validation_count as f32
        }
    }
}

impl Default for ValidationMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::RegistryConfig;

    #[test]
    fn test_algorithm_validation() {
        let authority = Pubkey::new_unique();
        let mut config = RegistryConfig::new(authority, SecurityLevel::Level1);
        config.enable_algorithm(AlgoId::Dilithium2).unwrap();

        
        assert!(validate_algorithm(
            &config,
            None,
            AlgoId::Dilithium2,
            SecurityLevel::Level1
        ).is_ok());

        
        assert!(validate_algorithm(
            &config,
            None,
            AlgoId::Dilithium2,
            SecurityLevel::Level5
        ).is_err());

        
        assert!(validate_algorithm(
            &config,
            None,
            AlgoId::Falcon512,
            SecurityLevel::Level1
        ).is_err());
    }

    #[test]
    fn test_security_level_validation() {
        assert!(validate_security_level(AlgoId::Dilithium2, SecurityLevel::Level1));
        assert!(validate_security_level(AlgoId::Dilithium2, SecurityLevel::Level2));
        assert!(!validate_security_level(AlgoId::Dilithium2, SecurityLevel::Level5));
    }

    #[test]
    fn test_key_size_validation() {
        let key_data = vec![0u8; 32];
        
        
        assert!(validate_key_size(
            AlgoId::Ed25519,
            &key_data,
            32,
            KeyType::Public
        ).is_ok());

        
        assert!(validate_key_size(
            AlgoId::Ed25519,
            &key_data,
            64,
            KeyType::Public
        ).is_err());
    }

    #[test]
    fn test_registry_config_validation() {
        let authority = Pubkey::new_unique();
        let config = RegistryConfig::new(authority, SecurityLevel::Level1);
        
        assert!(validate_registry_config(&config).is_ok());
    }

    #[test]
    fn test_batch_validation() {
        let authority = Pubkey::new_unique();
        let mut config = RegistryConfig::new(authority, SecurityLevel::Level1);
        config.enable_algorithm(AlgoId::Ed25519).unwrap();
        config.enable_algorithm(AlgoId::Dilithium2).unwrap();

        let validations = vec![
            (AlgoId::Ed25519, SecurityLevel::Level1),
            (AlgoId::Dilithium2, SecurityLevel::Level2),
        ];

        assert!(batch_validate_algorithms(&config, &validations).is_ok());
    }

    #[test]
    fn test_validation_metrics() {
        let mut metrics = ValidationMetrics::new();
        
        metrics.update(1000, true);
        metrics.update(800, false);
        metrics.update(1200, true);

        assert_eq!(metrics.validation_count, 3);
        assert_eq!(metrics.failure_count, 1);
        assert_eq!(metrics.success_rate(), 2.0 / 3.0);
        assert!(metrics.avg_compute_units > 0);
    }

    #[test]
    fn test_ed25519_key_format_validation() {
        let valid_key = vec![0u8; 32];
        let invalid_key = vec![0u8; 31];

        assert!(validate_ed25519_key_format(&valid_key, KeyType::Public).is_ok());
        assert!(validate_ed25519_key_format(&invalid_key, KeyType::Public).is_err());

        let valid_signature = vec![0u8; 64];
        let invalid_signature = vec![0u8; 63];

        assert!(validate_ed25519_key_format(&valid_signature, KeyType::Signature).is_ok());
        assert!(validate_ed25519_key_format(&invalid_signature, KeyType::Signature).is_err());
    }
}
