

#[cfg(feature = "anchor")]
use anchor_lang::prelude::*;

#[cfg(feature = "anchor")]
use crate::{
    AlgoId, SecurityLevel, RegistryError, RegistryResult,
    state::{RegistryConfig, AlgorithmInfo},
    validation::{validate_algorithm, is_algorithm_enabled},
};

#[cfg(feature = "anchor")]
declare_id!("QFReg1stryQuantumSafeA1gorithmsPubkey11111");


#[cfg(feature = "anchor")]
#[program]
pub mod qf_registry_anchor {
    use super::*;

    
    pub fn initialize(
        ctx: Context<Initialize>,
        min_security_level: u8,
        max_algorithms: u8,
    ) -> Result<()> {
        let registry_config = &mut ctx.accounts.registry_config;
        let authority = &ctx.accounts.authority;

        let security_level = SecurityLevel::from_u8(min_security_level)
            .ok_or(RegistryError::SecurityLevelTooLow(min_security_level, 1))?;

        
        registry_config.discriminator = RegistryConfig::DISCRIMINATOR;
        registry_config.version = crate::PROGRAM_VERSION;
        registry_config.authority = authority.key();
        registry_config.min_security_level = security_level;
        registry_config.max_algorithms = max_algorithms;
        registry_config.algorithm_count = 0;
        registry_config.enabled_algorithms = 0;
        registry_config.created_at = Clock::get()?.unix_timestamp;
        registry_config.updated_at = Clock::get()?.unix_timestamp;
        registry_config.flags = crate::state::RegistryFlags::default();
        registry_config.reserved = [0; 32];

        msg!(
            "Registry initialized with authority: {}, min_security_level: {}",
            authority.key(),
            min_security_level
        );

        Ok(())
    }

    
    pub fn add_algorithm(
        ctx: Context<AddAlgorithm>,
        algorithm_id: u8,
    ) -> Result<()> {
        let registry_config = &mut ctx.accounts.registry_config;
        let algorithm_info = &mut ctx.accounts.algorithm_info;

        let algo_id = AlgoId::from_u8(algorithm_id)
            .ok_or(RegistryError::InvalidAlgorithmId(algorithm_id))?;

        
        if registry_config.algorithm_count >= registry_config.max_algorithms {
            return Err(RegistryError::RegistryFull(registry_config.max_algorithms).into());
        }

        
        algorithm_info.discriminator = AlgorithmInfo::DISCRIMINATOR;
        algorithm_info.algorithm_id = algo_id;
        algorithm_info.security_level = algo_id.security_level();
        algorithm_info.public_key_size = algo_id.public_key_size();
        algorithm_info.private_key_size = algo_id.private_key_size();
        algorithm_info.signature_size = algo_id.signature_size();
        algorithm_info.ciphertext_size = algo_id.ciphertext_size();
        algorithm_info.shared_secret_size = if algo_id.is_kem() { 32 } else { 0 };
        algorithm_info.flags = crate::state::AlgorithmFlags::from_algorithm(algo_id);
        algorithm_info.usage_stats = crate::state::UsageStats::new();
        algorithm_info.reserved = [0; 16];

        
        registry_config.enable_algorithm(algo_id)
            .map_err(|e| Error::from(ProgramError::from(e)))?;

        msg!(
            "Algorithm added: {} ({})",
            algo_id.name(),
            algorithm_id
        );

        Ok(())
    }

    
    pub fn validate_algorithm_usage(
        ctx: Context<ValidateAlgorithm>,
        algorithm_id: u8,
        required_security_level: u8,
    ) -> Result<()> {
        let registry_config = &ctx.accounts.registry_config;
        let algorithm_info = &mut ctx.accounts.algorithm_info;

        let algo_id = AlgoId::from_u8(algorithm_id)
            .ok_or(RegistryError::InvalidAlgorithmId(algorithm_id))?;

        let security_level = SecurityLevel::from_u8(required_security_level)
            .ok_or(RegistryError::SecurityLevelTooLow(required_security_level, 1))?;

        
        validate_algorithm(
            registry_config,
            Some(algorithm_info),
            algo_id,
            security_level,
        ).map_err(|e| Error::from(ProgramError::from(e)))?;

        
        algorithm_info.update_usage();

        msg!(
            "Algorithm validation successful: {} (Level {})",
            algo_id.name(),
            required_security_level
        );

        Ok(())
    }

    
    pub fn query_algorithm(
        ctx: Context<QueryAlgorithm>,
        algorithm_id: u8,
    ) -> Result<()> {
        let registry_config = &ctx.accounts.registry_config;
        let algorithm_info = &ctx.accounts.algorithm_info;

        let algo_id = AlgoId::from_u8(algorithm_id)
            .ok_or(RegistryError::InvalidAlgorithmId(algorithm_id))?;

        
        if !is_algorithm_enabled(registry_config, algo_id) {
            return Err(RegistryError::AlgorithmNotEnabled(algorithm_id).into());
        }

        msg!(
            "Algorithm Info: {} - Security Level: {}, Post-Quantum: {}, Usage Count: {}",
            algo_id.name(),
            algo_id.security_level().to_u8(),
            algo_id.is_post_quantum(),
            algorithm_info.usage_stats.usage_count
        );

        Ok(())
    }

    
    pub fn update_config(
        ctx: Context<UpdateConfig>,
        new_min_security_level: Option<u8>,
        new_max_algorithms: Option<u8>,
    ) -> Result<()> {
        let registry_config = &mut ctx.accounts.registry_config;

        if let Some(level) = new_min_security_level {
            let security_level = SecurityLevel::from_u8(level)
                .ok_or(RegistryError::SecurityLevelTooLow(level, 1))?;
            registry_config.update_min_security_level(security_level);
        }

        if let Some(max) = new_max_algorithms {
            if max < registry_config.algorithm_count {
                return Err(RegistryError::Custom(0x6001).into()); 
            }
            registry_config.max_algorithms = max;
        }

        msg!("Registry configuration updated");

        Ok(())
    }
}


#[cfg(feature = "anchor")]
#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = RegistryConfig::SIZE,
        seeds = [crate::constants::seeds::REGISTRY_CONFIG],
        bump
    )]
    pub registry_config: Account<'info, RegistryConfig>,
    
    #[account(mut)]
    pub authority: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}


#[cfg(feature = "anchor")]
#[derive(Accounts)]
#[instruction(algorithm_id: u8)]
pub struct AddAlgorithm<'info> {
    #[account(
        mut,
        seeds = [crate::constants::seeds::REGISTRY_CONFIG],
        bump,
        has_one = authority
    )]
    pub registry_config: Account<'info, RegistryConfig>,
    
    #[account(
        init,
        payer = authority,
        space = AlgorithmInfo::SIZE,
        seeds = [crate::constants::seeds::ALGORITHM_INFO, &[algorithm_id]],
        bump
    )]
    pub algorithm_info: Account<'info, AlgorithmInfo>,
    
    #[account(mut)]
    pub authority: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}


#[cfg(feature = "anchor")]
#[derive(Accounts)]
#[instruction(algorithm_id: u8)]
pub struct ValidateAlgorithm<'info> {
    #[account(
        seeds = [crate::constants::seeds::REGISTRY_CONFIG],
        bump
    )]
    pub registry_config: Account<'info, RegistryConfig>,
    
    #[account(
        mut,
        seeds = [crate::constants::seeds::ALGORITHM_INFO, &[algorithm_id]],
        bump
    )]
    pub algorithm_info: Account<'info, AlgorithmInfo>,
}


#[cfg(feature = "anchor")]
#[derive(Accounts)]
#[instruction(algorithm_id: u8)]
pub struct QueryAlgorithm<'info> {
    #[account(
        seeds = [crate::constants::seeds::REGISTRY_CONFIG],
        bump
    )]
    pub registry_config: Account<'info, RegistryConfig>,
    
    #[account(
        seeds = [crate::constants::seeds::ALGORITHM_INFO, &[algorithm_id]],
        bump
    )]
    pub algorithm_info: Account<'info, AlgorithmInfo>,
}


#[cfg(feature = "anchor")]
#[derive(Accounts)]
pub struct UpdateConfig<'info> {
    #[account(
        mut,
        seeds = [crate::constants::seeds::REGISTRY_CONFIG],
        bump,
        has_one = authority
    )]
    pub registry_config: Account<'info, RegistryConfig>,
    
    pub authority: Signer<'info>,
}


#[cfg(feature = "anchor")]
impl From<RegistryError> for Error<RegistryErrorCode> {
    fn from(error: RegistryError) -> Self {
        let code = match error {
            RegistryError::InvalidAlgorithmId(_) => RegistryErrorCode::InvalidAlgorithmId,
            RegistryError::AlgorithmNotEnabled(_) => RegistryErrorCode::AlgorithmNotEnabled,
            RegistryError::SecurityLevelTooLow(_, _) => RegistryErrorCode::SecurityLevelTooLow,
            RegistryError::RegistryNotInitialized => RegistryErrorCode::RegistryNotInitialized,
            RegistryError::Unauthorized => RegistryErrorCode::Unauthorized,
            RegistryError::RegistryFull(_) => RegistryErrorCode::RegistryFull,
            _ => RegistryErrorCode::Unknown,
        };
        
        Error::from(code)
    }
}


#[cfg(feature = "anchor")]
#[error_code]
pub enum RegistryErrorCode {
    #[msg("Invalid algorithm ID")]
    InvalidAlgorithmId,
    #[msg("Algorithm not enabled")]
    AlgorithmNotEnabled,
    #[msg("Security level too low")]
    SecurityLevelTooLow,
    #[msg("Registry not initialized")]
    RegistryNotInitialized,
    #[msg("Unauthorized operation")]
    Unauthorized,
    #[msg("Registry is full")]
    RegistryFull,
    #[msg("Unknown error")]
    Unknown,
}


#[cfg(feature = "anchor")]
pub mod macros {
    
    #[macro_export]
    macro_rules! validate_quantum_safe {
        ($registry:expr, $algo_id:expr, $security_level:expr) => {
            if !$crate::validation::is_algorithm_enabled($registry, $algo_id) {
                return Err($crate::anchor::RegistryErrorCode::AlgorithmNotEnabled.into());
            }
            
            if !$crate::validation::validate_security_level($algo_id, $security_level) {
                return Err($crate::anchor::RegistryErrorCode::SecurityLevelTooLow.into());
            }
        };
    }

    
    #[macro_export]
    macro_rules! require_post_quantum {
        ($algo_id:expr) => {
            if !$algo_id.is_post_quantum() {
                return Err($crate::anchor::RegistryErrorCode::SecurityLevelTooLow.into());
            }
        };
    }

    
    #[macro_export]
    macro_rules! validate_key_size {
        ($key_data:expr, $expected_size:expr) => {
            if $key_data.len() != $expected_size as usize {
                return Err($crate::anchor::RegistryErrorCode::InvalidAlgorithmId.into());
            }
        };
    }
}


#[cfg(feature = "anchor")]
pub mod helpers {
    use super::*;

    
    pub fn get_registry_config_pda(program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[crate::constants::seeds::REGISTRY_CONFIG],
            program_id,
        )
    }

    
    pub fn get_algorithm_info_pda(program_id: &Pubkey, algorithm_id: AlgoId) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[crate::constants::seeds::ALGORITHM_INFO, &[algorithm_id.to_u8()]],
            program_id,
        )
    }

    
    pub fn create_initialize_instruction(
        program_id: &Pubkey,
        authority: &Pubkey,
        min_security_level: SecurityLevel,
        max_algorithms: u8,
    ) -> Result<Instruction> {
        let (registry_config_pda, _) = get_registry_config_pda(program_id);

        let accounts = qf_registry_anchor::accounts::Initialize {
            registry_config: registry_config_pda,
            authority: *authority,
            system_program: solana_program::system_program::id(),
        };

        let instruction = Instruction {
            program_id: *program_id,
            accounts: accounts.to_account_metas(None),
            data: qf_registry_anchor::instruction::Initialize {
                min_security_level: min_security_level.to_u8(),
                max_algorithms,
            }.data(),
        };

        Ok(instruction)
    }

    
    pub fn create_add_algorithm_instruction(
        program_id: &Pubkey,
        authority: &Pubkey,
        algorithm_id: AlgoId,
    ) -> Result<Instruction> {
        let (registry_config_pda, _) = get_registry_config_pda(program_id);
        let (algorithm_info_pda, _) = get_algorithm_info_pda(program_id, algorithm_id);

        let accounts = qf_registry_anchor::accounts::AddAlgorithm {
            registry_config: registry_config_pda,
            algorithm_info: algorithm_info_pda,
            authority: *authority,
            system_program: solana_program::system_program::id(),
        };

        let instruction = Instruction {
            program_id: *program_id,
            accounts: accounts.to_account_metas(None),
            data: qf_registry_anchor::instruction::AddAlgorithm {
                algorithm_id: algorithm_id.to_u8(),
            }.data(),
        };

        Ok(instruction)
    }

    
    pub fn create_validate_algorithm_instruction(
        program_id: &Pubkey,
        algorithm_id: AlgoId,
        required_security_level: SecurityLevel,
    ) -> Result<Instruction> {
        let (registry_config_pda, _) = get_registry_config_pda(program_id);
        let (algorithm_info_pda, _) = get_algorithm_info_pda(program_id, algorithm_id);

        let accounts = qf_registry_anchor::accounts::ValidateAlgorithm {
            registry_config: registry_config_pda,
            algorithm_info: algorithm_info_pda,
        };

        let instruction = Instruction {
            program_id: *program_id,
            accounts: accounts.to_account_metas(None),
            data: qf_registry_anchor::instruction::ValidateAlgorithmUsage {
                algorithm_id: algorithm_id.to_u8(),
                required_security_level: required_security_level.to_u8(),
            }.data(),
        };

        Ok(instruction)
    }
}

#[cfg(all(test, feature = "anchor"))]
mod tests {
    use super::*;

    #[test]
    fn test_pda_derivation() {
        let program_id = Pubkey::new_unique();
        let (pda, bump) = helpers::get_registry_config_pda(&program_id);
        
        assert_ne!(pda, Pubkey::default());
        assert!(bump <= 255);
    }

    #[test]
    fn test_algorithm_pda() {
        let program_id = Pubkey::new_unique();
        let (pda, bump) = helpers::get_algorithm_info_pda(&program_id, AlgoId::Dilithium2);
        
        assert_ne!(pda, Pubkey::default());
        assert!(bump <= 255);
    }

    #[test]
    fn test_error_conversion() {
        let registry_error = RegistryError::InvalidAlgorithmId(42);
        let anchor_error: Error<RegistryErrorCode> = registry_error.into();
        
        
        assert!(matches!(anchor_error, Error::AnchorError(_)));
    }
}
