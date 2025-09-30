

use crate::{
    AlgoId, SecurityLevel, RegistryError, RegistryResult,
    constants::{limits, seeds},
    errors::utils,
    instructions::*,
    state::{RegistryConfig, AlgorithmInfo, RegistryState},
    validation::*,
    registry_try, check_compute_budget, check_stack_usage,
};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    msg,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    sysvar::Sysvar,
};


pub struct RegistryProcessor;

impl RegistryProcessor {
    
    pub fn process(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        instruction_data: &[u8],
    ) -> ProgramResult {
        check_compute_budget!(crate::TARGET_CU_USAGE);
        check_stack_usage!();

        
        validate_instruction_data(
            instruction_data,
            1, 
            limits::MAX_INSTRUCTION_DATA_SIZE,
        )?;

        
        let instruction = RegistryInstruction::try_from_slice(instruction_data)?;

        
        msg!("Processing instruction: {:?}", instruction.discriminator());

        
        match instruction {
            RegistryInstruction::Initialize(data) => {
                Self::process_initialize(program_id, accounts, data)
            }
            RegistryInstruction::UpdateConfig(data) => {
                Self::process_update_config(program_id, accounts, data)
            }
            RegistryInstruction::AddAlgorithm(data) => {
                Self::process_add_algorithm(program_id, accounts, data)
            }
            RegistryInstruction::RemoveAlgorithm(data) => {
                Self::process_remove_algorithm(program_id, accounts, data)
            }
            RegistryInstruction::ValidateAlgorithm(data) => {
                Self::process_validate_algorithm(program_id, accounts, data)
            }
            RegistryInstruction::QueryAlgorithm(data) => {
                Self::process_query_algorithm(program_id, accounts, data)
            }
            RegistryInstruction::UpdateUsageStats(data) => {
                Self::process_update_usage_stats(program_id, accounts, data)
            }
            RegistryInstruction::EmergencyPause(data) => {
                Self::process_emergency_pause(program_id, accounts, data)
            }
        }
    }

    
    fn process_initialize(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: InitializeRegistry,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_INITIALIZE);
        
        
        data.validate()?;

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let authority_account = next_account_info(accounts_iter)?;
        let _system_program = next_account_info(accounts_iter)?;
        let _rent_sysvar = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;
        
        if !authority_account.is_signer {
            return Err(RegistryError::Unauthorized.into());
        }

        
        let bump = validate_pda(
            registry_config_account,
            &[seeds::REGISTRY_CONFIG],
            program_id,
        )?;

        
        if !registry_config_account.data_is_empty() {
            let data = registry_config_account.try_borrow_data()?;
            if data.len() >= 8 {
                let discriminator: [u8; 8] = data[0..8].try_into().unwrap();
                if discriminator == RegistryConfig::DISCRIMINATOR {
                    return Err(RegistryError::RegistryAlreadyInitialized.into());
                }
            }
        }

        
        RegistryState::initialize_config(
            registry_config_account,
            *authority_account.key,
            data.min_security_level,
        )?;

        
        if data.flags != 0 {
            let mut config = RegistryState::load_config(registry_config_account)?;
            config.flags.value = data.flags;
            config.max_algorithms = data.max_algorithms;
            RegistryState::save_config(registry_config_account, &config)?;
        }

        msg!(
            "Registry initialized: authority={}, min_security_level={}, max_algorithms={}",
            authority_account.key,
            data.min_security_level.to_u8(),
            data.max_algorithms
        );

        log_validation_event(
            AlgoId::Ed25519, 
            "INITIALIZE",
            true,
            data.min_security_level,
        );

        Ok(())
    }

    
    fn process_update_config(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: UpdateRegistry,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_UPDATE);

        if !data.has_updates() {
            return Err(RegistryError::InvalidInstructionData.into());
        }

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let authority_account = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;

        
        let mut config = RegistryState::load_config(registry_config_account)?;

        
        validate_authority(authority_account, &config.authority)?;

        
        if let Some(new_authority) = data.new_authority {
            config.update_authority(new_authority);
            msg!("Authority updated to: {}", new_authority);
        }

        if let Some(new_level) = data.new_min_security_level {
            config.update_min_security_level(new_level);
            msg!("Minimum security level updated to: {}", new_level.to_u8());
        }

        if let Some(new_max) = data.new_max_algorithms {
            if new_max < config.algorithm_count {
                return Err(RegistryError::Custom(0x5001).into()); 
            }
            config.max_algorithms = new_max;
            msg!("Maximum algorithms updated to: {}", new_max);
        }

        if let Some(flag_updates) = data.flag_updates {
            config.flags.value = flag_updates.apply(config.flags.value);
            msg!("Registry flags updated");
        }

        
        RegistryState::save_config(registry_config_account, &config)?;

        log_validation_event(
            AlgoId::Ed25519, 
            "UPDATE_CONFIG",
            true,
            config.min_security_level,
        );

        Ok(())
    }

    
    fn process_add_algorithm(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: AddAlgorithm,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_UPDATE);
        
        
        data.validate()?;

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let algorithm_info_account = next_account_info(accounts_iter)?;
        let authority_account = next_account_info(accounts_iter)?;
        let system_program = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;

        
        let mut config = RegistryState::load_config(registry_config_account)?;

        
        validate_authority(authority_account, &config.authority)?;

        
        if config.algorithm_count >= config.max_algorithms {
            return Err(RegistryError::RegistryFull(config.max_algorithms).into());
        }

        
        let algo_id_bytes = [data.algorithm_id.to_u8()];
        let bump = validate_pda(
            algorithm_info_account,
            &[seeds::ALGORITHM_INFO, &algo_id_bytes],
            program_id,
        )?;

        
        if algorithm_info_account.data_is_empty() {
            let rent = Rent::get()?;
            let space = AlgorithmInfo::SIZE;
            let lamports = rent.minimum_balance(space);

            let create_account_ix = system_instruction::create_account(
                authority_account.key,
                algorithm_info_account.key,
                lamports,
                space as u64,
                program_id,
            );

            invoke_signed(
                &create_account_ix,
                &[
                    authority_account.clone(),
                    algorithm_info_account.clone(),
                    system_program.clone(),
                ],
                &[&[seeds::ALGORITHM_INFO, &algo_id_bytes, &[bump]]],
            )?;
        }

        
        RegistryState::initialize_algorithm_info(algorithm_info_account, data.algorithm_id)?;

        
        config.enable_algorithm(data.algorithm_id)?;
        RegistryState::save_config(registry_config_account, &config)?;

        msg!(
            "Algorithm added: {} ({})",
            data.algorithm_id.name(),
            data.algorithm_id.to_u8()
        );

        log_validation_event(
            data.algorithm_id,
            "ADD_ALGORITHM",
            true,
            data.algorithm_id.security_level(),
        );

        Ok(())
    }

    
    fn process_remove_algorithm(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: RemoveAlgorithm,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_UPDATE);

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let algorithm_info_account = next_account_info(accounts_iter)?;
        let authority_account = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;
        validate_account(algorithm_info_account, program_id, Some(AlgorithmInfo::SIZE))?;

        
        let mut config = RegistryState::load_config(registry_config_account)?;

        
        validate_authority(authority_account, &config.authority)?;

        
        let algo_info = RegistryState::load_algorithm_info(algorithm_info_account)?;

        
        if !config.is_algorithm_enabled(data.algorithm_id) {
            return Err(RegistryError::AlgorithmNotEnabled(data.algorithm_id.to_u8()).into());
        }

        
        if !data.force && algo_info.usage_stats.usage_count > 0 {
            return Err(RegistryError::Custom(0x5002).into()); 
        }

        
        config.disable_algorithm(data.algorithm_id)?;
        RegistryState::save_config(registry_config_account, &config)?;

        msg!(
            "Algorithm removed: {} ({})",
            data.algorithm_id.name(),
            data.algorithm_id.to_u8()
        );

        log_validation_event(
            data.algorithm_id,
            "REMOVE_ALGORITHM",
            true,
            data.algorithm_id.security_level(),
        );

        Ok(())
    }

    
    fn process_validate_algorithm(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: ValidateAlgorithm,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_VALIDATE);
        
        
        data.validate()?;

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let algorithm_info_account = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;
        validate_account(algorithm_info_account, program_id, Some(AlgorithmInfo::SIZE))?;

        
        let config = RegistryState::load_config(registry_config_account)?;
        let mut algo_info = RegistryState::load_algorithm_info(algorithm_info_account)?;

        
        let validation_result = validate_algorithm(
            &config,
            Some(&algo_info),
            data.algorithm_id,
            data.required_security_level,
        );

        let success = validation_result.is_ok();

        
        algo_info.update_usage();
        RegistryState::save_algorithm_info(algorithm_info_account, &algo_info)?;

        
        log_validation_event(
            data.algorithm_id,
            "VALIDATE",
            success,
            data.required_security_level,
        );

        
        validation_result?;

        msg!(
            "Algorithm validation successful: {} for operation {:?}",
            data.algorithm_id.name(),
            data.operation_type
        );

        Ok(())
    }

    
    fn process_query_algorithm(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: QueryAlgorithm,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_QUERY);

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let algorithm_info_account = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;
        validate_account(algorithm_info_account, program_id, Some(AlgorithmInfo::SIZE))?;

        
        let config = RegistryState::load_config(registry_config_account)?;
        let algo_info = RegistryState::load_algorithm_info(algorithm_info_account)?;

        
        if !config.is_algorithm_enabled(data.algorithm_id) {
            return Err(RegistryError::AlgorithmNotEnabled(data.algorithm_id.to_u8()).into());
        }

        
        match data.query_type {
            QueryType::BasicInfo => {
                msg!(
                    "Algorithm: {} ({}), Security Level: {}, Post-Quantum: {}",
                    data.algorithm_id.name(),
                    data.algorithm_id.to_u8(),
                    data.algorithm_id.security_level().to_u8(),
                    data.algorithm_id.is_post_quantum()
                );
            }
            QueryType::DetailedInfo => {
                msg!(
                    "Algorithm: {} ({}), Security Level: {}, Public Key: {} bytes, Private Key: {} bytes, Signature: {} bytes",
                    data.algorithm_id.name(),
                    data.algorithm_id.to_u8(),
                    data.algorithm_id.security_level().to_u8(),
                    data.algorithm_id.public_key_size(),
                    data.algorithm_id.private_key_size(),
                    data.algorithm_id.signature_size()
                );
            }
            QueryType::UsageStats => {
                msg!(
                    "Usage Stats - Count: {}, Last Used: {}, Avg CU: {}",
                    algo_info.usage_stats.usage_count,
                    algo_info.usage_stats.last_used,
                    algo_info.usage_stats.avg_compute_units
                );
            }
            QueryType::PerformanceMetrics => {
                msg!(
                    "Performance - Avg CU: {}, Usage Count: {}",
                    algo_info.usage_stats.avg_compute_units,
                    algo_info.usage_stats.usage_count
                );
            }
        }

        log_validation_event(
            data.algorithm_id,
            "QUERY",
            true,
            data.algorithm_id.security_level(),
        );

        Ok(())
    }

    
    fn process_update_usage_stats(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: UpdateUsageStats,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_UPDATE);

        let accounts_iter = &mut accounts.iter();
        let algorithm_info_account = next_account_info(accounts_iter)?;

        
        validate_account(algorithm_info_account, program_id, Some(AlgorithmInfo::SIZE))?;

        
        let mut algo_info = RegistryState::load_algorithm_info(algorithm_info_account)?;

        
        algo_info.update_usage();
        algo_info.usage_stats.update_compute_units(data.compute_units_used);

        
        RegistryState::save_algorithm_info(algorithm_info_account, &algo_info)?;

        msg!(
            "Usage stats updated for {}: CU used = {}",
            data.algorithm_id.name(),
            data.compute_units_used
        );

        Ok(())
    }

    
    fn process_emergency_pause(
        program_id: &Pubkey,
        accounts: &[AccountInfo],
        data: EmergencyPause,
    ) -> ProgramResult {
        check_compute_budget!(limits::TARGET_CU_UPDATE);

        let accounts_iter = &mut accounts.iter();
        let registry_config_account = next_account_info(accounts_iter)?;
        let authority_account = next_account_info(accounts_iter)?;

        
        validate_account(registry_config_account, program_id, Some(RegistryConfig::SIZE))?;

        
        let mut config = RegistryState::load_config(registry_config_account)?;

        
        validate_authority(authority_account, &config.authority)?;

        
        if data.pause {
            config.flags.set_flag(crate::state::RegistryFlags::EMERGENCY_PAUSE);
        } else {
            config.flags.clear_flag(crate::state::RegistryFlags::EMERGENCY_PAUSE);
        }

        
        RegistryState::save_config(registry_config_account, &config)?;

        msg!(
            "Registry {} - Reason: {:?}",
            if data.pause { "PAUSED" } else { "UNPAUSED" },
            data.reason
        );

        log_validation_event(
            AlgoId::Ed25519, 
            if data.pause { "EMERGENCY_PAUSE" } else { "EMERGENCY_UNPAUSE" },
            true,
            config.min_security_level,
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_program::program_error::ProgramError;
    use solana_program_test::*;

    #[tokio::test]
    async fn test_initialize_instruction() {
        
        
        let init_data = InitializeRegistry::new(SecurityLevel::Level1, 32, 0);
        assert!(init_data.validate().is_ok());
    }

    #[tokio::test]
    async fn test_instruction_validation() {
        let data = ValidateAlgorithm::new(
            AlgoId::Dilithium2,
            SecurityLevel::Level2,
            OperationType::Signing,
        ).with_signature_size(2420);

        assert!(data.validate().is_ok());
    }

    #[test]
    fn test_error_conversion() {
        let registry_error = RegistryError::InvalidAlgorithmId(42);
        let program_error: ProgramError = registry_error.into();
        
        match program_error {
            ProgramError::Custom(code) => {
                assert_eq!(code, crate::constants::error_codes::INVALID_ALGORITHM_ID);
            }
            _ => panic!("Expected custom error"),
        }
    }
}
