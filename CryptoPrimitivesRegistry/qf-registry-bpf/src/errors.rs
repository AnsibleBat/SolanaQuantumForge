
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::program_error::ProgramError;
use thiserror::Error;

pub type RegistryResult<T> = Result<T, RegistryError>;

#[derive(Error, Debug, Clone, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum RegistryError {
    
    #[error("Invalid algorithm ID: {0}")]
    InvalidAlgorithmId(u8),

    
    #[error("Algorithm not enabled: {0}")]
    AlgorithmNotEnabled(u8),

    
    #[error("Security level {0} below minimum {1}")]
    SecurityLevelTooLow(u8, u8),

    
    #[error("Registry not initialized")]
    RegistryNotInitialized,

    
    #[error("Registry already initialized")]
    RegistryAlreadyInitialized,

    
    #[error("Unauthorized: invalid authority")]
    Unauthorized,

    
    #[error("Invalid instruction data")]
    InvalidInstructionData,

    
    #[error("Account validation failed: {0}")]
    AccountValidationFailed(u8),

    
    #[error("Registry full: max {0} algorithms")]
    RegistryFull(u8),

    
    #[error("Invalid account owner")]
    InvalidAccountOwner,

    
    #[error("Account not rent exempt")]
    AccountNotRentExempt,

    
    #[error("Invalid PDA derivation")]
    InvalidPDA,

    
    #[error("Serialization error")]
    SerializationError,

    
    #[error("Deserialization error")]
    DeserializationError,

    
    #[error("Compute budget exceeded")]
    ComputeBudgetExceeded,

    
    #[error("Stack usage too high")]
    StackOverflow,

    
    #[error("Invalid key size: expected {0}, got {1}")]
    InvalidKeySize(u16, u16),

    
    #[error("Invalid signature size: expected {0}, got {1}")]
    InvalidSignatureSize(u16, u16),

    
    #[error("Algorithm type mismatch")]
    AlgorithmTypeMismatch,

    
    #[error("Custom error: {0}")]
    Custom(u32),
}

impl From<RegistryError> for ProgramError {
    fn from(error: RegistryError) -> Self {
        match error {
            RegistryError::InvalidAlgorithmId(_) => {
                ProgramError::Custom(crate::constants::error_codes::INVALID_ALGORITHM_ID)
            }
            RegistryError::AlgorithmNotEnabled(_) => {
                ProgramError::Custom(crate::constants::error_codes::ALGORITHM_NOT_ENABLED)
            }
            RegistryError::SecurityLevelTooLow(_, _) => {
                ProgramError::Custom(crate::constants::error_codes::SECURITY_LEVEL_TOO_LOW)
            }
            RegistryError::RegistryNotInitialized => {
                ProgramError::Custom(crate::constants::error_codes::REGISTRY_NOT_INITIALIZED)
            }
            RegistryError::Unauthorized => {
                ProgramError::Custom(crate::constants::error_codes::UNAUTHORIZED)
            }
            RegistryError::InvalidInstructionData => {
                ProgramError::Custom(crate::constants::error_codes::INVALID_INSTRUCTION_DATA)
            }
            RegistryError::AccountValidationFailed(_) => {
                ProgramError::Custom(crate::constants::error_codes::ACCOUNT_VALIDATION_FAILED)
            }
            RegistryError::RegistryFull(_) => {
                ProgramError::Custom(crate::constants::error_codes::REGISTRY_FULL)
            }
            RegistryError::InvalidAccountOwner => ProgramError::IncorrectProgramId,
            RegistryError::AccountNotRentExempt => ProgramError::AccountNotRentExempt,
            RegistryError::InvalidPDA => ProgramError::InvalidSeeds,
            RegistryError::SerializationError => ProgramError::InvalidAccountData,
            RegistryError::DeserializationError => ProgramError::InvalidAccountData,
            RegistryError::ComputeBudgetExceeded => ProgramError::ComputationalBudgetExceeded,
            RegistryError::StackOverflow => ProgramError::ComputationalBudgetExceeded,
            RegistryError::InvalidKeySize(_, _) => ProgramError::InvalidArgument,
            RegistryError::InvalidSignatureSize(_, _) => ProgramError::InvalidArgument,
            RegistryError::AlgorithmTypeMismatch => ProgramError::InvalidArgument,
            RegistryError::Custom(code) => ProgramError::Custom(code),
            _ => ProgramError::Custom(0x9999), 
        }
    }
}

impl From<ProgramError> for RegistryError {
    fn from(error: ProgramError) -> Self {
        match error {
            ProgramError::Custom(code) => match code {
                crate::constants::error_codes::INVALID_ALGORITHM_ID => {
                    RegistryError::InvalidAlgorithmId(0)
                }
                crate::constants::error_codes::ALGORITHM_NOT_ENABLED => {
                    RegistryError::AlgorithmNotEnabled(0)
                }
                crate::constants::error_codes::SECURITY_LEVEL_TOO_LOW => {
                    RegistryError::SecurityLevelTooLow(0, 0)
                }
                crate::constants::error_codes::REGISTRY_NOT_INITIALIZED => {
                    RegistryError::RegistryNotInitialized
                }
                crate::constants::error_codes::UNAUTHORIZED => RegistryError::Unauthorized,
                crate::constants::error_codes::INVALID_INSTRUCTION_DATA => {
                    RegistryError::InvalidInstructionData
                }
                crate::constants::error_codes::ACCOUNT_VALIDATION_FAILED => {
                    RegistryError::AccountValidationFailed(0)
                }
                crate::constants::error_codes::REGISTRY_FULL => RegistryError::RegistryFull(0),
                _ => RegistryError::Custom(code),
            },
            ProgramError::IncorrectProgramId => RegistryError::InvalidAccountOwner,
            ProgramError::AccountNotRentExempt => RegistryError::AccountNotRentExempt,
            ProgramError::InvalidSeeds => RegistryError::InvalidPDA,
            ProgramError::InvalidAccountData => RegistryError::DeserializationError,
            ProgramError::ComputationalBudgetExceeded => RegistryError::ComputeBudgetExceeded,
            ProgramError::InvalidArgument => RegistryError::InvalidInstructionData,
            _ => RegistryError::Custom(0x9999),
        }
    }
}

#[macro_export]
macro_rules! registry_try {
    ($expr:expr) => {
        match $expr {
            Ok(val) => val,
            Err(e) => {
                solana_program::msg!("Registry error: {}", e);
                return Err(e.into());
            }
        }
    };
}

#[macro_export]
macro_rules! check_compute_budget {
    ($target:expr) => {
        
        
        if false {
            
            return Err(RegistryError::ComputeBudgetExceeded.into());
        }
    };
}

#[macro_export]
macro_rules! check_stack_usage {
    () => {
        
        
        if cfg!(debug_assertions) {
            
        }
    };
}

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
pub struct ErrorContext {
    
    pub code: u32,
    
    pub algorithm_id: Option<u8>,
    
    pub account_index: Option<u8>,
    
    pub context_data: [u8; 8],
}

impl ErrorContext {
    
    pub const fn new(code: u32) -> Self {
        Self {
            code,
            algorithm_id: None,
            account_index: None,
            context_data: [0; 8],
        }
    }

    
    pub const fn with_algorithm(mut self, algorithm_id: u8) -> Self {
        self.algorithm_id = Some(algorithm_id);
        self
    }

    
    pub const fn with_account(mut self, account_index: u8) -> Self {
        self.account_index = Some(account_index);
        self
    }

    
    pub fn with_data(mut self, data: &[u8]) -> Self {
        let len = core::cmp::min(data.len(), 8);
        self.context_data[..len].copy_from_slice(&data[..len]);
        self
    }
}

pub trait ErrorLogging {
    
    fn log_error(&self, context: &ErrorContext);
}

impl ErrorLogging for RegistryError {
    fn log_error(&self, context: &ErrorContext) {
        solana_program::msg!(
            "Registry Error - Code: {}, Algorithm: {:?}, Account: {:?}",
            context.code,
            context.algorithm_id,
            context.account_index
        );
    }
}

pub mod utils {
    use super::*;

    
    pub fn validate_algorithm_id(id: u8) -> RegistryResult<crate::AlgoId> {
        crate::AlgoId::from_u8(id).ok_or(RegistryError::InvalidAlgorithmId(id))
    }

    
    pub fn validate_security_level(level: u8) -> RegistryResult<crate::SecurityLevel> {
        crate::SecurityLevel::from_u8(level).ok_or(RegistryError::SecurityLevelTooLow(level, 1))
    }

    
    pub fn check_account_owner(
        account: &solana_program::account_info::AccountInfo,
        program_id: &solana_program::pubkey::Pubkey,
    ) -> RegistryResult<()> {
        if account.owner != program_id {
            return Err(RegistryError::InvalidAccountOwner);
        }
        Ok(())
    }

    
    pub fn check_rent_exempt(
        account: &solana_program::account_info::AccountInfo,
        rent: &solana_program::rent::Rent,
    ) -> RegistryResult<()> {
        if !rent.is_exempt(account.lamports(), account.data_len()) {
            return Err(RegistryError::AccountNotRentExempt);
        }
        Ok(())
    }

    
    pub fn validate_pda(
        account: &solana_program::account_info::AccountInfo,
        seeds: &[&[u8]],
        program_id: &solana_program::pubkey::Pubkey,
    ) -> RegistryResult<u8> {
        let (expected_pubkey, bump) =
            solana_program::pubkey::Pubkey::find_program_address(seeds, program_id);
        
        if account.key != &expected_pubkey {
            return Err(RegistryError::InvalidPDA);
        }
        
        Ok(bump)
    }

    
    pub fn safe_deserialize<T: BorshDeserialize>(data: &[u8]) -> RegistryResult<T> {
        T::try_from_slice(data).map_err(|_| RegistryError::DeserializationError)
    }

    
    pub fn safe_serialize<T: BorshSerialize>(value: &T) -> RegistryResult<Vec<u8>> {
        borsh::to_vec(value).map_err(|_| RegistryError::SerializationError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_error_context() {
        let context = ErrorContext::new(1001)
            .with_algorithm(2)
            .with_account(0)
            .with_data(&[1, 2, 3, 4]);
        
        assert_eq!(context.code, 1001);
        assert_eq!(context.algorithm_id, Some(2));
        assert_eq!(context.account_index, Some(0));
        assert_eq!(context.context_data[0..4], [1, 2, 3, 4]);
    }

    #[test]
    fn test_validation_utils() {
        
        assert!(utils::validate_algorithm_id(0).is_ok());
        assert_eq!(utils::validate_algorithm_id(0).unwrap(), crate::AlgoId::Ed25519);
        
        
        assert!(utils::validate_algorithm_id(100).is_err());
        
        
        assert!(utils::validate_security_level(1).is_ok());
        assert_eq!(utils::validate_security_level(1).unwrap(), crate::SecurityLevel::Level1);
        
        
        assert!(utils::validate_security_level(10).is_err());
    }

    #[test]
    fn test_registry_try_macro() {
        fn test_function() -> RegistryResult<u32> {
            let result: Result<u32, RegistryError> = Err(RegistryError::InvalidAlgorithmId(1));
            let _value = registry_try!(result);
            Ok(42)
        }
        
        assert!(test_function().is_err());
    }
}
