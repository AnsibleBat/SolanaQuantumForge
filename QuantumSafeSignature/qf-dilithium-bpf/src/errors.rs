#![cfg_attr(not(feature = "std"), no_std)]

use solana_program::program_error::ProgramError;
use thiserror::Error;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DilithiumBpfError {
    #[error("Invalid signature: signature verification failed")]
    InvalidSignature = 0x1001,
    
    #[error("Invalid public key")]
    InvalidPublicKey = 0x1002,
    
    #[error("Invalid signature format")]
    InvalidSignatureFormat = 0x1003,
    
    #[error("Invalid message hash")]
    InvalidMessageHash = 0x1004,
    
    #[error("Unsupported parameter set")]
    UnsupportedParameterSet = 0x1005,
    
    #[error("Buffer size error")]
    BufferSizeError = 0x1006,
    
    #[error("Feature not enabled")]
    FeatureNotEnabled = 0x1007,
    
    #[error("Cryptographic library error")]
    CryptographicError = 0x1008,
    
    #[error("Memory allocation failed")]
    MemoryError = 0x1009,
    
    #[error("Stack overflow detected")]
    StackOverflow = 0x100A,
    
    #[error("Compute unit limit exceeded")]
    ComputeUnitLimitExceeded = 0x100B,
    
    #[error("Account data too small")]
    AccountDataTooSmall = 0x100C,
    
    #[error("Invalid instruction data")]
    InvalidInstructionData = 0x100D,
    
    #[error("Serialization error")]
    SerializationError = 0x100E,
    
    #[error("Deserialization error")]
    DeserializationError = 0x100F,
}

pub type DilithiumBpfResult<T> = Result<T, DilithiumBpfError>;

impl From<DilithiumBpfError> for ProgramError {
    fn from(e: DilithiumBpfError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

impl From<ProgramError> for DilithiumBpfError {
    fn from(e: ProgramError) -> Self {
        match e {
            ProgramError::Custom(code) => {
                match code {
                    0x1001 => DilithiumBpfError::InvalidSignature,
                    0x1002 => DilithiumBpfError::InvalidPublicKey,
                    0x1003 => DilithiumBpfError::InvalidSignatureFormat,
                    0x1004 => DilithiumBpfError::InvalidMessageHash,
                    0x1005 => DilithiumBpfError::UnsupportedParameterSet,
                    0x1006 => DilithiumBpfError::BufferSizeError,
                    0x1007 => DilithiumBpfError::FeatureNotEnabled,
                    0x1008 => DilithiumBpfError::CryptographicError,
                    0x1009 => DilithiumBpfError::MemoryError,
                    0x100A => DilithiumBpfError::StackOverflow,
                    0x100B => DilithiumBpfError::ComputeUnitLimitExceeded,
                    0x100C => DilithiumBpfError::AccountDataTooSmall,
                    0x100D => DilithiumBpfError::InvalidInstructionData,
                    0x100E => DilithiumBpfError::SerializationError,
                    0x100F => DilithiumBpfError::DeserializationError,
                    _ => DilithiumBpfError::CryptographicError,
                }
            }
            ProgramError::InvalidAccountData => DilithiumBpfError::InvalidInstructionData,
            ProgramError::AccountDataTooSmall => DilithiumBpfError::AccountDataTooSmall,
            _ => DilithiumBpfError::CryptographicError,
        }
    }
}

#[cfg(feature = "borsh")]
impl From<borsh::io::Error> for DilithiumBpfError {
    fn from(_: borsh::io::Error) -> Self {
        DilithiumBpfError::SerializationError
    }
}

impl DilithiumBpfError {
    pub const fn is_invalid_input(&self) -> bool {
        matches!(
            self,
            DilithiumBpfError::InvalidPublicKey
                | DilithiumBpfError::InvalidSignatureFormat
                | DilithiumBpfError::InvalidMessageHash
                | DilithiumBpfError::BufferSizeError
                | DilithiumBpfError::InvalidInstructionData
        )
    }
    
    pub const fn is_cryptographic(&self) -> bool {
        matches!(
            self,
            DilithiumBpfError::InvalidSignature
                | DilithiumBpfError::CryptographicError
                | DilithiumBpfError::UnsupportedParameterSet
        )
    }
    
    pub const fn is_resource_constraint(&self) -> bool {
        matches!(
            self,
            DilithiumBpfError::MemoryError
                | DilithiumBpfError::StackOverflow
                | DilithiumBpfError::ComputeUnitLimitExceeded
                | DilithiumBpfError::AccountDataTooSmall
        )
    }
    
    pub const fn is_serialization(&self) -> bool {
        matches!(
            self,
            DilithiumBpfError::SerializationError
                | DilithiumBpfError::DeserializationError
        )
    }
    
    pub const fn code(&self) -> u32 {
        *self as u32
    }
    
    pub const fn category(&self) -> &'static str {
        if self.is_invalid_input() {
            "InvalidInput"
        } else if self.is_cryptographic() {
            "Cryptographic"
        } else if self.is_resource_constraint() {
            "ResourceConstraint"
        } else if self.is_serialization() {
            "Serialization"
        } else {
            "Unknown"
        }
    }
}

#[macro_export]
macro_rules! dilithium_bpf_error {
    (InvalidSignature) => {
        $crate::errors::DilithiumBpfError::InvalidSignature
    };
    (InvalidPublicKey) => {
        $crate::errors::DilithiumBpfError::InvalidPublicKey
    };
    (InvalidSignatureFormat) => {
        $crate::errors::DilithiumBpfError::InvalidSignatureFormat
    };
    (InvalidMessageHash) => {
        $crate::errors::DilithiumBpfError::InvalidMessageHash
    };
    (UnsupportedParameterSet) => {
        $crate::errors::DilithiumBpfError::UnsupportedParameterSet
    };
    (BufferSizeError) => {
        $crate::errors::DilithiumBpfError::BufferSizeError
    };
    (FeatureNotEnabled) => {
        $crate::errors::DilithiumBpfError::FeatureNotEnabled
    };
    (CryptographicError) => {
        $crate::errors::DilithiumBpfError::CryptographicError
    };
    (MemoryError) => {
        $crate::errors::DilithiumBpfError::MemoryError
    };
    (StackOverflow) => {
        $crate::errors::DilithiumBpfError::StackOverflow
    };
    (ComputeUnitLimitExceeded) => {
        $crate::errors::DilithiumBpfError::ComputeUnitLimitExceeded
    };
    (AccountDataTooSmall) => {
        $crate::errors::DilithiumBpfError::AccountDataTooSmall
    };
    (InvalidInstructionData) => {
        $crate::errors::DilithiumBpfError::InvalidInstructionData
    };
    (SerializationError) => {
        $crate::errors::DilithiumBpfError::SerializationError
    };
    (DeserializationError) => {
        $crate::errors::DilithiumBpfError::DeserializationError
    };
}

pub mod validation {
    use super::*;
    use crate::constants::ParameterSet;
    
    pub const fn validate_public_key_size(
        key_bytes: &[u8],
        param_set: ParameterSet,
    ) -> DilithiumBpfResult<()> {
        if key_bytes.len() != param_set.public_key_size() {
            Err(DilithiumBpfError::BufferSizeError)
        } else {
            Ok(())
        }
    }
    
    pub const fn validate_signature_size(
        sig_bytes: &[u8],
        param_set: ParameterSet,
    ) -> DilithiumBpfResult<()> {
        if sig_bytes.len() != param_set.signature_size() {
            Err(DilithiumBpfError::BufferSizeError)
        } else {
            Ok(())
        }
    }
    
    pub const fn validate_message_hash_size(hash: &[u8]) -> DilithiumBpfResult<()> {
        if hash.len() != 32 {
            Err(DilithiumBpfError::InvalidMessageHash)
        } else {
            Ok(())
        }
    }
    
    pub const fn validate_account_data_size(
        data: &[u8],
        required_size: usize,
    ) -> DilithiumBpfResult<()> {
        if data.len() < required_size {
            Err(DilithiumBpfError::AccountDataTooSmall)
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "std")]
pub mod logging {
    use super::*;
    use solana_program::msg;
    
pub fn log_error(error: &DilithiumBpfError, context: &str) {
        msg!("Dilithium BPF Error in {}: {} (code: 0x{:04X}, category: {})", 
             context, error, error.code(), error.category());
    }
    
pub fn log_validation_error(
        error: &DilithiumBpfError,
        expected: usize,
        actual: usize,
        field: &str,
    ) {
        msg!("Validation error for {}: expected {} bytes, got {} bytes (error: {})",
             field, expected, actual, error);
    }
        msg!("Validation error for {}: expected {} bytes, got {} bytes (error: {})",
             field, expected, actual, error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_error_codes() {
        assert_eq!(DilithiumBpfError::InvalidSignature.code(), 0x1001);
        assert_eq!(DilithiumBpfError::InvalidPublicKey.code(), 0x1002);
        assert_eq!(DilithiumBpfError::ComputeUnitLimitExceeded.code(), 0x100B);
    }
    
    #[test]
    fn test_error_categories() {
        assert!(DilithiumBpfError::InvalidPublicKey.is_invalid_input());
        assert!(DilithiumBpfError::InvalidSignature.is_cryptographic());
        assert!(DilithiumBpfError::MemoryError.is_resource_constraint());
        assert!(DilithiumBpfError::SerializationError.is_serialization());
    }
    
    #[test]
    fn test_program_error_conversion() {
        let bpf_error = DilithiumBpfError::InvalidSignature;
        let program_error: ProgramError = bpf_error.into();
        let back_to_bpf: DilithiumBpfError = program_error.into();
        
        assert_eq!(bpf_error, back_to_bpf);
    }
    
    #[test]
    fn test_error_macro() {
        let error = dilithium_bpf_error!(InvalidPublicKey);
        assert_eq!(error, DilithiumBpfError::InvalidPublicKey);
    }
    
    #[test]
    fn test_validation_helpers() {
        use crate::constants::ParameterSet;
        
        let param_set = ParameterSet::Dilithium2;
        let correct_size_key = vec![0u8; param_set.public_key_size()];
        let wrong_size_key = vec![0u8; 100];
        
        assert!(validation::validate_public_key_size(&correct_size_key, param_set).is_ok());
        assert!(validation::validate_public_key_size(&wrong_size_key, param_set).is_err());
        
        let correct_hash = [0u8; 32];
        let wrong_hash = [0u8; 16];
        
        assert!(validation::validate_message_hash_size(&correct_hash).is_ok());
        assert!(validation::validate_message_hash_size(&wrong_hash).is_err());
    }
}