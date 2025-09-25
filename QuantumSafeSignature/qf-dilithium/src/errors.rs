use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DilithiumError {
    #[error("Invalid signature: signature verification failed")]
    InvalidSignature,
    
    #[error("Invalid public key: {reason}")]
    InvalidPublicKey { reason: String },
    
    #[error("Invalid secret key: {reason}")]
    InvalidSecretKey { reason: String },
    
    #[error("Invalid message: {reason}")]
    InvalidMessage { reason: String },
    
    #[error("Unsupported parameter set: {param_set}")]
    UnsupportedParameterSet { param_set: String },
    
    #[error("Serialization error: {reason}")]
    SerializationError { reason: String },
    
    #[error("Deserialization error: {reason}")]
    DeserializationError { reason: String },
    
    #[error("Key generation failed: {reason}")]
    KeyGenerationError { reason: String },
    
    #[error("Signing failed: {reason}")]
    SigningError { reason: String },
    
    #[error("Verification failed: {reason}")]
    VerificationError { reason: String },
    
    #[error("Invalid seed: expected {expected} bytes, got {actual}")]
    InvalidSeed { expected: usize, actual: usize },
    
    #[error("Buffer size error: expected {expected} bytes, got {actual}")]
    BufferSizeError { expected: usize, actual: usize },
    
    #[error("Feature not enabled: {feature}")]
    FeatureNotEnabled { feature: String },
    
    #[error("Cryptographic library error: {details}")]
    CryptographicError { details: String },
    
    #[error("Memory allocation failed")]
    MemoryError,
    
    #[error("Random number generation failed: {reason}")]
    RandomnessError { reason: String },
    
    #[error("Hash function error: {reason}")]
    HashError { reason: String },
    
    #[error("Key derivation failed: {reason}")]
    KeyDerivationError { reason: String },
}

pub type DilithiumResult<T> = Result<T, DilithiumError>;

impl From<borsh::io::Error> for DilithiumError {
    fn from(err: borsh::io::Error) -> Self {
        DilithiumError::SerializationError {
            reason: err.to_string(),
        }
    }
}

impl From<hex::FromHexError> for DilithiumError {
    fn from(err: hex::FromHexError) -> Self {
        DilithiumError::DeserializationError {
            reason: format!("Hex decoding error: {}", err),
        }
    }
}

impl From<base64::DecodeError> for DilithiumError {
    fn from(err: base64::DecodeError) -> Self {
        DilithiumError::DeserializationError {
            reason: format!("Base64 decoding error: {}", err),
        }
    }
}

impl DilithiumError {
    pub fn invalid_public_key<S: Into<String>>(reason: S) -> Self {
        DilithiumError::InvalidPublicKey {
            reason: reason.into(),
        }
    }
    
    pub fn invalid_secret_key<S: Into<String>>(reason: S) -> Self {
        DilithiumError::InvalidSecretKey {
            reason: reason.into(),
        }
    }
    
    pub fn invalid_message<S: Into<String>>(reason: S) -> Self {
        DilithiumError::InvalidMessage {
            reason: reason.into(),
        }
    }
    
    pub fn serialization_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::SerializationError {
            reason: reason.into(),
        }
    }
    
    pub fn deserialization_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::DeserializationError {
            reason: reason.into(),
        }
    }
    
    pub fn key_generation_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::KeyGenerationError {
            reason: reason.into(),
        }
    }
    
    pub fn signing_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::SigningError {
            reason: reason.into(),
        }
    }
    
    pub fn verification_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::VerificationError {
            reason: reason.into(),
        }
    }
    
    pub fn cryptographic_error<S: Into<String>>(details: S) -> Self {
        DilithiumError::CryptographicError {
            details: details.into(),
        }
    }
    
    pub fn randomness_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::RandomnessError {
            reason: reason.into(),
        }
    }
    
    pub fn hash_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::HashError {
            reason: reason.into(),
        }
    }
    
    pub fn key_derivation_error<S: Into<String>>(reason: S) -> Self {
        DilithiumError::KeyDerivationError {
            reason: reason.into(),
        }
    }
    
    pub fn is_invalid_input(&self) -> bool {
        matches!(
            self,
            DilithiumError::InvalidPublicKey { .. }
                | DilithiumError::InvalidSecretKey { .. }
                | DilithiumError::InvalidMessage { .. }
                | DilithiumError::InvalidSeed { .. }
                | DilithiumError::BufferSizeError { .. }
        )
    }
    
    pub fn is_cryptographic(&self) -> bool {
        matches!(
            self,
            DilithiumError::InvalidSignature
                | DilithiumError::KeyGenerationError { .. }
                | DilithiumError::SigningError { .. }
                | DilithiumError::VerificationError { .. }
                | DilithiumError::CryptographicError { .. }
                | DilithiumError::RandomnessError { .. }
                | DilithiumError::HashError { .. }
                | DilithiumError::KeyDerivationError { .. }
        )
    }
    
    pub fn is_serialization(&self) -> bool {
        matches!(
            self,
            DilithiumError::SerializationError { .. }
                | DilithiumError::DeserializationError { .. }
        )
    }
}

#[macro_export]
macro_rules! dilithium_error {
    (InvalidPublicKey, $reason:expr) => {
        $crate::errors::DilithiumError::invalid_public_key($reason)
    };
    (InvalidSecretKey, $reason:expr) => {
        $crate::errors::DilithiumError::invalid_secret_key($reason)
    };
    (InvalidMessage, $reason:expr) => {
        $crate::errors::DilithiumError::invalid_message($reason)
    };
    (Serialization, $reason:expr) => {
        $crate::errors::DilithiumError::serialization_error($reason)
    };
    (Deserialization, $reason:expr) => {
        $crate::errors::DilithiumError::deserialization_error($reason)
    };
    (KeyGeneration, $reason:expr) => {
        $crate::errors::DilithiumError::key_generation_error($reason)
    };
    (Signing, $reason:expr) => {
        $crate::errors::DilithiumError::signing_error($reason)
    };
    (Verification, $reason:expr) => {
        $crate::errors::DilithiumError::verification_error($reason)
    };
    (Cryptographic, $reason:expr) => {
        $crate::errors::DilithiumError::cryptographic_error($reason)
    };
    (Randomness, $reason:expr) => {
        $crate::errors::DilithiumError::randomness_error($reason)
    };
    (Hash, $reason:expr) => {
        $crate::errors::DilithiumError::hash_error($reason)
    };
    (KeyDerivation, $reason:expr) => {
        $crate::errors::DilithiumError::key_derivation_error($reason)
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_error_creation() {
        let err = DilithiumError::invalid_public_key("test reason");
        assert!(err.is_invalid_input());
        assert!(!err.is_cryptographic());
        assert!(!err.is_serialization());
    }
    
    #[test]
    fn test_error_categorization() {
        let crypto_err = DilithiumError::InvalidSignature;
        assert!(crypto_err.is_cryptographic());
        
        let serial_err = DilithiumError::serialization_error("test");
        assert!(serial_err.is_serialization());
    }
    
    #[test]
    fn test_error_macro() {
        let err = dilithium_error!(InvalidPublicKey, "macro test");
        match err {
            DilithiumError::InvalidPublicKey { reason } => {
                assert_eq!(reason, "macro test");
            }
            _ => panic!("Wrong error type"),
        }
    }
}